"""
vault_model.py — Domain Models (Vault & Credential) for CS 7530 Credential Vault
Connects the Tkinter GUI to the cryptographic primitives in vault_core.py.
"""

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any

from vault_core import CryptoEngine, PasswordGenerator

# A single credential record, stored in memory as a Python object when the vault is unlocked.
# On disk, the credential is stored as an encrypted JSON object, so credentials are never stored in plaintext on disk.
class Credential:

    def __init__(
        self,
        title: str,
        url: str,
        username: str,
        password: str,
        notes: str = "",
        cred_id: Optional[str] = None,
        updated_at: Optional[str] = None,
    ):
        self.id = cred_id or uuid.uuid4().hex[:8]
        self.title = title
        self.url = url
        self.username = username
        self.password = password
        self.notes = notes
        self.updated_at = updated_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def update(
        self,
        title: Optional[str] = None,
        url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> None:
        if title is not None:
            self.title = title
        if url is not None:
            self.url = url
        if username is not None:
            self.username = username
        if password is not None:
            self.password = password
        if notes is not None:
            self.notes = notes
        self.updated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def generate_new_password(
        self,
        length: int = 16,
        use_lower: bool = True,
        use_upper: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
    ) -> tuple[str, float]:
        # Generates a random password via CSPRNG (vault_core module) and updates this credential.
        pw, entropy = PasswordGenerator.generate(
            length=length,
            use_lower=use_lower,
            use_upper=use_upper,
            use_digits=use_digits,
            use_special=use_special,
        )
        self.update(password=pw)
        return pw, entropy

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "url": self.url,
            "username": self.username,
            "password": self.password,
            "notes": self.notes,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Credential":
        return cls(
            cred_id=data.get("id"),
            title=data.get("title", ""),
            url=data.get("url", ""),
            username=data.get("username", ""),
            password=data.get("password", ""),
            notes=data.get("notes", ""),
            updated_at=data.get("updated_at"),
        )


class Vault:
    """
    Manages vault lifecycle, key hierarchy (KEK -> DEK), disk persistence,
    and in-memory vs. on-disk state.
    """

    DEFAULT_KDF_PARAMS = {
        "time_cost": 3,
        "memory_cost_kb": 65536,  # 64 MB
        "parallelism": 4,
    }

    def __init__(self, filepath: Optional[str | Path] = None):
        self.filepath: Optional[Path] = Path(filepath) if filepath else None
        self.salt: Optional[bytes] = None
        self.kdf_params: Dict[str, int] = dict(self.DEFAULT_KDF_PARAMS)
        self.wrapped_dek_info: Optional[Dict[str, str]] = None

        # Decrypted state (exists ONLY in RAM while unlocked)
        self._dek: Optional[bytearray] = None
        self.credentials: List[Credential] = []

    @property
    def is_locked(self) -> bool:
        return self._dek is None

    def create(self, filepath: str | Path, master_passphrase: str) -> None:
        # Creates a new vault file on disk, generates a random DEK, and wraps it with a KEK derived from the master passphrase.
        self.filepath = Path(filepath)
        self.salt = CryptoEngine.generate_salt(16)
        self.kdf_params = dict(self.DEFAULT_KDF_PARAMS)

        kek = CryptoEngine.derive_master_key(master_passphrase, self.salt, **self.kdf_params)
        raw_dek = CryptoEngine.generate_dek()
        self.wrapped_dek_info = CryptoEngine.wrap_dek(raw_dek, kek)

        self._dek = bytearray(raw_dek)
        self.credentials = []
        self.save()

    def unlock(self, filepath: str | Path, master_passphrase: str) -> None:
        # Loads an existing vault from disk, unwraps the DEK, and decrypts all records.
        # Raises cryptography.exceptions.InvalidTag if passphrase is wrong or file was tampered with.
        self.filepath = Path(filepath)
        with self.filepath.open("r", encoding="utf-8") as f:
            disk_data = json.load(f)

        self.salt = bytes.fromhex(disk_data["salt"])
        self.kdf_params = disk_data.get("kdf_params", dict(self.DEFAULT_KDF_PARAMS))
        self.wrapped_dek_info = disk_data["wrapped_dek_info"]

        kek = CryptoEngine.derive_master_key(master_passphrase, self.salt, **self.kdf_params)
        raw_dek = CryptoEngine.unwrap_dek(self.wrapped_dek_info, kek)

        decrypted_creds: List[Credential] = []
        for enc_record in disk_data.get("records", []):
            rec_dict = CryptoEngine.decrypt_record(enc_record, raw_dek)
            decrypted_creds.append(Credential.from_dict(rec_dict))

        self._dek = bytearray(raw_dek)
        self.credentials = decrypted_creds

    def lock(self) -> None:
        # Zeros out the in-memory DEK and clears all decrypted credentials from RAM.
        if self._dek is not None:
            for i in range(len(self._dek)):
                self._dek[i] = 0
            self._dek = None
        self.credentials.clear()

    def save(self) -> None:
        # Encrypts all in-memory credentials with fresh nonces and writes the vault to disk.
        if self.is_locked or self.filepath is None or self.salt is None or self.wrapped_dek_info is None:
            raise RuntimeError("Cannot save a locked or uninitialized vault.")

        dek_bytes = bytes(self._dek)
        encrypted_records = [
            CryptoEngine.encrypt_record(cred.to_dict(), dek_bytes)
            for cred in self.credentials
        ]

        disk_payload = {
            "version": 1,
            "kdf_params": self.kdf_params,
            "salt": self.salt.hex(),
            "wrapped_dek_info": self.wrapped_dek_info,
            "records": encrypted_records,
        }

        with self.filepath.open("w", encoding="utf-8") as f:
            json.dump(disk_payload, f, indent=2)

    def add_credential(
        self, title: str, url: str, username: str, password: str, notes: str = ""
    ) -> Credential:
        if self.is_locked:
            raise RuntimeError("Vault is locked.")
        cred = Credential(title=title, url=url, username=username, password=password, notes=notes)
        self.credentials.append(cred)
        self.save()
        return cred

    def update_credential(self, cred_id: str, **fields: Any) -> Credential:
        if self.is_locked:
            raise RuntimeError("Vault is locked.")
        for cred in self.credentials:
            if cred.id == cred_id:
                cred.update(**fields)
                self.save()
                return cred
        raise KeyError(f"Credential '{cred_id}' not found.")

    def delete_credential(self, cred_id: str) -> None:
        if self.is_locked:
            raise RuntimeError("Vault is locked.")
        self.credentials = [c for c in self.credentials if c.id != cred_id]
        self.save()

    def change_master_passphrase(self, old_passphrase: str, new_passphrase: str) -> None:
        # Verifies old passphrase, generates a new salt and KEK, and re-wraps only the 32-byte DEK.
        # Credential ciphertexts do not need to be re-encrypted, since the DEK does not change
        if self.is_locked or self.salt is None or self.wrapped_dek_info is None:
            raise RuntimeError("Vault must be unlocked to change master passphrase.")

        old_kek = CryptoEngine.derive_master_key(old_passphrase, self.salt, **self.kdf_params)
        CryptoEngine.unwrap_dek(self.wrapped_dek_info, old_kek)  # Raises InvalidTag if wrong

        new_salt = CryptoEngine.generate_salt(16)
        new_kek = CryptoEngine.derive_master_key(new_passphrase, new_salt, **self.kdf_params)
        self.salt = new_salt
        self.wrapped_dek_info = CryptoEngine.wrap_dek(bytes(self._dek), new_kek)
        self.save()

    def get_memory_snapshot(self) -> str:
        # Returns a formatted view of what is currently held in RAM for visual inspection
        # Shows what is in memory and what is not, illustrating the security model (DEK and credentials are only in RAM when unlocked)
        if self.is_locked:
            return json.dumps(
                {
                    "status": "LOCKED",
                    "dek_in_memory": None,
                    "credentials_in_memory": [],
                },
                indent=2,
            )

        dek_hex = bytes(self._dek).hex()
        return json.dumps(
            {
                "status": "UNLOCKED",
                "dek_in_memory": f"{dek_hex[:16]}...{dek_hex[-8:]} (32 bytes plaintext in RAM)",
                "credentials_in_memory": [c.to_dict() for c in self.credentials],
            },
            indent=2,
        )

    def get_disk_snapshot(self) -> str:
        # Reads and returns the actual encrypted JSON currently saved on disk.
        # Shows visually that what is on disk is always encrypted, even if the vault is unlocked in RAM.
        # You can also verify by opening the vault file in a text editor, this shows it while running and shows updates in real time.
        if self.filepath is None or not self.filepath.exists():
            return "(No vault file loaded or created yet.)"
        return self.filepath.read_text(encoding="utf-8")
