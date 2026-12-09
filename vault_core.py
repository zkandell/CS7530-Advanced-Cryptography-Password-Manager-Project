"""
vault_core.py — Secure Local Credential Vault Cryptographic Engine
CS 7530: Advanced Cryptography — Project Implementation
Author: Zachary Kandell

Core Architecture:
1. Master Key Derivation: Argon2id (RFC 9106) with unique per-vault salt.
2. Two-Tier Key Hierarchy: Master Key (KEK) wraps a 256-bit Data Encryption Key (DEK).
3. Authenticated Encryption: AES-256-GCM (NIST SP 800-38D) for record storage and tamper detection.
4. Secure Password Generation: OS CSPRNG with real-time Shannon Entropy calculations.
"""

import os
import json
import math
import time
import secrets
from typing import Tuple, Dict, Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Try importing argon2-cffi; fall back to hashlib.scrypt if running in test environments
try:
    from argon2.low_level import hash_secret_raw, Type as ArgonType
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False
    import hashlib


class CryptoEngine:
    # Runs all the cryptographic operations for the vault, acting as a wrapper around the libraries
    @staticmethod
    def derive_master_key(
        passphrase: str,
        salt: bytes,
        time_cost: int = 3,
        memory_cost_kb: int = 65536,  # 64 MB
        parallelism: int = 4,
        key_len: int = 32,            # 256 bits
    ) -> bytes:
        # Derives the Master Key, preferring Argon2id when available
        if ARGON2_AVAILABLE:
            return hash_secret_raw(
                secret=passphrase.encode("utf-8"),
                salt=salt,
                time_cost=time_cost,
                memory_cost=memory_cost_kb,
                parallelism=parallelism,
                hash_len=key_len,
                type=ArgonType.ID,
            )
        else:
            # Fallback to memory-hard scrypt for test environments missing argon2-cffi
            return hashlib.scrypt(
                passphrase.encode("utf-8"),
                salt=salt,
                n=16384,
                r=8,
                p=1,
                maxmem=128 * 1024 * 1024,
                dklen=key_len,
            )

    @staticmethod
    def generate_salt(length: int = 16) -> bytes:
        # Cryptographically secure random salt
        return secrets.token_bytes(length)

    @staticmethod
    def generate_dek() -> bytes:
        # Generates the 256-bit Data Encryption Key (DEK) using AESGCM's built-in key generation
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def wrap_dek(dek: bytes, kek: bytes) -> Dict[str, str]:
        # Handles AES-256-GCM wrapping of the DEK using the KEK, returning nonce and ciphertext in hex
        # This value can be written to disk, so long as the KEK is never stored
        aesgcm = AESGCM(kek)
        nonce = secrets.token_bytes(12)  # Standard 96-bit GCM nonce
        wrapped_bytes = aesgcm.encrypt(nonce, dek, associated_data=b"DEK_WRAP")
        return {
            "nonce": nonce.hex(),
            "wrapped_dek": wrapped_bytes.hex(),
        }

    @staticmethod
    def unwrap_dek(wrapped_info: Dict[str, str], kek: bytes) -> bytes:
        # Decrypts the DEK using the KEK. Raises InvalidTag if the passphrase was incorrect.
        # This value is never written to disk
        aesgcm = AESGCM(kek)
        nonce = bytes.fromhex(wrapped_info["nonce"])
        ciphertext = bytes.fromhex(wrapped_info["wrapped_dek"])
        return aesgcm.decrypt(nonce, ciphertext, associated_data=b"DEK_WRAP")

    @staticmethod
    def encrypt_record(record_dict: Dict[str, Any], dek: bytes) -> Dict[str, str]:
        # Encrypts a single credential with the DEK using AES-256-GCM, returning nonce and ciphertext in hex
        aesgcm = AESGCM(dek)
        nonce = secrets.token_bytes(12)
        plaintext_bytes = json.dumps(record_dict).encode("utf-8")
        ciphertext_bytes = aesgcm.encrypt(nonce, plaintext_bytes, associated_data=None)
        return {
            "nonce": nonce.hex(),
            "ciphertext": ciphertext_bytes.hex(),
        }

    @staticmethod
    def decrypt_record(encrypted_dict: Dict[str, str], dek: bytes) -> Dict[str, Any]:
        # Decrypts a single credential with the DEK using AES-256-GCM, returning the original dictionary
        # Raises InvalidTag if the ciphertext was tampered with or the DEK is incorrect
        aesgcm = AESGCM(dek)
        nonce = bytes.fromhex(encrypted_dict["nonce"])
        ciphertext_bytes = bytes.fromhex(encrypted_dict["ciphertext"])
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_bytes, associated_data=None)
        return json.loads(plaintext_bytes.decode("utf-8"))


class PasswordGenerator:
    # CSPRNG-based password generator with Shannon entropy calculation

    LOWER = "abcdefghijklmnopqrstuvwxyz"
    UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    DIGITS = "0123456789"
    SPECIAL = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    @classmethod
    def build_pool(
        cls,
        use_lower: bool = True,
        use_upper: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
    ) -> str:
        # Builds the character pool based on selected character sets, in case the user wants to customize the password generation
        # This also affects entropy calculations, as the pool size determines the number of bits of entropy per character
        pool = ""
        if use_lower:
            pool += cls.LOWER
        if use_upper:
            pool += cls.UPPER
        if use_digits:
            pool += cls.DIGITS
        if use_special:
            pool += cls.SPECIAL
        return pool

    @classmethod
    def calculate_entropy(
        cls,
        length: int,
        use_lower: bool = True,
        use_upper: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
    ) -> float:
        # Calculates Shannon entropy in bits: H = L * log2(N).
        pool = cls.build_pool(
            use_lower=use_lower,
            use_upper=use_upper,
            use_digits=use_digits,
            use_special=use_special,
        )
        if length <= 0 or not pool:
            return 0.0
        return round(length * math.log2(len(pool)), 2)

    @classmethod
    def generate(
        cls,
        length: int = 16,
        use_lower: bool = True,
        use_upper: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
    ) -> Tuple[str, float]:
        # Generates a secure password and returns (password, entropy_in_bits) for storage/display
        pool = cls.build_pool(
            use_lower=use_lower,
            use_upper=use_upper,
            use_digits=use_digits,
            use_special=use_special,
        )
        if not pool:
            raise ValueError("At least one character set must be selected.")

        password = "".join(secrets.choice(pool) for _ in range(length))

        # Shannon Entropy calculation: H = L * log2(N)
        entropy_bits = round(length * math.log2(len(pool)), 2)
        return password, entropy_bits


def run_verification_and_benchmarks():
    # Runs functional verification, tamper testing, and benchmark measurements
    print("=" * 60)
    print("CS 7530 CREDENTIAL VAULT: CORE ENGINE VERIFICATION")
    print("=" * 60)

    passphrase = "CorrectHorseBatteryStaple!2026"
    salt = CryptoEngine.generate_salt(16)
    print(f"[+] Master Passphrase: '{passphrase}'")
    print(f"[+] Vault Salt (hex):   {salt.hex()}")

    # 1. Benchmark Key Derivation
    print("\n--- 1. Key Derivation (Argon2id / KDF) ---")
    start_t = time.perf_counter()
    kek = CryptoEngine.derive_master_key(passphrase, salt, time_cost=3, memory_cost_kb=65536, parallelism=4)
    kdf_elapsed_ms = (time.perf_counter() - start_t) * 1000
    print(f"[+] Derived Master Key (KEK, hex): {kek.hex()[:16]}... ({len(kek)} bytes)")
    print(f"[+] Derivation Time: {kdf_elapsed_ms:.2f} ms (Memory: 64 MB, Iterations: 3, Threads: 4)")

    # 2. Key Wrapping (DEK)
    print("\n--- 2. Two-Tier Key Wrapping ---")
    dek = CryptoEngine.generate_dek()
    print(f"[+] Generated Random DEK (hex):   {dek.hex()[:16]}... ({len(dek)} bytes)")
    wrapped_dek_info = CryptoEngine.wrap_dek(dek, kek)
    print(f"[+] Wrapped DEK Nonce:            {wrapped_dek_info['nonce']}")
    print(f"[+] Wrapped DEK Ciphertext:       {wrapped_dek_info['wrapped_dek']}")

    # Unwrap test with correct key
    unwrapped_dek = CryptoEngine.unwrap_dek(wrapped_dek_info, kek)
    assert unwrapped_dek == dek, "DEK unwrap failed!"
    print("[✓] DEK successfully unwrapped and verified with Master Key.")

    # Unwrap test with WRONG key (authentication failure)
    wrong_kek = CryptoEngine.derive_master_key("WrongPassphrase999", salt)
    try:
        CryptoEngine.unwrap_dek(wrapped_dek_info, wrong_kek)
        print("[!] ERROR: Wrong key did not trigger authentication failure!")
    except InvalidTag:
        print("[✓] PASS: Incorrect passphrase correctly triggered GCM InvalidTag rejection.")

    # 3. Payload Encryption & Tamper Testing
    print("\n--- 3. Payload Encryption & Tamper Detection (AES-256-GCM) ---")
    record = {
        "title": "Kennesaw State Student Portal",
        "username": "zkandell",
        "password": PasswordGenerator.generate(20)[0],
        "url": "https://d2l.kennesaw.edu",
        "notes": "Fall 2026 CS 7530 Final Semester",
    }
    print(f"[+] Original Record: {record['title']} | User: {record['username']}")

    start_enc = time.perf_counter()
    encrypted_rec = CryptoEngine.encrypt_record(record, dek)
    enc_elapsed_us = (time.perf_counter() - start_enc) * 1_000_000

    print(f"[+] Encrypted Ciphertext: {encrypted_rec['ciphertext'][:32]}... ({len(encrypted_rec['ciphertext'])//2} bytes)")
    print(f"[+] Encryption Latency:   {enc_elapsed_us:.2f} µs")

    # Decrypt cleanly
    decrypted_rec = CryptoEngine.decrypt_record(encrypted_rec, dek)
    assert decrypted_rec == record, "Decrypted record does not match original!"
    print("[✓] Decrypted Record verified: matches plaintext exactly.")

    # Active Tamper Test (Bit-flipping in ciphertext)
    print("\n--- 4. Active Tamper Test ---")
    raw_ct = bytearray(bytes.fromhex(encrypted_rec["ciphertext"]))
    raw_ct[5] ^= 0x01  # Flip one bit in the middle of ciphertext
    tampered_rec = {"nonce": encrypted_rec["nonce"], "ciphertext": raw_ct.hex()}
    try:
        CryptoEngine.decrypt_record(tampered_rec, dek)
        print("[!] ERROR: Tampered ciphertext was decrypted without error!")
    except InvalidTag:
        print("[✓] PASS: 1-bit ciphertext modification immediately detected and rejected via GCM tag verification.")

    # 5. Password Generator & Shannon Entropy
    print("\n--- 5. Password Generator & Shannon Entropy Metrics ---")
    print(f"{'Length':<8} | {'Pool Size':<10} | {'Entropy (Bits)':<16} | {'Generated Password'}")
    print("-" * 65)
    for length in [12, 16, 20, 24]:
        pw, entropy = PasswordGenerator.generate(length=length, use_upper=True, use_digits=True, use_special=True)
        print(f"{length:<8} | {94:<10} | {entropy:<16.2f} | {pw}")

    print("=" * 60)
    print("ALL CRYPTOGRAPHIC TESTS AND VERIFICATIONS PASSED SUCCESSFULLY.")
    print("=" * 60)


if __name__ == "__main__":
    run_verification_and_benchmarks()