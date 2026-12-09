# Secure Local Credential Vault (CS7530 Project)

Author: Zac Kandell

Course: CS7530 - Advance Cryptography

Instructor: Dr. Xinyue Zhang



## Project Structure

- vault_core.py: Cryptographic primitives: Argon2id, CSPRNG, key/salt generation, AES-256-GCM, PasswordGenerator
- vault_model.py: Domain layer that manages the vault and credentials.
- vault_gui.py: Tkinter desktop application to interact with the vault.
- benchmark_suite.py: Benchmarking script used to measure performance and ensure functionality

## Requirements and Setup

- Python 3.10 or higher (tested with Python 3.14 on macOS Golden Gate)
- Dependencies: `cryptography` (general cryptographic primitives), `argon2-cffi` (key derivation), `tkinter` (GUI, standard library)

To run:

1. Clone the repository to your local machine.
2. Install dependencies using pip:
   ```bash
   pip install cryptography argon2-cffi
   ```

Note for tkinter: In some environments, tkinter may not be included by default. For my particular case, I had to install it using Homebrew, with the following commands used for installation and setting up the virtual environment:
```bash
brew install python-tk@3.14
/opt/homebrew/bin/python3.14 -m venv .venv
source .venv/bin/activate
pip install cryptography argon2-cffi
```

## Commands

To launch:
```bash
python3 vault_gui.py
```

This will launch the password manager GUI. Functionality:

- "New Vault" will create an encrypted .json vault file.
- "Add" will add a new credential to the vault, "Edit" will allow modification of existing credentials, and "Delete" will remove the selected credential.
- "Copy PW" will copy the password for the selected credential to the clipboard (clearing after 15 seconds).
- "Change Master PW" will change the master passphrase, re-wrapping the DEK.
- "Lock Vault" will clear the DEK and credentials from RAM, leaving only the encrypted vault on disk - there is also an auto-lock that will trigger after 120 seconds of inactivity.
- "Open/Unlock" will prompt for the master passphrase and decrypt the vault into RAM.
- The right panel shows a live snapshot of what's in memory and what's written on disk, to verify the security model. The DEK and credentials are only in RAM when the vault is unlocked, and the vault on disk is always encrypted.

To run benchmarks:
```bash
python3 benchmark_suite.py
```
