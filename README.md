# File Encryptor (Python)

A small command-line file and folder encryption experiment written in Python. It uses a master password to derive a Fernet key, then encrypts selected files or folders and writes the encrypted output with the `.yash_encrypt` extension.

> **Status: personal/educational project.** This is an older experimental implementation, not an independently audited or production-grade encryption product. Do not rely on it as the only protection for important or irreplaceable data. Keep separate backups and test recovery before deleting originals.

## Features

- Encrypt or decrypt an individual file.
- Encrypt a folder either by:
  - creating a ZIP archive and encrypting that archive, or
  - encrypting files individually while preserving the folder structure.
- Use one master password for the application.
- Generate a random salt on first setup and save a small encrypted authentication-test token.
- Refuse to overwrite an existing output file; if a name is taken, the program chooses an alternate name such as `(1)filename.ext`.
- Provide a Windows convenience launcher (`run.bat`) that creates a virtual environment and installs the requirements when needed.

## Important: back up the recovery files

**Never lose `salt.db` or `auth_test_file.bin`. Back up both files together and keep the backups safe.**

The program creates these two files in its **current working directory**:

- `salt.db` — the random salt used with the master password to derive the Fernet key.
- `auth_test_file.bin` — a small Fernet-encrypted test value that the program decrypts to check whether the entered master password is correct.

They are not interchangeable, and they are not disposable cache files. The exact original pair is needed to keep deriving the same key and to pass the program's startup authentication check. Keep them together, unchanged, and in a secure backup location. Do not commit them to Git, upload them, or share them with other people. The salt is not secret by itself, but the pair is application recovery state; the authentication-test token can also be used to check password guesses offline if someone obtains it. Protect the backup accordingly.

Add these entries to `.gitignore` so the local state and virtual environment are not accidentally committed:

```gitignore
# Local encryption state — keep private and back up separately
salt.db
auth_test_file.bin

# Python environment and cache
venv/
.venv/
__pycache__/
*.py[cod]
```

**If either file is missing, the current program automatically starts first-time setup and generates a new salt and authentication-test file. That does not recover the old pair. Encrypted files created with the previous salt will no longer be decryptable by this setup.** Restore the exact original `salt.db` and `auth_test_file.bin` backups before launching the program. If the original salt is permanently lost, the old encrypted data cannot be recovered by this application.

The master password is not stored by the program. Keep it in a reputable password manager. Losing the password also means losing access to the encrypted data.

### Keep the working directory consistent

The names `salt.db` and `auth_test_file.bin` are relative paths. They are read from and written to the process's **current working directory**, not automatically next to `main.py`. Run the application from the repository directory each time, or deliberately preserve and back up the same state files in whichever directory you use. Starting it from a different directory can make it create a new password state there.

## Requirements

- Windows, Linux, or macOS with Python installed.
- Python **3.9 or newer** is recommended for current releases of the `cryptography` dependency.
- `pip` (included with standard Python installations).
- Git, if cloning the repository.

The Python dependency is listed in [`requirements.txt`](requirements.txt):

```text
cryptography>=41.0.0
```

## Run safely in a virtual environment

A virtual environment keeps this project's Python packages separate from your system Python and other projects.

### Windows — PowerShell

Clone the repository and enter its directory:

```powershell
git clone https://github.com/YashAkYT/File-Encryptor-Python.git
Set-Location .\File-Encryptor-Python
```

Create and activate a virtual environment named `venv` (the same name used by `run.bat`):

```powershell
py -3 -m venv venv
.\venv\Scripts\Activate.ps1
```

Install the project dependency and run the application:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

If PowerShell prevents activation because of the execution policy, you can avoid changing the policy and invoke the virtual environment's Python directly:

```powershell
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe main.py
```

### Windows — convenience launcher

From the repository directory, run:

```powershell
.\run.bat
```

The batch file creates `venv` if it does not exist, activates it, installs `requirements.txt` if `cryptography` is not importable, and starts `main.py`.

### Linux / macOS

```bash
git clone https://github.com/YashAkYT/File-Encryptor-Python.git
cd File-Encryptor-Python
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

Keep the same working directory and recovery files (`salt.db` and `auth_test_file.bin`) when running the application again.

## Usage

Start the program:

```bash
python main.py
```

On the first run, it asks you to create a master password. The current password checks require:

- at least 8 characters;
- at least one uppercase letter;
- at least one lowercase letter; and
- at least one digit.

On later runs, it asks for the master password and checks it using `auth_test_file.bin`. The program allows up to three attempts.

The main menu offers:

1. **Encrypt a file / folder**
2. **Decrypt a file / folder**
3. **Exit**

### Encrypting a file

Choose option `1`, enter the file path, and follow the prompts. The encrypted file is written beside the original with `.yash_encrypt` appended.

Example:

```text
report.pdf
report.pdf.yash_encrypt
```

After encryption, the program asks whether you want to remove the original. For safety, choose to keep it until you have successfully decrypted the encrypted copy and verified the recovered file.

### Decrypting a file

Choose option `2` and provide the `.yash_encrypt` file path. The decrypted file is written beside it. If the intended output name already exists, the program chooses an alternate name instead of overwriting it.

### Encrypting a folder

The program offers two approaches:

1. **Convert to ZIP and encrypt:** creates a ZIP archive of the folder, encrypts that archive, and removes the temporary ZIP. You can then choose whether to remove the original folder.
2. **Encrypt each file individually:** creates a separate `_encrypted` folder, preserves the directory structure, and writes each encrypted file with `.yash_encrypt` appended.

When decrypting a folder created with the second option, choose the folder for decryption. The program writes the recovered files into a separate `_decrypted` folder.

For a folder encrypted as a ZIP, decrypt the resulting `.zip.yash_encrypt` file as an individual file, then extract the recovered ZIP yourself.

## How this Python version encrypts data

This section describes the **current Python implementation in this repository**:

1. On first setup, it generates a 16-byte random salt with `os.urandom(16)` and writes it to `salt.db`.
2. It derives a 32-byte key using PBKDF2-HMAC-SHA256 with **100,000 iterations**.
3. It URL-safe Base64-encodes the derived key for Fernet.
4. Fernet provides authenticated encryption using **AES-128-CBC with PKCS7 padding and HMAC-SHA256**. It is not AES-256-GCM.
5. The application encrypts the fixed test value `test` and saves the resulting token in `auth_test_file.bin`; on later starts it tries to decrypt this token to check the entered password.

The salt is not a secret, but it is essential input to the key-derivation process. The authentication-test file is also required by this program's startup check. Back up both exact files together.

## Important limitations and safety notes

- **This implementation reads each file fully into memory.** Large files can consume substantial RAM. Folder mode also reads each file into memory individually. This is not a streaming file encryptor.
- The current PBKDF2-HMAC-SHA256 work factor is **100,000 iterations**. This is the value implemented by the code, not a claim that it meets current password-storage recommendations. OWASP currently recommends 600,000 iterations when PBKDF2-HMAC-SHA256 is used. Treat this implementation as a learning project, not as a tool for high-value or sensitive data.
- Fernet uses AES-128-CBC plus HMAC-SHA256; do not describe this Python version as AES-256-GCM.
- The password is collected with Python's ordinary `input()` function, so it is visible while typed. Do not enter it while screen-sharing or recording.
- The password is not saved for you. If you forget it, the program cannot recover it.
- The program's state files are stored relative to the current working directory. Do not casually move them, delete them, replace them with newly generated files, or run the program from an unintended directory.
- Keep at least one independent backup of the original files and the recovery-state pair. Do not delete originals until a test decryption has succeeded and the recovered content has been checked.
- This project has not undergone an independent security audit. Cryptographic primitives from a reputable library do not by themselves make the overall application production-ready.

### Python version vs. the Go rewrite

This repository contains the older Python implementation. The separate Go rewrite uses a different file format and cryptographic design. Files encrypted by one version are **not compatible** with the other version, even though both use the `.yash_encrypt` extension. Keep the two versions' encrypted files clearly labelled and never assume one can decrypt the other's output.

## Project files

```text
File-Encryptor-Python/
├── main.py
├── requirements.txt
├── run.bat
└── README.md
```

The following runtime files are created on first setup and should be backed up securely, not committed to the repository:

```text
salt.db
auth_test_file.bin
```

## References

- [Fernet documentation](https://cryptography.io/en/stable/fernet/)
- [Fernet specification](https://github.com/fernet/spec/blob/master/Spec.md)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Python `venv` documentation](https://docs.python.org/3/library/venv.html)

## Disclaimer

This is a personal learning project. Use it only on files you own or are authorised to encrypt. Keep independent backups, verify recovery before removing originals, and do not rely on it as your sole protection for important data.
