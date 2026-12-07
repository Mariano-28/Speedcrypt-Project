# 🔒 Speedcrypt File Encryption 🔓
### Open-Source File Encryption & Cryptographic Suite for Windows

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)  
[![GitHub issues](https://img.shields.io/github/issues/Mariano-28/Speedcrypt-Project)](https://github.com/Mariano-28/Speedcrypt-Project/issues)  
[![GitHub stars](https://img.shields.io/github/stars/Mariano-28/Speedcrypt-Project?style=social)](https://github.com/Mariano-28/Speedcrypt-Project/stargazers)

---

## 🚀Overview

**Speedcrypt** is an open-source cryptographic software for Windows designed for local file encryption, key derivation, and secure file deletion. **Speedcrypt Release 2.0.0.0** integrates multiple symmetric ciphers, hardware-accelerated routines, and configurable entropy sources within a single desktop application.

> 📝 **Developer Note:** Additional technical notes and build instructions for developers are available in the [README.txt](README.txt) file inside this repository.

The software is built around four main components:

* **Cryptographic Core:** Includes **11 symmetric encryption algorithms** (block and stream ciphers) with support for native CPU hardware acceleration.
* **Key Derivation Functions (KDF) & Hashing:** Supports **49 cryptographic hash functions and KDFs**, including memory-hard and time-hard algorithms designed to slow down brute-force attacks.
* **Secure File Deletion:** Includes **14 multi-pass wiping methods** to overwrite files on magnetic and solid-state drives according to standard sanitization protocols.
* **Pseudo-Random Number Generators (PRNG):** Integrates **five random number generators** used to derive cryptographic salts and generate strong passwords.

To protect user input and verify stability at startup, Speedcrypt also includes user-mode **Anti-Keylogger** filtering and a **Power-On Self-Test (POST)** routine that checks cryptographic primitives and memory buffers before execution.

## 🖼️ Screenshot

<img width="929" height="692" alt="main-2" src="https://github.com/user-attachments/assets/31f91b3e-f733-441b-8611-711966e7455c" />

---
## 🛠️ Technical Specifications & Architecture

### Symmetric Encryption Algorithms

Speedcrypt uses block and stream ciphers with hardware acceleration (where supported by the CPU) to encrypt files and protect derived keys.

#### File Encryption Algorithms (11 Engines)
* **AES / AES-GCM:** Standard block ciphers using native Intel AES-NI and AMD hardware instructions where available.
* **PGP:** Symmetric encryption primitives compatible with the OpenPGP standard.
* **IDEA:** International Data Encryption Algorithm (128-bit key block cipher).
* **GOST:** Block cipher based on the GOST 28147-89 standard.
* **SERPENT:** 128-bit block cipher known for its conservative security margin.
* **TWOFISH:** 128-bit block cipher using key-dependent S-boxes.
* **CAMELLIA:** 128-bit block cipher standardized by ISO/IEC and NESSIE.
* **THREEFISH:** Tweakable large-block symmetric cipher (part of the Skein family).
* **KUZNYECHIK:** 128-bit block cipher defined in the GOST R 34.12-2015 standard.
* **XCHACHA20-POLY1305:** Authenticated stream cipher with an extended 192-bit nonce.

#### Salt & Password Encryption
To protect internal salts, headers, and derived keys, Speedcrypt uses a dedicated subset of ciphers:
* **AES / AES-GCM:** Hardware-accelerated primitives for fast encryption and authentication.
* **SERPENT:** Block cipher configured for key and password protection.
* **TWOFISH:** Block cipher protecting internal key derivation structures.
* **THREEFISH:** Large-block cipher used for password state protection.
* **XCHACHA20 / XCHACHA20-POLY1305:** Extended-nonce stream ciphers used during key scheduling.

### Key Derivation & Cryptographic Hashing (49 Primitives)

To slow down brute-force and dictionary attacks while offering broad algorithm support, Speedcrypt integrates **49 hashing and key derivation primitives** organized into three main categories:

#### Memory-Hard & Time-Hard KDFs
* **Argon2 Suite:** Includes **Argon2id, Argon2d, and Argon2i** variants with configurable memory cost, iteration count, and thread parallelism.
* **Scrypt:** Configurable with adjustable memory-cost factors and parallelization parameters.
* **Bcrypt:** Adaptive hashing function used **exclusively** for dynamic salt generation and master password verification.

#### Standard KDFs & Message Authentication
* **PBKDF2-HASH:** Configurable iteration-based key derivation built on top of the supported hash functions.
* **HMAC:** Keyed-hash message authentication codes (including HMAC-SHA1, HMAC-MD5, HMAC-SHA-2, and HMAC-RIPEMD) used for data integrity verification.

#### Cryptographic Hash Functions & National Standards
* **Standard Hash Families:** Supports SHA-2 (SHA-224 to SHA-512), SHA-3 (SHA3-256 to SHA3-512), BLAKE/BLAKE2/BLAKE3 (up to BLAKE3-1024), RIPEMD, Whirlpool, Tiger, and Keccak/Skein.
* **National Standards:** Includes implementations of China's **SM3**, as well as Russia's **GOST R 34.11-94** and **Streebog** (STREEBOG-256 / STREEBOG-512).

---
### 🎲 Password Generator & Entropy Collection
To generate cryptographic salts, initialization vectors (IVs), and passphrases, Speedcrypt includes a **Password Generator** that combines system entropy sources with multiple random number generation algorithms.

#### 🧠 Custom Generation Patterns
Users can define, save, and reuse **Custom Generation Patterns** to match specific password requirements. To avoid weak or predictable rules, the generator checks each pattern before saving it:
* **Pattern Validation:** Every custom pattern goes through statistical randomness and entropy checks.
* **Approval Filter:** A pattern is saved and enabled for use *only* after passing Speedcrypt's minimum entropy thresholds.

#### 🎛️ Configurable Entropy & 5 PRNG Engines
The generator combines system entropy with five distinct pseudo-random number generation algorithms:

* **BCRYPT:** Adaptive key-stretching algorithm used to strengthen derived passphrases against brute-force attacks.
* **FORTUNA:** Cryptographically secure PRNG that pools and refreshes entropy from multiple internal sources.
* **AES-CTR DRBG:** Deterministic Random Bit Generator operating in Counter Mode, using Intel `AES-NI` or AMD hardware acceleration where available.
* **CRYPTO-RANDOM:** Native operating system cryptographic random provider used as a baseline entropy source.
* **BLUM-BLUM-SHUB [BBS]:** Cryptographically secure PRNG based on the computational difficulty of the quadratic residuosity problem.

#### 📸 Generator Interface
Below is the Password Generator interface showing real-time entropy collection and key length options. Generated keys and passphrases support lengths of **256**, **384**, **512**, **1024**, **2048**, and **4096** bits:

<img width="925" height="693" alt="Additional Entropy" src="https://github.com/user-attachments/assets/c78a67b6-c72b-46ec-97ed-fb70e89b2644" />

---

## 🗑️Secure Data Destruction Subsystem (14 Wiping Engines)

Speedcrypt includes a secure file deletion module with **14 wiping methods**. These routines overwrite file data with pseudo-random patterns and fixed byte sequences before unlinking the file from the file system.

The supported wiping methods are:
* **Quick 1 Pass:** Fast single-pass overwrite using zero-filled blocks.
* **Random 1 Pass:** Single-pass overwrite using pseudo-random data.
* **DoD 3 Passes:** 3-pass overwrite sequence based on the US Department of Defense (5220.22-M) standard.
* **DoD 7 Passes:** Extended 7-pass overwrite sequence based on the DoD 5220.22-M ECE specification.
* **Schneier 7 Passes:** Bruce Schneier's 7-pass overwrite method using alternating fixed and pseudo-random passes.
* **German VSITR 7 Passes:** 7-pass overwrite pattern following the German VSITR standard.
* **Gutmann 35 Passes:** Classic 35-pass overwrite sequence originally designed for legacy magnetic drives.
* **RCMP TSSIT OPS-II:** Multi-pass random and alternating overwrite pattern based on the Royal Canadian Mounted Police standard.
* **British HMG IS5 [Enhanced]:** Multi-pass overwrite and verification sequence based on the UK HMG Infosec Standard 5.
* **Custom Erase by Mariano Ortu [User Defined]:** Configurable multi-pass overwrite sequence defined by the author.
* **NSA/CSS Standard 9:** Multi-pass overwrite pattern based on NSA/CSS media sanitization guidelines.
* **NSA/CSS Standard 12:** Multi-pass overwrite sequence following NSA/CSS data destruction specifications.
* **Secure Delete:** File unlinking combined with targeted cluster overwriting.
* **NIST 800-88 Rev.1 Secure Erase:** Logical data clearing and overwriting aligned with NIST SP 800-88 Rev. 1 guidelines.

---

## 🔨Systemic Protection & Runtime Integrity

#### Desktop Isolation & Screen Capture Protection
To protect passphrases and sensitive windows against user-mode keyloggers and screen-scraping tools, Speedcrypt combines two Win32 OS-level safeguards:
* **Win32 Desktop Isolation (Anti-Keylogger):** Uses native Win32 APIs (`CreateDesktop`, `SwitchDesktop`, and `SetThreadDesktop`) to render password prompts inside a separate, isolated desktop object (`SecureDesktop`), preventing user-mode hooks, `GetAsyncKeyState` polling, and Raw Input listeners on `WinSta0\Default` from capturing keystrokes.
* **Screen Capture Protection (`SetWindowDisplayAffinity`):** Interfaces with the Desktop Window Manager (DWM) via `SetWindowDisplayAffinity`—using `WDA_EXCLUDEFROMCAPTURE` on Windows 10 2004+ with automatic fallback to `WDA_MONITOR` on older builds—to exclude sensitive windows from screen capture and recording APIs.

#### Power-On Self-Test (POST) & Autotest
At startup, Speedcrypt runs an automated Power-On Self-Test (POST) routine to check that its cryptographic modules are working properly before processing any user data:
* **Algorithm Verification:** Runs Known-Answer Tests (KAT) to confirm that the cryptographic primitives produce expected outputs.
* **Buffer & Memory Checks:** Validates internal buffers and clears sensitive memory regions after use to minimize data exposure in RAM.

---

## 💻 System Requirements & Building from Source

#### System Requirements
* **Operating Systems:** Windows 8, Windows 10, and Windows 11 (x64).
* **Hardware Acceleration:** Intel AES-NI or AMD equivalent recommended for hardware-accelerated AES operations.

---

## ⚡ Building from Source (Hash Alignment)

Speedcrypt verifies the SHA-256 hashes of its binaries at startup. If you recompile the project from source, the resulting file hashes will change, so you need to update them in the code before building the final release:

1. **Initial Build:** Compile the solution to generate `SpcShell.dll` and `SpcUtility.exe`.
2. **Compute Hashes:** Calculate the SHA-256 hash of both newly compiled files.
3. **Update Source Code:** Replace the hardcoded hash constants inside the corresponding classes:
   * Put the new `SpcShell.dll` hash inside the `SpeedcryptProtection` class.
   * Put the new `SpcUtility.exe` hash inside the `AntiTamperSpcUtility` class.
4. **Final Build:** Rebuild the solution so the startup integrity checks match your compiled binaries.

---

## 📄 License & Copyright

**Speedcrypt**  
Copyright (C) 2024-2026 **Mariano Ortu** — [speedcrypt.info](https://speedcrypt.info)

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License as published by the Free Software Foundation, version 3 or later**.

This software is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

*   For comprehensive acknowledgements, external component licenses, and third-party resources utilized within the project, please refer directly to the compiled help file: **`Speedcrypt.chm`**.
*   A full verbatim copy of the GNU General Public License Version 3 is included within the repository root documentation.

---

## 🌐 Official Resources & Verification

To ensure you are downloading unmodified binaries, please use only the official channels listed below:

* **Official Website:** [speedcrypt.info](https://speedcrypt.info) — Project overview, documentation, and system requirements.
* **Download Page:** [speedcrypt.info/download-page.html](https://speedcrypt.info/download-page.html) — Official installer (`Setup.exe`), portable archive (`Portable.zip`), and source code.
* **Integrity Verification:** [speedcrypt.info/integrity.html](https://speedcrypt.info/integrity.html) — MD5, SHA-1, and SHA-256 checksums along with detached OpenPGP signatures for all release files.

### 🔐 Binary Verification
Before running any Speedcrypt binary, you can verify its local checksum (using a tool like *EasyHash*) and check the detached OpenPGP signature against Mariano Ortu's public key fingerprint:  
**`🔑B96F 975A 6FA8 ED1D 0441 F9F3 2DBB 5444 2D09 9434`**
