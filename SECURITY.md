# Security Policy & Threat Model

## Audit Status
CryptedBox has **not** undergone an independent third-party cryptographic security audit. It is built for personal use, study, and experimentation. For irreplaceable or high-stakes production data, maintain independent encrypted backups.

## What CryptedBox Protects Against
- **At-rest confidentiality (disk, USB, cloud sync):** When locked, no original filenames, extensions, EXIF metadata, or plaintext thumbnails exist on disk — only randomized-ID encrypted blobs and an encrypted index.
- **Offline brute-force attacks:** Master keys are derived via memory-hard `Argon2id` (64 MiB / 3 passes or 256 MiB / 4 passes) with optional 512-bit `.key` keyfiles.
- **Tampering, truncation, and chunk reordering:** Every 64 KiB chunk is authenticated with `ChaCha20-Poly1305` binding chunk index and `is_final` in both nonce and AAD, backed by whole-file SHA-256 verification.
- **Storage bitrot:** Headers (`RS(87, 55)`, up to 16 corrupted bytes), indexes, and optional payloads (`RS(136, 128)`, up to 4 corrupted bytes per 128-byte block) are repaired mathematically over $\mathbb{F}_{2^8}$.
- **RAM key retention:** Key material lives in `zeroize::Zeroizing` buffers wiped on lock/drop, and the crate enforces `#![forbid(unsafe_code)]`.

## What CryptedBox Does Not Protect Against
- **Compromised OS / malware / keyloggers:** If an attacker has code execution, memory inspection, or screen capture on your running machine while the vault is unlocked, local encryption cannot stop them.
- **External applications:** Files opened externally (e.g., PDF/DOCX) are written to a temporary session folder and overwritten/deleted on lock, but third-party app caches or SSD wear-leveling cannot be guaranteed to be erased. (Images and text files are rendered strictly in RAM and never touch disk.)
- **Lost credentials:** There is no backdoor or recovery mechanism if you lose your password or `.key` file.
