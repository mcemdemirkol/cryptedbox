# CryptedBox

A local-first, single-executable encrypted file and photo vault written in pure Rust (`#![forbid(unsafe_code)]`), with instant **EN / TR** desktop UI switching.

Inspired by **Picocrypt** (`Argon2id` + `HKDF` + `RS(136, 128)` error correction), **age** (64 KiB STREAM chunked AEAD), and **Cryptomator** (encrypted index + randomized-ID blob storage).

---

## Features

- **Single-Key Vault Session:** Unlock with a password/PIN, a 512-bit `.key` keyfile, or both. `Argon2id` runs once on unlock and derives an in-RAM master key.
- **RAM-Only Photo & Text Viewing:** Gallery thumbnails, live preview, and fullscreen keyboard-navigable photo viewer decode strictly in RAM — no plaintext image files touch the disk.
- **Memory Hygiene (`zeroize`):** Locking the vault, hitting the auto-lock timeout, or closing the window zeroizes RAM keys and overwrites/deletes any temporary files opened in external apps.
- **From-Scratch GF(2^8) Reed-Solomon Bitrot Repair:**
  - Vault header: `RS(87, 55)` — repairs up to **16 corrupted bytes**.
  - Vault index & optional file payloads: Picocrypt-style `RS(136, 128)` — repairs up to **4 corrupted bytes per 128-byte block** (~6.25% overhead).
- **Standalone Native Desktop App:** Builds into a single ~7 MB executable with drag-and-drop multi-file import, optional EXIF stripping, and a built-in **EN / TR** language toggle.

---

## Architecture

```text
Password / .key ──► Argon2id ──► HKDF-SHA-256 ──► RAM Master Key (Zeroizing<[u8; 32]>)
                                                  ├── index_key    ──► vault.kasa-index (RS + AEAD)
                                                  ├── file_key(id) ──► blobs/<id>.blob  (64 KiB STREAM AEAD + RS)
                                                  └── thumb_key(id)──► blobs/<id>.thumb (Encrypted 180x180 JPEG)
```

| Layer | Implementation |
| :--- | :--- |
| KDF | `Argon2id` (`argon2`, 64 MiB / 3 passes or 256 MiB / 4 passes) |
| Key Hierarchy | `HKDF-SHA-256` (`hkdf`, unique 256-bit key per file and thumbnail) |
| AEAD Stream | 64 KiB STREAM `ChaCha20-Poly1305` (`chacha20poly1305`) |
| Error Correction | Pure-Rust `GF(2^8)` Reed-Solomon (`src/gf256_rs.rs`, Berlekamp-Massey + Chien + Forney) |
| Memory Safety | `zeroize` + `#![forbid(unsafe_code)]` |
| Desktop UI | `eframe` / `egui` + `rfd` (with EN / TR switcher) |

For the complete binary layout and finite-field math, see [`SPEC.md`](SPEC.md).

---

## Build & Test

Requires Rust 1.80+ (`cargo`).

```bash
# Format & lint checks
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Run test suite
cargo test --release

# Build standalone release binary
cargo build --release
```

Output binary: `target/release/cryptedbox.exe` (Windows) or `target/release/cryptedbox`.

---

## Security Notice

This project has **not** undergone an independent third-party cryptographic audit. See [`SECURITY.md`](SECURITY.md) for the threat model and limitations.

---

## License

[MIT](LICENSE) — Mustafa Cem Demirkol
