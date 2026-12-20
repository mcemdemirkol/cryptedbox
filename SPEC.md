# KPV1 — CryptedBox Binary Format & Math Specification

This document specifies the on-disk layout, key hierarchy, 64 KiB STREAM AEAD framing, and $\mathbb{F}_{2^8}$ Reed-Solomon error correction used by **CryptedBox**.

---

## 1. On-Disk Directory Layout

```text
<vault_dir>/
├── vault.kasa-index       # 87 B RS(87, 55) header + RS(136, 128)-protected encrypted JSON index
└── blobs/
    ├── <32-hex-id>.blob   # 64 KiB STREAM ChaCha20-Poly1305 (+ optional RS(136, 128))
    └── <32-hex-id>.thumb  # Encrypted 180x180 JPEG preview for image items
```

No original filenames, extensions, or plaintext thumbnails are ever written to disk.

---

## 2. Vault Header (`vault.kasa-index`, first 87 bytes)

The raw header is 55 bytes (big-endian):

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 B | `magic` | `b"KPV1"` |
| `4` | 1 B | `version` | `1` |
| `5` | 1 B | `flags` | `0x01`: `.key` keyfile required; `0x02`: payload `RS(136, 128)`; `0x04`: strong Argon2id (256 MiB / 4 passes) |
| `6` | 1 B | `reserved` | `0` |
| `7..22` | 16 B | `argon_salt` | CSPRNG Argon2id salt |
| `23..54` | 32 B | `hkdf_salt` | CSPRNG HKDF salt |

- The 55 raw header bytes are always encoded with **`RS(87, 55)`** (32 parity bytes), automatically repairing up to **16 corrupted bytes** in the header.
- The 55 raw header bytes are passed as `AAD` when encrypting/decrypting the vault index, cryptographically binding all header flags and salts against unauthorized modification.

---

## 3. Key Hierarchy

1. **Secret assembly:**
   - Password only: `secret = password_utf8`
   - With keyfile: `secret = password_utf8 || b"|" || SHA-256(keyfile_bytes)` (password may be empty when using a `.key` file alone).
2. **Argon2id (`v0x13`, `parallelism = 4`, `output = 32 B`):**
   - Standard mode: `memory = 64 MiB`, `time_cost = 3`
   - Strong mode: `memory = 256 MiB`, `time_cost = 4`
3. **HKDF-SHA-256 (`salt = hkdf_salt`):**
   - Master key (RAM-only `Zeroizing<[u8; 32]>`): `info = b"KRPT-PV1-master"`
   - Index key: `info = b"KRPT-PV1-index-key"`
   - Per-file key: `info = b"KRPT-PV1-file-" || file_id_hex`
   - Per-thumbnail key: `info = b"KRPT-PV1-thumb-" || file_id_hex`

---

## 4. 64 KiB STREAM AEAD (`age`-inspired)

Each file is split into 65,536-byte chunks (`i = 0, 1, ..., m-1`; empty 0-byte files emit one final empty chunk):

- **Nonce (12 B):** `uint64_be(i) || uint32_be(is_final)` where `is_final ∈ {0, 1}`
- **AAD:** `file_id_ascii || uint64_be(i) || uint8(is_final)`
- **Cipher:** `ChaCha20-Poly1305` (16-byte authentication tag per chunk)
- **Optional Payload ECC (`RS(136, 128)`):** Each chunk's ciphertext is segmented into 128-byte blocks with 8 parity bytes appended (~6.25% overhead; repairs up to 4 corrupted bytes per block; final partial blocks use shortened RS).
- Decrypted file bytes are additionally verified against the `SHA-256` digest stored in the authenticated index.

---

## 5. Reed-Solomon Math ($\mathbb{F}_{2^8}$)

Implemented from scratch in `src/gf256_rs.rs` with zero external ECC dependencies:

- **Finite Field:** $\mathbb{F}_{2^8} \cong \mathbb{F}_2[x] / (x^8 + x^4 + x^3 + x^2 + 1)$ (`0x11D`, generator $\alpha = 2$).
- **Generator Polynomial:** $g(x) = \prod_{j=0}^{s-1}(x + \alpha^j)$.
- **Decoding Pipeline:**
  1. Syndrome evaluation $S_j = r(\alpha^j)$ ($j = 0, \dots, s-1$); all-zero syndromes take the fast path.
  2. **Berlekamp-Massey** computes the error-locator polynomial $\Lambda(x)$.
  3. **Chien search** finds error indices where $\Lambda(\alpha^{-(n-1-p)}) = 0$.
  4. **Forney algorithm** computes error magnitudes $e_k = X_k \cdot \Omega(X_k^{-1}) / \Lambda'(X_k^{-1})$.
  5. Post-repair syndrome verification confirms all $S_j = 0$ before returning data.
