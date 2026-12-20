//! CryptedBox `KPV1` encrypted vault engine — pure Rust with `zeroize` memory hygiene.
//!
//! Directory layout on disk:
//!   <vault_dir>/
//!     vault.kasa-index      # 87 B RS(87, 55) header + RS(136, 128)-protected ChaCha20-Poly1305 JSON index
//!     blobs/<32hex>.blob    # 64 KiB STREAM ChaCha20-Poly1305 (+ optional RS(136, 128))
//!     blobs/<32hex>.thumb   # Encrypted 180x180 JPEG preview for images
//!
//! Security properties:
//!   - Master key and subkeys live in `Zeroizing<[u8; 32]>` and are zeroized on lock or drop.
//!   - Images and text files are decrypted strictly in RAM without touching disk.
//!   - Temporary files opened for external apps are overwritten with random bytes and deleted on lock.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::Utc;
use hkdf::Hkdf;
use image::ImageFormat;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::gf256_rs::{
    encoded_stream_length, rs_decode_block, rs_decode_stream, rs_encode_block, rs_encode_stream,
};

pub const PV_MAGIC: &[u8; 4] = b"KPV1";
pub const PV_VERSION: u8 = 1;
pub const PV_FLAG_KEYFILE: u8 = 0x01;
pub const PV_FLAG_PAYLOAD_RS: u8 = 0x02;
pub const PV_FLAG_KDF_STRONG: u8 = 0x04;

pub const PV_HEADER_SIZE: usize = 55; // 4 + 1 + 1 + 1 + 16 + 32
pub const PV_HEADER_RS_NSYM: usize = 32; // RS(87, 55) -> repairs up to 16 corrupted bytes
pub const PV_ENCODED_HEADER_SIZE: usize = PV_HEADER_SIZE + PV_HEADER_RS_NSYM; // 87 bytes

pub const PV_CHUNK_SIZE: usize = 65536; // 64 KiB STREAM chunks
pub const PV_RS_DATA: usize = 128;
pub const PV_RS_NSYM: usize = 8; // Picocrypt-style RS(136, 128) -> repairs up to 4 bytes per block

pub const INDEX_FILENAME: &str = "vault.kasa-index";
pub const BLOBS_DIRNAME: &str = "blobs";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItem {
    pub file_id: String,
    pub name: String,
    pub size: u64,
    pub kind: String, // "image" | "text" | "file"
    pub sha256: String,
    pub added_at: String,
    pub has_thumb: bool,
    pub payload_rs: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct IndexPayload {
    version: u8,
    items: Vec<VaultItem>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct VaultInspectInfo {
    pub vault_dir: PathBuf,
    pub version: u8,
    pub use_keyfile: bool,
    pub payload_rs: bool,
    pub kdf_strong: bool,
    pub header_repaired_bytes: usize,
}

pub fn is_vault_dir(dir: &Path) -> bool {
    dir.join(INDEX_FILENAME).is_file()
}

pub fn generate_keyfile(target: &Path) -> Result<PathBuf, String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create directory: {e}"))?;
    }
    let mut raw = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *raw);
    let content = format!("KRPT-KEYFILE-V1\n{}\n", hex::encode(*raw));
    fs::write(target, content.as_bytes()).map_err(|e| format!("Failed to write keyfile: {e}"))?;
    Ok(target.to_path_buf())
}

pub fn inspect_personal_vault(vault_dir: &Path) -> Result<VaultInspectInfo, String> {
    let idx_path = vault_dir.join(INDEX_FILENAME);
    let mut f = File::open(&idx_path).map_err(|e| format!("Failed to open vault index: {e}"))?;
    let mut enc_hdr = [0u8; PV_ENCODED_HEADER_SIZE];
    f.read_exact(&mut enc_hdr)
        .map_err(|_| "Vault header is truncated or corrupt.".to_string())?;

    let (raw_hdr, repaired) = rs_decode_block(&enc_hdr, PV_HEADER_RS_NSYM)
        .map_err(|e| format!("Vault header exceeded RS repair capacity: {e}"))?;

    if &raw_hdr[0..4] != PV_MAGIC || raw_hdr[4] != PV_VERSION {
        return Err("Invalid CryptedBox vault format.".into());
    }
    let flags = raw_hdr[5];
    Ok(VaultInspectInfo {
        vault_dir: vault_dir.to_path_buf(),
        version: raw_hdr[4],
        use_keyfile: (flags & PV_FLAG_KEYFILE) != 0,
        payload_rs: (flags & PV_FLAG_PAYLOAD_RS) != 0,
        kdf_strong: (flags & PV_FLAG_KDF_STRONG) != 0,
        header_repaired_bytes: repaired.len(),
    })
}

fn derive_master_key(
    password: &str,
    argon_salt: &[u8; 16],
    hkdf_salt: &[u8; 32],
    kdf_strong: bool,
    keyfile_path: Option<&Path>,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if password.is_empty() && keyfile_path.is_none() {
        return Err("A password or a .key keyfile is required.".into());
    }

    let mut secret_buf = Zeroizing::new(password.as_bytes().to_vec());
    if let Some(kp) = keyfile_path {
        let kf_bytes = fs::read(kp).map_err(|e| format!("Failed to read keyfile: {e}"))?;
        let kf_hash = Sha256::digest(&kf_bytes);
        secret_buf.push(b'|');
        secret_buf.extend_from_slice(&kf_hash);
    }

    let mem_kib: u32 = if kdf_strong { 262_144 } else { 65_536 };
    let time_cost: u32 = if kdf_strong { 4 } else { 3 };
    let params = Params::new(mem_kib, time_cost, 4, Some(32))
        .map_err(|e| format!("Argon2 parameter error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut ikm = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&secret_buf, argon_salt, &mut *ikm)
        .map_err(|e| format!("Argon2id error: {e}"))?;

    let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), &*ikm);
    let mut master = Zeroizing::new([0u8; 32]);
    hk.expand(b"KRPT-PV1-master", &mut *master)
        .map_err(|e| format!("HKDF error: {e}"))?;

    Ok(master)
}

fn classify_kind(filename: &str) -> String {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "bmp" | "webp" | "tif" | "tiff" => "image".into(),
        "txt" | "md" | "py" | "rs" | "json" | "csv" | "log" | "tex" | "yml" | "yaml" | "toml"
        | "ini" => "text".into(),
        _ => "file".into(),
    }
}

fn strip_exif_if_image(raw: &[u8], filename: &str) -> Vec<u8> {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let fmt = match ext.as_str() {
        "jpg" | "jpeg" => ImageFormat::Jpeg,
        "png" => ImageFormat::Png,
        "bmp" => ImageFormat::Bmp,
        "webp" => ImageFormat::WebP,
        "tif" | "tiff" => ImageFormat::Tiff,
        _ => return raw.to_vec(),
    };
    if let Ok(img) = image::load_from_memory(raw) {
        let mut out = Cursor::new(Vec::new());
        if img.write_to(&mut out, fmt).is_ok() {
            return out.into_inner();
        }
    }
    raw.to_vec()
}

fn make_thumbnail_jpeg(raw: &[u8]) -> Option<Vec<u8>> {
    let img = image::load_from_memory(raw).ok()?;
    let thumb = img.thumbnail(180, 180).to_rgb8();
    let mut out = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(thumb)
        .write_to(&mut out, ImageFormat::Jpeg)
        .ok()?;
    Some(out.into_inner())
}

fn secure_delete(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file() {
            let len = meta.len().min(4 * 1024 * 1024) as usize;
            if len > 0 {
                if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                    let mut junk = vec![0u8; len];
                    OsRng.fill_bytes(&mut junk);
                    let _ = f.write_all(&junk);
                    let _ = f.flush();
                }
            }
            let _ = fs::remove_file(path);
        }
    }
}

pub struct PersonalVault {
    pub vault_dir: PathBuf,
    master_key: Option<Zeroizing<[u8; 32]>>,
    raw_header: Vec<u8>,
    hkdf_salt: [u8; 32],
    payload_rs: bool,
    items: HashMap<String, VaultItem>,
    temp_dir: Option<PathBuf>,
    temp_files: Vec<PathBuf>,
    pub last_repair_notes: Vec<String>,
}

impl Drop for PersonalVault {
    fn drop(&mut self) {
        self.lock();
    }
}

impl PersonalVault {
    pub fn new(vault_dir: PathBuf) -> Self {
        Self {
            vault_dir,
            master_key: None,
            raw_header: Vec::new(),
            hkdf_salt: [0u8; 32],
            payload_rs: true,
            items: HashMap::new(),
            temp_dir: None,
            temp_files: Vec::new(),
            last_repair_notes: Vec::new(),
        }
    }

    fn index_path(&self) -> PathBuf {
        self.vault_dir.join(INDEX_FILENAME)
    }

    fn blobs_dir(&self) -> PathBuf {
        self.vault_dir.join(BLOBS_DIRNAME)
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    fn derive_subkey(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let mk = self
            .master_key
            .as_ref()
            .ok_or_else(|| "Vault is locked. Unlock it first.".to_string())?;
        let hk = Hkdf::<Sha256>::new(Some(&self.hkdf_salt), &**mk);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut *out)
            .map_err(|e| format!("HKDF subkey error: {e}"))?;
        Ok(out)
    }

    pub fn create(
        &mut self,
        password: &str,
        keyfile_path: Option<&Path>,
        payload_rs: bool,
        kdf_strong: bool,
    ) -> Result<(), String> {
        if self.index_path().exists() {
            return Err("A vault already exists in this folder. Use 'Unlock Vault'.".into());
        }
        fs::create_dir_all(self.blobs_dir())
            .map_err(|e| format!("Failed to create vault directory: {e}"))?;

        let mut argon_salt = [0u8; 16];
        let mut hkdf_salt = [0u8; 32];
        OsRng.fill_bytes(&mut argon_salt);
        OsRng.fill_bytes(&mut hkdf_salt);

        let mut flags = 0u8;
        if keyfile_path.is_some() {
            flags |= PV_FLAG_KEYFILE;
        }
        if payload_rs {
            flags |= PV_FLAG_PAYLOAD_RS;
        }
        if kdf_strong {
            flags |= PV_FLAG_KDF_STRONG;
        }

        let mut raw_hdr = Vec::with_capacity(PV_HEADER_SIZE);
        raw_hdr.extend_from_slice(PV_MAGIC);
        raw_hdr.push(PV_VERSION);
        raw_hdr.push(flags);
        raw_hdr.push(0);
        raw_hdr.extend_from_slice(&argon_salt);
        raw_hdr.extend_from_slice(&hkdf_salt);

        let mk = derive_master_key(password, &argon_salt, &hkdf_salt, kdf_strong, keyfile_path)?;

        self.master_key = Some(mk);
        self.raw_header = raw_hdr;
        self.hkdf_salt = hkdf_salt;
        self.payload_rs = payload_rs;
        self.items.clear();
        self.last_repair_notes.clear();
        self.save_index()
    }

    pub fn unlock(
        &mut self,
        password: &str,
        keyfile_path: Option<&Path>,
    ) -> Result<Vec<VaultItem>, String> {
        self.last_repair_notes.clear();
        let raw_all =
            fs::read(self.index_path()).map_err(|e| format!("Failed to read vault index: {e}"))?;
        if raw_all.len() <= PV_ENCODED_HEADER_SIZE {
            return Err("Vault index file is truncated.".into());
        }

        let (raw_hdr, hdr_rep) =
            rs_decode_block(&raw_all[..PV_ENCODED_HEADER_SIZE], PV_HEADER_RS_NSYM)
                .map_err(|e| format!("Vault header could not be repaired: {e}"))?;
        if !hdr_rep.is_empty() {
            self.last_repair_notes.push(format!(
                "RS(87,55) repaired {} byte(s) in header.",
                hdr_rep.len()
            ));
        }

        if &raw_hdr[0..4] != PV_MAGIC || raw_hdr[4] != PV_VERSION {
            return Err("Invalid vault format.".into());
        }

        let flags = raw_hdr[5];
        let use_kf = (flags & PV_FLAG_KEYFILE) != 0;
        let payload_rs = (flags & PV_FLAG_PAYLOAD_RS) != 0;
        let kdf_strong = (flags & PV_FLAG_KDF_STRONG) != 0;

        let mut argon_salt = [0u8; 16];
        let mut hkdf_salt = [0u8; 32];
        argon_salt.copy_from_slice(&raw_hdr[7..23]);
        hkdf_salt.copy_from_slice(&raw_hdr[23..55]);

        if use_kf && keyfile_path.is_none() {
            return Err("This vault requires its .key keyfile.".into());
        }
        let eff_kf = if use_kf { keyfile_path } else { None };

        let mk = derive_master_key(password, &argon_salt, &hkdf_salt, kdf_strong, eff_kf)?;

        let (enc_idx, idx_stats) =
            rs_decode_stream(&raw_all[PV_ENCODED_HEADER_SIZE..], PV_RS_DATA, PV_RS_NSYM)
                .map_err(|e| format!("Vault index exceeded RS repair capacity: {e}"))?;
        if idx_stats.repaired_bytes > 0 {
            self.last_repair_notes.push(format!(
                "RS(136,128) repaired {} byte(s) in vault index.",
                idx_stats.repaired_bytes
            ));
        }
        if enc_idx.len() < 28 {
            return Err("Encrypted index payload is truncated.".into());
        }

        let hk = Hkdf::<Sha256>::new(Some(&hkdf_salt), &*mk);
        let mut idx_key = Zeroizing::new([0u8; 32]);
        hk.expand(b"KRPT-PV1-index-key", &mut *idx_key)
            .map_err(|e| format!("HKDF error: {e}"))?;

        let cipher = ChaCha20Poly1305::new((&*idx_key).into());
        let nonce = Nonce::from_slice(&enc_idx[..12]);
        let plain_json = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &enc_idx[12..],
                    aad: &raw_hdr,
                },
            )
            .map_err(|_| {
                "Unlock failed: incorrect password/keyfile or tampered vault index.".to_string()
            })?;

        let parsed: IndexPayload = serde_json::from_slice(&plain_json)
            .map_err(|e| format!("Failed to parse index JSON: {e}"))?;

        let mut map = HashMap::new();
        for it in parsed.items {
            map.insert(it.file_id.clone(), it);
        }

        self.master_key = Some(mk);
        self.raw_header = raw_hdr;
        self.hkdf_salt = hkdf_salt;
        self.payload_rs = payload_rs;
        self.items = map;
        let _ = fs::create_dir_all(self.blobs_dir());
        Ok(self.list_items())
    }

    pub fn lock(&mut self) {
        // Dropping Zeroizing<[u8; 32]> wipes key material from RAM
        self.master_key = None;
        self.items.clear();
        self.raw_header.clear();
        self.hkdf_salt = [0u8; 32];

        for p in self.temp_files.drain(..) {
            secure_delete(&p);
        }
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn save_index(&self) -> Result<(), String> {
        let payload = IndexPayload {
            version: PV_VERSION,
            items: self.items.values().cloned().collect(),
        };
        let plain = serde_json::to_vec(&payload).map_err(|e| format!("JSON error: {e}"))?;
        let idx_key = self.derive_subkey(b"KRPT-PV1-index-key")?;
        let cipher = ChaCha20Poly1305::new((&*idx_key).into());

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plain,
                    aad: &self.raw_header,
                },
            )
            .map_err(|_| "Index encryption error.".to_string())?;

        let mut enc_idx = Vec::with_capacity(12 + ct.len());
        enc_idx.extend_from_slice(&nonce_bytes);
        enc_idx.extend_from_slice(&ct);

        let rs_hdr = rs_encode_block(&self.raw_header, PV_HEADER_RS_NSYM)
            .map_err(|e| format!("RS header error: {e}"))?;
        let rs_idx = rs_encode_stream(&enc_idx, PV_RS_DATA, PV_RS_NSYM)
            .map_err(|e| format!("RS index error: {e}"))?;

        let mut full = Vec::with_capacity(rs_hdr.len() + rs_idx.len());
        full.extend_from_slice(&rs_hdr);
        full.extend_from_slice(&rs_idx);

        let tmp = self.vault_dir.join(format!("{INDEX_FILENAME}.tmp"));
        fs::write(&tmp, &full).map_err(|e| format!("Failed to write index: {e}"))?;
        fs::rename(&tmp, self.index_path()).map_err(|e| format!("Failed to update index: {e}"))?;
        Ok(())
    }

    pub fn list_items(&self) -> Vec<VaultItem> {
        let mut list: Vec<VaultItem> = self.items.values().cloned().collect();
        list.sort_by(|a, b| b.added_at.cmp(&a.added_at));
        list
    }

    pub fn get_item(&self, file_id: &str) -> Option<&VaultItem> {
        self.items.get(file_id)
    }

    pub fn add_file(&mut self, src: &Path, strip_exif: bool) -> Result<VaultItem, String> {
        if !self.is_unlocked() {
            return Err("Vault is locked.".into());
        }
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Invalid filename.".to_string())?
            .to_string();
        let kind = classify_kind(&name);

        let mut raw_bytes = fs::read(src).map_err(|e| format!("Failed to read file: {e}"))?;
        if kind == "image" && strip_exif {
            raw_bytes = strip_exif_if_image(&raw_bytes, &name);
        }

        let plain_size = raw_bytes.len() as u64;
        let sha256 = hex::encode(Sha256::digest(&raw_bytes));

        let mut id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut id_bytes);
        let file_id = hex::encode(id_bytes);

        let fkey = self.derive_subkey(format!("KRPT-PV1-file-{file_id}").as_bytes())?;
        let cipher = ChaCha20Poly1305::new((&*fkey).into());

        let blob_path = self.blobs_dir().join(format!("{file_id}.blob"));
        let tmp_blob = self.blobs_dir().join(format!("{file_id}.blob.tmp"));
        let mut out = File::create(&tmp_blob).map_err(|e| format!("Failed to create blob: {e}"))?;

        if raw_bytes.is_empty() {
            let mut nonce_b = [0u8; 12];
            nonce_b[8..12].copy_from_slice(&1u32.to_be_bytes());
            let mut aad = file_id.as_bytes().to_vec();
            aad.extend_from_slice(&0u64.to_be_bytes());
            aad.push(1);
            let mut ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_b),
                    Payload {
                        msg: &[],
                        aad: &aad,
                    },
                )
                .map_err(|_| "Encryption failed.".to_string())?;
            if self.payload_rs {
                ct = rs_encode_stream(&ct, PV_RS_DATA, PV_RS_NSYM)
                    .map_err(|e| format!("RS error: {e}"))?;
            }
            out.write_all(&ct)
                .map_err(|e| format!("Write error: {e}"))?;
        } else {
            let total_chunks = raw_bytes.len().div_ceil(PV_CHUNK_SIZE);
            for (idx, chunk) in raw_bytes.chunks(PV_CHUNK_SIZE).enumerate() {
                let is_final = idx + 1 == total_chunks;
                let mut nonce_b = [0u8; 12];
                nonce_b[0..8].copy_from_slice(&(idx as u64).to_be_bytes());
                nonce_b[8..12].copy_from_slice(&(if is_final { 1u32 } else { 0u32 }).to_be_bytes());

                let mut aad = file_id.as_bytes().to_vec();
                aad.extend_from_slice(&(idx as u64).to_be_bytes());
                aad.push(if is_final { 1 } else { 0 });

                let mut ct = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_b),
                        Payload {
                            msg: chunk,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| "Encryption failed.".to_string())?;
                if self.payload_rs {
                    ct = rs_encode_stream(&ct, PV_RS_DATA, PV_RS_NSYM)
                        .map_err(|e| format!("RS error: {e}"))?;
                }
                out.write_all(&ct)
                    .map_err(|e| format!("Write error: {e}"))?;
            }
        }
        drop(out);
        fs::rename(&tmp_blob, &blob_path).map_err(|e| format!("Failed to commit blob: {e}"))?;

        let mut has_thumb = false;
        if kind == "image" {
            if let Some(thumb_raw) = make_thumbnail_jpeg(&raw_bytes) {
                let tkey = self.derive_subkey(format!("KRPT-PV1-thumb-{file_id}").as_bytes())?;
                let tcipher = ChaCha20Poly1305::new((&*tkey).into());
                let mut tnonce = [0u8; 12];
                OsRng.fill_bytes(&mut tnonce);
                if let Ok(tct) = tcipher.encrypt(
                    Nonce::from_slice(&tnonce),
                    Payload {
                        msg: &thumb_raw,
                        aad: file_id.as_bytes(),
                    },
                ) {
                    let mut tb = Vec::with_capacity(12 + tct.len());
                    tb.extend_from_slice(&tnonce);
                    tb.extend_from_slice(&tct);
                    let _ = fs::write(self.blobs_dir().join(format!("{file_id}.thumb")), tb);
                    has_thumb = true;
                }
            }
        }

        let item = VaultItem {
            file_id: file_id.clone(),
            name,
            size: plain_size,
            kind,
            sha256,
            added_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
            has_thumb,
            payload_rs: self.payload_rs,
        };
        self.items.insert(file_id, item.clone());
        self.save_index()?;
        Ok(item)
    }

    pub fn read_thumbnail_bytes(&self, file_id: &str) -> Result<Option<Vec<u8>>, String> {
        let item = match self.items.get(file_id) {
            Some(it) if it.has_thumb => it,
            _ => return Ok(None),
        };
        let tpath = self.blobs_dir().join(format!("{}.thumb", item.file_id));
        if !tpath.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&tpath).map_err(|e| format!("Failed to read thumbnail: {e}"))?;
        if raw.len() < 28 {
            return Ok(None);
        }
        let tkey = self.derive_subkey(format!("KRPT-PV1-thumb-{file_id}").as_bytes())?;
        let tcipher = ChaCha20Poly1305::new((&*tkey).into());
        let plain = tcipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad: file_id.as_bytes(),
                },
            )
            .map_err(|_| "Thumbnail authentication failed.".to_string())?;
        Ok(Some(plain))
    }

    pub fn read_file_bytes(&self, file_id: &str) -> Result<(Zeroizing<Vec<u8>>, usize), String> {
        let item = self
            .items
            .get(file_id)
            .ok_or_else(|| "Item not found in vault.".to_string())?;
        let blob_path = self.blobs_dir().join(format!("{}.blob", item.file_id));
        let blob_all = fs::read(&blob_path).map_err(|e| format!("Failed to read blob: {e}"))?;
        if blob_all.is_empty() {
            return Err("Encrypted blob is empty.".into());
        }

        let fkey = self.derive_subkey(format!("KRPT-PV1-file-{file_id}").as_bytes())?;
        let cipher = ChaCha20Poly1305::new((&*fkey).into());

        let raw_ct_len = PV_CHUNK_SIZE + 16;
        let disk_chunk_len = if item.payload_rs {
            encoded_stream_length(raw_ct_len, PV_RS_DATA, PV_RS_NSYM)
        } else {
            raw_ct_len
        };

        let mut out = Zeroizing::new(Vec::with_capacity(item.size as usize));
        let mut repaired_bytes = 0usize;
        let mut hasher = Sha256::new();

        let total_chunks = blob_all.len().div_ceil(disk_chunk_len);
        for (idx, raw_chunk) in blob_all.chunks(disk_chunk_len).enumerate() {
            let is_final = idx + 1 == total_chunks;
            let ct = if item.payload_rs {
                let (dec, st) = rs_decode_stream(raw_chunk, PV_RS_DATA, PV_RS_NSYM)
                    .map_err(|e| format!("Chunk #{idx} exceeded RS repair capacity: {e}"))?;
                repaired_bytes += st.repaired_bytes;
                dec
            } else {
                raw_chunk.to_vec()
            };

            let mut nonce_b = [0u8; 12];
            nonce_b[0..8].copy_from_slice(&(idx as u64).to_be_bytes());
            nonce_b[8..12].copy_from_slice(&(if is_final { 1u32 } else { 0u32 }).to_be_bytes());

            let mut aad = file_id.as_bytes().to_vec();
            aad.extend_from_slice(&(idx as u64).to_be_bytes());
            aad.push(if is_final { 1 } else { 0 });

            let pt = cipher
                .decrypt(
                    Nonce::from_slice(&nonce_b),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    format!(
                        "AEAD integrity verification failed for '{}' (chunk #{idx}).",
                        item.name
                    )
                })?;

            hasher.update(&pt);
            out.extend_from_slice(&pt);
        }

        let actual_sha = hex::encode(hasher.finalize());
        if !item.sha256.is_empty() && actual_sha != item.sha256 {
            return Err(format!(
                "SHA-256 verification mismatch for '{}'.",
                item.name
            ));
        }

        Ok((out, repaired_bytes))
    }

    pub fn export_file(
        &self,
        file_id: &str,
        target_dir: &Path,
    ) -> Result<(PathBuf, usize), String> {
        let item = self
            .items
            .get(file_id)
            .ok_or_else(|| "Item not found in vault.".to_string())?;
        let (data, repaired) = self.read_file_bytes(file_id)?;
        fs::create_dir_all(target_dir)
            .map_err(|e| format!("Failed to create target folder: {e}"))?;

        let safe_name = Path::new(&item.name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let mut dst = target_dir.join(safe_name);
        if dst.exists() {
            let stem = Path::new(safe_name)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("file");
            let ext = Path::new(safe_name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            let mut i = 1u32;
            while dst.exists() {
                let candidate = if ext.is_empty() {
                    format!("{stem}_{i}")
                } else {
                    format!("{stem}_{i}.{ext}")
                };
                dst = target_dir.join(candidate);
                i += 1;
            }
        }
        fs::write(&dst, &*data).map_err(|e| format!("Failed to export file: {e}"))?;
        Ok((dst, repaired))
    }

    pub fn open_temp_for_external(&mut self, file_id: &str) -> Result<(PathBuf, usize), String> {
        if self.temp_dir.is_none() {
            let mut rnd = [0u8; 6];
            OsRng.fill_bytes(&mut rnd);
            let dir = std::env::temp_dir().join(format!("cryptedbox_{}", hex::encode(rnd)));
            fs::create_dir_all(&dir).map_err(|e| format!("Failed to create temp folder: {e}"))?;
            self.temp_dir = Some(dir);
        }
        let dir = self.temp_dir.clone().unwrap();
        let (path, rep) = self.export_file(file_id, &dir)?;
        self.temp_files.push(path.clone());
        Ok((path, rep))
    }

    pub fn delete_file(&mut self, file_id: &str) -> Result<(), String> {
        if !self.is_unlocked() {
            return Err("Vault is locked.".into());
        }
        if self.items.remove(file_id).is_some() {
            secure_delete(&self.blobs_dir().join(format!("{file_id}.blob")));
            secure_delete(&self.blobs_dir().join(format!("{file_id}.thumb")));
            self.save_index()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("cbox_{tag}_{}", hex::encode(rnd)));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn test_vault_roundtrip_and_rs_repair() {
        let root = temp_workspace("rs_repair");
        let vdir = root.join("vault");
        let kf = generate_keyfile(&root.join("my.key")).unwrap();

        let mut pv = PersonalVault::new(vdir.clone());
        pv.create("secret-pass-123", Some(&kf), true, false)
            .unwrap();

        let sample = root.join("secret_note.txt");
        fs::write(&sample, "Hello CryptedBox!").unwrap();
        let item = pv.add_file(&sample, true).unwrap();
        pv.lock();
        assert!(!pv.is_unlocked());

        // Original filename must never appear on disk
        let blob_names: Vec<String> = fs::read_dir(vdir.join(BLOBS_DIRNAME))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(!blob_names.iter().any(|n| n.contains("secret_note")));

        // Corrupt 12 bytes in header, 2 bytes in index, and 4 bytes in a single payload block
        let idx_p = vdir.join(INDEX_FILENAME);
        let mut idx_b = fs::read(&idx_p).unwrap();
        for i in 0..12 {
            idx_b[i * 7 + 1] ^= 0x5A;
        }
        idx_b[PV_ENCODED_HEADER_SIZE + 3] ^= 0xAA;
        idx_b[PV_ENCODED_HEADER_SIZE + 19] ^= 0xBB;
        fs::write(&idx_p, &idx_b).unwrap();

        let blob_p = vdir
            .join(BLOBS_DIRNAME)
            .join(format!("{}.blob", item.file_id));
        let mut blob_b = fs::read(&blob_p).unwrap();
        for &pos in &[1usize, 9, 17, 25] {
            blob_b[pos] ^= 0x33;
        }
        fs::write(&blob_p, &blob_b).unwrap();

        let mut pv2 = PersonalVault::new(vdir.clone());
        assert!(pv2.unlock("wrong", Some(&kf)).is_err());
        assert!(pv2.unlock("secret-pass-123", None).is_err());

        let items = pv2.unlock("secret-pass-123", Some(&kf)).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(pv2.last_repair_notes.len(), 2);

        let (plain, rep) = pv2.read_file_bytes(&item.file_id).unwrap();
        assert_eq!(rep, 4);
        assert_eq!(std::str::from_utf8(&plain).unwrap(), "Hello CryptedBox!");

        // 5th corrupted byte exceeds RS(136,128) capacity -> rejected
        blob_b[30] ^= 0x77;
        fs::write(&blob_p, &blob_b).unwrap();
        assert!(pv2.read_file_bytes(&item.file_id).is_err());

        pv2.lock();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_multichunk_empty_and_exact_64k_stream() {
        let root = temp_workspace("stream");
        let vdir = root.join("vault");
        let mut pv = PersonalVault::new(vdir.clone());
        pv.create("password-only", None, true, false).unwrap();

        let cases: &[(&str, usize)] = &[
            ("empty.bin", 0),
            ("exact64k.bin", PV_CHUNK_SIZE),
            ("multi.bin", PV_CHUNK_SIZE * 2 + 12_345),
        ];
        let mut saved = Vec::new();
        for &(name, len) in cases {
            let mut data = vec![0u8; len];
            OsRng.fill_bytes(&mut data);
            let p = root.join(name);
            fs::write(&p, &data).unwrap();
            let it = pv.add_file(&p, false).unwrap();
            saved.push((it.file_id, data));
        }

        for (fid, expected) in saved {
            let (got, rep) = pv.read_file_bytes(&fid).unwrap();
            assert_eq!(rep, 0);
            assert_eq!(&*got, &expected);
        }

        pv.lock();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_keyfile_only_and_temp_shred_on_lock() {
        let root = temp_workspace("keyonly");
        let vdir = root.join("vault");
        let kf = generate_keyfile(&root.join("usb.key")).unwrap();

        let mut pv = PersonalVault::new(vdir.clone());
        pv.create("", Some(&kf), false, false).unwrap();

        let p = root.join("doc.pdf");
        fs::write(&p, b"%PDF-1.4 test content").unwrap();
        let it = pv.add_file(&p, false).unwrap();

        let (tmp_ext, _) = pv.open_temp_for_external(&it.file_id).unwrap();
        assert!(tmp_ext.is_file());

        pv.lock();
        assert!(!tmp_ext.exists());
        assert!(pv.read_file_bytes(&it.file_id).is_err());

        let mut pv2 = PersonalVault::new(vdir.clone());
        pv2.unlock("", Some(&kf)).unwrap();
        let (got, _) = pv2.read_file_bytes(&it.file_id).unwrap();
        assert_eq!(&*got, b"%PDF-1.4 test content");
        pv2.lock();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_tamper_truncation_and_chunk_reorder_rejected() {
        let root = temp_workspace("tamper");
        let vdir = root.join("vault");
        let mut pv = PersonalVault::new(vdir.clone());
        pv.create("pass", None, false, false).unwrap(); // RS disabled: pure AEAD

        let mut big = vec![0u8; PV_CHUNK_SIZE * 2 + 500];
        OsRng.fill_bytes(&mut big);
        let p = root.join("large.bin");
        fs::write(&p, &big).unwrap();
        let it = pv.add_file(&p, false).unwrap();

        let blob_p = vdir
            .join(BLOBS_DIRNAME)
            .join(format!("{}.blob", it.file_id));
        let orig_blob = fs::read(&blob_p).unwrap();
        let chunk_len = PV_CHUNK_SIZE + 16;

        // 1. Single-byte tamper -> rejected
        let mut flipped = orig_blob.clone();
        flipped[100] ^= 0x01;
        fs::write(&blob_p, &flipped).unwrap();
        assert!(pv.read_file_bytes(&it.file_id).is_err());

        // 2. Truncation (drop final chunk) -> is_final mismatch rejected
        fs::write(&blob_p, &orig_blob[..chunk_len * 2]).unwrap();
        assert!(pv.read_file_bytes(&it.file_id).is_err());

        // 3. Chunk reordering (swap chunk 0 & chunk 1) -> nonce/AAD counter rejected
        let mut swapped = orig_blob.clone();
        let (c0, rest) = swapped.split_at_mut(chunk_len);
        let c1 = &mut rest[..chunk_len];
        c0.swap_with_slice(c1);
        fs::write(&blob_p, &swapped).unwrap();
        assert!(pv.read_file_bytes(&it.file_id).is_err());

        // Restore original -> succeeds
        fs::write(&blob_p, &orig_blob).unwrap();
        let (ok_bytes, _) = pv.read_file_bytes(&it.file_id).unwrap();
        assert_eq!(&*ok_bytes, &big);

        pv.lock();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_image_thumbnail_and_delete() {
        let root = temp_workspace("img");
        let vdir = root.join("vault");
        let mut pv = PersonalVault::new(vdir.clone());
        pv.create("photo-pass", None, true, false).unwrap();

        let img = image::RgbImage::from_fn(64, 64, |x, y| {
            image::Rgb([(x * 4) as u8, (y * 4) as u8, 128])
        });
        let img_p = root.join("sample.png");
        img.save(&img_p).unwrap();

        let it = pv.add_file(&img_p, true).unwrap();
        assert_eq!(it.kind, "image");
        assert!(it.has_thumb);

        let thumb = pv.read_thumbnail_bytes(&it.file_id).unwrap().unwrap();
        assert!(thumb.starts_with(&[0xFF, 0xD8, 0xFF]));

        pv.delete_file(&it.file_id).unwrap();
        assert!(pv.list_items().is_empty());
        assert!(!vdir
            .join(BLOBS_DIRNAME)
            .join(format!("{}.blob", it.file_id))
            .exists());
        assert!(!vdir
            .join(BLOBS_DIRNAME)
            .join(format!("{}.thumb", it.file_id))
            .exists());

        pv.lock();
        let _ = fs::remove_dir_all(&root);
    }
}
