//! From-scratch Reed-Solomon error correction (ECC) over GF(2^8).
//!
//! Finite field: F_{2^8} = F_2[x] / (x^8 + x^4 + x^3 + x^2 + 1) (primitive polynomial 0x11D, generator alpha = 2).
//! Decoding pipeline:
//!   1. Syndrome evaluation: S_j = r(alpha^j) for j = 0..nsym-1
//!   2. Berlekamp-Massey algorithm -> error locator polynomial Lambda(x)
//!   3. Chien search -> corrupted byte indices
//!   4. Forney algorithm -> error magnitudes e_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1)
//!   5. Post-repair syndrome verification (prevents silent miscorrection)

use std::fmt;
use std::sync::OnceLock;

const PRIM_POLY: u16 = 0x11D;

#[derive(Debug, Clone)]
pub struct RsError(pub String);

impl fmt::Display for RsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for RsError {}

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: [[u8; 256]; 256],
}

fn tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= PRIM_POLY;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }

        let mut mul = [[0u8; 256]; 256];
        for a in 1..256 {
            let la = log[a] as usize;
            for b in 1..256 {
                mul[a][b] = exp[la + log[b] as usize];
            }
        }
        GfTables { exp, log, mul }
    })
}

#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    tables().mul[a as usize][b as usize]
}

#[inline]
pub fn gf_inv(a: u8) -> Result<u8, RsError> {
    if a == 0 {
        return Err(RsError("GF(2^8) zero has no multiplicative inverse".into()));
    }
    let t = tables();
    Ok(t.exp[255 - t.log[a as usize] as usize])
}

#[inline]
pub fn gf_div(a: u8, b: u8) -> Result<u8, RsError> {
    if b == 0 {
        return Err(RsError("GF(2^8) division by zero".into()));
    }
    if a == 0 {
        return Ok(0);
    }
    let t = tables();
    let idx = (t.log[a as usize] as usize + 255 - t.log[b as usize] as usize) % 255;
    Ok(t.exp[idx])
}

fn poly_mul_desc(p: &[u8], q: &[u8]) -> Vec<u8> {
    let t = tables();
    let mut res = vec![0u8; p.len() + q.len() - 1];
    for (i, &a) in p.iter().enumerate() {
        if a == 0 {
            continue;
        }
        let row = &t.mul[a as usize];
        for (j, &b) in q.iter().enumerate() {
            if b != 0 {
                res[i + j] ^= row[b as usize];
            }
        }
    }
    res
}

fn poly_add_asc(p: &[u8], q: &[u8]) -> Vec<u8> {
    let n = p.len().max(q.len());
    let mut res = vec![0u8; n];
    for (i, &v) in p.iter().enumerate() {
        res[i] ^= v;
    }
    for (i, &v) in q.iter().enumerate() {
        res[i] ^= v;
    }
    res
}

fn poly_scale_asc(p: &[u8], scalar: u8) -> Vec<u8> {
    if scalar == 0 {
        return vec![0u8; p.len()];
    }
    let row = &tables().mul[scalar as usize];
    p.iter().map(|&v| row[v as usize]).collect()
}

#[inline]
fn poly_eval_asc(p: &[u8], x: u8) -> u8 {
    let mul = &tables().mul;
    let mut acc = 0u8;
    for &coef in p.iter().rev() {
        acc = mul[acc as usize][x as usize] ^ coef;
    }
    acc
}

#[inline]
fn poly_eval_desc(data: &[u8], x: u8) -> u8 {
    let mul = &tables().mul;
    let mut acc = 0u8;
    for &b in data {
        acc = mul[acc as usize][x as usize] ^ b;
    }
    acc
}

pub fn generator_poly(nsym: usize) -> Vec<u8> {
    let exp = &tables().exp;
    let mut g = vec![1u8];
    for &root in exp.iter().take(nsym) {
        g = poly_mul_desc(&g, &[1u8, root]);
    }
    g
}

/// Appends `nsym` systematic Reed-Solomon parity bytes to a block (`data.len() + nsym <= 255`).
pub fn rs_encode_block(data: &[u8], nsym: usize) -> Result<Vec<u8>, RsError> {
    let k = data.len();
    if k + nsym > 255 {
        return Err(RsError(format!(
            "RS block size cannot exceed 255 bytes: {} + {}",
            k, nsym
        )));
    }
    if nsym == 0 {
        return Ok(data.to_vec());
    }
    let gen = generator_poly(nsym);
    rs_encode_block_with_gen(data, &gen)
}

#[inline]
fn rs_encode_block_with_gen(data: &[u8], gen: &[u8]) -> Result<Vec<u8>, RsError> {
    let nsym = gen.len() - 1;
    let k = data.len();
    let mul = &tables().mul;
    let mut out = vec![0u8; k + nsym];
    out[..k].copy_from_slice(data);
    for i in 0..k {
        let coef = out[i];
        if coef != 0 {
            let row = &mul[coef as usize];
            for j in 1..=nsym {
                out[i + j] ^= row[gen[j] as usize];
            }
        }
    }
    out[..k].copy_from_slice(data);
    Ok(out)
}

fn rs_syndromes(cw: &[u8], nsym: usize) -> Vec<u8> {
    let exp = &tables().exp;
    (0..nsym).map(|j| poly_eval_desc(cw, exp[j])).collect()
}

/// Decodes and repairs a single RS codeword (corrects up to `floor(nsym / 2)` byte errors).
/// Returns `(repaired_data, repaired_indices)`.
pub fn rs_decode_block(cw: &[u8], nsym: usize) -> Result<(Vec<u8>, Vec<usize>), RsError> {
    let n = cw.len();
    if n <= nsym || n > 255 {
        return Err(RsError(format!(
            "Invalid RS block length: {} (nsym={})",
            n, nsym
        )));
    }
    let k = n - nsym;
    let synd = rs_syndromes(cw, nsym);
    if synd.iter().all(|&s| s == 0) {
        return Ok((cw[..k].to_vec(), Vec::new()));
    }

    // 1. Berlekamp-Massey -> error locator polynomial Lambda(x)
    let mut err_loc = vec![1u8];
    let mut old_loc = vec![1u8];
    for i in 0..nsym {
        let mut delta = synd[i];
        for j in 1..err_loc.len() {
            delta ^= gf_mul(err_loc[j], synd[i - j]);
        }
        old_loc.insert(0, 0);
        if delta != 0 {
            if old_loc.len() > err_loc.len() {
                let new_loc = poly_scale_asc(&old_loc, delta);
                old_loc = poly_scale_asc(&err_loc, gf_inv(delta)?);
                err_loc = new_loc;
            }
            let scaled = poly_scale_asc(&old_loc, delta);
            err_loc = poly_add_asc(&err_loc, &scaled);
        }
    }

    while err_loc.len() > 1 && *err_loc.last().unwrap() == 0 {
        err_loc.pop();
    }

    let num_errs = err_loc.len() - 1;
    if num_errs == 0 || num_errs * 2 > nsym {
        return Err(RsError(format!(
            "Uncorrectable RS block: detected error degree ({}) exceeds capacity (max {}).",
            num_errs,
            nsym / 2
        )));
    }

    // 2. Chien search -> corrupted byte positions
    let exp = &tables().exp;
    let mut err_positions = Vec::with_capacity(num_errs);
    for pos in 0..n {
        let power = n - 1 - pos;
        let x_inv = exp[(255 - (power % 255)) % 255];
        if poly_eval_asc(&err_loc, x_inv) == 0 {
            err_positions.push(pos);
        }
    }
    if err_positions.len() != num_errs {
        return Err(RsError(format!(
            "Chien search mismatch ({}/{} roots); corruption exceeds capacity.",
            err_positions.len(),
            num_errs
        )));
    }

    // 3. Forney algorithm -> error magnitudes
    let mul = &tables().mul;
    let mut omega = vec![0u8; nsym];
    for i in 0..nsym {
        let si = synd[i];
        if si == 0 {
            continue;
        }
        let row = &mul[si as usize];
        let limit = err_loc.len().min(nsym - i);
        for j in 0..limit {
            omega[i + j] ^= row[err_loc[j] as usize];
        }
    }

    // Formal derivative Lambda'(x) in characteristic 2 keeps only odd-degree terms
    let deriv: Vec<u8> = (1..err_loc.len())
        .map(|j| if j % 2 == 1 { err_loc[j] } else { 0 })
        .collect();

    let mut repaired = cw.to_vec();
    for &pos in &err_positions {
        let power = n - 1 - pos;
        let x_k = exp[power % 255];
        let x_k_inv = exp[(255 - (power % 255)) % 255];
        let num = gf_mul(x_k, poly_eval_asc(&omega, x_k_inv));
        let den = poly_eval_asc(&deriv, x_k_inv);
        if den == 0 {
            return Err(RsError("Forney denominator is zero; repair failed.".into()));
        }
        let err_mag = gf_div(num, den)?;
        repaired[pos] ^= err_mag;
    }

    // 4. Post-repair syndrome check
    if !rs_syndromes(&repaired, nsym).iter().all(|&s| s == 0) {
        return Err(RsError(
            "Post-repair syndrome verification failed (error limit exceeded).".into(),
        ));
    }

    Ok((repaired[..k].to_vec(), err_positions))
}

#[derive(Debug, Default, Clone)]
pub struct RsStreamStats {
    pub total_blocks: usize,
    pub damaged_blocks: usize,
    pub repaired_bytes: usize,
}

pub fn encoded_stream_length(raw_len: usize, data_size: usize, nsym: usize) -> usize {
    if raw_len == 0 {
        return 0;
    }
    let full = raw_len / data_size;
    let rem = raw_len % data_size;
    full * (data_size + nsym) + if rem > 0 { rem + nsym } else { 0 }
}

pub fn rs_encode_stream(data: &[u8], data_size: usize, nsym: usize) -> Result<Vec<u8>, RsError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let gen = generator_poly(nsym);
    let mut out = Vec::with_capacity(encoded_stream_length(data.len(), data_size, nsym));
    for chunk in data.chunks(data_size) {
        let enc = rs_encode_block_with_gen(chunk, &gen)?;
        out.extend_from_slice(&enc);
    }
    Ok(out)
}

pub fn rs_decode_stream(
    encoded: &[u8],
    data_size: usize,
    nsym: usize,
) -> Result<(Vec<u8>, RsStreamStats), RsError> {
    let mut stats = RsStreamStats::default();
    if encoded.is_empty() {
        return Ok((Vec::new(), stats));
    }
    let block_size = data_size + nsym;
    let rem = encoded.len() % block_size;
    if rem > 0 && rem <= nsym {
        return Err(RsError(format!(
            "Truncated or invalid final RS block (remainder={}, nsym={}).",
            rem, nsym
        )));
    }

    let mut out = Vec::with_capacity(encoded.len());
    for block in encoded.chunks(block_size) {
        stats.total_blocks += 1;
        let (dec, repaired) = rs_decode_block(block, nsym)?;
        if !repaired.is_empty() {
            stats.damaged_blocks += 1;
            stats.repaired_bytes += repaired.len();
        }
        out.extend_from_slice(&dec);
    }
    Ok((out, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf256_field_axioms_exhaustive() {
        for a in 1u8..=255 {
            let inv = gf_inv(a).unwrap();
            assert_eq!(gf_mul(a, inv), 1);
            assert_eq!(gf_div(a, a).unwrap(), 1);
            assert_eq!(gf_mul(a, 0), 0);
        }
        for a in [1u8, 7, 42, 137, 255] {
            for b in [1u8, 19, 88, 200, 254] {
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
                assert_eq!(gf_div(gf_mul(a, b), b).unwrap(), a);
                for c in [3u8, 91, 213] {
                    assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
                }
            }
        }
        assert!(gf_inv(0).is_err());
        assert!(gf_div(10, 0).is_err());
    }

    #[test]
    fn test_rs_136_128_repairs_0_to_4_and_rejects_5() {
        let data: Vec<u8> = (0..128).map(|i| (i * 37 + 11) as u8).collect();
        let cw = rs_encode_block(&data, 8).unwrap();
        assert_eq!(cw.len(), 136);

        let err_sets: &[&[usize]] = &[&[], &[12], &[0, 135], &[5, 64, 129], &[0, 33, 97, 134]];
        for &positions in err_sets {
            let mut damaged = cw.clone();
            for (k, &pos) in positions.iter().enumerate() {
                damaged[pos] ^= (0x55u8).wrapping_add(k as u8 * 17);
            }
            let (repaired, locs) = rs_decode_block(&damaged, 8).unwrap();
            assert_eq!(repaired, data);
            assert_eq!(locs, positions);
        }

        let mut over = cw;
        for &pos in &[0usize, 22, 55, 97, 134] {
            over[pos] ^= 0xA5;
        }
        assert!(rs_decode_block(&over, 8).is_err());
    }

    #[test]
    fn test_rs_header_87_55_repairs_16_and_rejects_17() {
        let header: Vec<u8> = (0..55).map(|i| (i * 53 + 7) as u8).collect();
        let cw = rs_encode_block(&header, 32).unwrap();
        assert_eq!(cw.len(), 87);

        let positions: Vec<usize> = (0..16).map(|i| i * 5 + 1).collect();
        let mut damaged = cw.clone();
        for &p in &positions {
            damaged[p] ^= 0xC3;
        }
        let (repaired, locs) = rs_decode_block(&damaged, 32).unwrap();
        assert_eq!(repaired, header);
        assert_eq!(locs, positions);

        damaged[86] ^= 0xFF; // 17th corrupted byte
        assert!(rs_decode_block(&damaged, 32).is_err());
    }

    #[test]
    fn test_rs_stream_shortened_tail_block_repair() {
        let raw: Vec<u8> = (0..(128 * 3 + 29))
            .map(|i| ((i * 19) % 251) as u8)
            .collect();
        let mut enc = rs_encode_stream(&raw, 128, 8).unwrap();
        assert_eq!(enc.len(), encoded_stream_length(raw.len(), 128, 8));

        // Corrupt 2 bytes in first block + 1 data byte & 1 parity byte in shortened tail block
        enc[4] ^= 0x11;
        enc[120] ^= 0x22;
        let last = enc.len();
        enc[last - 20] ^= 0x44;
        enc[last - 1] ^= 0x88;

        let (dec, stats) = rs_decode_stream(&enc, 128, 8).unwrap();
        assert_eq!(dec, raw);
        assert_eq!(stats.total_blocks, 4);
        assert_eq!(stats.damaged_blocks, 2);
        assert_eq!(stats.repaired_bytes, 4);
    }
}
