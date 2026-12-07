use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::verify_signature;

const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Input parameters for checking a `CREDUENT-010` StatusList revocation bit.
#[derive(Debug, Clone)]
pub struct StatusListCheckRequest<'a> {
    pub status_list: &'a Value,
    pub index: usize,
    pub registry_public_key: &'a str,
}

/// Result returned by `check_status_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusListResult {
    pub valid: bool,
    pub revoked: bool,
    pub index: usize,
    pub list_id: String,
    pub reason: String,
}

/// Encodes revoked indices into an uncompressed RFC 1952 gzip + base64url bitstring.
pub fn encode_status_list(revoked_indices: &[usize], min_bytes: usize) -> String {
    let max_idx = revoked_indices.iter().copied().max().unwrap_or(0);
    let byte_len = min_bytes.max((max_idx >> 3) + 1);
    let mut raw = vec![0u8; byte_len];
    for &idx in revoked_indices {
        raw[idx >> 3] |= 0x80 >> (idx & 7);
    }
    let gz = gzip_store(&raw);
    URL_SAFE_NO_PAD.encode(gz)
}

/// Verifies a signed `CREDUENT-010` StatusList and checks bit `index` in O(1).
#[must_use = "ignoring status list revocation result may accept a revoked agent"]
pub fn check_status_list(req: &StatusListCheckRequest<'_>) -> StatusListResult {
    let list_id = req
        .status_list
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let fail = |reason: &str| StatusListResult {
        valid: false,
        revoked: true,
        index: req.index,
        list_id: list_id.clone(),
        reason: reason.to_string(),
    };

    if !req.registry_public_key.starts_with("ed25519:") {
        return fail("registry_public_key must use 'ed25519:<base64>' format");
    }

    let Some(exp_str) = req
        .status_list
        .get("expires_at")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return fail("Missing expires_at on StatusList");
    };
    let Ok(exp_dt) = DateTime::parse_from_rfc3339(exp_str) else {
        return fail("Invalid expires_at timestamp");
    };
    if exp_dt.with_timezone(&Utc) <= Utc::now() {
        return fail("StatusList is expired");
    }

    let sig = req
        .status_list
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if sig.is_empty() || !verify_signature(req.status_list, sig, req.registry_public_key) {
        return fail("Invalid StatusList signature");
    }

    let encoding = req
        .status_list
        .get("encoding")
        .and_then(|v| v.as_str())
        .unwrap_or("gzip+base64url");
    let Some(encoded) = req.status_list.get("encoded_list").and_then(|v| v.as_str()) else {
        return fail("Missing encoded_list");
    };

    let Ok(compressed) = URL_SAFE_NO_PAD.decode(encoded.trim_end_matches('=')) else {
        return fail("Invalid base64url in encoded_list");
    };

    let raw_bits = match encoding {
        "gzip+base64url" => match gunzip_slice(&compressed) {
            Ok(b) => b,
            Err(e) => return fail(&format!("Failed to decompress StatusList: {e}")),
        },
        "base64url" => compressed,
        other => return fail(&format!("Unsupported encoding '{other}'")),
    };

    let byte_idx = req.index >> 3;
    if byte_idx >= raw_bits.len() {
        return fail(&format!(
            "Index {} out of bounds for bitvector of {} bits",
            req.index,
            raw_bits.len() * 8
        ));
    }

    let revoked = (raw_bits[byte_idx] & (0x80 >> (req.index & 7))) != 0;
    StatusListResult {
        valid: true,
        revoked,
        index: req.index,
        list_id,
        reason: if revoked { "revoked" } else { "ok" }.to_string(),
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn gzip_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    let mut pos = 0;
    while pos < data.len() || (data.is_empty() && pos == 0) {
        let end = (pos + 65535).min(data.len());
        let chunk = &data[pos..end];
        let is_final = end == data.len();
        out.push(u8::from(is_final));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        pos = end;
        if data.is_empty() {
            break;
        }
    }
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

// Minimal RFC 1952 + RFC 1951 DEFLATE decompressor (stored, fixed Huffman, dynamic Huffman)
struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            byte_pos: start,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> std::result::Result<(), &'static str> {
        while self.bit_cnt < n {
            if self.byte_pos >= self.data.len() {
                return Err("unexpected EOF");
            }
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> std::result::Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_aligned(&mut self) -> std::result::Result<u16, &'static str> {
        self.align_byte();
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        Ok((lo | (hi << 8)) as u16)
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> std::result::Result<Self, &'static str> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return Err("invalid Huffman code length");
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total += counts[bits];
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let pos = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[pos] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> std::result::Result<u16, &'static str> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid Huffman symbol")
    }
}

fn gunzip_slice(gz: &[u8]) -> std::result::Result<Vec<u8>, &'static str> {
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
        return Err("invalid gzip header");
    }
    let flags = gz[3];
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        if pos + 2 > gz.len() {
            return Err("truncated FEXTRA");
        }
        let xlen = u16::from_le_bytes([gz[pos], gz[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    for flag_bit in [0x08u8, 0x10u8] {
        if flags & flag_bit != 0 {
            while pos < gz.len() && gz[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    if pos >= gz.len() {
        return Err("truncated gzip stream");
    }

    let mut br = BitReader::new(gz, pos);
    let mut out = Vec::new();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_aligned()? as usize;
                let nlen = br.read_u16_aligned()?;
                if len as u16 != !nlen {
                    return Err("stored block length mismatch");
                }
                if out.len() + len > MAX_DECOMPRESSED_BYTES {
                    return Err("decompressed size exceeds limit");
                }
                for _ in 0..len {
                    out.push(br.read_bits(8)? as u8);
                }
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    let mut ll = [0u8; 288];
                    ll[..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..288].fill(8);
                    let dl = [5u8; 32];
                    (HuffTable::from_lengths(&ll)?, HuffTable::from_lengths(&dl)?)
                } else {
                    const CL_ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_table = HuffTable::from_lengths(&cl_lens)?;
                    let mut lens = Vec::with_capacity(hlit + hdist);
                    while lens.len() < hlit + hdist {
                        let sym = cl_table.decode(&mut br)? as usize;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let rep = br.read_bits(2)? as usize + 3;
                                let prev = *lens.last().ok_or("bad repeat")?;
                                lens.resize(lens.len() + rep, prev);
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                lens.resize(lens.len() + rep, 0);
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                lens.resize(lens.len() + rep, 0);
                            }
                            _ => return Err("bad code length symbol"),
                        }
                    }
                    (
                        HuffTable::from_lengths(&lens[..hlit])?,
                        HuffTable::from_lengths(&lens[hlit..hlit + hdist])?,
                    )
                };

                const LEN_BASE: [u16; 29] = [
                    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67,
                    83, 99, 115, 131, 163, 195, 227, 258,
                ];
                const LEN_EXTRA: [u8; 29] = [
                    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5,
                    5, 5, 0,
                ];
                const DIST_BASE: [u16; 30] = [
                    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
                ];
                const DIST_EXTRA: [u8; 30] = [
                    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11,
                    11, 12, 12, 13, 13,
                ];

                loop {
                    let sym = lit_table.decode(&mut br)? as usize;
                    if sym < 256 {
                        if out.len() + 1 > MAX_DECOMPRESSED_BYTES {
                            return Err("decompressed size exceeds limit");
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = sym - 257;
                        if lidx >= 29 {
                            return Err("invalid length symbol");
                        }
                        let length =
                            LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let didx = dist_table.decode(&mut br)? as usize;
                        if didx >= 30 {
                            return Err("invalid distance symbol");
                        }
                        let dist =
                            DIST_BASE[didx] as usize + br.read_bits(DIST_EXTRA[didx])? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("invalid back-reference distance");
                        }
                        if out.len() + length > MAX_DECOMPRESSED_BYTES {
                            return Err("decompressed size exceeds limit");
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("reserved deflate block type"),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}
