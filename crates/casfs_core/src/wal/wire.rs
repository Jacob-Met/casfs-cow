use super::{bad, WalIdentity};
use crate::ObjectId;
use std::io;

pub(super) const FILE: usize = 84;
pub(super) const HEADER: usize = 40;
pub(super) const TRAILER: usize = 20;

fn checksum(parts: &[&[u8]]) -> u32 {
    let mut crc = crate::checksum::Crc32c::new();
    for part in parts { crc.update(part); }
    crc.finish()
}

/// CRC-32C (Castagnoli), with reflected input/output and standard XORs.
/// This detects corruption and does not authenticate a journal.
pub fn crc32c(bytes: &[u8]) -> u32 {
    checksum(&[bytes])
}

pub(super) fn file_header(id: WalIdentity) -> [u8; FILE] {
    let mut h = [0; FILE];
    h[..8].copy_from_slice(b"CASFSUW1");
    h[8..10].copy_from_slice(&1u16.to_be_bytes());
    h[16..32].copy_from_slice(&id.workspace);
    h[32..48].copy_from_slice(&id.epoch);
    h[48..80].copy_from_slice(&id.base.0);
    let crc = crc32c(&h[..80]);
    h[80..].copy_from_slice(&crc.to_be_bytes());
    h
}

pub(super) fn identity(h: &[u8; FILE]) -> io::Result<WalIdentity> {
    let id = WalIdentity {
        workspace: h[16..32].try_into().unwrap(),
        epoch: h[32..48].try_into().unwrap(),
        base: ObjectId(h[48..80].try_into().unwrap()),
    };
    if h != &file_header(id) {
        return Err(bad("invalid WAL header, version, flags or CRC"));
    }
    Ok(id)
}

pub(super) fn header(epoch: &[u8; 16], seq: u64, len: u32) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..4].copy_from_slice(b"UWT1");
    h[4] = 1;
    h[5] = 1;
    h[8..24].copy_from_slice(epoch);
    h[24..32].copy_from_slice(&seq.to_be_bytes());
    h[32..36].copy_from_slice(&len.to_be_bytes());
    let crc = crc32c(&h[..36]);
    h[36..].copy_from_slice(&crc.to_be_bytes());
    h
}

/// A partial length prefix must be extendible to an allowed nonempty length.
/// Once the length is complete, even a partial stored CRC must match.
pub(super) fn check_header(
    prefix: &[u8],
    epoch: &[u8; 16],
    seq: u64,
    max: u32,
) -> io::Result<Option<u32>> {
    let mut lower = [0; 4];
    let mut upper = [255; 4];
    let count = prefix.len().saturating_sub(32).min(4);
    if count > 0 {
        lower[..count].copy_from_slice(&prefix[32..32 + count]);
        upper[..count].copy_from_slice(&lower[..count]);
    }
    let lo = u32::from_be_bytes(lower).max(1);
    if lo > max || u32::from_be_bytes(upper) < lo {
        return Err(bad("invalid WAL record size or prefix"));
    }
    let expected = header(epoch, seq, lo);
    if prefix != &expected[..prefix.len()] {
        return Err(bad("invalid WAL record header"));
    }
    Ok((prefix.len() == HEADER).then_some(lo))
}

pub(super) fn seal(h: &[u8; HEADER], body: &[u8]) -> [u8; TRAILER] {
    let mut t = [0; TRAILER];
    t[..4].copy_from_slice(b"UWS1");
    t[4..16].copy_from_slice(&h[24..36]);
    let c = checksum(&[h, body, &t[..16]]);
    t[16..].copy_from_slice(&c.to_be_bytes());
    t
}
