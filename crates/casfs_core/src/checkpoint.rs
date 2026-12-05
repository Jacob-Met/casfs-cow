//! Detached workspace inode metadata bound to a canonical full V1 manifest.
//!
//! Validation checks encoding, identity uniqueness and manifest binding. The
//! source WAL prefix digest is a claim. Establishing its provenance requires
//! independently reading and replaying the stopped journal.

use crate::digest::hash_bytes;
use crate::manifest::{EntryKind, Manifest};
use crate::wal::WalIdentity;
use crate::ObjectId;
use std::collections::HashSet;
use std::io::{self, ErrorKind};

pub const HEADER_BYTES: usize = 176;
pub const ROW_BYTES: usize = 40;
pub const MAX_ROWS: usize = 131_073;
const DIGEST_BYTES: usize = 32;
pub const MAX_SIDECAR_BYTES: usize = HEADER_BYTES + MAX_ROWS * ROW_BYTES + DIGEST_BYTES;
const MAGIC: &[u8; 8] = b"CASFSCP1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CheckpointKind {
    Directory = 1,
    Regular = 2,
    Symlink = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointRow {
    pub kind: CheckpointKind,
    pub ino: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Rows begin with the root, followed by one per non-alias V1 entry in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointSidecar {
    pub source: WalIdentity,
    pub last_seq: u64,
    pub valid_bytes: u64,
    pub sealed_prefix: ObjectId,
    pub image_manifest: ObjectId,
    pub next_ino: u64,
    pub rows: Vec<CheckpointRow>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn encoded_size(count: usize) -> Option<usize> {
    (1..=MAX_ROWS)
        .contains(&count)
        .then(|| HEADER_BYTES + ROW_BYTES * count + DIGEST_BYTES)
}

// Used only on the fixed-width header or a complete row after exact size checks.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N].try_into().expect("fixed-width field")
}

impl CheckpointRow {
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let kind = match bytes[0] {
            1 => CheckpointKind::Directory,
            2 => CheckpointKind::Regular,
            3 => CheckpointKind::Symlink,
            _ => return Err(invalid("unknown checkpoint inode kind")),
        };
        if bytes[1..8] != [0; 7] {
            return Err(invalid("nonzero reserved checkpoint row bytes"));
        }
        Ok(Self {
            kind,
            ino: u64::from_be_bytes(field(bytes, 8)),
            atime_ns: i64::from_be_bytes(field(bytes, 16)),
            mtime_ns: i64::from_be_bytes(field(bytes, 24)),
            ctime_ns: i64::from_be_bytes(field(bytes, 32)),
        })
    }

    fn append(&self, bytes: &mut Vec<u8>) {
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&[0; 7]);
        bytes.extend_from_slice(&self.ino.to_be_bytes());
        bytes.extend_from_slice(&self.atime_ns.to_be_bytes());
        bytes.extend_from_slice(&self.mtime_ns.to_be_bytes());
        bytes.extend_from_slice(&self.ctime_ns.to_be_bytes());
    }
}

impl CheckpointSidecar {
    fn validate(&self, manifest: &Manifest, error_kind: ErrorKind) -> io::Result<()> {
        let reject = |message| io::Error::new(error_kind, message);
        if encoded_size(self.rows.len()).is_none() || manifest.entries().len() >= MAX_ROWS {
            return Err(reject("checkpoint exceeds V1 entry or row limit"));
        }
        // UWT1 permits 1..=2^20 body bytes plus 60 framing bytes per seal.
        // Check the sequence bound before multiplying to keep this arithmetic exact.
        if self.last_seq > 1 << 24 || self.valid_bytes > 64u64 << 30
            || self.valid_bytes < 84 + 61 * self.last_seq
            || self.valid_bytes > 84 + (60 + (1 << 20)) * self.last_seq
        {
            return Err(reject("impossible source WAL prefix length or sequence"));
        }
        if self.rows[0].ino != 1 {
            return Err(reject("checkpoint root inode must be one"));
        }
        let mut kinds = std::iter::once(CheckpointKind::Directory).chain(
            manifest.entries().iter().filter_map(|entry| match &entry.kind {
                EntryKind::Directory { .. } => Some(CheckpointKind::Directory),
                EntryKind::Regular { .. } => Some(CheckpointKind::Regular),
                EntryKind::Symlink { .. } => Some(CheckpointKind::Symlink),
                EntryKind::Alias { .. } => None,
            }),
        );
        let mut seen = HashSet::new();
        seen.try_reserve(self.rows.len()).map_err(io::Error::other)?;
        for row in &self.rows {
            if kinds.next() != Some(row.kind) {
                return Err(reject("checkpoint rows differ from manifest primary entries"));
            }
            if row.ino == 0 || row.ino >= self.next_ino || !seen.insert(row.ino) {
                return Err(reject("duplicate or out-of-range checkpoint inode"));
            }
        }
        if kinds.next().is_some() {
            return Err(reject("checkpoint is missing a manifest primary entry"));
        }
        // Manifest's canonical encoder uses BoundedBytes and rejects a write
        // crossing 64 MiB before extending the buffer. Hash only a complete V1
        // encoding; no parallel encoding or delta-root approximation is used.
        let canonical = manifest.encode().map_err(|e| {
            if e.kind() == ErrorKind::InvalidData {
                reject("invalid checkpoint manifest encoding")
            } else {
                e
            }
        })?;
        if hash_bytes(&canonical)? != self.image_manifest {
            return Err(reject("checkpoint manifest digest mismatch"));
        }
        Ok(())
    }

    pub fn encode(&self, manifest: &Manifest) -> io::Result<Vec<u8>> {
        self.validate(manifest, ErrorKind::InvalidInput)?;
        let size = encoded_size(self.rows.len()).expect("validated checkpoint row count");
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(io::Error::other)?;
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0; 6]);
        bytes.extend_from_slice(&self.source.workspace);
        bytes.extend_from_slice(&self.source.epoch);
        bytes.extend_from_slice(&self.source.base.0);
        bytes.extend_from_slice(&self.last_seq.to_be_bytes());
        bytes.extend_from_slice(&self.valid_bytes.to_be_bytes());
        bytes.extend_from_slice(&self.sealed_prefix.0);
        bytes.extend_from_slice(&self.image_manifest.0);
        bytes.extend_from_slice(&self.next_ino.to_be_bytes());
        bytes.extend_from_slice(&(self.rows.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&[0; 4]);
        for row in &self.rows {
            row.append(&mut bytes);
        }
        let checksum = hash_bytes(&bytes)?;
        bytes.extend_from_slice(&checksum.0);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], manifest: &Manifest) -> io::Result<Self> {
        if !(HEADER_BYTES + ROW_BYTES + DIGEST_BYTES..=MAX_SIDECAR_BYTES).contains(&bytes.len()) {
            return Err(invalid("checkpoint length outside supported range"));
        }
        if &bytes[..8] != MAGIC || bytes[8..10] != 1u16.to_be_bytes()
            || bytes[10..16] != [0; 6] || bytes[172..176] != [0; 4]
        {
            return Err(invalid("invalid checkpoint header, version or reserved fields"));
        }
        let count = u32::from_be_bytes(field(bytes, 168)) as usize;
        if encoded_size(count) != Some(bytes.len()) {
            return Err(invalid("checkpoint row count and length disagree"));
        }
        let (body, checksum) = bytes.split_at(bytes.len() - DIGEST_BYTES);
        if hash_bytes(body)?.0.as_slice() != checksum {
            return Err(invalid("checkpoint checksum mismatch"));
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).map_err(io::Error::other)?;
        for bytes in body[HEADER_BYTES..].chunks_exact(ROW_BYTES) {
            rows.push(CheckpointRow::decode(bytes)?);
        }
        let sidecar = Self {
            source: WalIdentity {
                workspace: field(body, 16),
                epoch: field(body, 32),
                base: ObjectId(field(body, 48)),
            },
            last_seq: u64::from_be_bytes(field(body, 80)),
            valid_bytes: u64::from_be_bytes(field(body, 88)),
            sealed_prefix: ObjectId(field(body, 96)),
            image_manifest: ObjectId(field(body, 128)),
            next_ino: u64::from_be_bytes(field(body, 160)),
            rows,
        };
        sidecar.validate(manifest, ErrorKind::InvalidData)?;
        Ok(sidecar)
    }
}

#[cfg(test)]
mod tests;
