use super::{barrier, ObjectId, RefDirectory};
use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
};

const HEADER: &[u8; 8] = b"CASFSJ1\n";
const BODY: usize = 136;
const CHECKSUM: usize = 64;
const SEAL: &[u8; 8] = b"SEALED1\n";
const FRAME: usize = BODY + CHECKSUM + SEAL.len();

pub(super) fn frame_count(len: u64) -> u64 {
    len.saturating_sub(HEADER.len() as u64) / FRAME as u64
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid sealed ref journal")
}

fn id_slot(slot: &mut [u8], id: Option<ObjectId>) {
    match id {
        Some(id) => slot.copy_from_slice(id.to_string().as_bytes()),
        None => slot.fill(b'-'),
    }
}
fn parse_slot(slot: &[u8]) -> io::Result<Option<ObjectId>> {
    if slot.iter().all(|&b| b == b'-') {
        return Ok(None);
    }
    std::str::from_utf8(slot)
        .map_err(|_| invalid())?
        .parse()
        .map(Some)
        .map_err(|_| invalid())
}
fn checksum(name: &str, body: &[u8]) -> String {
    let mut input = HEADER.to_vec();
    input.extend_from_slice(name.as_bytes());
    input.push(0);
    input.extend_from_slice(body);
    ObjectId::of(&input).to_string()
}
fn encode(name: &str, seq: u64, prev: Option<ObjectId>, next: Option<ObjectId>) -> [u8; FRAME] {
    let mut out = [0u8; FRAME];
    out[..8].copy_from_slice(&seq.to_be_bytes());
    id_slot(&mut out[8..72], prev);
    id_slot(&mut out[72..BODY], next);
    let hash = checksum(name, &out[..BODY]);
    out[BODY..BODY + CHECKSUM].copy_from_slice(hash.as_bytes());
    out[BODY + CHECKSUM..].copy_from_slice(SEAL);
    out
}

pub(super) struct Journal {
    file: File,
    pub sequence: u64,
    pub root: Option<ObjectId>,
    pub tail: u64,
}

impl Journal {
    pub fn open(
        dir: &RefDirectory,
        name: &str,
        writable: bool,
        limit: u64,
        mut visit: impl FnMut(Option<ObjectId>),
    ) -> io::Result<Option<Self>> {
        let path = dir.anchor.join(format!(".journal-{name}"));
        let mut f = match OpenOptions::new()
            .read(true)
            .write(writable)
            .custom_flags(super::NOFOLLOW | super::NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let metadata = f.metadata()?;
        if !metadata.is_file() || metadata.len() < (HEADER.len() + FRAME) as u64 {
            return Err(invalid());
        }
        let mut header = [0; 8];
        f.read_exact(&mut header)?;
        if &header != HEADER {
            return Err(invalid());
        }
        let bytes = metadata.len() - HEADER.len() as u64;
        let frames = bytes / FRAME as u64;
        if frames > limit {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "journal frame inspection limit",
            ));
        }
        let mut root = None;
        let mut frame = [0; FRAME];
        for seq in 0..frames {
            f.read_exact(&mut frame)?;
            if frame[..8] != seq.to_be_bytes()
                || &frame[BODY + CHECKSUM..] != SEAL
                || &frame[BODY..BODY + CHECKSUM] != checksum(name, &frame[..BODY]).as_bytes()
                || parse_slot(&frame[8..72])? != root
            {
                return Err(invalid());
            }
            let next = parse_slot(&frame[72..BODY])?;
            if seq > 0 && (next.is_none() || next == root) {
                return Err(invalid());
            }
            root = next;
            visit(next);
        }
        Ok(Some(Self {
            file: f,
            sequence: frames - 1,
            root,
            tail: bytes % FRAME as u64,
        }))
    }

    pub fn initialize(
        dir: &RefDirectory,
        name: &str,
        initial: Option<ObjectId>,
    ) -> io::Result<Self> {
        let (mut pending, mut file) = dir.temporary()?;
        file.write_all(HEADER)?;
        file.write_all(&encode(name, 0, None, initial))?;
        file.sync_all()?;
        pending.install(&dir.anchor.join(format!(".journal-{name}")))?;
        dir.directory.sync_all()?;
        Ok(Self {
            file,
            sequence: 0,
            root: initial,
            tail: 0,
        })
    }

    pub fn make_durable(&mut self, dir: &RefDirectory) -> io::Result<()> {
        if self.tail != 0 {
            let len = self.file.metadata()?.len();
            self.file.set_len(len - self.tail)?;
        }
        // A process could have died after filling the seal but before fsync.
        self.file.sync_all()?;
        dir.directory.sync_all()
    }

    pub fn append(&mut self, name: &str, next: ObjectId) -> io::Result<()> {
        let seq = self.sequence.checked_add(1).ok_or_else(invalid)?;
        let record = encode(name, seq, self.root, Some(next));
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&record[..BODY])?;
        barrier("JOURNAL_BODY")?;
        self.file.write_all(&record[BODY..])?;
        self.file.sync_all()?;
        barrier("JOURNAL_SEALED")
    }
}
