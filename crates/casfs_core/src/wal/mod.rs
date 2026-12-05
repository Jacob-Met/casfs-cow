//! Local, single-owner dirty-upper transaction framing. Payloads are opaque:
//! the overlay validates their semantics and reconstructs private staging state.
//! A CRC checks corruption; it does not prove authenticity or detect removal
//! of a complete sealed suffix. Caller supplies a durable private directory.
mod stopped;
mod storage;
mod wire;
use crate::ObjectId;
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
pub use stopped::StoppedWal;
pub use wire::crc32c;

fn bad(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn input(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalIdentity {
    pub workspace: [u8; 16],
    pub epoch: [u8; 16],
    pub base: ObjectId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalLimits {
    /// Inclusive maximum opaque transaction body length, excluding framing.
    /// Each record adds exactly 40 header bytes and 20 trailer bytes.
    pub max_record_bytes: u32,
    /// Inclusive maximum physical file length, including the 84-byte header,
    /// every frame, and any incomplete suffix.
    pub max_journal_bytes: u64,
    /// Maximum transaction count; zero permits only an empty journal.
    pub max_records: u64,
}
impl Default for WalLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: 1 << 20,
            max_journal_bytes: 256 << 20,
            max_records: 1 << 20,
        }
    }
}
impl WalLimits {
    fn check(self) -> io::Result<()> {
        if !(1..=1 << 20).contains(&self.max_record_bytes)
            || !(wire::FILE as u64..=64u64 << 30).contains(&self.max_journal_bytes)
            || self.max_records > 1 << 24
        {
            return Err(input("unsupported WAL limits"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalSummary {
    pub identity: WalIdentity,
    pub last_seq: u64,
    pub valid_bytes: u64,
    pub tail_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalReceipt {
    pub seq: u64,
    pub end_offset: u64,
}

pub struct LockedWal {
    lease: storage::Lease,
    file: File,
    limits: WalLimits,
    summary: WalSummary,
    repaired: u64,
    poisoned: bool,
}

impl LockedWal {
    /// Initialize absent WAL content. Existing data is never overwritten.
    pub fn create_new(dir: &Path, identity: WalIdentity, limits: WalLimits) -> io::Result<Self> {
        limits.check()?;
        let lease = storage::Lease::acquire(dir, true)?;
        let mut file = lease.log(true, true)?;
        file.write_all(&wire::file_header(identity))?;
        file.sync_all()?;
        lease.directory.sync_all()?;
        Ok(Self {
            lease,
            file,
            limits,
            summary: WalSummary {
                identity,
                last_seq: 0,
                valid_bytes: wire::FILE as u64,
                tail_bytes: 0,
            },
            repaired: 0,
            poisoned: false,
        })
    }

    /// Inspect all complete records without repairing the journal. Busy writers
    /// prevent inspection rather than allowing a partial concurrent snapshot.
    pub fn inspect(dir: &Path, limits: WalLimits) -> io::Result<WalSummary> {
        Self::scan_existing(dir, None, limits, |_, _| Ok(()))
    }

    /// Visit the complete sealed prefix of a stopped journal without repair.
    /// The exclusive lock spans identity verification, all callbacks and the
    /// final inode check. A compatible incomplete suffix is reported in
    /// `tail_bytes` and remains on disk. The caller must keep callback effects
    /// private until this returns successfully and it accepts the summary.
    pub fn replay_existing(
        dir: &Path,
        expected: WalIdentity,
        limits: WalLimits,
        apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<WalSummary> {
        Self::scan_existing(dir, Some(expected), limits, apply)
    }

    fn scan_existing(
        dir: &Path,
        expected: Option<WalIdentity>,
        limits: WalLimits,
        apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<WalSummary> {
        limits.check()?;
        let lease = storage::Lease::acquire(dir, false)?;
        let file = lease.log(false, false)?;
        let summary = scan(&file, limits, expected, apply)?;
        lease.check(Some(&file))?;
        Ok(summary)
    }

    /// Replay into caller-private staging. A later frame or callback can fail;
    /// the caller must wait for success before publishing staged changes. Only
    /// a compatible incomplete suffix at EOF is trimmed, after all callbacks.
    pub fn resume(
        dir: &Path,
        expected: WalIdentity,
        limits: WalLimits,
        mut apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::resume_with_state(dir, expected, limits, &mut (),
            |_, seq, body| apply(seq, body), |_, _| Ok(()))
    }

    /// Finalize private replay state under the same exclusive lease, after all
    /// complete records validated and before any compatible suffix is trimmed.
    /// The finalizer sees the original tail length. If either callback fails,
    /// this call leaves the log contents intact and returns no writer.
    pub fn resume_with_state<S>(
        dir: &Path,
        expected: WalIdentity,
        limits: WalLimits,
        state: &mut S,
        mut apply: impl FnMut(&mut S, u64, &[u8]) -> io::Result<()>,
        finish: impl FnOnce(&mut S, &WalSummary) -> io::Result<()>,
    ) -> io::Result<Self> {
        limits.check()?;
        let lease = storage::Lease::acquire(dir, false)?;
        let file = lease.log(false, true)?;
        let mut summary = scan(&file, limits, Some(expected), |seq, body| apply(state, seq, body))?;
        finish(state, &summary)?;
        lease.check(Some(&file))?;
        let repaired = summary.tail_bytes;
        if repaired != 0 {
            file.set_len(summary.valid_bytes)?;
            summary.tail_bytes = 0;
        }
        // A complete record may have survived an uncertain sync. Make the
        // accepted prefix durable before returning ownership to the caller.
        file.sync_all()?;
        lease.directory.sync_all()?;
        Ok(Self {
            lease,
            file,
            limits,
            summary,
            repaired,
            poisoned: false,
        })
    }

    pub fn summary(&self) -> WalSummary {
        self.summary
    }
    pub fn repaired_tail_bytes(&self) -> u64 {
        self.repaired
    }
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn available(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other("uncertain WAL append; reopen required"));
        }
        self.lease.check(Some(&self.file))?;
        if self.file.metadata()?.len() != self.summary.valid_bytes {
            return Err(bad("WAL length changed"));
        }
        Ok(())
    }

    pub fn replay(
        &mut self,
        apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<WalSummary> {
        self.available()?;
        let scanned = scan(&self.file, self.limits, Some(self.summary.identity), apply)?;
        if scanned != self.summary {
            return Err(bad("WAL prefix changed"));
        }
        Ok(scanned)
    }

    /// A positive receipt covers a complete frame after sync_data. Any error
    /// once writing starts fences this handle, even if the frame later proves
    /// complete. A lost reply can therefore have an uncertain outcome.
    pub fn append(&mut self, body: &[u8]) -> io::Result<WalReceipt> {
        self.available()?;
        if body.is_empty() || body.len() > self.limits.max_record_bytes as usize {
            return Err(input("WAL transaction body length outside limits"));
        }
        let seq = self.summary.last_seq + 1;
        let encoded = (wire::HEADER + body.len() + wire::TRAILER) as u64;
        let end_offset = self.summary.valid_bytes + encoded;
        if seq > self.limits.max_records || end_offset > self.limits.max_journal_bytes {
            return Err(io::Error::from_raw_os_error(28));
        }
        let h = wire::header(&self.summary.identity.epoch, seq, body.len() as u32);
        let seal = wire::seal(&h, body);
        self.file.seek(SeekFrom::Start(self.summary.valid_bytes))?;
        self.poisoned = true;
        self.file.write_all(&h)?;
        self.file.write_all(body)?;
        self.file.write_all(&seal)?;
        self.file.sync_data()?;
        self.summary.last_seq = seq;
        self.summary.valid_bytes = end_offset;
        self.poisoned = false;
        Ok(WalReceipt { seq, end_offset })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct LogStamp {
    size: u64,
    ctime: i64,
    ctime_ns: i64,
}

impl LogStamp {
    fn read(file: &File) -> io::Result<Self> {
        let info = file.metadata()?;
        Ok(Self { size: info.len(), ctime: info.ctime(), ctime_ns: info.ctime_nsec() })
    }
}

fn scan(
    file: &File,
    limits: WalLimits,
    expected: Option<WalIdentity>,
    apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<WalSummary> {
    scan_observed(file, limits, expected, apply, |_| Ok(())).map(|(summary, _)| summary)
}

fn scan_observed(
    file: &File,
    limits: WalLimits,
    expected: Option<WalIdentity>,
    mut apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    mut observe: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(WalSummary, LogStamp)> {
    let before = LogStamp::read(file)?;
    let size = before.size;
    if !(wire::FILE as u64..=limits.max_journal_bytes).contains(&size) {
        return Err(bad("invalid WAL file size or scan budget"));
    }
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0))?;
    let mut file_header = [0; wire::FILE];
    reader.read_exact(&mut file_header)?;
    let identity = wire::identity(&file_header)?;
    if expected.is_some_and(|id| id != identity) {
        return Err(bad("WAL identity mismatch"));
    }
    observe(&file_header)?;
    let mut valid = wire::FILE as u64;
    let mut seq = 0;
    let mut body = Vec::new();
    while valid < size {
        if seq >= limits.max_records {
            return Err(bad("WAL record count exceeds budget"));
        }
        let mut h = [0; wire::HEADER];
        let available = (size - valid).min(wire::HEADER as u64) as usize;
        reader.read_exact(&mut h[..available])?;
        let overhead = (wire::HEADER + wire::TRAILER) as u64;
        let capacity = limits
            .max_journal_bytes
            .saturating_sub(valid + overhead)
            .min(u64::from(limits.max_record_bytes)) as u32;
        let Some(len) = wire::check_header(&h[..available], &identity.epoch, seq + 1, capacity)?
        else {
            break;
        };
        let room = size - valid - wire::HEADER as u64;
        let n = room.min(u64::from(len)) as usize;
        if n > body.capacity() {
            let grown = n.max(body.capacity().saturating_mul(2)).min(limits.max_record_bytes as usize);
            body.try_reserve_exact(grown - body.len()).map_err(io::Error::other)?;
        }
        body.resize(n, 0);
        reader.read_exact(&mut body)?;
        if n < len as usize {
            break;
        }
        let seal = wire::seal(&h, &body);
        let n = (room - u64::from(len)).min(wire::TRAILER as u64) as usize;
        let mut actual = [0; wire::TRAILER];
        reader.read_exact(&mut actual[..n])?;
        if actual[..n] != seal[..n] {
            return Err(bad("invalid WAL transaction seal or checksum"));
        }
        if n < wire::TRAILER {
            break;
        }
        // All bytes of this frame were read and its full on-disk seal matched.
        observe(&h)?;
        observe(&body)?;
        observe(&actual)?;
        seq += 1;
        apply(seq, &body)?;
        valid += overhead + u64::from(len);
    }
    if LogStamp::read(file)? != before {
        return Err(bad("WAL changed during inspection"));
    }
    let summary = WalSummary {
        identity,
        last_seq: seq,
        valid_bytes: valid,
        tail_bytes: size - valid,
    };
    Ok((summary, before))
}

#[cfg(test)]
mod tests;
