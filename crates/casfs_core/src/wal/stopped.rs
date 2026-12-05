use super::{bad, scan_observed, storage, LogStamp, WalIdentity, WalLimits, WalSummary};
use crate::{digest::IncrementalHash, ObjectId};
use std::{fs::File, io, os::unix::fs::MetadataExt, path::Path};

/// A read-only observation of a stopped journal, holding the existing exclusive
/// writer lease until drop. There is no transition from this guard to a writer.
pub struct StoppedWal {
    lease: storage::Lease,
    file: File,
    stamp: LogStamp,
    directory_identity: (u64, u64),
    summary: WalSummary,
    sealed_prefix: ObjectId,
}

impl StoppedWal {
    /// Visit complete records and hash exactly the file header and sealed frames
    /// accepted by the scanner. The caller must keep callback effects private
    /// if a later record, callback or digest operation fails. A compatible EOF
    /// suffix stays in place and contributes only to `summary().tail_bytes`.
    pub fn replay_existing(
        dir: &Path,
        expected: WalIdentity,
        limits: WalLimits,
        apply: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        limits.check()?;
        let lease = storage::Lease::acquire(dir, false)?;
        let file = lease.log(false, false)?;
        let directory = lease.directory.metadata()?;
        let mut hash = IncrementalHash::new()?;
        let (summary, stamp) = scan_observed(
            &file, limits, Some(expected), apply, |bytes| hash.update(bytes),
        )?;
        let (sealed_prefix, observed_bytes) = hash.finish()?;
        if observed_bytes != summary.valid_bytes {
            return Err(bad("WAL prefix digest length differs from sealed length"));
        }
        let guard = Self {
            lease,
            file,
            stamp,
            directory_identity: (directory.dev(), directory.ino()),
            summary,
            sealed_prefix,
        };
        guard.verify_held()?;
        Ok(guard)
    }

    pub fn summary(&self) -> WalSummary {
        self.summary
    }

    /// SHA-256 of the exact bytes in `[0, summary().valid_bytes)`.
    pub fn sealed_prefix(&self) -> ObjectId {
        self.sealed_prefix
    }

    /// Device and inode of the pinned journal directory, in that order.
    pub fn directory_identity(&self) -> (u64, u64) {
        self.directory_identity
    }

    /// Check the named directory, lock and log against their pinned identities,
    /// and check the log's length and ctime against the start of the scan.
    /// Call before accepting a private capture while the guard remains held.
    pub fn verify_held(&self) -> io::Result<()> {
        self.lease.check(Some(&self.file))?;
        if LogStamp::read(&self.file)? != self.stamp {
            return Err(bad("WAL changed since stopped replay"));
        }
        Ok(())
    }
}
