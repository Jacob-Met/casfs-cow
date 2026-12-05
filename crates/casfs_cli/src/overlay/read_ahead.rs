//! Optional verified read-ahead for clean typed files. Open descriptions have
//! independent positions and workers charge one shared mount budget.
use super::*;
use casfs_core::pack::fastcdc::{ChunkReadAhead, ReadAheadBudget, ReadAheadBudgetLimits,
    ReadAheadBudgetStats, ReadAheadStats, MAX_CHUNK_BYTES};
use std::{cell::RefCell, io::{Read, Write}, os::fd::AsRawFd, sync::Arc};

#[derive(Default, Clone, Copy)]
pub struct ReadAheadCounters {
    pub explicit_requests: u64,
    pub adjacent_requests: u64,
    pub queued_ahead: u64,
    pub demand_loads: u64,
    pub unbuffered_reads: u64,
    pub prefetched_hits: u64,
    pub verified_ahead: u64,
    pub failed_ahead: u64,
    pub cancelled_chunks: u64,
    pub workers_started: u64,
    pub workers_joined: u64,
}

impl ReadAheadCounters {
    fn add(&mut self, s: ReadAheadStats) {
        self.explicit_requests = self.explicit_requests.saturating_add(s.explicit_requests);
        self.adjacent_requests = self.adjacent_requests.saturating_add(s.adjacent_requests);
        self.queued_ahead = self.queued_ahead.saturating_add(s.queued_ahead);
        self.demand_loads = self.demand_loads.saturating_add(s.demand_loads);
        self.unbuffered_reads = self.unbuffered_reads.saturating_add(s.unbuffered_reads);
        self.prefetched_hits = self.prefetched_hits.saturating_add(s.prefetched_hits);
        self.verified_ahead = self.verified_ahead.saturating_add(s.verified_ahead);
        self.failed_ahead = self.failed_ahead.saturating_add(s.failed_ahead);
        self.cancelled_chunks = self.cancelled_chunks.saturating_add(s.cancelled_chunks);
        self.workers_started = self.workers_started.saturating_add(u64::from(s.worker_started));
        self.workers_joined = self.workers_joined.saturating_add(u64::from(s.worker_joined));
    }
}

pub struct MountReadAheadStatus {
    pub limits: ReadAheadBudgetLimits,
    pub budget: ReadAheadBudgetStats,
    pub readers: usize,
    pub pending_bytes: usize,
    pub in_flight_bytes: usize,
    pub ready_bytes: usize,
    pub foreground_bytes: usize,
    pub counters: ReadAheadCounters,
}

struct Reader {
    ino: u64,
    recipe: ObjectId,
    stream: ChunkReadAhead,
}

pub(super) struct MountReaders {
    budget: Arc<ReadAheadBudget>,
    readers: RefCell<HashMap<u64, Reader>>,
    retired: ReadAheadCounters,
}

impl MountReaders {
    pub(super) fn span(&self, h: u64, ino: u64, file: &recipe::RecipeFile,
                        store: &Store, offset: u64, count: usize) -> io::Result<(File,u64,usize)> {
        use std::collections::hash_map::Entry;
        let mut readers = self.readers.borrow_mut();
        let reader = match readers.entry(h) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let stream = ChunkReadAhead::with_budget(store.clone(), file.pin(store)?.clone(),
                    Default::default(), self.budget.clone())?;
                entry.insert(Reader { ino, recipe:file.id(), stream })
            }
        };
        if reader.ino != ino || reader.recipe != file.id() {
            return Err(io::Error::other("read-ahead handle binding changed"));
        }
        // The kernel supplied one demand range. Internal copy iterations or
        // chunk boundaries inside it cannot establish a sequential workload.
        reader.stream.begin_request(offset, count as u64)?;
        let mut reply = extents::scratch_file()?;
        // A contended demand read authenticates a descriptor on each Read
        // call. Offer one full chunk so an 8 KiB copy buffer cannot cause the
        // same immutable payload to be reopened and reverified repeatedly.
        let mut buffer = vec![0; count.min(MAX_CHUNK_BYTES)];
        let mut remaining = count;
        while remaining != 0 {
            let space = remaining.min(buffer.len());
            let received = reader.stream.read(&mut buffer[..space])?;
            if received == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
            reply.write_all(&buffer[..received])?;
            remaining -= received;
        }
        Ok((File::open(format!("/proc/self/fd/{}", reply.as_raw_fd()))?, 0, count))
    }

    pub(super) fn release(&mut self, h: u64) {
        if let Some(reader) = self.readers.get_mut().remove(&h) {
            self.retired.add(reader.stream.finish());
        }
    }

    pub(super) fn invalidate(&mut self, ino: u64) {
        let handles: Vec<_> = self.readers.get_mut().iter()
            .filter_map(|(&h, reader)| (reader.ino == ino).then_some(h)).collect();
        for h in handles { self.release(h); }
    }

    fn status(&self) -> MountReadAheadStatus {
        let readers = self.readers.borrow();
        let mut out = MountReadAheadStatus { limits:self.budget.limits(), budget:self.budget.stats(),
            readers:readers.len(), pending_bytes:0, in_flight_bytes:0, ready_bytes:0,
            foreground_bytes:0, counters:self.retired };
        // Reader breakdowns are sampled successively while workers progress.
        // The budget sample above is one atomic observation across the mount.
        for reader in readers.values() {
            let s = reader.stream.stats();
            out.counters.add(s);
            out.pending_bytes += s.pending_bytes;
            out.in_flight_bytes += s.in_flight_bytes;
            out.ready_bytes += s.ready_bytes;
            out.foreground_bytes += s.foreground_bytes;
        }
        out
    }
}

impl Overlay {
    pub fn enable_read_ahead(&mut self, limits: ReadAheadBudgetLimits) -> io::Result<()> {
        if self.chunk_limits.is_none() { return Err(errno(95)); }
        if self.read_ahead.is_some() { return Err(errno(17)); }
        let budget = Arc::new(ReadAheadBudget::new(limits)?);
        self.read_ahead = Some(Box::new(MountReaders {
            budget, readers:RefCell::default(), retired:Default::default(),
        }));
        Ok(())
    }

    pub fn read_ahead_status(&self) -> Option<MountReadAheadStatus> {
        self.read_ahead.as_ref().map(|readers| readers.status())
    }
}
