//! Shared admission for reader-owned payload buffers and worker threads.
use std::{io, sync::{Arc, Mutex, MutexGuard}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadAheadBudgetLimits {
    /// Full verified payload bytes, including foreground buffers kept between calls.
    pub max_bytes: usize,
    /// Foreground, pending, active and ready buffers counted together.
    pub max_chunks: usize,
    /// Live per-reader workers, including idle workers.
    pub max_workers: usize,
}

impl Default for ReadAheadBudgetLimits {
    fn default() -> Self { Self { max_bytes: 32 << 20, max_chunks: 256, max_workers: 8 } }
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct ReadAheadBudgetStats {
    pub reserved_bytes: usize,
    pub reserved_chunks: usize,
    pub workers: usize,
    pub peak_bytes: usize,
    pub peak_chunks: usize,
    pub peak_workers: usize,
    pub denied_buffers: u64,
    pub denied_workers: u64,
}

/// One admission domain shared by explicit handles. Admission never waits for
/// capacity. An unadmitted foreground read uses a verified descriptor directly.
/// Recipe metadata, caller buffers and transient Store I/O scratch are outside
/// the payload byte counter.
#[derive(Debug)]
pub struct ReadAheadBudget {
    limits: ReadAheadBudgetLimits,
    state: Mutex<ReadAheadBudgetStats>,
}

impl ReadAheadBudget {
    /// Zero capacities are valid. A group supports at most 256 live workers
    /// and one million buffer reservations.
    pub fn new(limits: ReadAheadBudgetLimits) -> io::Result<Self> {
        if limits.max_workers > 256 || limits.max_chunks > 1 << 20 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported read-ahead group capacity"));
        }
        Ok(Self { limits, state: Mutex::default() })
    }

    pub fn limits(&self) -> ReadAheadBudgetLimits { self.limits }
    pub fn stats(&self) -> ReadAheadBudgetStats { *self.lock() }

    fn lock(&self) -> MutexGuard<'_, ReadAheadBudgetStats> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn admit(&self, charge: Charge) -> bool {
        let mut s = self.lock();
        match charge {
            Charge::Buffer(bytes) => {
                if s.reserved_chunks >= self.limits.max_chunks || bytes > self.limits.max_bytes - s.reserved_bytes {
                    s.denied_buffers = s.denied_buffers.saturating_add(1);
                    return false;
                }
                s.reserved_chunks += 1;
                s.reserved_bytes += bytes;
                s.peak_bytes = s.peak_bytes.max(s.reserved_bytes);
                s.peak_chunks = s.peak_chunks.max(s.reserved_chunks);
            }
            Charge::Worker => {
                if s.workers >= self.limits.max_workers {
                    s.denied_workers = s.denied_workers.saturating_add(1);
                    return false;
                }
                s.workers += 1;
                s.peak_workers = s.peak_workers.max(s.workers);
            }
        }
        true
    }
}

#[derive(Clone, Copy)]
pub(super) enum Charge { Buffer(usize), Worker }

/// Moves from queue to worker to ready and finally to the retained foreground
/// buffer. No credit is released or reacquired during handoff.
pub(super) struct Permit { group: Option<Arc<ReadAheadBudget>>, charge: Charge }

impl Permit {
    pub(super) fn acquire(group: Option<&Arc<ReadAheadBudget>>, charge: Charge) -> Option<Self> {
        if group.is_some_and(|g| !g.admit(charge)) { return None; }
        Some(Self { group: group.cloned(), charge })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(group) = &self.group {
            let mut s = group.lock();
            match self.charge {
                Charge::Buffer(bytes) => { s.reserved_chunks -= 1; s.reserved_bytes -= bytes; }
                Charge::Worker => s.workers -= 1,
            }
        }
    }
}
