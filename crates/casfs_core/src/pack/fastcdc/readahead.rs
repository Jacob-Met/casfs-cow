//! Opt-in sequential read-ahead for one authenticated immutable recipe.
mod budget;
pub use budget::{ReadAheadBudget, ReadAheadBudgetLimits, ReadAheadBudgetStats};
use budget::{Charge, Permit};
use super::{ChunkIndex, ChunkRef, ChunkSpan, MAX_CHUNK_BYTES};
use crate::Store;
use std::{
    collections::VecDeque,
    io::{self, Read, Seek, SeekFrom},
    sync::{Arc, Condvar, Mutex, MutexGuard},
    thread::{self, JoinHandle},
};

#[derive(Clone, Copy, Debug)]
pub struct ReadAheadLimits {
    /// Distinct speculative chunks, including queued and in-flight work.
    pub max_chunks: usize,
    /// Full uncompressed payload bytes of those chunks. The foreground
    /// reader separately holds at most one MAX_CHUNK_BYTES verified buffer.
    pub max_bytes: usize,
}

impl Default for ReadAheadLimits {
    fn default() -> Self { Self { max_chunks: 4, max_bytes: 4 * MAX_CHUNK_BYTES } }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ReadAheadStats {
    pub explicit_requests: u64,
    pub adjacent_requests: u64,
    pub demand_loads: u64,
    pub unbuffered_reads: u64,
    pub prefetched_hits: u64,
    pub verified_ahead: u64,
    pub failed_ahead: u64,
    pub queued_ahead: u64,
    pub cancelled_chunks: u64,
    pub pending_bytes: usize,
    pub in_flight_bytes: usize,
    pub ready_bytes: usize,
    pub foreground_bytes: usize,
    pub pending_chunks: usize,
    pub in_flight_chunks: usize,
    pub ready_chunks: usize,
    pub reserved_chunks: usize,
    pub reserved_bytes: usize,
    pub peak_reserved_chunks: usize,
    pub peak_reserved_bytes: usize,
    pub worker_started: bool,
    pub worker_unavailable: bool,
    pub worker_joined: bool,
}

struct Ticket { span: ChunkSpan, permit: Permit }
struct Buffered { bytes: Vec<u8>, _permit: Permit }
struct InFlight { chunk: ChunkRef, wanted: bool }

#[derive(Default)]
struct State {
    queue: VecDeque<Ticket>,
    active: Option<InFlight>,
    ready: Vec<(ChunkRef, Buffered)>,
    stopped: bool,
    stats: ReadAheadStats,
}

impl State {
    fn snapshot(&self, foreground: Option<&(ChunkRef, Buffered)>) -> ReadAheadStats {
        ReadAheadStats {
            pending_bytes: self.queue.iter().map(|t| t.span.chunk().bytes as usize).sum(),
            in_flight_bytes: self.active.as_ref().map_or(0, |a| a.chunk.bytes as usize),
            ready_bytes: self.ready.iter().map(|(_, buffer)| buffer.bytes.len()).sum(),
            foreground_bytes: foreground.map_or(0, |(_, buffer)| buffer.bytes.len()),
            pending_chunks: self.queue.len(), in_flight_chunks: usize::from(self.active.is_some()),
            ready_chunks: self.ready.len(), ..self.stats }
    }

    fn reserve(&mut self, chunk: ChunkRef) {
        self.stats.reserved_chunks += 1;
        self.stats.reserved_bytes += chunk.bytes as usize;
        self.stats.peak_reserved_chunks = self.stats.peak_reserved_chunks.max(self.stats.reserved_chunks);
        self.stats.peak_reserved_bytes = self.stats.peak_reserved_bytes.max(self.stats.reserved_bytes);
    }

    fn release(&mut self, chunk: ChunkRef) {
        self.stats.reserved_chunks -= 1;
        self.stats.reserved_bytes -= chunk.bytes as usize;
    }

    fn cancel(&mut self) {
        self.stats.cancelled_chunks += (self.queue.len() + self.ready.len()) as u64;
        self.queue.clear();
        self.ready.clear();
        if let Some(active) = self.active.as_mut() { active.wanted = false; }
        // The worker still owns its reservation until the underlying read returns.
        self.stats.reserved_chunks = usize::from(self.active.is_some());
        self.stats.reserved_bytes = self.active.as_ref().map_or(0, |a| a.chunk.bytes as usize);
    }
}

#[derive(Default)]
struct Shared { state: Mutex<State>, changed: Condvar }

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed.wait(state).unwrap_or_else(|e| e.into_inner())
    }

    // The demand for an already scheduled object joins that operation. After
    // failure or worker termination it continues through the normal verified
    // foreground path. Repeated content IDs share one reservation and read.
    fn take(&self, chunk: ChunkRef) -> Option<Buffered> {
        let mut s = self.lock();
        loop {
            if let Some(n) = s.ready.iter().position(|(r, _)| *r == chunk) {
                let (_, bytes) = s.ready.swap_remove(n);
                s.release(chunk);
                s.stats.prefetched_hits += 1;
                return Some(bytes);
            }
            if s.stopped { return None; }
            if let Some(active) = s.active.as_mut().filter(|a| a.chunk == chunk) {
                active.wanted = true;
            } else if let Some(n) = s.queue.iter().position(|t| t.span.chunk() == chunk) {
                // Move demand ahead of unrelated queued speculation.
                let span = s.queue.remove(n).unwrap();
                s.queue.push_front(span);
            } else { return None; }
            s = self.wait(s);
        }
    }

    fn work(&self, store: Store) {
        loop {
            let ticket = {
                let mut s = self.lock();
                while !s.stopped && s.queue.is_empty() { s = self.wait(s); }
                if s.stopped { return; }
                let ticket = s.queue.pop_front().unwrap();
                s.active = Some(InFlight { chunk: ticket.span.chunk(), wanted: true });
                ticket
            };
            let read = ticket.span.read_verified(&store);
            let mut s = self.lock();
            let active = s.active.take().unwrap();
            match read {
                Ok(bytes) if active.wanted && !s.stopped => {
                    s.stats.verified_ahead += 1;
                    s.ready.push((active.chunk, Buffered { bytes, _permit: ticket.permit }));
                }
                outcome => {
                    if outcome.is_err() { s.stats.failed_ahead += 1; }
                    else { s.stats.verified_ahead += 1; }
                    if !active.wanted { s.stats.cancelled_chunks += 1; }
                    s.release(active.chunk);
                }
            }
            self.changed.notify_all();
        }
    }
}

#[derive(Clone, Copy)]
enum Access {
    Stream,
    /// A discontinuous seek starts an unqualified positional request.
    Positioned { start: u64 },
    /// Only completed, explicitly announced ranges qualify the next request.
    Explicit { end: Option<u64> },
}

/// One seekable, bounded-memory reader. Construction and seeking perform no
/// payload I/O. Crossing a chunk boundary in forward reading enables one
/// speculative chunk; additional consecutive boundaries double that window up
/// to the caller's limits. After a discontinuous seek, positional mode uses
/// successive adjacent positions as evidence. Call begin_request to identify
/// each bounded request, independent of how many internal reads it needs.
/// These scoped counters do not change or duplicate the Store's fetch counters.
pub struct ChunkReadAhead {
    store: Store,
    index: Arc<ChunkIndex>,
    limits: ReadAheadLimits,
    group: Option<Arc<ReadAheadBudget>>,
    position: u64,
    access: Access,
    previous_start: Option<u64>,
    current: Option<(ChunkRef, Buffered)>,
    window: usize,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl ChunkReadAhead {
    pub fn new(store: Store, index: Arc<ChunkIndex>, limits: ReadAheadLimits) -> io::Result<Self> {
        Self::create(store, index, limits, None)
    }

    /// Join a shared budget without reading a payload or starting a worker.
    /// Both sets of limits apply. Idle handles may keep a charged foreground
    /// buffer and worker until they are released.
    pub fn with_budget(store: Store, index: Arc<ChunkIndex>, limits: ReadAheadLimits,
        group: Arc<ReadAheadBudget>) -> io::Result<Self> {
        Self::create(store, index, limits, Some(group))
    }

    fn create(store: Store, index: Arc<ChunkIndex>, limits: ReadAheadLimits,
        group: Option<Arc<ReadAheadBudget>>) -> io::Result<Self> {
        if limits.max_chunks > 32 || limits.max_bytes > 32 * MAX_CHUNK_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported speculative read-ahead budget"));
        }
        store.typed_access()?;
        Ok(Self { store, index, limits, group, position: 0, access: Access::Stream, previous_start: None, current: None,
            window: 0, shared: Default::default(), worker: None })
    }

    fn reset_window(&mut self, offset: u64) {
        self.shared.lock().cancel();
        self.window = 0;
        self.previous_start = None;
        self.current = None;
        self.position = offset;
    }

    fn advance_window(&mut self) {
        self.window = (self.window * 2).max(1).min(self.limits.max_chunks);
    }

    /// Announce one caller-issued range before reading it. Only a nonempty
    /// request immediately following the fully consumed previous range grows
    /// the window. A first, interrupted, or discontinuous range uses verified
    /// direct reads. Reads beyond the announced range remain valid, but do not
    /// train the classifier. A zero-length request at the current position is
    /// inert; at a different offset it cancels the old window.
    pub fn begin_request(&mut self, offset: u64, length: u64) -> io::Result<()> {
        let end = offset.saturating_add(length).min(self.index.recipe().logical_bytes);
        if end <= offset {
            if self.position != offset {
                self.reset_window(offset);
                self.access = Access::Explicit { end: None };
            }
            return Ok(());
        }
        let adjacent = matches!(self.access, Access::Explicit { end: Some(previous) }
            if previous == offset && self.position == offset);
        if adjacent {
            self.advance_window();
            self.previous_start = None;
        } else {
            self.reset_window(offset);
        }
        self.access = Access::Explicit { end: Some(end) };
        let mut state = self.shared.lock();
        state.stats.explicit_requests += 1;
        state.stats.adjacent_requests += u64::from(adjacent);
        Ok(())
    }

    pub fn stats(&self) -> ReadAheadStats { self.shared.lock().snapshot(self.current.as_ref()) }

    /// Wait for already submitted reads to finish. Ready verified buffers stay
    /// available to subsequent demand. This barrier schedules no new work.
    pub fn wait_for_prefetch(&self) -> ReadAheadStats {
        let mut s = self.shared.lock();
        while !s.stopped && (s.active.is_some() || !s.queue.is_empty()) {
            s = self.shared.wait(s);
        }
        s.snapshot(self.current.as_ref())
    }

    fn start_worker(&mut self) {
        if self.worker.is_some() { return; }
        let Some(worker_permit) = Permit::acquire(self.group.as_ref(), Charge::Worker) else {
            self.shared.lock().cancel();
            return;
        };
        let shared = Arc::clone(&self.shared);
        let store = self.store.clone();
        match thread::Builder::new().name("casfs-read-ahead".into()).spawn(move || {
            // Always wake a demand that joined the worker, including on unwind.
            struct WakeOnExit(Arc<Shared>);
            impl Drop for WakeOnExit {
                fn drop(&mut self) {
                    let mut s = self.0.lock();
                    s.stopped = true;
                    s.active = None;
                    s.cancel();
                    self.0.changed.notify_all();
                }
            }
            let _worker_permit = worker_permit;
            let _wake = WakeOnExit(Arc::clone(&shared));
            shared.work(store);
        }) {
            Ok(worker) => {
                self.shared.lock().stats.worker_started = true;
                self.worker = Some(worker);
            }
            Err(_) => {
                let mut s = self.shared.lock();
                s.stats.worker_unavailable = true;
                s.stopped = true;
                s.cancel();
            }
        }
    }

    fn schedule(&mut self, after: u64, current: ChunkRef) {
        let mut s = self.shared.lock();
        if s.stopped || self.limits.max_bytes == 0 || self.window == 0 { return; }
        for span in self.index.spans(after, u64::MAX).take(self.window) {
            let chunk = span.chunk();
            if chunk == current || s.ready.iter().any(|(r, _)| *r == chunk)
                || s.queue.iter().any(|t| t.span.chunk() == chunk) { continue; }
            if let Some(active) = s.active.as_mut().filter(|a| a.chunk == chunk) {
                active.wanted = true;
                continue;
            }
            if s.stats.reserved_chunks >= self.limits.max_chunks
                || chunk.bytes as usize > self.limits.max_bytes - s.stats.reserved_bytes { break; }
            let Some(permit) = Permit::acquire(self.group.as_ref(), Charge::Buffer(chunk.bytes as usize))
                else { break; };
            s.reserve(chunk);
            s.stats.queued_ahead += 1;
            s.queue.push_back(Ticket { span, permit });
        }
        let queued = !s.queue.is_empty();
        drop(s);
        if queued {
            self.start_worker();
            self.shared.changed.notify_one();
        }
    }

    fn stop(&mut self) {
        self.current = None;
        {
            let mut s = self.shared.lock();
            s.stopped = true;
            s.cancel();
            self.shared.changed.notify_all();
        }
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            let mut s = self.shared.lock();
            s.stats.worker_unavailable |= result.is_err();
            s.stats.worker_joined = true;
        }
    }

    /// Release queued work and join the worker, as Drop does. At most one
    /// underlying Store read may still be in progress; its I/O is allowed to
    /// finish. The returned stats include that final outcome.
    pub fn finish(mut self) -> ReadAheadStats { self.stop(); self.stats() }
}

impl Read for ChunkReadAhead {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() { return Ok(0); }
        let remaining = match self.access {
            Access::Explicit { end: Some(end) } if self.position < end => end - self.position,
            Access::Explicit { end: Some(_) } => {
                self.reset_window(self.position);
                self.access = Access::Explicit { end: None };
                u64::MAX
            }
            _ => u64::MAX,
        };
        let Some(span) = self.index.spans(self.position, remaining.min(dst.len() as u64)).next()
            else { return Ok(0); };
        let chunk = span.chunk();
        let start = self.position - span.chunk_offset;
        let count = span.length as usize;
        if !matches!(self.access, Access::Stream) && self.window == 0 {
            {
                let mut state = self.shared.lock();
                state.stats.demand_loads += 1;
                state.stats.unbuffered_reads += 1;
            }
            span.copy_to(&self.store, &mut dst[..count])?;
            self.position += span.length;
            return Ok(count);
        }
        if !self.current.as_ref().is_some_and(|(id, _)| *id == chunk) {
            self.current.take();
            self.current = match self.shared.take(chunk) {
                Some(buffer) => Some((chunk, buffer)),
                None => {
                    self.shared.lock().stats.demand_loads += 1;
                    match Permit::acquire(self.group.as_ref(), Charge::Buffer(chunk.bytes as usize)) {
                        Some(permit) => Some((chunk, Buffered {
                            bytes: span.read_verified(&self.store)?, _permit: permit,
                        })),
                        None => {
                            self.shared.lock().stats.unbuffered_reads += 1;
                            span.open(&self.store)?.read_exact(&mut dst[..count])?;
                            None
                        }
                    }
                }
            };
        }
        if self.previous_start != Some(start) {
            if matches!(self.access, Access::Stream) && self.previous_start.is_some() { self.advance_window(); }
            self.previous_start = Some(start);
            self.schedule(start + u64::from(chunk.bytes), chunk);
        }
        if let Some((_, buffer)) = &self.current {
            let offset = span.chunk_offset as usize;
            dst[..count].copy_from_slice(&buffer.bytes[offset..offset + count]);
        }
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for ChunkReadAhead {
    fn seek(&mut self, where_to: SeekFrom) -> io::Result<u64> {
        let position = match where_to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::Current(d) => self.position.checked_add_signed(d),
            SeekFrom::End(d) => self.index.recipe().logical_bytes.checked_add_signed(d),
        }.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read-ahead seek outside offset bounds"))?;
        if position != self.position {
            self.reset_window(position);
            self.access = match self.access {
                Access::Explicit { .. } => Access::Explicit { end: None },
                _ => Access::Positioned { start: position },
            };
        } else if matches!(where_to, SeekFrom::Start(_)) {
            // A matching next absolute position after consuming data identifies
            // an adjacent implicit request. Repeated no-ops and stream_position()
            // neither train nor discard a window. Explicit mode only trusts its
            // announced boundary and ignores this positioning hint.
            if let Access::Positioned { start } = self.access {
                if position > start {
                    self.advance_window();
                    self.previous_start = None;
                    self.access = Access::Positioned { start: position };
                }
            }
        }
        Ok(position)
    }
}

impl Drop for ChunkReadAhead { fn drop(&mut self) { self.stop(); } }
