//! Demand fetching from a trusted immutable Linux object directory.
//! Each Store and its clones share at most eight active transfers. A flight
//! retains only completion state. Waiting callers reopen verified local FDs.
mod bounded;
pub use bounded::BoundedCacheStats;
mod coordinator;
use crate::{digest, pinned, ObjectId, Pending, Store};
use coordinator::Coordinator;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Condvar, Mutex},
};

const MAX_TRANSFERS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FetchStats {
    /// Demand opens satisfied by a verified local file on the first attempt.
    pub cache_hits: u64,
    /// Demand opens that initially found the requested local pathname absent.
    pub cache_misses: u64,
    /// Successful complete origin transfers, including verified competing installs.
    pub origin_gets: u64,
    pub fetched_bytes: u64,
    /// Missing callers that waited for an existing flight for their object.
    pub joined_waiters: u64,
    /// Local flight leaders that found their advisory shard lock contended.
    pub coordination_waits: u64,
    /// Leaders served by verified cache objects after acquiring their shard.
    pub coordination_reuses: u64,
}

#[derive(Debug)]
struct Failure {
    kind: ErrorKind,
    errno: Option<i32>,
    message: String,
}

impl Failure {
    fn copy(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            errno: error.raw_os_error(),
            message: error.to_string(),
        }
    }

    fn error(&self) -> io::Error {
        match self.errno {
            Some(n) => io::Error::from_raw_os_error(n),
            None => io::Error::new(self.kind, self.message.clone()),
        }
    }
}

#[derive(Debug, Default)]
struct Flight {
    result: Mutex<Option<Result<(), Failure>>>,
    finished: Condvar,
}

impl Flight {
    fn wait(&self) -> io::Result<()> {
        let guard = self.result.lock().unwrap();
        let ready = self
            .finished
            .wait_while(guard, |result| result.is_none())
            .unwrap();
        match ready.as_ref().unwrap() {
            Ok(()) => Ok(()),
            Err(failure) => Err(failure.error()),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    flights: HashMap<ObjectId, Arc<Flight>>,
    counters: FetchStats,
}

#[derive(Debug)]
pub(crate) struct Origin {
    directory: File,
    coordinator: Option<Coordinator>,
    tier: Option<bounded::Tier>,
    state: Mutex<State>,
    capacity: Condvar,
}

impl Store {
    /// Attach a distinct existing immutable loose-object directory to a local cache.
    /// Both arguments name objects directories. This pins the origin directory
    /// without listing it, copying payloads or changing either namespace.
    pub fn open_with_origin(local: impl AsRef<Path>, origin: impl AsRef<Path>) -> io::Result<Self> {
        Self::attach_origin(local.as_ref(), origin.as_ref(), None, None)
    }

    /// Coordinate cold object transfers across cooperating local processes.
    /// Supply a separate, stable, caller-owned 0700 directory on the cache's
    /// device. Keep its at most 64 persistent shard files in place while any
    /// consumer is active. Warm hits and plain origin stores require no locks.
    pub fn open_with_coordinated_origin(
        local: impl AsRef<Path>,
        origin: impl AsRef<Path>,
        coordination_dir: impl AsRef<Path>,
    ) -> io::Result<Self> {
        Self::attach_origin(
            local.as_ref(),
            origin.as_ref(),
            Some(coordination_dir.as_ref()),
            None,
        )
    }

    /// Keep fetched objects in a dedicated private directory on any local
    /// filesystem. Local objects and subsequent puts stay authoritative.
    /// A shared read descriptor pins a cached payload until its last close.
    /// ENOSPC means the object exceeds the budget or remaining space is pinned.
    pub fn open_with_bounded_origin(
        local: impl AsRef<Path>, origin: impl AsRef<Path>,
        cache_dir: impl AsRef<Path>, max_bytes: u64,
    ) -> io::Result<Self> {
        Self::attach_origin(local.as_ref(), origin.as_ref(), None, Some((cache_dir.as_ref(), max_bytes)))
    }

    pub fn bounded_cache_stats(&self) -> io::Result<Option<BoundedCacheStats>> {
        self.origin.as_ref().and_then(|o| o.tier.as_ref()).map(|t| t.stats()).transpose()
    }

    fn attach_origin(
        local: &Path,
        origin: &Path,
        coordination_dir: Option<&Path>,
        bounded_cache: Option<(&Path, u64)>,
    ) -> io::Result<Self> {
        let mut store = Self::open(local)?;
        let directory = pinned::pin(origin)?;
        let source = directory.metadata()?;
        let cache = fs::metadata(&store.root)?;
        if !source.is_dir() || (cache.dev(), cache.ino()) == (source.dev(), source.ino()) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected distinct origin directory",
            ));
        }
        let coordinator = coordination_dir
            .map(|dir| Coordinator::open(dir, &store.root, &directory))
            .transpose()?;
        let tier = bounded_cache.map(|(dir, max)| bounded::Tier::open(dir, &store, &directory, max)).transpose()?;
        store.origin = Some(Arc::new(Origin {
            directory,
            coordinator,
            tier,
            state: Mutex::default(),
            capacity: Condvar::new(),
        }));
        Ok(store)
    }

    pub fn origin_enabled(&self) -> bool {
        self.origin.is_some()
    }

    /// Typed chunk reads may hydrate payloads only through a capacity-bounded tier.
    pub fn bounded_origin_enabled(&self) -> bool {
        self.origin.as_ref().is_some_and(|origin| origin.tier.is_some())
    }

    pub fn coordination_enabled(&self) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|o| o.coordinator.is_some() || o.tier.is_some())
    }

    pub fn fetch_stats(&self) -> FetchStats {
        self.origin
            .as_ref()
            .map(|o| o.state.lock().unwrap().counters)
            .unwrap_or_default()
    }
}

enum Fetch {
    Transferred(u64),
    AlreadyPresent,
    CoordinatedReuse(File),
}

impl Origin {
    fn open_tier(&self, tier: &bounded::Tier, id: ObjectId, expected: Option<u64>) -> io::Result<File> {
        let opened = tier.get(id, expected)?;
        let mut state = self.state.lock().unwrap();
        if opened.miss { state.counters.cache_misses += 1; } else { state.counters.cache_hits += 1; }
        if opened.waited { state.counters.coordination_waits += 1; }
        if let Some(bytes) = opened.fetched {
            state.counters.origin_gets += 1;
            state.counters.fetched_bytes += bytes;
        } else if opened.miss { state.counters.coordination_reuses += 1; }
        Ok(opened.file)
    }

    pub(crate) fn open_cached_chunk(&self, id: ObjectId, expected: u64) -> io::Result<File> {
        let tier = self.tier.as_ref().ok_or_else(|| io::Error::new(
            ErrorKind::Unsupported, "typed reads require a bounded directory origin"))?;
        self.open_tier(tier, id, Some(expected))
    }

    pub(crate) fn open(&self, cache: &Store, id: ObjectId) -> io::Result<File> {
        match cache.open_local(id) {
            Ok(file) => {
                self.state.lock().unwrap().counters.cache_hits += 1;
                return Ok(file);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if let Some(tier) = &self.tier {
            return self.open_tier(tier, id, None);
        }
        // Only a miss can fill the cache. Retain the shared mutation lease
        // through the winner/waiter reopen so GC cannot unlink the completed
        // object before this caller has its independently verified FD.
        let _mutation = cache.mutation_lease()?;
        let mut state = self.state.lock().unwrap();
        state.counters.cache_misses += 1;
        let mine = loop {
            if let Some(flight) = state.flights.get(&id).cloned() {
                state.counters.joined_waiters += 1;
                drop(state);
                flight.wait()?;
                return cache.open_local(id);
            }
            if state.flights.len() < MAX_TRANSFERS {
                let flight = Arc::new(Flight::default());
                state.flights.insert(id, flight.clone());
                break flight;
            }
            state = self.capacity.wait(state).unwrap();
        };
        drop(state);

        let result = self.fill(cache, id);
        let mut state = self.state.lock().unwrap();
        match &result {
            Ok(Fetch::Transferred(bytes)) => {
                state.counters.origin_gets += 1;
                state.counters.fetched_bytes += bytes;
            }
            Ok(Fetch::CoordinatedReuse(_)) => state.counters.coordination_reuses += 1,
            _ => {}
        }
        *mine.result.lock().unwrap() = Some(result.as_ref().map(|_| ()).map_err(Failure::copy));
        state.flights.remove(&id);
        mine.finished.notify_all();
        self.capacity.notify_all();
        drop(state);
        match result? {
            Fetch::CoordinatedReuse(file) => Ok(file),
            _ => cache.open_local(id),
        }
    }

    fn fill(&self, cache: &Store, id: ObjectId) -> io::Result<Fetch> {
        // Another flight or an independent cache writer may have finished after
        // the caller's initial miss. open_local verifies any winner before use.
        let _lease = if let Some(coordinator) = &self.coordinator {
            // No in-process state mutex is held during flock or file I/O.
            let lease = coordinator.acquire(id, || {
                self.state.lock().unwrap().counters.coordination_waits += 1;
            })?;
            match cache.open_local(id) {
                Ok(file) => return Ok(Fetch::CoordinatedReuse(file)),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            Some(lease)
        } else {
            match fs::symlink_metadata(cache.path(id)) {
                Ok(_) => return Ok(Fetch::AlreadyPresent),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            None
        };
        let inode = pinned::pin(&pinned::fdpath(&self.directory).join(id.to_string()))?;
        let stat = inode.metadata()?;
        if !stat.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "expected regular origin object",
            ));
        }
        // The v1 manifest has no claimed payload length. Take the immutable
        // source inode's pinned size before transfer and independently verify
        // the manifest's SHA-256. Never read past that size on a changing file.
        let expected = stat.len();
        let mut source = File::open(pinned::fdpath(&inode))?;
        let (pending, mut staged) = Pending::create(&cache.root, "put")?;
        let (digest, count) = digest::transfer((&mut source).take(expected), &mut staged)?;
        if digest != id || count != expected || source.metadata()?.len() != expected {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "origin content or length mismatch",
            ));
        }
        cache.install(id, pending, staged)?;
        Ok(Fetch::Transferred(count))
    }
}
