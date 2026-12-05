//! Immutable loose objects on a trusted, private local Linux filesystem.
//! SHA-256 uses system libcrypto by default. The explicit portable-sha256
//! feature uses a bounded Rust implementation. Both builds work offline.
//! A successful put syncs file data, publishes the link and syncs the directory.
pub mod checkpoint;
pub mod chunked_generation;
mod checksum;
pub mod closure;
mod digest;
pub mod manifest;
pub mod paged;
pub use paged::typed as typed_paged;
pub mod physical;
pub mod pack;
pub mod remote;
pub mod wal;
mod origin;
pub use origin::{BoundedCacheStats, FetchStats};
mod pinned;
mod prefix;

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, Write},
    os::unix::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawFd},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// Identity of the SHA-256 implementation selected at build time.
pub fn digest_backend_name() -> &'static str {
    digest::BACKEND_NAME
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId([u8; 32]);
impl ObjectId {
    /// Compute the content ID using the selected SHA-256 backend.
    ///
    /// # Panics
    ///
    /// Panics if the message exceeds the SHA-256 length limit or the backend
    /// fails. Use [`Self::try_of`] to handle either error.
    pub fn of(data: &[u8]) -> Self {
        Self::try_of(data).expect("SHA-256 content ID computation failed")
    }

    /// Compute the content ID, returning any length or digest backend error.
    pub fn try_of(data: &[u8]) -> io::Result<Self> {
        digest::hash_bytes(data)
    }
}
impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl std::str::FromStr for ObjectId {
    type Err = io::Error;
    fn from_str(s: &str) -> io::Result<Self> {
        let bad = || io::Error::new(ErrorKind::InvalidInput, "expected 64 lowercase hex digits");
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad());
        }
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
        }
        Ok(Self(bytes))
    }
}
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    directory_id: (u64, u64),
    packs: pack::SharedCatalog,
    origin: Option<std::sync::Arc<origin::Origin>>,
}

/// The guard only ever removes the unique path created by this invocation.
struct Pending(Option<PathBuf>);

impl Pending {
    fn create(directory: &Path, prefix: &str) -> io::Result<(Self, File)> {
        loop {
            let path = directory.join(format!(
                ".{prefix}-{}-{}",
                std::process::id(),
                TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((Self(Some(path)), file)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("temporary file is still linked")
    }

    fn publish_in(mut self, directory: &File, name: &std::ffi::OsStr) -> io::Result<()> {
        let staging = self.path().file_name().expect("Pending::create names a file");
        pinned::rename_noreplace(directory, staging, directory, name)?;
        self.0 = None;
        Ok(())
    }

    fn unlink(mut self) -> io::Result<()> {
        fs::remove_file(self.path())?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

static TEMP: AtomicU64 = AtomicU64::new(0);

impl Store {
    /// Caller owns an existing, durable directory. No untrusted writers allowed.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().canonicalize()?;
        let dir = fs::metadata(&root)?;
        if !dir.is_dir() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "expected store directory"));
        }
        Ok(Self { root, directory_id: (dir.dev(), dir.ino()), packs: Default::default(), origin: None })
    }
    /// Canonical path of the local loose-object directory.
    pub fn object_directory(&self) -> &Path {
        &self.root
    }

    /// Shared writer lease on the stable CAS directory inode. Keep it alive
    /// through all object puts and any referring root publication. A collector
    /// takes LOCK_EX on the same directory. Ordinary reads acquire no lease.
    pub fn mutation_lease(&self) -> io::Result<File> {
        self.directory_lease(1)
    }

    fn directory_lease(&self, operation: i32) -> io::Result<File> {
        extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
        let file = pinned::directory_reader(&self.root)?;
        let pinned = file.metadata()?;
        if (pinned.dev(), pinned.ino()) != self.directory_id {
            return Err(io::Error::new(ErrorKind::InvalidData, "object directory identity changed"));
        }
        loop {
            // LOCK_SH on a separately opened description, released by File drop.
            if unsafe { flock(file.as_raw_fd(), operation) } == 0 { break; }
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted { return Err(err); }
        }
        let named = fs::symlink_metadata(&self.root)?;
        if !named.is_dir() || (named.dev(), named.ino()) != self.directory_id {
            return Err(io::Error::new(ErrorKind::InvalidData, "object directory changed while locking"));
        }
        Ok(file)
    }

    fn path(&self, id: ObjectId) -> PathBuf {
        self.root.join(id.to_string())
    }

    /// Stat a local regular object without following a symlink or reading data.
    /// The length is suitable for resource accounting, not identity verification.
    pub fn local_object_len_unverified(&self, id: ObjectId) -> io::Result<u64> {
        Ok(self.local_object(id)?.len())
    }

    fn read_checked(&self, id: ObjectId, destination: impl Write) -> io::Result<u64> {
        self.local_object(id)?.read(id, destination)
    }

    /// Return the same read-only descriptor whose complete contents were verified.
    /// The store directory and immutable object inodes must remain trusted. An
    /// open descriptor survives rename/unlink; external in-place writes violate
    /// this API's immutability contract.
    pub fn open_verified(&self, id: ObjectId) -> io::Result<File> {
        match &self.origin {
            None => self.open_local(id),
            Some(origin) => origin.open(self, id),
        }
    }

    fn open_local(&self, id: ObjectId) -> io::Result<File> {
        self.local_object(id)?.verified_file(id)
    }

    /// Check the stored bytes against their object ID and return their length.
    pub fn verify(&self, id: ObjectId) -> io::Result<u64> {
        if self.origin.is_some() {
            return Ok(self.open_verified(id)?.metadata()?.len());
        }
        self.read_checked(id, io::sink())
    }

    fn read_payload(&self, id: ObjectId, mut destination: impl Write) -> io::Result<u64> {
        if self.origin.is_some() {
            return io::copy(&mut self.open_verified(id)?, &mut destination);
        }
        self.read_checked(id, destination)
    }

    /// Write a verified snapshot. Invalid input leaves the caller's writer untouched.
    /// Uses bounded memory and up to one object's worth of temporary disk space
    /// in the process temp directory. A destination error can leave a verified prefix.
    pub fn get_to<W: Write>(&self, id: ObjectId, mut output: W) -> io::Result<u64> {
        let (name, mut snapshot) = Pending::create(&std::env::temp_dir(), "casfs-read")?;
        name.unlink()?;
        let verified = self.read_payload(id, &mut snapshot)?;
        snapshot.rewind()?;
        let copied = io::copy(&mut snapshot, &mut output)?;
        if copied != verified {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "short snapshot"));
        }
        Ok(copied)
    }

    pub fn get(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.read_payload(id, &mut bytes)?;
        Ok(bytes)
    }

    pub fn put(&self, data: &[u8]) -> io::Result<ObjectId> {
        let _lease = self.mutation_lease()?;
        self.put_held(data)
    }

    fn put_held(&self, data: &[u8]) -> io::Result<ObjectId> {
        let (id, reused) = self.verify_or_install_held(data)?;
        if reused { self.sync_dir()?; }
        Ok(id)
    }

    /// A reused name may belong to a concurrent writer between rename and
    /// directory sync. The lease-holding caller must sync the directory before
    /// acknowledging that name or publishing metadata that refers to it.
    /// A fresh install already syncs both its data and its directory entry.
    fn verify_or_install_held(&self, data: &[u8]) -> io::Result<(ObjectId, bool)> {
        let id = digest::hash_bytes(data)?;
        match self.read_checked(id, io::sink()) {
            Ok(_) => Ok((id, true)),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.put_reader_held(data).map(|installed| (installed, false))
            }
            Err(e) => Err(e),
        }
    }

    /// Stream an object into this directory, sync its contents and publish it
    /// without replacing another writer. A competing winner is verified.
    pub fn put_reader<R: Read>(&self, input: R) -> io::Result<ObjectId> {
        let _lease = self.mutation_lease()?;
        self.put_reader_held(input)
    }

    fn put_reader_held<R: Read>(&self, input: R) -> io::Result<ObjectId> {
        let (pending, mut file) = Pending::create(&self.root, "put")?;
        let (id, _) = digest::transfer(input, &mut file)?;
        self.install(id, pending, file)?;
        Ok(id)
    }

    fn install(&self, id: ObjectId, pending: Pending, file: File) -> io::Result<()> {
        if let Some(packed) = self.packed(id)? {
            packed.read(id, io::sink())?;
            pending.unlink()?;
            return self.sync_dir();
        }
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions)?;
        file.sync_all()?;
        drop(file);
        // A concurrent reader may validate ctime immediately after publication.
        // A single rename avoids the ctime change from unlinking a staging alias.
        let directory = pinned::directory_reader(&self.root)?;
        match pending.publish_in(&directory, id.to_string().as_ref()) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                self.read_checked(id, io::sink())?;
            }
            Err(e) => return Err(e),
        }
        directory.sync_all()
    }

    fn sync_dir(&self) -> io::Result<()> {
        File::open(&self.root)?.sync_all()
    }
}
