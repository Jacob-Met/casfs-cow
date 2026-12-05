//! Store capabilities that must be understood before destructive collection.
mod barrier;
pub use barrier::COLLECTOR_BARRIER_REF;
pub(crate) use barrier::validate_collector_barrier;
use casfs_core::Store;
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write},os::{fd::AsRawFd,
    unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};

pub const LEGACY: &[u8] = b"casfs-cow.loose.v1\nsha256\n";
pub const TYPED_PAGED_REFS: &[u8] = b"casfs-cow.loose.v1\nsha256\nchunk-paged-refs.v1\n";
pub fn supported(bytes: &[u8]) -> bool { bytes==LEGACY||bytes==TYPED_PAGED_REFS }
extern "C" { fn geteuid()->u32; }
fn invalid(message:&str)->io::Error { io::Error::new(io::ErrorKind::InvalidData,message) }
struct Temporary(PathBuf);
impl Drop for Temporary { fn drop(&mut self){let _=fs::remove_file(&self.0);} }

/// Persist the capability before acknowledging a typed paged reference. Older
/// collectors require the exact legacy FORMAT and reject this extension before
/// walking refs or unlinking objects. Repeated upgrades are idempotent.
pub fn enable_typed_paged_refs(path:&Path)->io::Result<()> {
    let root=OpenOptions::new().read(true).custom_flags(0x30000).open(path)?;
    let metadata=root.metadata()?;
    if !metadata.is_dir()||metadata.uid()!=unsafe{geteuid()}||metadata.mode()&0o022!=0 {
        return Err(invalid("owned store directory required for capability update"));
    }
    let pinned=PathBuf::from(format!("/proc/self/fd/{}/.",root.as_raw_fd()));
    let store=Store::open(pinned.join("objects"))?;
    let _lease=store.mutation_lease()?;
    let format=OpenOptions::new().read(true).custom_flags(0x20800).open(pinned.join("FORMAT"))?;
    let metadata=format.metadata()?;
    if !metadata.is_file()||metadata.nlink()!=1||metadata.uid()!=unsafe{geteuid()}||metadata.mode()&0o077!=0 {
        return Err(invalid("private single-link store FORMAT required"));
    }
    let mut bytes=Vec::new();format.take(129).read_to_end(&mut bytes)?;
    if !supported(&bytes) { return Err(invalid("unsupported store capability record")); }
    barrier::install(&pinned, &store)?;
    if bytes==TYPED_PAGED_REFS { return Ok(()); }
    for _ in 0..16 {
        let mut nonce=[0u8;16];File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let name=format!(".casfs-format-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>());
        let path=pinned.join(name);
        let mut file=match OpenOptions::new().write(true).create_new(true).mode(0o400).custom_flags(0x20000).open(&path) {
            Ok(file)=>file,Err(error) if error.kind()==io::ErrorKind::AlreadyExists=>continue,Err(error)=>return Err(error),
        };
        let temporary=Temporary(path);
        file.write_all(TYPED_PAGED_REFS)?;file.sync_all()?;
        fs::rename(&temporary.0,pinned.join("FORMAT"))?;root.sync_all()?;
        return Ok(());
    }
    Err(invalid("store capability temporary-name collisions"))
}
