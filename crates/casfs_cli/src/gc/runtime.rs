//! The runtime's epoch store holds a manifest ID. A normal durable reference
//! to a deliberately non-manifest object also stops older collectors from
//! sweeping this store: their existing manifest closure check fails closed.
use super::{invalid, Directory};
use crate::refs::{self, Publish, RefStatus};
use casfs_core::{ObjectId, Store};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::DirBuilderExt,
    path::Path,
};
pub const EPOCHS: &str = ".runtime-epochs-v1";
pub const GUARD: &str = "casfs-internal-runtime-epoch-v1";
const RECORD: &[u8] = b"casfs-cow.collector-barrier.v1\nruntime-epoch-manifest.v1\n";

fn validate(store: &Store, head: &RefStatus) -> io::Result<ObjectId> {
    let id = ObjectId::of(RECORD);
    if !head.is_clean()
        || head.head != Some(id)
        || head.sealed.is_empty()
        || head.sealed.iter().any(|other| *other != id)
        || store.get(id)?.as_slice() != RECORD
    {
        return Err(invalid("runtime collector barrier conflict"));
    }
    Ok(id)
}
/// Install while holding the store mutation lease, before creating the epoch
/// directory or publishing data. The guard is shared by all runtime generations.
pub fn install(path: &Path, store: &Store) -> io::Result<()> {
    let refs = path.join("refs");
    match fs::DirBuilder::new().mode(0o700).create(&refs) {
        Ok(()) => File::open(path)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let id = ObjectId::of(RECORD);
    let previous = refs::inspect_ref(&refs, GUARD)?;
    if previous.is_clean() && previous.head == Some(id) {
        validate(store, &previous)?;
        return Ok(());
    }
    if previous.head.is_some_and(|other| other != id)
        || previous.sealed.iter().any(|other| *other != id)
    {
        return Err(invalid("runtime guard name already in use"));
    }
    if store.put(RECORD)? != id {
        return Err(invalid("runtime guard digest mismatch"));
    }
    let check = |current: Option<ObjectId>| {
        if current.is_some_and(|other| other != id) {
            return Err(invalid("runtime guard changed during installation"));
        }
        Ok(())
    };
    let recovered = refs::recover_ref_checked(&refs, GUARD, check)?;
    if recovered.root.is_none() {
        match refs::publish_ref_checked(&refs, GUARD, None, id, check)? {
            Publish::Published { current, .. } if current == id => {}
            Publish::Conflict {
                current: Some(current),
                ..
            } if current == id => {}
            _ => return Err(invalid("runtime guard publication conflict")),
        }
    }
    validate(store, &refs::inspect_ref(&refs, GUARD)?)?;
    Ok(())
}
/// Invoked under the collector's exclusive CAS lease. This reader never
/// performs epoch recovery, rewrites CURRENT, or takes the writer's epoch lock.
pub(super) fn roots(
    root: &Directory,
    store: &Store,
    guard: &RefStatus,
) -> io::Result<(ObjectId, u64, ObjectId)> {
    let sentinel = validate(store, guard)?;
    let epochs = Directory::open(&root.path().join(EPOCHS))?;
    let snapshot = casfs_epoch_gc::Snapshot::read_current(&epochs.path())?;
    let mut ids = snapshot.ids();
    let id = ids
        .next()
        .ok_or_else(|| invalid("missing runtime epoch root"))?;
    if ids.next().is_some() {
        return Err(invalid("ambiguous runtime epoch root"));
    }
    let bytes = snapshot.get(id)?;
    let manifest = std::str::from_utf8(&bytes)
        .map_err(|_| invalid("invalid epoch root"))?
        .parse::<ObjectId>()?;
    Ok((sentinel, RECORD.len() as u64, manifest))
}
