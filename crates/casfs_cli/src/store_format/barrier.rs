use casfs_core::{ObjectId, Store};
use std::{fs::{DirBuilder, File}, io::{self, Read}, os::unix::fs::DirBuilderExt, path::Path};

// This reference deliberately uses an existing collector namespace. An older
// collector that read FORMAT before our upgrade must still encounter a root it
// cannot decode after acquiring its collection lease. Keep this record durable:
// a process lock alone cannot protect against a preempted older collector.
pub const COLLECTOR_BARRIER_REF: &str = "casfs-internal-chunk-paged-guard-v1";
const BYTES: &[u8] = b"casfs-cow.collector-barrier.v1\nchunk-paged-refs.v1\n";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn verify(store: &Store, id: ObjectId) -> io::Result<()> {
    if id != ObjectId::of(BYTES) {
        return Err(invalid("reserved collector barrier reference conflicts"));
    }
    let file = store.open_verified(id)?;
    let mut bytes = Vec::new();
    file.take(BYTES.len() as u64 + 1).read_to_end(&mut bytes)?;
    if bytes != BYTES {
        return Err(invalid("invalid collector barrier object"));
    }
    Ok(())
}

pub(crate) fn validate_collector_barrier(
    store: &Store,
    head: Option<ObjectId>,
    sealed: &[ObjectId],
) -> io::Result<(ObjectId, u64)> {
    let id = ObjectId::of(BYTES);
    if head != Some(id) || sealed.is_empty() || sealed.iter().any(|other| *other != id) {
        return Err(invalid("invalid reserved collector barrier history"));
    }
    verify(store, id)?;
    Ok((id, BYTES.len() as u64))
}

// The caller pins the store directory and holds its shared mutation lease.
// Install and sync this old-format-visible barrier before enabling the new
// FORMAT capability, then publish typed references only after both steps.
pub(super) fn install(root: &Path, store: &Store) -> io::Result<()> {
    let directory = root.join(".chunk-refs");
    match DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => File::open(root)?.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {},
        Err(error) => return Err(error),
    }
    let id = ObjectId::of(BYTES);
    let existing = crate::refs::inspect_ref(&directory, COLLECTOR_BARRIER_REF)?;
    if existing.head.is_some_and(|other| other != id)
        || existing.sealed.iter().any(|other| *other != id)
    {
        return Err(invalid("reserved collector barrier name already in use"));
    }
    let installed = store.put(BYTES)?;
    if installed != id {
        return Err(invalid("collector barrier digest mismatch"));
    }
    let recovered = crate::refs::recover_ref_checked(&directory, COLLECTOR_BARRIER_REF, |current| {
        if let Some(current) = current { verify(store, current)?; }
        Ok(())
    })?;
    if recovered.root.is_none() {
        match crate::refs::publish_ref_checked(&directory, COLLECTOR_BARRIER_REF, None, id, |current| {
            if let Some(current) = current { verify(store, current)?; }
            verify(store, id)
        })? {
            crate::refs::Publish::Published { current, .. } if current == id => {},
            crate::refs::Publish::Conflict { current: Some(current), .. } if current == id => {},
            _ => return Err(invalid("collector barrier publication conflicted")),
        }
    }
    let status = crate::refs::inspect_ref(&directory, COLLECTOR_BARRIER_REF)?;
    validate_collector_barrier(store, status.head, &status.sealed)?;
    // Reference publication syncs its files and directory. Sync the parent as
    // well so a newly created legacy namespace survives the capability rename.
    File::open(&directory)?.sync_all()?;
    File::open(root)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::OpenOptionsExt, sync::atomic::{AtomicU64, Ordering}, io::Write};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture { path: std::path::PathBuf, store: Store }
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("casfs-guard-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            DirBuilder::new().mode(0o700).create(path.join("objects")).unwrap();
            let store = Store::open(path.join("objects")).unwrap();
            let fixture = Self { path, store };
            fixture.format(super::super::LEGACY);
            fixture
        }
        fn format(&self, bytes: &[u8]) {
            let temporary = self.path.join("format-replacement");
            let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o400).open(&temporary).unwrap();
            file.write_all(bytes).unwrap(); file.sync_all().unwrap();
            fs::rename(temporary, self.path.join("FORMAT")).unwrap();
        }
        fn enable(&self) { super::super::enable_typed_paged_refs(&self.path).unwrap(); }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.path); } }

    #[test]
    fn barrier_is_idempotent_retained_and_budgeted_without_user_refs() {
        let f = Fixture::new();
        let garbage = f.store.put(b"unreferenced object").unwrap();
        f.enable();
        let before = crate::refs::recover_ref_checked(&f.path.join(".chunk-refs"), COLLECTOR_BARRIER_REF, |_| Ok(())).unwrap();
        f.enable();
        let after = crate::refs::recover_ref_checked(&f.path.join(".chunk-refs"), COLLECTOR_BARRIER_REF, |_| Ok(())).unwrap();
        assert_eq!(before.sequence, after.sequence);
        let too_small = crate::gc::Limits { max_objects: 2, max_metadata_bytes: BYTES.len() as u64 - 1 };
        assert!(crate::gc::collect(&f.path, &[], true, too_small).is_err());
        assert!(f.store.open_verified(garbage).is_ok());
        let exact = crate::gc::Limits { max_objects: 2, max_metadata_bytes: BYTES.len() as u64 };
        crate::gc::collect(&f.path, &[], true, exact).unwrap();
        verify(&f.store, ObjectId::of(BYTES)).unwrap();
        assert!(f.store.open_verified(garbage).is_err());
        let one_remaining = crate::gc::Limits { max_objects: 1, max_metadata_bytes: BYTES.len() as u64 };
        crate::gc::collect(&f.path, &[], true, one_remaining).unwrap();
    }

    #[test]
    fn guard_survives_legacy_format_and_remains_invalid_as_an_old_root() {
        let f = Fixture::new(); f.enable();
        f.format(super::super::LEGACY);
        let garbage = f.store.put(b"must survive failed old-style marking").unwrap();
        let old_root = crate::gc::Root::ChunkedGeneration(ObjectId::of(BYTES));
        assert!(crate::gc::collect(&f.path, &[old_root], true, crate::gc::Limits::default()).is_err());
        assert!(f.store.open_verified(garbage).is_ok());
        crate::gc::collect(&f.path, &[], true, crate::gc::Limits::default()).unwrap();
        verify(&f.store, ObjectId::of(BYTES)).unwrap();
        f.enable();
        assert_eq!(fs::read(f.path.join("FORMAT")).unwrap(), super::super::TYPED_PAGED_REFS);
    }

    #[test]
    fn missing_or_retargeted_barrier_fails_before_collection() {
        let f = Fixture::new(); f.enable();
        let garbage = f.store.put(b"must survive malformed barrier").unwrap();
        let directory = f.path.join(".chunk-refs");
        let replacement = f.store.put(b"different generation").unwrap();
        crate::refs::publish_ref_checked(&directory, COLLECTOR_BARRIER_REF, Some(ObjectId::of(BYTES)), replacement, |_| Ok(())).unwrap();
        assert!(crate::gc::collect(&f.path, &[], true, crate::gc::Limits::default()).is_err());
        assert!(super::super::enable_typed_paged_refs(&f.path).is_err());
        assert!(f.store.open_verified(garbage).is_ok());
        fs::remove_dir_all(directory).unwrap();
        assert!(crate::gc::collect(&f.path, &[], true, crate::gc::Limits::default()).is_err());
        assert!(f.store.open_verified(garbage).is_ok());
    }
}
