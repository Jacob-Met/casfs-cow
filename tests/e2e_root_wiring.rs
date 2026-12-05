use casfs_core::ObjectId;
use casfs_cow::CasFsRuntime;
use casfs_merkle_sync::Limits;
use std::{fs, io, path::Path};
use tempfile::tempdir;

fn limits() -> Limits {
    Limits {
        max_rounds: 1000,
        metadata_bytes: 16 << 20,
        chunk_bytes: 16 << 20,
    }
}
fn sub(dir: &Path, name: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    fs::create_dir(&p).unwrap();
    p
}
#[test]
fn persistent_namespace_snapshots_mount_preparation_and_gc() -> io::Result<()> {
    let d = tempdir()?;
    let root = d.path().join("runtime");
    let mut c = CasFsRuntime::mount(&root)?;
    assert!(
        CasFsRuntime::mount(&root).is_err(),
        "concurrent writer permitted"
    );
    let first = c.write(b"dir/first", b"old")?;
    let old = c.snapshot()?;
    assert_eq!(old.read(b"dir/first")?, b"old");
    assert!(old.read(b"dir/missing").is_err());
    c.write(b"dir/first", b"new")?;
    c.write(b"present", b"other")?;
    assert!(c.write(b"dir", b"would shadow subtree").is_err());
    assert!(c.write(b"../escape", b"payload").is_err());
    assert_ne!(c.snapshot()?.manifest_id, first);
    let view = old.materialize(&sub(d.path(), "cache"))?;
    assert_eq!(fs::read(view.join("dir/first"))?, b"old");
    // The product deliberately seals lower directories as 0555. Release only
    // the two directories created here, so the temporary fixture can be removed.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(view.join("dir"), fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&view, fs::Permissions::from_mode(0o700))?;
    let upper = sub(d.path(), "upper");
    assert!(c.prepare_kernel_mount(&upper, "unexpected").is_err());
    drop(c.prepare_kernel_mount(&upper, "casfs-cow")?);
    let before = c.collect()?;
    assert!(before.live_mounts > 0);
    assert_eq!(old.read(b"dir/first")?, b"old");
    drop(old);
    let after = c.collect()?;
    assert!(after.deleted_objects > 0);
    c.verify_store()?;
    let new = c.snapshot()?.manifest_id;
    drop(c);
    let c = CasFsRuntime::mount(&root)?;
    let s = c.snapshot()?;
    assert_eq!(s.manifest_id, new);
    assert_eq!(s.read(b"dir/first")?, b"new");
    assert_eq!(s.read(b"present")?, b"other");
    drop(s);
    drop(c);
    fs::remove_file(root.join("store/FORMAT"))?;
    fs::write(root.join("store/FORMAT"), b"bogus")?;
    assert!(
        CasFsRuntime::mount(&root).is_err(),
        "manager format validation was not called"
    );
    Ok(())
}
#[test]
fn merkle_budget_ablation_and_duplicate_sync() -> io::Result<()> {
    let d = tempdir()?;
    let mut a = CasFsRuntime::mount(&d.path().join("a"))?;
    let mut b = CasFsRuntime::mount(&d.path().join("b"))?;
    a.write(b"zero", b"")?;
    a.write(
        b"nested/big",
        &(0..90457).map(|v| (v % 193) as u8).collect::<Vec<_>>(),
    )?;
    let source = a.snapshot()?;
    let old = b.snapshot()?.manifest_id;
    let trouble = Limits {
        max_rounds: 0,
        ..limits()
    };
    assert!(b.sync(&source, trouble).is_err());
    assert_eq!(b.snapshot()?.manifest_id, old);
    let stats = b.sync(&source, limits())?;
    assert!(stats.chunk_bytes > 0);
    assert_eq!(b.snapshot()?.files()?, source.files()?);
    assert_eq!(b.sync(&source, limits())?.chunk_bytes, 0);
    Ok(())
}
#[test]
fn independently_damage_the_archive_layers() -> io::Result<()> {
    let d = tempdir()?;
    let mut a = CasFsRuntime::mount(&d.path().join("a"))?;
    let mut b = CasFsRuntime::mount(&d.path().join("b"))?;
    let body: Vec<_> = (0..96551).map(|i| ((i * 71) ^ (i / 251)) as u8).collect();
    a.write(b"alpha", &body)?;
    a.write(b"empty", b"")?;
    let s = a.snapshot()?;
    let wanted = s.directory_id;
    let prior = b.snapshot()?.manifest_id;
    // Transport index, chunk pack, and file-name reconstruction are separately authenticated.
    let mut z = s.archive()?;
    z.transport.trailer_id[0] ^= 1;
    assert!(b.heal(&mut z, wanted).is_err());
    let mut z = s.archive()?;
    z.parts[0][0] ^= 1;
    assert!(b.heal(&mut z, wanted).is_err());
    let mut z = s.archive()?;
    z.files.get_mut(b"alpha".as_slice()).unwrap()[0] = ObjectId::of(b"absent delta");
    assert!(b.heal(&mut z, wanted).is_err());
    let mut z = s.archive()?;
    let seq = z.files.remove(b"alpha".as_slice()).unwrap();
    z.files.insert(b"renamed".to_vec(), seq);
    assert!(b.heal(&mut z, wanted).is_err());
    let mut z = s.archive()?;
    for slot in z.shards.iter_mut().take(5) {
        *slot = None;
    }
    assert!(b.heal(&mut z, wanted).is_err());
    assert_eq!(
        b.snapshot()?.manifest_id,
        prior,
        "failed recovery changed the mounted root"
    );
    let mut z = s.archive()?;
    for i in 0..4 {
        z.shards[i].as_mut().unwrap()[0] ^= 1;
    }
    let report = b.heal(&mut z, wanted)?;
    assert_eq!(report.corrupt, 0b1111);
    assert_eq!(b.snapshot()?.read(b"alpha")?, body);
    assert_eq!(b.snapshot()?.directory_id, wanted);
    Ok(())
}
#[test]
fn loose_corruption_poisoning_is_visible_to_cli_and_snapshot() -> io::Result<()> {
    let d = tempdir()?;
    let mut c = CasFsRuntime::mount(d.path())?;
    let content = b"original";
    c.write(b"tracked", content)?;
    assert_eq!(c.certify_recovery()?.0, 1001);
    let object = d
        .path()
        .join("store/objects")
        .join(ObjectId::of(content).to_string());
    fs::remove_file(&object)?;
    fs::write(&object, b"bad")?;
    assert!(c.verify_store().is_err());
    let s = c.snapshot()?;
    assert!(s.read(b"tracked").is_err());
    assert!(s.materialize(&sub(d.path(), "cache")).is_err());
    Ok(())
}

#[test]
fn collector_refuses_missing_guard_and_migration_reopens_legacy_epoch() -> io::Result<()> {
    use casfs_cli::gc;
    let tmp = tempdir()?;
    let root = tmp.path().join("runtime");
    let mut runtime = CasFsRuntime::mount(&root)?;
    let head = runtime.write(b"saved", b"survives both collectors")?;
    drop(runtime);
    let store = root.join("store");
    let refs = store.join("refs");
    let saved_refs = tmp.path().join("saved-refs");
    fs::rename(&refs, &saved_refs)?;
    let err = gc::collect(&store, &[], true, gc::Limits::default()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    fs::rename(&saved_refs, &refs)?;
    let new_epochs = store.join(gc::runtime::EPOCHS);
    let old_epochs = root.join("epochs");
    fs::rename(&new_epochs, &old_epochs)?;
    let runtime = CasFsRuntime::mount(&root)?;
    let snap = runtime.snapshot()?;
    assert_eq!(snap.manifest_id, head);
    assert_eq!(snap.read(b"saved")?, b"survives both collectors");
    assert!(!old_epochs.exists());
    drop(snap);
    drop(runtime);
    fs::create_dir(&old_epochs)?;
    assert!(CasFsRuntime::mount(&root).is_err());
    assert!(old_epochs.exists() && new_epochs.exists());
    fs::remove_dir(old_epochs)?;
    let current = new_epochs.join("CURRENT");
    let saved_current = tmp.path().join("saved-current");
    fs::rename(&current, &saved_current)?;
    assert!(CasFsRuntime::mount(&root).is_err());
    assert!(CasFsRuntime::open_existing(&root).is_err());
    fs::rename(&saved_current, &current)?;
    assert_eq!(
        CasFsRuntime::open_existing(&root)?
            .snapshot()?
            .read(b"saved")?,
        b"survives both collectors"
    );
    Ok(())
}
