use super::*;
use casfs_core::chunked_generation::{Entry, Kind};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

#[test]
fn range_edits_preserve_aliases_and_attributes_without_whole_objects() -> io::Result<()> {
    let root = Temp(std::env::temp_dir().join(format!("casfs-typed-overlay-{}", std::process::id())));
    fs::create_dir(&root.0)?;
    let upper = root.0.join("upper");
    fs::create_dir(&upper)?;
    fs::create_dir(root.0.join("store"))?;
    let path = root.0.join("store");
    fs::write(path.join("FORMAT"), b"casfs-cow.loose.v1\nsha256\n")?;
    fs::set_permissions(path.join("FORMAT"), fs::Permissions::from_mode(0o400))?;
    fs::create_dir(path.join("objects"))?;
    let store = Store::open(path.join("objects"))?;
    let limits = ChunkLimits::default();
    let initial: Vec<_> = (0..700_001).map(|i| (i%251) as u8).collect();
    let (id, original) = store.put_chunked(initial.as_slice(), limits)?;
    let split = original.chunks[0].bytes as usize;
    let rows = [
        Entry { path:b"a", kind:Kind::Regular { mode:0o640, recipe:id } },
        Entry { path:b"b", kind:Kind::Alias { primary:0 } },
        Entry { path:b"twin", kind:Kind::Regular { mode:0o600, recipe:id } },
    ];
    let attrs = UserXattrs::from([(b"user.raw".to_vec(), vec![0,255])]);
    let generation = ChunkedGeneration::from_entries(0o750,&rows,
        ManifestXattrs::from([(Vec::new(),attrs.clone()),(b"a".to_vec(),attrs.clone())]))?;
    let original_generation = generation.store(&store)?;
    let mut view = Overlay::from_chunked_generation(store.clone(),&generation,&upper,limits)?;
    assert_eq!(view.snapshot_chunked()?,generation);
    assert_eq!(view.snapshot().unwrap_err().raw_os_error(),Some(95));
    // Two distinct regular inodes retain just one decoded immutable index.
    // The last close releases the chunk vector even while the mount lives.
    let weak = {
        let a = view.open(b"a", 0)?;
        let twin = view.open(b"twin", 0)?;
        let pinned = |path: &[u8]| -> io::Result<&Arc<ChunkIndex>> {
            let file = view.regular(view.resolve(path)?)?;
            Ok(file.recipe.as_ref().unwrap().index.get().unwrap())
        };
        assert!(Arc::ptr_eq(pinned(b"a")?, pinned(b"twin")?));
        let weak = Arc::downgrade(pinned(b"a")?);
        view.release(a)?;
        assert!(weak.upgrade().is_some());
        view.release(twin)?;
        weak
    };
    assert!(weak.upgrade().is_none());
    let read = view.open(b"a",0)?;
    let write = view.open(b"b",2)?;
    let (fd, at, n) = view.read_span(read,(split-3) as u64,8)?;
    let mut bytes = [0;8];
    fd.read_exact_at(&mut bytes,at)?;
    assert_eq!(&bytes,&initial[split-3..split+5]); assert_eq!(n,8);
    let single = view.read_span(read,11,10)?;
    assert_eq!(single.0.metadata()?.ino(),store.open_verified(original.chunks[0].id)?.metadata()?.ino());
    let mut expected = initial.clone();
    assert_eq!(view.write(write,(split-4) as u64,b"crossing!!")?,10);
    expected[split-4..split+6].copy_from_slice(b"crossing!!");
    view.rename(b"a",b"z",0)?;
    view.release(write)?;
    let view_after = view.snapshot_chunked()?;
    assert_eq!(view.snapshot_chunked()?,view_after);
    // The first dirty snapshot was never published. A normal collection keeps
    // the initial generation but can remove its speculative successor recipe.
    let successor = view_after.open_file(&store,b"b",limits)?.recipe_id();
    crate::gc::collect(&path, &[crate::gc::Root::ChunkedGeneration(original_generation)],
                       true, crate::gc::Limits::default())?;
    assert_eq!(store.local_object_len_unverified(successor).unwrap_err().kind(),io::ErrorKind::NotFound);
    assert_eq!(view.snapshot_chunked()?,view_after);
    assert_eq!(view_after.xattrs(b"b"),Some(&attrs));
    assert_eq!(view_after.xattrs(b"z"),Some(&attrs));
    assert_eq!(view_after.xattrs(b""),Some(&attrs));
    let fresh = view_after.open_file(&store,b"b",limits)?;
    assert_eq!(fresh.verify_content(&store)?,ObjectId::of(&expected));
    assert_eq!(view_after.open_file(&store,b"twin",limits)?.recipe_id(),id);
    assert_eq!(store.open_verified(ObjectId::of(&expected)).unwrap_err().kind(),io::ErrorKind::NotFound);
    assert_eq!(store.open_verified(original.content).unwrap_err().kind(),io::ErrorKind::NotFound);
    let new = view.create(b"new",0o600,2)?;
    view.write(new,5,b"short")?;view.release(new)?;
    let w = view.open(b"b",2)?;
    view.fallocate(w,3,4096,4096)?;
    expected[4096..8192].fill(0);
    view.truncate(b"b",12_345,Some(w))?; expected.truncate(12_345);
    view.truncate(b"b",20_000,Some(w))?; expected.resize(20_000,0);
    view.write(w,17_300,b"end")?;expected[17_300..17_303].copy_from_slice(b"end");
    view.release(w)?;
    let (fd,offset,count)=view.read_span(read,0,99_999)?;
    assert_eq!(count,expected.len());let mut result=vec![0;count];
    fd.read_exact_at(&mut result,offset)?;assert_eq!(result,expected);
    view.release(read)?;
    let first_new = view.snapshot_chunked()?;
    let new_fd = view.open(b"new",2)?;
    view.write(new_fd,5,b"SHORT")?;
    view.release(new_fd)?;
    let changed=view.snapshot_chunked()?;
    assert_ne!(first_new.open_file(&store,b"new",limits)?.recipe_id(),
               changed.open_file(&store,b"new",limits)?.recipe_id());
    drop(view);
    let mut next=Overlay::from_chunked_generation(store.clone(),&changed,&upper,limits)?;
    let h=next.open(b"z",0)?;
    let (fd,at,n)=next.read_span(h,0,expected.len())?;
    assert_eq!(n,expected.len());fd.read_exact_at(&mut result,at)?;assert_eq!(result,expected);
    next.release(h)?;
    assert_eq!(next.getattr(b"z",None)?.ino,next.getattr(b"b",None)?.ino);
    assert_eq!(changed.open_file(&store,b"new",limits)?.verify_content(&store)?,ObjectId::of(b"\0\0\0\0\0SHORT"));
    Ok(())
}

#[test]
fn only_complete_clean_recipe_binds_after_quota_admission() -> io::Result<()> {
    let root = Temp(std::env::temp_dir().join(format!("casfs-typed-clone-{}", std::process::id())));
    fs::create_dir(&root.0)?;
    let objects = root.0.join("objects");
    let upper = root.0.join("upper");
    fs::create_dir(&objects)?;
    fs::create_dir(&upper)?;
    let store = Store::open(objects)?;
    let limits = ChunkLimits::default();
    let bytes = vec![42; 280_001];
    let length = bytes.len() as u64;
    let (recipe, _) = store.put_chunked(&bytes[..], limits)?;
    let tree = ChunkedGeneration::from_entries(0o700, &[
        Entry { path: b"source", kind: Kind::Regular { mode: 0o640, recipe } },
    ], Default::default())?;
    let mut view = Overlay::from_chunked_generation(store, &tree, &upper, limits)?;
    let source = view.open(b"source", 2)?;
    let target = view.create(b"target", 0o600, 2)?;
    view.write(target, 0, b"before")?;
    assert!(!view.try_clone_whole_file(source, target, length-1, |_,_| panic!("partial source"))?);
    view.truncate(b"target", length+9, Some(target))?;
    assert!(!view.try_clone_whole_file(source, target, length, |_,_| panic!("longer destination"))?);
    view.truncate(b"target", 6, Some(target))?;
    let target_ino = view.getattr(b"target", None)?.ino;
    assert_eq!(
        view.try_clone_whole_file(source, target, length, |_, growth| {
            assert_eq!(growth, length-6);
            Err(errno(122))
        }).unwrap_err().raw_os_error(),
        Some(122),
    );
    let mut old = [0; 6];
    view.read_fd(target)?.read_exact_at(&mut old, 0)?;
    assert_eq!(&old,b"before");

    // The mount root still retains the recipe after the last pathname is
    // unlinked. Copying via the existing source handle keeps that identity.
    view.unlink(b"source")?;
    assert!(view.try_clone_whole_file(source, target, length, |_,_| Ok(()))?);
    assert_eq!(view.getattr(b"target", None)?.ino, target_ino);
    assert_eq!(fs::read_dir(upper.join(".casfs-data"))?.count(), 0);
    view.write(source, 7, b"S")?;
    assert!(!view.try_clone_whole_file(source, target, length, |_,_| panic!("dirty source"))?);
    let read_byte = |h| -> io::Result<u8> {
        let (file, at, count) = view.read_span(h, 7, 1)?;
        assert_eq!(count, 1);
        let mut byte = [0];
        file.read_exact_at(&mut byte, at)?;
        Ok(byte[0])
    };
    assert_eq!(read_byte(source)?, b'S');
    assert_eq!(read_byte(target)?, 42);
    view.release(source)?;
    view.release(target)?;
    Ok(())
}

#[test]
fn bounded_origin_serves_recipe_ranges_without_hydrating_directory_stats() -> io::Result<()> {
    let root = Temp(std::env::temp_dir().join(format!("casfs-typed-origin-{}", std::process::id())));
    fs::create_dir(&root.0)?;
    let local = root.0.join("local");
    let origin = root.0.join("origin");
    let tier = root.0.join("tier");
    let upper = root.0.join("upper");
    for dir in [&local, &origin, &tier, &upper] {
        DirBuilder::new().mode(0o700).create(dir)?;
    }
    let authoritative = Store::open(&local)?;
    let remote = Store::open(&origin)?;
    let limits = ChunkLimits::default();
    let paths: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    let mut rows = Vec::new();
    let mut ids = Vec::new();
    const SIZE: usize = 8192;
    for (i, path) in paths.iter().enumerate() {
        let bytes = vec![i as u8 + 1; SIZE];
        let (recipe, meta) = remote.put_chunked(&bytes[..], limits)?;
        assert_eq!(meta.chunks.len(), 1);
        ids.push(meta.chunks[0].id);
        assert_eq!(authoritative.put(&remote.get(recipe)?)?, recipe);
        rows.push(Entry { path, kind: Kind::Regular { mode: 0o600, recipe } });
    }
    let generation = ChunkedGeneration::from_entries(0o700, &rows, Default::default())?;
    generation.store(&authoritative)?;
    let plain = Store::open_with_origin(&local, &origin)?;
    assert!(matches!(Overlay::from_chunked_generation(plain, &generation, &upper, limits),
                     Err(e) if e.raw_os_error() == Some(95)));
    let store = Store::open_with_bounded_origin(&local, &origin, &tier, 2 * SIZE as u64)?;
    let mut view = Overlay::from_chunked_generation(store.clone(), &generation, &upper, limits)?;
    assert!(view.directory_plus_enabled());
    assert_eq!(view.mount_quota_usage()?, ((4*SIZE) as u64, 5));
    for path in paths { assert_eq!(view.getattr(path, None)?.size, SIZE as u64); }
    assert_eq!(store.fetch_stats().origin_gets, 0);
    let a = view.open(b"a", 0)?;
    let (held, offset, count) = view.read_span(a, 17, 23)?;
    assert_eq!(count, 23);
    let mut out = [0u8; 23];
    held.read_exact_at(&mut out, offset)?;
    assert_eq!(out, [1; 23]);
    assert_eq!(store.bounded_cache_stats()?.unwrap().pinned_bytes, SIZE as u64);

    let read = |view: &mut Overlay, path: &[u8], expected: u8| -> io::Result<()> {
        let h = view.open(path, 0)?;
        let (file, pos, count) = view.read_span(h, 19, 11)?;
        let mut bytes = [0u8; 11];
        assert_eq!(count, bytes.len());
        file.read_exact_at(&mut bytes, pos)?;
        assert_eq!(bytes, [expected; 11]);
        drop(file);
        view.release(h)
    };
    read(&mut view, b"b", 2)?;
    read(&mut view, b"c", 3)?;
    let stats = store.bounded_cache_stats()?.unwrap();
    assert_eq!(stats.resident_bytes, 2 * SIZE as u64);
    assert_eq!(stats.pinned_bytes, SIZE as u64);
    drop(held);
    assert_eq!(store.bounded_cache_stats()?.unwrap().pinned_bytes, 0);
    read(&mut view, b"d", 4)?;
    let before = store.fetch_stats().origin_gets;
    let (refetched, _, _) = view.read_span(a, 8, 1)?;
    assert_eq!(store.fetch_stats().origin_gets, before + 1);
    drop(refetched);
    view.release(a)?;
    for id in ids {
        assert_eq!(authoritative.local_object_len_unverified(id).unwrap_err().kind(),
                   io::ErrorKind::NotFound);
    }

    let writer = view.open(b"a", 2)?;
    assert_eq!(view.write(writer, 67, b"edit")?, 4);
    view.release(writer)?;
    let committed = view.snapshot_chunked()?;
    let mut expected = vec![1; SIZE];
    expected[67..71].copy_from_slice(b"edit");
    assert_eq!(committed.open_file(&authoritative, b"a", limits)?.verify_content(&authoritative)?,
               ObjectId::of(&expected));
    Ok(())
}

#[test]
fn read_ahead_follows_rebind_and_retires_readers_on_alias_edit() -> io::Result<()> {
    use casfs_core::pack::fastcdc::ReadAheadBudgetLimits;
    let root = Temp(std::env::temp_dir().join(format!("casfs-prefetch-{}", std::process::id())));
    fs::create_dir(&root.0)?;
    let upper = root.0.join("upper");
    let objects = root.0.join("objects");
    fs::create_dir(&upper)?;
    fs::create_dir(&objects)?;
    let store = Store::open(objects)?;
    let limits = ChunkLimits::default();
    let size = 512 * 1024;
    let bytes: Vec<u8> = (0..size).map(|i| 12 + (i / 131072) as u8).collect();
    let (left, left_recipe) = store.put_chunked(bytes.as_slice(), limits)?;
    assert!(left_recipe.chunks.len() >= 4);
    let (right, _) = store.put_chunked(&vec![34; size][..], limits)?;
    let tree = ChunkedGeneration::from_entries(0o700, &[
        Entry { path:b"a", kind:Kind::Regular { mode:0o600, recipe:left } },
        Entry { path:b"alias", kind:Kind::Alias { primary:0 } },
        Entry { path:b"b", kind:Kind::Regular { mode:0o600, recipe:right } },
    ], Default::default())?;
    let mut view = Overlay::from_chunked_generation(store,&tree,&upper,limits)?;
    assert!(view.read_ahead_status().is_none());
    view.enable_read_ahead(ReadAheadBudgetLimits { max_bytes:131072, max_chunks:1, max_workers:1 })?;
    let a = view.open(b"a",2)?;
    let alias = view.open(b"alias",0)?;
    let b = view.open(b"b",0)?;
    fn byte(view: &Overlay, h: u64) -> io::Result<u8> {
        let (fd, offset, count) = view.read_span(h, 41, 1)?;
        assert_eq!(count, 1);
        let mut value = [0];
        fd.read_exact_at(&mut value,offset)?;
        Ok(value[0])
    }
    // Crossing several immutable chunks within one FUSE demand does not train
    // the reader. The next demand is a backward jump, not an adjacent read.
    let (reply, off, n) = view.read_span(a, 32, 300_000)?;
    let mut actual = vec![0; n];
    reply.read_exact_at(&mut actual,off)?;
    assert_eq!(actual,bytes[32..300_032]);
    view.read_span(a, 0, 32)?;
    let counters = view.read_ahead_status().unwrap().counters;
    assert_eq!((counters.explicit_requests,counters.adjacent_requests,counters.queued_ahead),(2,0,0));
    assert_eq!(byte(&view,a)?,12);
    assert_eq!(byte(&view,alias)?,12);
    assert_eq!(view.read_ahead_status().unwrap().readers,2);
    assert!(view.try_clone_whole_file(b,a,size as u64,|_,_| Ok(()))?);
    assert_eq!(view.read_ahead_status().unwrap().readers,0);
    assert_eq!(byte(&view,alias)?,34);
    view.write(a,41,&[56])?;
    assert_eq!(view.read_ahead_status().unwrap().readers,0);
    assert_eq!(byte(&view,alias)?,56);
    assert_eq!(byte(&view,b)?,34);
    for handle in [a,alias,b] { view.release(handle)?; }
    let final_status = view.read_ahead_status().unwrap();
    assert_eq!(final_status.readers,0);
    assert_eq!(final_status.budget.reserved_bytes,0);
    assert_eq!(final_status.budget.workers,0);
    Ok(())
}
