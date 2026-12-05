use casfs_core::{
    chunked_generation::{retained_objects, ChunkedGeneration, Entry, Kind},
    manifest::{Manifest, ManifestXattrs, UserXattrs},
    pack::fastcdc::ChunkLimits,
    ObjectId, Store,
};
use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::PathBuf};

struct Fixture { root: PathBuf, store: Store }

impl Fixture {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("casfs-chunked-generation-{}-{label}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("store")).unwrap();
        let store = Store::open(root.join("store")).unwrap();
        Self { root, store }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) { fs::remove_dir_all(&self.root).unwrap(); }
}

#[test]
fn distinct_envelope_roundtrips_aliases_and_user_attributes_without_a_whole_object() {
    let fixture = Fixture::new("roundtrip");
    let store = &fixture.store;
    let limits = ChunkLimits::default();
    let content = vec![137u8; 500_001];
    let (recipe, decoded) = store.put_chunked(content.as_slice(), limits).unwrap();
    assert!(decoded.chunks.len() > 2);
    let entries = [
        Entry { path: b"d", kind: Kind::Directory { mode: 0o750 } },
        Entry { path: b"d/a", kind: Kind::Regular { mode: 0o440, recipe } },
        Entry { path: b"d/b", kind: Kind::Alias { primary: 1 } },
        Entry { path: b"d/link", kind: Kind::Symlink { mode: 0o777, target: b"a" } },
        Entry { path: b"d/z", kind: Kind::Alias { primary: 3 } },
        Entry { path: b"other", kind: Kind::Regular { mode: 0o640, recipe } },
    ];
    let attrs = UserXattrs::from([(b"user.test".to_vec(), vec![0, 255])]);
    let table = ManifestXattrs::from([(vec![], attrs.clone()), (b"d/a".to_vec(), attrs.clone())]);
    let generation = ChunkedGeneration::from_entries(0o750, &entries, table).unwrap();
    assert_eq!(generation.entries().collect::<Vec<_>>(), entries);
    let id = generation.store(store).unwrap();
    let loaded = ChunkedGeneration::load(store, id).unwrap();
    assert_eq!(loaded, generation);
    assert_eq!(loaded.xattrs(b"d/b"), Some(&attrs));
    let bytes = loaded.encode().unwrap();
    assert_eq!(&bytes[..8], b"CASFSCG1");
    assert_eq!(&bytes[8..16], b"CASFSM\0\x02");
    assert!(Manifest::load(store, id).is_err());
    let ordinary = store.put(&bytes[8..]).unwrap();
    assert!(ChunkedGeneration::load(store, ordinary).is_err());
    assert_eq!(Manifest::load(store, ordinary).unwrap().encode().unwrap(), &bytes[8..]);

    let mut expected = BTreeSet::from([id, recipe]);
    expected.extend(decoded.chunks.iter().map(|part| part.id));
    let metadata_bytes = bytes.len() as u64 + store.local_object_len_unverified(recipe).unwrap();
    let retained = retained_objects(store, id, expected.len(), metadata_bytes, limits).unwrap();
    assert_eq!(retained.metadata_bytes, metadata_bytes);
    assert_eq!(retained.objects, expected);
    assert!(!retained.objects.contains(&decoded.content));
    assert!(retained_objects(store, id, expected.len() - 1, metadata_bytes, limits).is_err());
    assert!(retained_objects(store, id, expected.len(), metadata_bytes - 1, limits).is_err());

    let alias = loaded.open_file(store, b"d/b", limits).unwrap();
    assert_eq!(alias.recipe_id(), recipe);
    let offset = decoded.chunks[0].bytes as u64 - 1;
    let mut span = Vec::new();
    assert_eq!(alias.read_to(store, offset, 3, &mut span).unwrap(), 3);
    assert_eq!(span, [137; 3]);
    assert!(loaded.open_file(store, b"d/z", limits).is_err());
    let dest = fixture.root.join("out");
    loaded.restore_new(store, &dest, limits).unwrap();
    assert_eq!(fs::read(dest.join("d/a")).unwrap(), content);
    assert_eq!(fs::read_link(dest.join("d/link")).unwrap(), PathBuf::from("a"));
    let meta = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap();
    assert_eq!(meta("d/a").ino(), meta("d/b").ino());
    assert_eq!(meta("d/link").ino(), meta("d/z").ino());
    assert_ne!(meta("d/a").ino(), meta("other").ino());
    assert_eq!(meta("d/b").mode() & 0o7777, 0o440);
    assert_eq!(meta("d").mode() & 0o7777, 0o750);
    assert!(store.local_object_len_unverified(decoded.content).is_err());
    // Independently capture restored attributes (this separate operation now stores whole files).
    let native = Manifest::capture(store, &dest).unwrap();
    assert_eq!(native.root_mode(), 0o750);
    assert_eq!(native.xattr_table(), loaded.xattr_table());
}

#[test]
fn malformed_claim_prevents_checkout_publication_and_whole_object_is_not_a_recipe() {
    let fixture = Fixture::new("claims");
    let store = &fixture.store;
    let limits = ChunkLimits::default();
    let (recipe, _) = store.put_chunked(&b"source"[..], limits).unwrap();
    let mut metadata = store.get(recipe).unwrap();
    metadata[24..56].fill(1);
    let wrong_claim = store.put(&metadata).unwrap();
    let build = |id| ChunkedGeneration::from_entries(0o700,
        &[Entry { path: b"f", kind: Kind::Regular { mode: 0o400, recipe: id } }], ManifestXattrs::new()).unwrap();
    let tree = build(wrong_claim);
    let id = tree.store(store).unwrap();
    let retained = retained_objects(store, id, 3, 4096, limits).unwrap();
    assert!(retained.objects.contains(&ObjectId::of(b"source")));
    let dst = fixture.root.join("out");
    assert!(tree.restore_new(store, &dst, limits).is_err());
    assert!(!dst.exists());
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 1);
    let raw = build(ObjectId::of(b"source"));
    let raw_id = raw.store(store).unwrap();
    assert!(retained_objects(store, raw_id, 8, 4096, limits).is_err());
    assert!(raw.open_file(store, b"f", limits).is_err());
    let empty = ChunkedGeneration::from_entries(0o700, &[], ManifestXattrs::new()).unwrap();
    assert_eq!(&empty.encode().unwrap()[8..16], b"CASFSM\0\x01");
    let alias_only = [Entry { path: b"a", kind: Kind::Alias { primary: 0 } }];
    assert!(ChunkedGeneration::from_entries(0o700, &alias_only, ManifestXattrs::new()).is_err());
}

#[test]
fn multi_root_union_charges_metadata_once_and_keeps_roles_distinct() {
    use casfs_core::chunked_generation::retained_generations;
    let fixture = Fixture::new("multi");
    let store = &fixture.store;
    let limits = ChunkLimits::default();
    let (child, _) = store.put_chunked(&b"real payload"[..], limits).unwrap();
    // The second recipe's payload is also the first recipe's metadata object.
    let (parent, _) = store.put_chunked(&store.get(child).unwrap()[..], limits).unwrap();
    let first = [Entry { path: b"f", kind: Kind::Regular { mode: 0o640, recipe: child } }];
    let second = [first[0], Entry { path: b"g", kind: Kind::Regular { mode: 0o644, recipe: parent } }];
    let make = |rows: &[Entry<'_>]| ChunkedGeneration::from_entries(0o700, rows, ManifestXattrs::new())
        .unwrap().store(store).unwrap();
    let (a, b) = (make(&first), make(&second));
    let expected = BTreeSet::from([a, b, child, parent, ObjectId::of(b"real payload")]);
    let bytes = [a,b,child,parent].iter().map(|id| store.local_object_len_unverified(*id).unwrap()).sum();
    for packed in [false,true] {
        if packed { store.compact_loose(Default::default()).unwrap(); }
        let mark = |roots: &[ObjectId], objects, budget| retained_generations(store, roots, objects, budget, limits);
        let union = mark(&[b,a,b], expected.len(), bytes).unwrap();
        assert_eq!(union.objects, expected);
        assert_eq!(union.metadata_bytes, bytes);
        assert!(mark(&[a,b], expected.len(), bytes-1).is_err());
        assert!(mark(&[a,b], expected.len()-1, bytes).is_err());
        assert!(mark(&[a,child], 100, 4096).is_err());
        assert!(mark(&[a;257], expected.len(), bytes).is_err());
        assert!(mark(&[],0,0).unwrap().objects.is_empty());
    }
}

#[test]
fn bounded_typed_seed_pinned_refill_and_explicit_offline_promotion() {
    use casfs_core::{chunked_generation::{materialize_chunked_generation,seed_chunked_metadata},
        pack::fastcdc::MAX_CHUNK_BYTES,remote::GenerationLimits};
    let fixture=Fixture::new("bounded");
    let source=&fixture.store;
    let limits=GenerationLimits::default();
    let cap=limits.chunks;
    let a=vec![0xa5;2*MAX_CHUNK_BYTES];let mut b=a.clone();b.extend_from_slice(b"separate tail");
    let (ra,ca)=source.put_chunked(a.as_slice(),cap).unwrap();
    let (rb,cb)=source.put_chunked(b.as_slice(),cap).unwrap();
    let root=ChunkedGeneration::from_entries(0o750,&[
        Entry{path:b"a",kind:Kind::Regular{mode:0o400,recipe:ra}},
        Entry{path:b"b",kind:Kind::Regular{mode:0o640,recipe:rb}},
    ],Default::default()).unwrap().store(source).unwrap();
    source.compact_loose(Default::default()).unwrap();
    let authoritative=fixture.root.join("authoritative");fs::create_dir(&authoritative).unwrap();
    let local=Store::open(&authoritative).unwrap();
    let tier=fixture.root.join("tier");
    fs::create_dir(&tier).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tier,fs::Permissions::from_mode(0o700)).unwrap();
    let attached=Store::open_with_bounded_origin(&authoritative,source.object_directory(),&tier,MAX_CHUNK_BYTES as u64).unwrap();
    local.put(&source.get(root).unwrap()).unwrap();
    let tree=ChunkedGeneration::load(&attached,root).unwrap();
    assert!(tree.open_file(&attached,b"a",cap).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
    assert_eq!(attached.fetch_stats().origin_gets,0);
    let seeded=seed_chunked_metadata(source,&local,root,limits).unwrap();
    assert_eq!((seeded.recipes,seeded.retained_objects),(2,5));
    assert!(local.get(ca.chunks[0].id).is_err());
    let one=tree.open_file(&attached,b"a",cap).unwrap();
    let two=tree.open_file(&attached,b"b",cap).unwrap();
    assert_eq!(attached.fetch_stats().origin_gets,0);
    let span=one.spans(0,1).next().unwrap();
    let last=two.spans(a.len() as u64,1).next().unwrap();
    let held=span.open(&attached).unwrap();
    let cache=||attached.bounded_cache_stats().unwrap().unwrap();
    assert_eq!(cache().pinned_bytes,MAX_CHUNK_BYTES as u64);
    assert_eq!(last.read_verified(&attached).unwrap_err().raw_os_error(),Some(28));
    assert_eq!(attached.fetch_stats().origin_gets,1);
    drop(held);
    assert_eq!(last.read_verified(&attached).unwrap(),b"separate tail");
    assert_eq!(span.read_verified(&attached).unwrap(),a[..MAX_CHUNK_BYTES]);
    assert_eq!(attached.fetch_stats().origin_gets,3);
    assert!(!local.object_directory().join(ca.chunks[0].id.to_string()).exists());
    let mark=retained_objects(&attached,root,5,seeded.metadata_bytes,cap).unwrap();
    assert_eq!(mark.objects.len(),5);
    assert_eq!(attached.fetch_stats().origin_gets,3);
    let prom=materialize_chunked_generation(&attached,root,limits).unwrap();
    assert_eq!((prom.verified_recipes,prom.copied_chunks,prom.reused_chunks),(2,2,0));
    let repeat=materialize_chunked_generation(&attached,root,limits).unwrap();
    assert_eq!((repeat.copied_chunks,repeat.reused_chunks),(0,2));
    assert!(cache().resident_allocated_bytes<=MAX_CHUNK_BYTES as u64);
    let dest=fixture.root.join("offline");
    ChunkedGeneration::load(&local,root).unwrap().restore_new(&local,&dest,cap).unwrap();
    assert_eq!(fs::read(dest.join("a")).unwrap(),a);assert_eq!(fs::read(dest.join("b")).unwrap(),b);
    assert!(local.get(ca.content).is_err());assert!(local.get(cb.content).is_err());
}

#[test]
fn wrong_origin_chunk_length_is_rejected_before_cache_eviction() {
    use casfs_core::chunked_generation::seed_chunked_metadata;
    use std::os::unix::fs::PermissionsExt;
    let fixture=Fixture::new("typed-size");
    let source=&fixture.store;let cap=ChunkLimits::default();
    let (a,_)=source.put_chunked(&vec![17u8;4096][..],cap).unwrap();
    let (b,rb)=source.put_chunked(&vec![39u8;4096][..],cap).unwrap();
    let root=ChunkedGeneration::from_entries(0o700,&[
        Entry{path:b"a",kind:Kind::Regular{mode:0o600,recipe:a}},
        Entry{path:b"b",kind:Kind::Regular{mode:0o600,recipe:b}},
    ],Default::default()).unwrap().store(source).unwrap();
    let local_path=fixture.root.join("local");let tier=fixture.root.join("tier");
    fs::create_dir(&local_path).unwrap();fs::create_dir(&tier).unwrap();
    fs::set_permissions(&tier,fs::Permissions::from_mode(0o700)).unwrap();
    let local=Store::open(&local_path).unwrap();
    seed_chunked_metadata(source,&local,root,Default::default()).unwrap();
    let store=Store::open_with_bounded_origin(&local_path,source.object_directory(),&tier,4096).unwrap();
    let gen=ChunkedGeneration::load(&store,root).unwrap();
    let read=|name|gen.open_file(&store,name,cap)?.spans(0,1).next().unwrap().read_verified(&store);
    assert_eq!(read(b"a").unwrap().len(),4096);
    let invalid=source.object_directory().join(rb.chunks[0].id.to_string());
    fs::remove_file(&invalid).unwrap();fs::write(invalid,vec![0;8192]).unwrap();
    assert!(read(b"b").is_err_and(|e|e.kind()==std::io::ErrorKind::InvalidData));
    assert_eq!(read(b"a").unwrap().len(),4096);
    assert_eq!(store.fetch_stats().origin_gets,1);
    assert_eq!(store.bounded_cache_stats().unwrap().unwrap().resident_objects,1);
}
