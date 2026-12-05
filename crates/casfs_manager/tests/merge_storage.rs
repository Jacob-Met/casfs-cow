use casfs_cli::refs;
use std::{fs, os::unix::fs::MetadataExt, path::{Path, PathBuf}, process::{Command, Output}, sync::atomic::{AtomicU64, Ordering}};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("casfs-merge-storage-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap(); Self(path)
    }
    fn path(&self, name: &str) -> PathBuf { self.0.join(name) }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
fn p(path: &Path) -> &str { path.to_str().unwrap() }
fn run(args: &[&str]) -> Output { Command::new(env!("CARGO_BIN_EXE_casfs")).args(args).output().unwrap() }
fn ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
fn tree(f: &Fixture, name: &str, directory: &str, data: &[u8], extra: bool) -> PathBuf {
    let root = f.path(name); fs::create_dir(&root).unwrap();
    let dir = root.join(directory); fs::create_dir(&dir).unwrap();
    fs::write(dir.join("file"), data).unwrap();
    fs::hard_link(dir.join("file"), dir.join("alias")).unwrap();
    if extra { fs::write(dir.join("added"), b"new child").unwrap(); }
    root
}

#[test]
fn renamed_merge_publishes_one_named_generation_and_stale_publication_preserves_it() {
    let f = Fixture::new(); let store = f.path("store"); ok(&["init", p(&store)]);
    let base = ok(&["snapshot", p(&store), p(&tree(&f, "base", "source", b"before", false))]);
    let ours = ok(&["snapshot", p(&store), p(&tree(&f, "ours", "moved", b"before", false))]);
    let theirs = ok(&["snapshot", p(&store), p(&tree(&f, "theirs", "source", b"after", true))]);
    ok(&["publish", p(&store), "work", "-", &ours]);
    let output = ok(&["merge", p(&store), &base, &ours, &theirs, "--publish", "work", "--expect", &ours]);
    assert!(output.contains("\"merged\":true") && output.contains("\"published\":true"));
    let head = refs::read_ref(&store.join("refs"), "work").unwrap().unwrap();
    let stale = run(&["merge", p(&store), &base, &ours, &theirs, "--publish", "work", "--expect", &ours]);
    assert_eq!(stale.status.code(), Some(1));
    assert!(String::from_utf8(stale.stdout).unwrap().contains("\"published\":false"));
    assert_eq!(refs::read_ref(&store.join("refs"), "work").unwrap(), Some(head));
    ok(&["gc", p(&store), "--json", "--apply"]);
    let restored = f.path("restored"); ok(&["checkout", p(&store), &head.to_string(), p(&restored)]);
    assert!(!restored.join("source").exists());
    assert_eq!(fs::read(restored.join("moved/file")).unwrap(), b"after");
    assert_eq!(fs::read(restored.join("moved/added")).unwrap(), b"new child");
    assert_eq!(fs::metadata(restored.join("moved/file")).unwrap().ino(), fs::metadata(restored.join("moved/alias")).unwrap().ino());
}

#[test]
fn compacted_store_pushes_and_pulls_through_the_real_cli() {
    let f = Fixture::new(); let store = f.path("store"); ok(&["init", p(&store)]);
    let bytes: Vec<_> = (0..300_001usize).map(|i| ((i * 73 + i / 4096) % 251) as u8).collect();
    let root = ok(&["snapshot", p(&store), p(&tree(&f, "input", "src", &bytes, false))]);
    let compact = ok(&["compact", p(&store)]);
    assert!(compact.contains("\"packs_created\":1"));
    ok(&["fsck", p(&store)]);
    let remote = f.path("remote"); fs::create_dir(&remote).unwrap();
    ok(&["push", p(&store), &root, p(&remote)]);
    let second = ok(&["push", p(&store), &root, p(&remote)]);
    assert!(second.contains("\"copied_chunk_bytes\":0"));
    let orphan = f.path("orphan"); fs::write(&orphan, vec![81u8; 65_537]).unwrap();
    ok(&["put", p(&store), p(&orphan)]);
    ok(&["compact", p(&store)]);
    let collected = ok(&["gc", p(&store), "--json", "--apply", "--keep", &root]);
    assert!(collected.contains("\"deleted_packs\":1"), "{collected}");
    assert!(collected.contains("\"retained_packs\":1"), "{collected}");
    ok(&["fsck", p(&store)]);
    let original = f.path("original"); ok(&["checkout", p(&store), &root, p(&original)]);
    assert_eq!(fs::read(original.join("src/file")).unwrap(), bytes);
    let sink = f.path("sink"); ok(&["init", p(&sink)]);
    ok(&["pull", p(&sink), &root, p(&remote)]);
    let checkout = f.path("checkout"); ok(&["checkout", p(&sink), &root, p(&checkout)]);
    assert_eq!(fs::read(checkout.join("src/file")).unwrap(), bytes);
    assert_eq!(fs::metadata(checkout.join("src/file")).unwrap().ino(), fs::metadata(checkout.join("src/alias")).unwrap().ino());
    let wrong = run(&["push", p(&store), &root, p(&store.join("objects"))]);
    assert!(!wrong.status.success());
}

#[test]
fn mixed_pack_collection_reclaims_storage_and_resumes_with_a_durable_replacement() {
    use casfs_core::{ObjectId, pack::{PackReader, PACK_DIRECTORY}};
    for resume in [false, true] {
        let f = Fixture::new(); let store = f.path("store"); ok(&["init", p(&store)]);
        let bytes = b"live hard-linked data";
        let root = ok(&["snapshot", p(&store), p(&tree(&f, "input", "src", bytes, false))]);
        let orphan = f.path("orphan"); fs::write(&orphan, vec![83u8; 4 << 20]).unwrap();
        let orphan_id = ok(&["put", p(&store), p(&orphan)]);
        ok(&["compact", p(&store)]);
        let directory = store.join("objects").join(PACK_DIRECTORY);
        let old = fs::read_dir(&directory).unwrap().next().unwrap().unwrap().path();
        let before = fs::metadata(&old).unwrap().blocks() * 512;
        let dry = ok(&["gc", p(&store), "--json", "--keep", &root, "--max-objects", "3"]);
        assert!(dry.contains("\"candidate_pack_rewrites\":1") && dry.contains("\"deleted_packs\":0"), "{dry}");
        assert!(old.exists());
        if resume {
            let reader = PackReader::open(&old, Default::default()).unwrap();
            let keep: Vec<_> = reader.ids().filter(|id| id.to_string() != orphan_id).collect();
            let mut identity = b"CASFS-GC-PACK-V1\n".to_vec();
            for id in &keep { identity.extend_from_slice(id.to_string().as_bytes()); }
            let destination = directory.join(ObjectId::of(&identity).to_string());
            reader.copy_subset(keep, &destination, Default::default()).unwrap();
        }
        let report = ok(&["gc", p(&store), "--json", "--apply", "--keep", &root, "--max-objects", "3"]);
        for field in ["\"rewritten_packs\":1", "\"retained_packs\":1", "\"uncollected_packed_objects\":0"] {
            assert!(report.contains(field), "{report}");
        }
        assert!(!old.exists());
        let packs: Vec<_> = fs::read_dir(&directory).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(packs.len(), 1);
        assert!(fs::metadata(&packs[0]).unwrap().blocks() * 512 < before / 10);
        assert!(!run(&["get", p(&store), &orphan_id]).status.success());
        ok(&["fsck", p(&store)]);
        let restored = f.path("restored"); ok(&["checkout", p(&store), &root, p(&restored)]);
        assert_eq!(fs::read(restored.join("src/file")).unwrap(), bytes);
        assert_eq!(fs::metadata(restored.join("src/file")).unwrap().ino(), fs::metadata(restored.join("src/alias")).unwrap().ino());
        let repeat = ok(&["gc", p(&store), "--json", "--apply", "--keep", &root, "--max-objects", "3"]);
        assert!(repeat.contains("\"rewritten_packs\":0") && repeat.contains("\"deleted_packs\":0"));
    }
}

#[test]
fn chunk_range_cli_reads_only_selected_bytes_after_compaction_and_collection() {
    use casfs_core::{ObjectId, Store};
    let f = Fixture::new(); let store = f.path("store"); ok(&["init", p(&store)]);
    let mut state = 0x57a3_9c21_ef08_b146u64;
    let bytes: Vec<u8> = (0..400_003).map(|_| { state ^= state << 13; state ^= state >> 7; state ^= state << 17; state as u8 }).collect();
    let input = f.path("input"); fs::write(&input, &bytes).unwrap();
    let put = ok(&["chunk-put", p(&store), p(&input)]);
    let recipe = put.split_once("\"recipe\":\"").unwrap().1.split('"').next().unwrap();
    assert!(put.contains("\"whole_content_verified\":true"));
    let info = ok(&["chunk-info", p(&store), recipe]);
    assert!(info.contains("\"whole_content_verified\":false"));
    assert!(ok(&["chunk-verify", p(&store), recipe]).contains("\"canonical_boundaries_verified\":true"));
    let orphan = f.path("orphan"); fs::write(&orphan, vec![59u8; 65_537]).unwrap();
    ok(&["put", p(&store), p(&orphan)]); ok(&["compact", p(&store)]);
    ok(&["gc", p(&store), "--apply", "--keep-chunks", recipe]);
    let range = f.path("range");
    let receipt = ok(&["chunk-read", p(&store), recipe, "120000", "200000", p(&range)]);
    assert!(receipt.contains("\"read_bytes\":200000") && receipt.contains("\"whole_content_verified\":false"));
    assert_eq!(fs::read(&range).unwrap(), bytes[120_000..320_000]);
    let eof = f.path("eof");
    ok(&["chunk-read", p(&store), recipe, "400000", "18446744073709551615", p(&eof)]);
    assert_eq!(fs::read(eof).unwrap(), bytes[400_000..]);
    let empty = f.path("empty");
    ok(&["chunk-read", p(&store), recipe, "18446744073709551615", "1", p(&empty)]);
    assert!(fs::read(empty).unwrap().is_empty());
    assert_eq!(run(&["chunk-read", p(&store), recipe, "0", "1", p(&range)]).status.code(), Some(2));
    assert_eq!(fs::read(&range).unwrap(), bytes[120_000..320_000]);
    assert!(Store::open(store.join("objects")).unwrap().open_verified(ObjectId::of(&bytes)).is_err());
}

#[test]
fn typed_generation_history_keeps_both_chunked_trees_through_mixed_pack_gc() {
    fn root(json: &str) -> &str { json.split_once("\"generation\":\"").unwrap().1.split('"').next().unwrap() }
    let f = Fixture::new(); let source = f.path("source"); let target = f.path("target");
    ok(&["init", p(&source)]); ok(&["init", p(&target)]);
    let before = vec![29u8; 200_003]; let mut after = before.clone(); after[90_000..94_096].fill(73);
    let input_a = tree(&f, "a", "src", &before, false);
    let input_b = tree(&f, "b", "src", &after, true);
    for input in [&input_a, &input_b] { fs::write(input.join("shared"), vec![13u8; 300_001]).unwrap(); }
    let a = ok(&["snapshot", p(&source), p(&input_a)]);
    let b = ok(&["snapshot", p(&source), p(&input_b)]);
    let converted_a = ok(&["chunkify", p(&source), &a, p(&target)]); let ga = root(&converted_a);
    let converted_b = ok(&["chunkify", p(&source), &b, p(&target)]); let gb = root(&converted_b);
    ok(&["chunked-publish", p(&target), "work", "-", ga]);
    ok(&["chunked-publish", p(&target), "work", ga, gb]);
    assert_eq!(run(&["chunked-publish", p(&target), "work", ga, ga]).status.code(), Some(1));
    assert!(ok(&["chunked-ref", p(&target), "work"]).contains(gb));
    let orphan = f.path("orphan"); fs::write(&orphan, vec![91u8; 100_001]).unwrap();
    let orphan_id = ok(&["put", p(&target), p(&orphan)]);
    ok(&["compact", p(&target)]);
    let objects = casfs_core::Store::open(target.join("objects")).unwrap();
    let retained = casfs_core::chunked_generation::retained_generations(&objects,
        &[ga.parse().unwrap(), gb.parse().unwrap()], 100, 1 << 20, Default::default()).unwrap();
    let short = (retained.metadata_bytes - 1).to_string();
    assert_eq!(run(&["gc", p(&target), "--apply", "--max-metadata-bytes", &short]).status.code(), Some(2));
    assert!(run(&["get", p(&target), &orphan_id]).status.success());
    let exact = retained.metadata_bytes.to_string();
    let collected = ok(&["gc", p(&target), "--json", "--apply", "--max-metadata-bytes", &exact]);
    assert!(collected.contains("\"roots\":2") && collected.contains("\"rewritten_packs\":1"), "{collected}");
    assert!(!run(&["get", p(&target), &orphan_id]).status.success());
    for (name, generation, expected) in [("restored-a", ga, &before), ("restored-b", gb, &after)] {
        assert!(ok(&["chunked-info", p(&target), generation, "--verify-data"]).contains("\"data_verified\":true"));
        let restored = f.path(name); ok(&["chunked-checkout", p(&target), generation, p(&restored)]);
        assert_eq!(&fs::read(restored.join("src/file")).unwrap(), expected);
        assert_eq!(fs::metadata(restored.join("src/file")).unwrap().ino(), fs::metadata(restored.join("src/alias")).unwrap().ino());
    }
    ok(&["chunked-recover", p(&target), "work"]);
    let wrong = f.path("wrong-format");
    assert!(!run(&["checkout", p(&target), gb, p(&wrong)]).status.success());
    assert!(!wrong.exists());
}

#[test]
fn typed_copy_reuses_verified_chunks_and_publishes_only_a_complete_generation() {
    use casfs_core::{chunked_generation::{ChunkedGeneration, Entry, Kind}, pack::fastcdc::ChunkLimits, Store};
    let f = Fixture::new(); let source = f.path("source"); let sink = f.path("sink");
    ok(&["init", p(&source)]); ok(&["init", p(&sink)]);
    let store = Store::open(source.join("objects")).unwrap();
    let bytes = vec![61u8; 400_003]; let mut edited = bytes.clone(); edited[190_000] = 79;
    let (ra, first) = store.put_chunked(&bytes[..], ChunkLimits::default()).unwrap();
    let (rb, second) = store.put_chunked(&edited[..], ChunkLimits::default()).unwrap();
    let tree = ChunkedGeneration::from_entries(0o750, &[
        Entry { path:b"file", kind:Kind::Regular { mode:0o640, recipe:ra } },
        Entry { path:b"link", kind:Kind::Alias { primary:0 } },
        Entry { path:b"other", kind:Kind::Regular { mode:0o600, recipe:rb } },
    ], Default::default()).unwrap();
    let root = tree.store(&store).unwrap(); let id = root.to_string();
    let target = Store::open(sink.join("objects")).unwrap();
    let broken = sink.join("objects").join(first.chunks[0].id.to_string());
    fs::write(&broken, vec![0; first.chunks[0].bytes as usize]).unwrap();
    assert_eq!(run(&["chunked-copy", p(&source), &id, p(&sink)]).status.code(), Some(2));
    assert_eq!(target.verify(root).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    fs::remove_file(broken).unwrap();
    let copied = ok(&["chunked-copy", p(&source), &id, p(&sink), "--publish", "work", "--expect", "-"]);
    assert!(copied.contains("\"published\":true") && copied.contains("\"data_verified\":true"));
    ok(&["compact", p(&source)]); ok(&["compact", p(&sink)]);
    assert!(ok(&["chunked-copy", p(&source), &id, p(&sink)]).contains("\"copied_chunk_bytes\":0"));
    assert_eq!(run(&["chunked-copy", p(&source), &id, p(&sink), "--publish", "work", "--expect", "-"]).status.code(), Some(1));
    assert!(ok(&["chunked-ref", p(&sink), "work"]).contains(&id));
    ok(&["gc", p(&sink), "--apply"]);
    let checkout = f.path("checkout"); ok(&["chunked-checkout", p(&sink), &id, p(&checkout)]);
    assert_eq!(fs::read(checkout.join("file")).unwrap(), bytes);
    assert_eq!(fs::read(checkout.join("other")).unwrap(), edited);
    assert_eq!(fs::metadata(checkout.join("file")).unwrap().ino(), fs::metadata(checkout.join("link")).unwrap().ino());
    for whole in [first.content, second.content] {
        assert!(store.verify(whole).is_err()); assert!(target.verify(whole).is_err());
    }
    assert_eq!(run(&["chunked-copy", p(&source), &id, p(&source)]).status.code(), Some(2));
    let prefix = f.path("prefix"); fs::create_dir(&prefix).unwrap();
    ok(&["chunked-push", p(&source), &id, p(&prefix)]);
    assert!(ok(&["chunked-push", p(&source), &id, p(&prefix)]).contains("\"copied_chunk_bytes\":0"));
    let pulled = f.path("pulled"); ok(&["init", p(&pulled)]);
    ok(&["chunked-pull", p(&pulled), &id, p(&prefix)]);
    ok(&["compact", p(&pulled)]);
    assert!(ok(&["chunked-pull", p(&pulled), &id, p(&prefix)]).contains("\"copied_chunk_bytes\":0"));
    let restored = f.path("remote-checkout"); ok(&["chunked-checkout", p(&pulled), &id, p(&restored)]);
    assert_eq!(fs::read(restored.join("file")).unwrap(), bytes);
    assert_eq!(fs::read(restored.join("other")).unwrap(), edited);
    assert_eq!(fs::metadata(restored.join("file")).unwrap().ino(), fs::metadata(restored.join("link")).unwrap().ino());
    let pulled_store = Store::open(pulled.join("objects")).unwrap();
    for whole in [first.content, second.content] { assert!(pulled_store.verify(whole).is_err()); }
}

#[test]
fn recipe_retention_counts_distinct_chunks_under_a_tight_object_budget() {
    let f = Fixture::new(); let store = f.path("store"); ok(&["init", p(&store)]);
    let input = f.path("zeros"); fs::write(&input, vec![0u8; 512 << 10]).unwrap();
    let put = ok(&["chunk-put", p(&store), p(&input)]);
    let recipe = put.split_once("\"recipe\":\"").unwrap().1.split('"').next().unwrap();
    assert!(put.contains("\"unique_chunks\":1"), "{put}");
    let gc = ok(&["gc", p(&store), "--apply", "--keep-chunks", recipe, "--max-objects", "2"]);
    assert!(gc.contains("\"retained_objects\":2"));
    ok(&["chunk-verify", p(&store), recipe]);
}

#[test]
fn typed_root_batch_reports_acknowledged_prefix_and_resumes_with_shared_chunks() {
    use casfs_core::{chunked_generation::{ChunkedGeneration, Entry, Kind}, Store};
    let f = Fixture::new();
    let (source, sink, remote) = (f.path("source"), f.path("sink"), f.path("remote"));
    ok(&["init", p(&source)]); ok(&["init", p(&sink)]); fs::create_dir(&remote).unwrap();
    let store = Store::open(source.join("objects")).unwrap();
    let (recipe, _) = store.put_chunked(&b"shared"[..], Default::default()).unwrap();
    let file = Entry { path:b"file", kind:Kind::Regular { mode:0o640, recipe } };
    let [a, b] = [0o750, 0o700].map(|mode| ChunkedGeneration::from_entries(
        mode, std::slice::from_ref(&file), Default::default()).unwrap().store(&store).unwrap().to_string());
    let missing = "f".repeat(64);
    let partial = run(&["chunked-push-roots", p(&source), p(&remote), &a, &a, &missing]);
    assert!(!partial.status.success() && partial.stdout.is_empty());
    let failure = String::from_utf8(partial.stderr).unwrap();
    assert!(failure.contains(&format!("\"acknowledged_roots\":[\"{a}\"],\"active_root\":\"{missing}\"")));
    let first_pull = run(&["chunked-pull-roots", p(&sink), p(&remote), &a, &b]);
    assert!(!first_pull.status.success());
    assert!(String::from_utf8(first_pull.stderr).unwrap().contains(&format!("\"active_root\":\"{b}\"")));
    let pushed = ok(&["chunked-push-roots", p(&source), p(&remote), &a, &b]);
    let resumed = ok(&["chunked-pull-roots", p(&sink), p(&remote), &a, &a, &b]);
    for record in [pushed, resumed] {
        assert!(record.contains(&format!("\"acknowledged_roots\":[\"{a}\",\"{b}\"]")));
        assert!(record.contains("\"payloads\":1,\"copied_chunks\":0,\"copied_chunk_bytes\":0,\"reused_chunks\":1"));
    }
    let restored = f.path("restore");
    ok(&["chunked-checkout", p(&sink), &b, p(&restored)]);
    assert_eq!(fs::read(restored.join("file")).unwrap(), b"shared");
}
