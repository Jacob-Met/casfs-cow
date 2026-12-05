use casfs_core::{pack::fastcdc::ChunkLimits, ObjectId, Store};
use std::{collections::BTreeSet, fs, io::ErrorKind, path::PathBuf};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove owned chunk stores");
    }
}

#[test]
fn two_cold_stores_reconcile_only_distinct_chunk_bytes() {
    let root = std::env::temp_dir().join(format!("casfs-chunk-transfer-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let scratch = Scratch(root);
    let open = |name: &str| {
        let path = scratch.0.join(name);
        fs::create_dir(&path).unwrap();
        Store::open(path).unwrap()
    };
    let source = open("source");
    let receiver = open("receiver");
    let capped = open("capped");
    let a = open("tcp-a");
    let b = open("tcp-b");
    let mut state = 0x243f6a8885a308d3u64;
    let mut original = Vec::with_capacity(1 << 20);
    for _ in 0..131072 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        original.extend_from_slice(&state.to_le_bytes());
    }
    let mut edited = original.clone();
    edited.splice(16407..16407, b"new segment\0\xff".iter().copied());
    // Whole-file answers were computed with Python hashlib over the fixture bytes.
    let inputs = [
        (&original, "22b1769665717bbeb62b6cec17f6661ecc09744e213a10ccaadabea642ba2dc6"),
        (&edited, "367708c75a7dbd96781b4386c7a98fbc90318526cccd00360e523746d6bf4b0d"),
    ];
    for (iteration, (data, whole)) in inputs.into_iter().enumerate() {
        let (id, recipe) = source.put_chunked(data.as_slice(), ChunkLimits::default()).unwrap();
        assert_eq!(recipe.content.to_string(), whole);
        assert_eq!(recipe.logical_bytes, data.len() as u64);
        assert!(recipe.chunks.len() > 1);
        let mut at = 0;
        let mut seen = BTreeSet::new();
        let (mut copied, mut copied_bytes, mut reused, mut reused_bytes) = (0, 0u64, 0, 0u64);
        for (index, chunk) in recipe.chunks.iter().enumerate() {
            let len = chunk.bytes as usize;
            assert!((1..=131072).contains(&len));
            assert!(index + 1 == recipe.chunks.len() || len > 8192);
            let segment = &data[at..at + len];
            assert_eq!(chunk.id, ObjectId::of(segment));
            assert_eq!(source.get(chunk.id).unwrap(), segment);
            at += len;
            if seen.insert(chunk.id) {
                match receiver.get(chunk.id) {
                    Ok(stored) => {
                        assert_eq!(stored, segment);
                        reused += 1;
                        reused_bytes += len as u64;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        copied += 1;
                        copied_bytes += len as u64;
                    }
                    Err(e) => panic!("receiver preimage: {e}"),
                }
            }
        }
        assert_eq!(at, data.len());
        assert!(copied > 0 && (iteration == 0 || reused > 0));
        let small = ChunkLimits { max_bytes: at as u64 - 1, ..ChunkLimits::default() };
        assert!(capped.copy_chunked_from(&source, id, small).is_err());
        assert!(capped.get(id).is_err_and(|e| e.kind() == ErrorKind::NotFound));
        let got = receiver.copy_chunked_from(&source, id, ChunkLimits::default()).unwrap();
        assert_eq!((got.copied_chunks, got.copied_bytes, got.reused_chunks, got.reused_bytes),
                   (copied, copied_bytes, reused, reused_bytes));
        let again = receiver.copy_chunked_from(&source, id, ChunkLimits::default()).unwrap();
        assert_eq!((again.copied_chunks, again.copied_bytes, again.reused_chunks, again.reused_bytes),
                   (0, 0, copied + reused, copied_bytes + reused_bytes));
        // Only A ingests the original. Only B ingests the edit; the second connection sends B to A.
        let (sender, target) = if iteration == 0 { (&a, &b) } else { (&b, &a) };
        let (outgoing, _) = sender.put_chunked(data.as_slice(), ChunkLimits::default()).unwrap();
        assert_eq!(outgoing, id);
        assert!(target.get(id).is_err_and(|e| e.kind() == ErrorKind::NotFound));
        let (sent, received) = loopback(sender, target, id);
        for receipt in [sent, received] {
            assert_eq!((receipt.copied_chunks, receipt.copied_bytes, receipt.reused_chunks, receipt.reused_bytes),
                       (copied, copied_bytes, reused, reused_bytes));
        }
        let network_id = target.restore_chunked(id, ChunkLimits::default()).unwrap();
        assert_eq!(network_id.to_string(), whole);
        assert_eq!(target.get(network_id).unwrap(), *data);
        let restored = receiver.restore_chunked(id, ChunkLimits::default()).unwrap();
        assert_eq!(restored, recipe.content);
        assert_eq!(receiver.get(restored).unwrap(), *data);
    }
}


fn loopback(sender: &Store, target: &Store, id: ObjectId)
    -> (casfs_core::pack::fastcdc::ChunkTransfer, casfs_core::pack::fastcdc::ChunkTransfer)
{
    use casfs_core::remote::{receive_chunked, send_chunked};
    use std::{net::{Ipv4Addr, TcpListener, TcpStream}, thread, time::Duration};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut outgoing = TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(8)).unwrap();
    let (mut incoming, _) = listener.accept().unwrap();
    for stream in [&outgoing, &incoming] {
        stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
    }
    thread::scope(|s| {
        let reader = s.spawn(move || receive_chunked(target, &mut incoming, id, ChunkLimits::default()));
        let sent = send_chunked(sender, &mut outgoing, id, ChunkLimits::default()).unwrap();
        (sent, reader.join().unwrap().unwrap())
    })
}

#[test]
fn pack_agrees_with_external_two_row_vector_and_verifies_payload() {
    use casfs_core::pack::{PackLimits, PackReader};
    let root = std::env::temp_dir().join(format!("casfs-pack-vector-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let scratch = Scratch(root);
    let objects = scratch.0.join("objects");
    fs::create_dir(&objects).unwrap();
    let store = Store::open(objects).unwrap();
    let empty = store.put(b"").unwrap();
    let abc = store.put(b"abc").unwrap();
    let file = scratch.0.join("fixture.pack");
    let limits = || PackLimits { max_objects: 2, max_object_bytes: 3, max_pack_bytes: 179 };
    drop(PackReader::build(&store, [empty, abc], &file, limits()).unwrap());
    let mut raw = fs::read(&file).unwrap();
    // Independent Python wire vector: sorted abc/empty, payload at 64, index at 67, CRC32C("abc")=364b3fb7.
    assert_eq!(ObjectId::of(&raw).to_string(), "6ae69647f2208856f462528007b742e929fc8d40dd7fae7d9161352b920dad2f");
    assert!(PackReader::build(&store, [empty], &file, limits()).is_err());
    assert_eq!(fs::read(&file).unwrap(), raw);
    let reader = PackReader::open(&file, limits()).unwrap();
    assert_eq!(reader.ids().collect::<Vec<_>>(), [abc, empty]);
    assert_eq!(reader.object_len(abc), Some(3));
    assert_eq!(reader.get(abc, 3).unwrap(), b"abc");
    assert!(reader.get(abc, 2).is_err());
    assert!(reader.get(empty, 0).unwrap().is_empty());
    drop(reader);
    raw[65] ^= 1;
    let altered = scratch.0.join("altered.pack");
    fs::write(&altered, raw).unwrap();
    let reader = PackReader::open(&altered, limits()).unwrap();
    assert!(reader.get(abc, 3).is_err());
    assert_eq!(store.get(abc).unwrap(), b"abc");
}


#[test]
fn retained_paged_graph_requires_the_last_leaf_but_no_regular_payload() {
    use casfs_core::paged::{retained_objects, store_directory, store_root, PagedEntry, PagedKind};
    let root = std::env::temp_dir().join(format!("casfs-retain-vector-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let scratch = Scratch(root);
    let store = Store::open(&scratch.0).unwrap();
    let payload = ObjectId::of(b"intentionally absent regular payload");
    let entries = (0..129).map(|i| Ok(PagedEntry {
        name: format!("f{i:03}").into_bytes(), mode: 0o640, kind: PagedKind::File { object: payload, len: 36 },
    }));
    let dir = store_directory(&store, entries).unwrap();
    let generation = store_root(&store, 0o750, &dir).unwrap();
    let mut expected = Vec::new();
    let mut last_leaf = None;
    let mut bytes = 0;
    for entry in fs::read_dir(&scratch.0).unwrap() {
        let path = entry.unwrap().path();
        let raw = fs::read(&path).unwrap();
        if raw.starts_with(b"CASFSPD2\0") && raw.windows(4).any(|n| n == b"f128") {
            last_leaf = Some(path);
        }
        bytes += raw.len() as u64;
        expected.push(ObjectId::of(&raw));
    }
    expected.sort();
    assert_eq!(expected.len(), 4);
    assert_eq!(retained_objects(&store, generation, 5, bytes).unwrap(), (expected, vec![payload]));
    assert!(retained_objects(&store, generation, 4, bytes).is_err());
    fs::remove_file(last_leaf.expect("terminal single-entry leaf")).unwrap();
    assert!(retained_objects(&store, generation, 5, bytes).is_err());
}
