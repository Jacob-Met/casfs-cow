//! Linux local paged metadata consumer. No mount, payload CAS body, or native worktree at scale.
use casfs_core::paged::{
    store_directory, store_root, DirRef, PageReadLimits, PageReceipt, PagedEntry, PagedKind,
    PagedTree,
};
use casfs_core::{ObjectId, Store};
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

type Result<T> = io::Result<T>;
fn need(ok: bool, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn event(name: &str, fields: &[(&str, String)]) {
    print!(
        "{{\"schema\":\"casfs.paged-stream.v1\",\"event\":{}",
        quote(name)
    );
    for (k, v) in fields {
        print!(",{}:{}", quote(k), v);
    }
    println!("}}");
}
struct Options {
    entries: usize,
    batch: NonZeroUsize,
    native: bool,
    parent: PathBuf,
    keep: bool,
}
impl Options {
    fn parse() -> Result<Self> {
        let mut args = std::env::args().skip(1);
        let mut entries = 131200;
        let mut batch = 128;
        let mut native = false;
        let mut keep = false;
        let mut parent = std::env::temp_dir();
        let mut seen = BTreeSet::new();
        while let Some(key) = args.next() {
            need(seen.insert(key.clone()), "duplicate option")?;
            if key == "--native-reference" {
                native = true;
                continue;
            }
            if key == "--keep" {
                keep = true;
                continue;
            }
            let v = args
                .next()
                .ok_or_else(|| io::Error::other("missing option value"))?;
            match key.as_str() {
                "--entries" => entries = v.parse().map_err(io::Error::other)?,
                "--batch" => batch = v.parse().map_err(io::Error::other)?,
                "--work-parent" => parent = PathBuf::from(v),
                _ => return Err(io::Error::other(format!("unknown option {key}"))),
            }
        }
        need(
            (256..=2_000_000).contains(&entries),
            "use 256..2000000 entries",
        )?;
        need((1..=128).contains(&batch), "use 1..128 entries per batch")?;
        need(
            !native || entries <= 2048,
            "native reference limited to 2048 actual files",
        )?;
        Ok(Self {
            entries,
            batch: NonZeroUsize::new(batch).unwrap(),
            native,
            parent: parent.canonicalize()?,
            keep,
        })
    }
}

fn raw_name(i: usize) -> Vec<u8> {
    let mut n = format!("file-{i:08}").into_bytes();
    if matches!(i % 128, 0 | 127) {
        n.push(0xff);
    }
    n
}
fn mode(i: usize) -> u16 {
    if i % 7 == 0 {
        0o750
    } else {
        0o640
    }
}
struct Payload {
    bytes: Vec<u8>,
    id: ObjectId,
}
fn payloads() -> Vec<Payload> {
    (0..8u8)
        .map(|i| {
            let bytes: Vec<_> = (0..(97 + 31 * i as usize))
                .map(|j| i.wrapping_mul(37).wrapping_add(j as u8))
                .collect();
            let id = ObjectId::of(&bytes);
            Payload { bytes, id }
        })
        .collect()
}
fn entry(i: usize, p: &[Payload]) -> PagedEntry {
    let obj = &p[i % p.len()];
    PagedEntry {
        name: raw_name(i),
        mode: mode(i),
        kind: PagedKind::File {
            object: obj.id,
            len: obj.bytes.len() as u64,
        },
    }
}
fn file_fields(e: &PagedEntry) -> Result<(ObjectId, u64)> {
    match &e.kind {
        PagedKind::File { object, len } => Ok((*object, *len)),
        _ => Err(io::Error::other("unexpected entry kind")),
    }
}
fn same(actual: &PagedEntry, expected: &PagedEntry) -> Result<()> {
    need(
        actual.name == expected.name
            && actual.mode == expected.mode
            && file_fields(actual)? == file_fields(expected)?,
        "directory entry differs from expected raw name, mode, object ID or declared length",
    )
}

// SHA-256 of a domain tag then repeated name length (u16 BE), raw name, mode (u16 BE),
// declared length (u64 BE), and exactly 64 lowercase ASCII hex object-ID bytes per file.
struct Projection {
    child: Child,
    writer: Option<BufWriter<ChildStdin>>,
    rows: u64,
    declared: u64,
}
impl Projection {
    fn new() -> Result<Self> {
        let mut child = Command::new("sha256sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut writer = BufWriter::new(child.stdin.take().unwrap());
        writer.write_all(b"casfs.paged-consumer.file-rows.v1\0")?;
        Ok(Self {
            child,
            writer: Some(writer),
            rows: 0,
            declared: 0,
        })
    }
    fn push(&mut self, e: &PagedEntry) -> Result<()> {
        let (id, len) = file_fields(e)?;
        let w = self.writer.as_mut().unwrap();
        w.write_all(&(e.name.len() as u16).to_be_bytes())?;
        w.write_all(&e.name)?;
        w.write_all(&e.mode.to_be_bytes())?;
        w.write_all(&len.to_be_bytes())?;
        w.write_all(id.to_string().as_bytes())?;
        self.rows += 1;
        self.declared = self
            .declared
            .checked_add(len)
            .ok_or_else(|| io::Error::other("declared bytes overflow"))?;
        Ok(())
    }
    fn finish(mut self) -> Result<(String, u64, u64)> {
        let mut w = self.writer.take().unwrap();
        w.flush()?;
        drop(w);
        let mut output = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)?;
        need(self.child.wait()?.success(), "sha256sum failed")?;
        let digest = output.split_ascii_whitespace().next().unwrap_or("");
        need(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid SHA-256 output",
        )?;
        Ok((digest.to_owned(), self.rows, self.declared))
    }
}
impl Drop for Projection {
    fn drop(&mut self) {
        drop(self.writer.take());
        let _ = self.child.wait();
    }
}
// The watch covers *all* child objects in the caller-owned store, not only expected route IDs.
// Consecutive read events may coalesce. Compare unique accessed loose objects and encoded sizes.
unsafe extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const i8, mask: u32) -> i32;
}
struct AccessWatch(File);
impl AccessWatch {
    fn new(objects: &Path) -> Result<Self> {
        let path = CString::new(objects.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // Linux O_NONBLOCK | O_CLOEXEC. Sole ownership transfers to File on success.
        let fd = unsafe { inotify_init1(0o4000 | 0o2000000) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe { inotify_add_watch(file.as_raw_fd(), path.as_ptr(), 1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
    fn observed(mut self) -> Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        let mut buffer = [0u8; 32768];
        loop {
            let n = match self.0.read(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            need(n > 0, "unexpected inotify EOF")?;
            let mut at = 0;
            while at < n {
                need(at + 16 <= n, "incomplete inotify header")?;
                let mask = u32::from_ne_bytes(buffer[at + 4..at + 8].try_into().unwrap());
                let len = u32::from_ne_bytes(buffer[at + 12..at + 16].try_into().unwrap()) as usize;
                need(
                    mask == 1 && len > 0 && at + 16 + len <= n,
                    "unexpected inotify event, queue overflow or partial name",
                )?;
                let bytes = &buffer[at + 16..at + 16 + len];
                let end = bytes
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| io::Error::other("unterminated inotify name"))?;
                let id = std::str::from_utf8(&bytes[..end]).map_err(io::Error::other)?;
                need(
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "unexpected object filename read",
                )?;
                ids.insert(id.to_owned());
                at += 16 + len;
            }
        }
        Ok(ids)
    }
    fn verify(self, objects: &Path, op: &str, receipt: PageReceipt) -> Result<BTreeSet<String>> {
        let ids = self.observed()?;
        let mut bytes = 0u64;
        for id in &ids {
            let stat = fs::symlink_metadata(objects.join(id))?;
            need(stat.is_file(), "accessed object no longer regular")?;
            bytes += stat.len();
        }
        event(
            "access",
            &[
                ("operation", quote(op)),
                ("api_objects", receipt.objects.to_string()),
                ("api_encoded_bytes", receipt.encoded_bytes.to_string()),
                ("observed_unique_objects", ids.len().to_string()),
                ("observed_encoded_file_bytes", bytes.to_string()),
                (
                    "accessed_ids",
                    format!(
                        "[{}]",
                        ids.iter().map(|s| quote(s)).collect::<Vec<_>>().join(",")
                    ),
                ),
            ],
        );
        need(
            ids.len() as u64 == receipt.objects && bytes == receipt.encoded_bytes,
            "API receipt differs from independent IN_ACCESS census",
        )?;
        Ok(ids)
    }
}

fn native_reference(
    work: &Path,
    n: usize,
    payloads: &[Payload],
    store: &Store,
    dir: &DirRef,
    root: ObjectId,
    expected_projection: &str,
) -> Result<()> {
    let native = work.join("native");
    fs::create_dir(&native)?;
    for i in 0..n {
        let leaf = native.join(OsStr::from_bytes(&raw_name(i)));
        fs::write(&leaf, &payloads[i % payloads.len()].bytes)?;
        fs::set_permissions(leaf, fs::Permissions::from_mode(u32::from(mode(i))))?;
    }
    // Sorting is confined to this explicitly bounded independent native reference.
    let mut names = fs::read_dir(&native)?
        .map(|r| r.map(|e| e.file_name()))
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    let mut stream = Projection::new()?;
    let native_iter = names.into_iter().map(|name| -> Result<PagedEntry> {
        let path = native.join(&name);
        let st = fs::symlink_metadata(&path)?;
        need(st.is_file(), "native file missing")?;
        // Feed content via stdin so non-UTF-8/escaped path reporting never enters digest parsing.
        let digest = Command::new("sha256sum")
            .stdin(Stdio::from(File::open(&path)?))
            .output()?;
        need(digest.status.success(), "native sha256sum failed")?;
        let stdout = std::str::from_utf8(&digest.stdout).map_err(io::Error::other)?;
        let id = stdout
            .split_ascii_whitespace()
            .next()
            .ok_or_else(|| io::Error::other("missing native SHA-256"))?
            .parse::<ObjectId>()?;
        let e = PagedEntry {
            name: name.into_vec(),
            mode: (st.mode() & 0o7777) as u16,
            kind: PagedKind::File {
                object: id,
                len: st.len(),
            },
        };
        stream.push(&e)?;
        Ok(e)
    });
    let rebuilt = store_directory(store, native_iter)?;
    let (digest, rows, bytes) = stream.finish()?;
    need(
        rows == n as u64 && digest == expected_projection && rebuilt == *dir
            && store_root(store, 0o750, &rebuilt)? == root,
        "native-independent canonical directory/root mismatch",
    )?;
    event(
        "native_reference",
        &[
            ("performed", "true".into()),
            ("actual_native_regular_files", rows.to_string()),
            ("actual_native_file_bytes", bytes.to_string()),
            ("projection_sha256", quote(&digest)),
            ("generation", quote(&root.to_string())),
        ],
    );
    Ok(())
}

struct Params<'a> {
    store: &'a Store,
    objects: &'a Path,
    root: ObjectId,
    payloads: &'a [Payload],
    n: usize,
}
fn probe(
    p: &Params<'_>,
    tree: &PagedTree<'_>,
    op: &str,
    key: &[u8],
    expected: Option<usize>,
) -> Result<(BTreeSet<String>, PageReceipt)> {
    let watch = AccessWatch::new(p.objects)?;
    let got = tree.lookup(tree.root(), key)?;
    let ids = watch.verify(p.objects, op, got.receipt)?;
    need(
        got.receipt.objects >= 1 && got.receipt.objects <= u64::from(tree.root().level()) + 1,
        "lookup exceeded one tree route",
    )?;
    match (expected, got.value) {
        (Some(i), Some(row)) => same(&row, &entry(i, p.payloads))?,
        (None, None) => {}
        _ => return Err(io::Error::other("unexpected lookup result")),
    };
    event(
        "lookup",
        &[
            ("operation", quote(op)),
            ("name_hex", quote(&hex(key))),
            ("found", expected.is_some().to_string()),
        ],
    );
    Ok((ids, got.receipt))
}
fn routes(p: &Params<'_>, tree: &PagedTree<'_>, work: &Path) -> Result<()> {
    let (left, _) = probe(p, tree, "first", &raw_name(0), Some(0))?;
    probe(p, tree, "middle", &raw_name(p.n / 2), Some(p.n / 2))?;
    let last = raw_name(p.n - 1);
    let (right, budget) = probe(p, tree, "last", &last, Some(p.n - 1))?;
    let mut gap = raw_name(127);
    gap.push(b'!');
    probe(p, tree, "range_gap", &gap, None)?;
    probe(p, tree, "before_first", b"!", None)?;
    probe(p, tree, "after_last", b"zzz", None)?;
    let exact = PageReadLimits {
        max_objects: budget.objects,
        max_bytes: budget.encoded_bytes,
    };
    let bounded = PagedTree::open_local(p.store, p.root, exact)?;
    let result = bounded.lookup(bounded.root(), &last)?;
    need(result.value.is_some(), "missing exact-budget hit")?;
    for limits in [
        PageReadLimits {
            max_objects: budget.objects - 1,
            ..exact
        },
        PageReadLimits {
            max_bytes: budget.encoded_bytes - 1,
            ..exact
        },
    ] {
        let small = PagedTree::open_local(p.store, p.root, limits)?;
        need(
            matches!(small.lookup(small.root(),&last),Err(e) if e.kind()==io::ErrorKind::InvalidData),
            "short route budget returned a hit/miss instead of InvalidData",
        )?;
    }
    // Move one unique route object inside exclusively owned temporary storage. Restore on any outcome.
    let unrelated = right
        .difference(&left)
        .next()
        .ok_or_else(|| io::Error::other("no sibling-disjoint page observed"))?;
    let preserved = work.join("held-page");
    let source = p.objects.join(unrelated);
    fs::rename(&source, &preserved)?;
    let negative = (|| -> Result<()> {
        let fresh = PagedTree::open_local(p.store, p.root, PageReadLimits::default())?;
        probe(
            p,
            &fresh,
            "unaffected_with_missing_page",
            &raw_name(0),
            Some(0),
        )?;
        need(
            matches!(fresh.lookup(fresh.root(),&last),Err(e) if e.kind()==io::ErrorKind::NotFound),
            "affected branch did not return NotFound for missing page",
        )
    })();
    fs::rename(preserved, source)?;
    negative?;
    event(
        "controls",
        &[
            ("unrelated_page_id", quote(unrelated)),
            ("missing_page_restored", "true".into()),
            ("short_object_budget", quote("InvalidData")),
            ("short_byte_budget", quote("InvalidData")),
        ],
    );
    Ok(())
}
fn scan(tree: &PagedTree<'_>, p: &Params<'_>, batch: NonZeroUsize, expected: &str) -> Result<()> {
    let mut out = Projection::new()?;
    let mut at = 0usize;
    let mut cookie: Option<Vec<u8>> = None;
    let (mut batches, mut reads, mut encoded, mut largest) = (0u64, 0u64, 0u64, 0usize);
    let clock = Instant::now();
    loop {
        let response = tree.read_dir_after(tree.root(), cookie.as_deref(), batch)?;
        need(
            response.receipt.objects >= 1
                && response.receipt.objects <= u64::from(tree.root().level()) + 1,
            "list exceeded one route",
        )?;
        batches += 1;
        reads += response.receipt.objects;
        encoded += response.receipt.encoded_bytes;
        let page = response.value;
        let n = page.entries.len();
        largest = largest.max(n);
        need(
            n <= batch.get() && (n > 0 || page.eof),
            "unbounded or stalled batch",
        )?;
        if let (Some(prev), Some(first)) = (cookie.as_ref(), page.entries.first()) {
            need(
                first.name > *prev,
                "exclusive cookie repeated or went backwards",
            )?;
        }
        for row in &page.entries {
            need(at < p.n, "extra row")?;
            same(row, &entry(at, p.payloads))?;
            out.push(row)?;
            at += 1;
        }
        if n > 0 {
            need(
                page.last_name.as_ref() == page.entries.last().map(|e| &e.name),
                "cookie differs from last emitted name",
            )?;
        }
        if page.eof {
            break;
        }
        cookie = page.last_name;
    }
    let (digest, count, declared) = out.finish()?;
    need(
        count == p.n as u64 && digest == expected,
        "streamed projection/count mismatch",
    )?;
    let final_row = raw_name(p.n - 1);
    let eof = tree.read_dir_after(tree.root(), Some(&final_row), batch)?;
    need(
        eof.value.entries.is_empty() && eof.value.eof,
        "after-last cookie failed",
    )?;
    event(
        "iteration",
        &[
            ("actual_entries", count.to_string()),
            ("declared_regular_bytes", declared.to_string()),
            ("projection_sha256", quote(&digest)),
            ("batches", batches.to_string()),
            ("batch_limit", batch.to_string()),
            ("largest_batch", largest.to_string()),
            ("receipt_page_reads_including_repeats", reads.to_string()),
            (
                "receipt_encoded_bytes_including_repeats",
                encoded.to_string(),
            ),
            (
                "scan_and_verify_elapsed_ns",
                clock.elapsed().as_nanos().to_string(),
            ),
        ],
    );
    Ok(())
}
fn execute(work: &Path, o: &Options) -> Result<()> {
    let objects = work.join("store").join("objects");
    fs::create_dir_all(&objects)?;
    let store = Store::open(&objects)?;
    let pool = payloads();
    let mut input = Projection::new()?;
    let clock = Instant::now();
    let rows = (0..o.entries).map(|i| -> Result<PagedEntry> {
        let e = entry(i, &pool);
        input.push(&e)?;
        Ok(e)
    });
    let dir = store_directory(&store, rows)?;
    let root = store_root(&store, 0o750, &dir)?;
    let (digest, count, declared) = input.finish()?;
    let write_ns = clock.elapsed().as_nanos();
    need(
        dir.direct_entries() == o.entries as u64 && dir.direct_subdirs() == 0,
        "directory descriptor count mismatch",
    )?;
    let mut object_count = 0u64;
    let mut object_bytes = 0u64;
    let mut named_alloc = 0u64;
    for item in fs::read_dir(&objects)? {
        let st = fs::symlink_metadata(item?.path())?;
        need(st.is_file(), "unexpected store entry")?;
        object_count += 1;
        object_bytes += st.len();
        named_alloc += st.blocks() * 512;
    }
    for p in &pool {
        need(
            matches!(fs::symlink_metadata(objects.join(p.id.to_string())),Err(e) if e.kind()==io::ErrorKind::NotFound),
            "metadata-only store contains a payload",
        )?;
    }
    let mut levels = vec![o.entries.div_ceil(128) as u64];
    while *levels.last().unwrap() > 1 {
        levels.push(levels.last().unwrap().div_ceil(64));
    }
    need(object_count == 1 + levels.iter().sum::<u64>() &&
         levels.len() == usize::from(dir.level()) + 1, "stored object inventory differs from canonical page shape")?;
    event(
        "written",
        &[
            ("generation", quote(&root.to_string())),
            ("directory_top", quote(&dir.top().to_string())),
            ("level", dir.level().to_string()),
            ("canonical_page_counts_from_leaf", format!("{levels:?}")),
            ("metadata_records", count.to_string()),
            ("declared_regular_bytes", declared.to_string()),
            (
                "metadata_objects_including_generation",
                object_count.to_string(),
            ),
            ("metadata_object_file_bytes", object_bytes.to_string()),
            (
                "metadata_regular_file_st_blocks_bytes",
                named_alloc.to_string(),
            ),
            ("materialized_cas_payload_bodies", "0".into()),
            ("materialized_cas_payload_bytes", "0".into()),
            ("projection_sha256", quote(&digest)),
            ("write_and_project_ns", write_ns.to_string()),
            ("store", quote(&work.join("store").to_string_lossy())),
        ],
    );
    if o.native {
        native_reference(work, o.entries, &pool, &store, &dir, root, &digest)?;
    } else {
        event(
            "native_reference",
            &[
                ("performed", "false".into()),
                ("actual_native_regular_files", "0".into()),
                ("actual_native_file_bytes", "0".into()),
            ],
        );
    }
    let watch = AccessWatch::new(&objects)?;
    let started = Instant::now();
    let tree = PagedTree::open_local(&store, root, PageReadLimits::default())?;
    let opened = started.elapsed().as_nanos();
    let receipt = tree.open_receipt();
    let ids = watch.verify(&objects, "open_local", receipt)?;
    need(
        ids == BTreeSet::from([root.to_string()])
            && receipt.objects == 1
            && receipt.encoded_bytes == 59
            && tree.root() == &dir
            && tree.root_mode() == 0o750,
        "root-only authentication or directory identity mismatch",
    )?;
    need(
        matches!(PagedTree::open_local(&store,root,PageReadLimits{max_objects:1,max_bytes:58}),
               Err(e) if e.kind()==io::ErrorKind::InvalidData),
        "58-byte root budget did not reject",
    )?;
    event(
        "opened",
        &[
            ("open_elapsed_ns", opened.to_string()),
            ("encoded_bytes", receipt.encoded_bytes.to_string()),
            ("payloads_verified", "false".into()),
            ("whole_tree_verified_by_open", "false".into()),
        ],
    );
    let p = Params {
        store: &store,
        objects: &objects,
        root,
        payloads: &pool,
        n: o.entries,
    };
    routes(&p, &tree, work)?;
    scan(&tree, &p, o.batch, &digest)
}
fn main_run() -> Result<()> {
    let o = Options::parse()?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let work = o
        .parent
        .join(format!("casfs-paged-{}-{nonce:x}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&work)?;
    event(
        "recipe",
        &[
            ("entries", o.entries.to_string()),
            ("batch_limit", o.batch.to_string()),
            ("native_reference", o.native.to_string()),
            (
                "scope",
                quote("Flat local paged metadata records. No mount or payload-open measurement."),
            ),
        ],
    );
    let result = execute(&work, &o);
    if o.keep {
        event("workspace", &[("kept", quote(&work.to_string_lossy()))]);
    } else {
        fs::remove_dir_all(&work)?;
        event("workspace", &[("removed", "true".into())]);
    }
    result
}
fn main() {
    match main_run() {
        Ok(()) => event("finished", &[("passed", "true".into())]),
        Err(e) => {
            event(
                "finished",
                &[("passed", "false".into()), ("error", quote(&e.to_string()))],
            );
            std::process::exit(1)
        }
    }
}
