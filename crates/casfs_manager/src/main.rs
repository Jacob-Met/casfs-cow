mod checkpoint;
mod chunks;
mod allocation;
mod chunked;
mod control;
mod gc;
mod hydration;
mod journal;
mod metadata;
mod mounts;
mod paged;
mod process_memory;
mod references;
mod service;
mod snapshots;
mod storage;
mod trees;
mod workspace_bench;
mod typed_paged;
use casfs_core::{manifest::Manifest, ObjectId, Store};
use std::{
    collections::HashSet,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};
use casfs_cow::store_layout::{dir, init, layout, parent, sync, FORMAT};
const USAGE: &str = concat!(
    "casfs --version\n",
    "casfs runtime ROOT put PATH FILE|-\ncasfs runtime ROOT get PATH\n",
    "casfs runtime ROOT snapshot|verify|gc\n",
    "casfs runtime ROOT sync-from SOURCE_ROOT\n",
    "casfs init STORE\ncasfs put STORE FILE|-\ncasfs get STORE SHA256 [OUTPUT|-]\n",
    "casfs verify STORE SHA256\ncasfs fsck STORE [--expect DIGEST_LIST]\n",
    "casfs compact STORE\ncasfs push STORE GENERATION OBJECT_DIRECTORY\ncasfs pull STORE GENERATION OBJECT_DIRECTORY\n",
    "casfs allocation ROOT... [--max-entries N] [--max-depth N] [--max-filesystems N] [--max-issues N]\ncasfs fiemap FILE [--max-extents N] [--max-calls N] [--sync]\n",
    "casfs workspace-bench SOURCE_REPO NEW_RUN_DIR [--backend casfs|copy|reflink|overlay] [--workspaces N] [--jobs N] [--revision REV] [--timeout-seconds N] [--upper-parent DIR] [--cargo-command check|test] [--origin-cache-bytes N] [--read-ahead-bytes N --read-ahead-chunks N --read-ahead-workers N]\n",
    "casfs process-memory PID... [--expect PID:START_TICKS]...\n",
    "casfs chunked-push STORE GENERATION OBJECT_DIRECTORY\ncasfs chunked-pull STORE GENERATION OBJECT_DIRECTORY\n",
    "casfs chunked-push-roots STORE OBJECT_DIRECTORY ROOT...\ncasfs chunked-pull-roots STORE OBJECT_DIRECTORY ROOT...\n",
    "casfs restore STORE NEW_STORE [--expect DIGEST_LIST]\n",
    "casfs snapshot STORE DIRECTORY\ncasfs checkout STORE TREE_ID NEW_DIRECTORY\n",
    "casfs inspect STORE TREE_ID\ncasfs replay STORE TRACE_FILE NEW_PARENT\n",
    "casfs metadata STORE TREE_ID [--metadata-object-bytes BYTES] [--metadata-history-bytes BYTES]\n",
    "casfs paged-info STORE ROOT_ID [--page-max-objects N] [--page-max-bytes N]\n",
    "casfs chunk-page STORE CHUNKED_GENERATION [TYPED_LIMITS]\ncasfs chunk-paged-info STORE ROOT [--verify-data] [PAGE_LIMITS] [TYPED_LIMITS]\n",
    "casfs chunk-paged-lookup STORE ROOT PATH_HEX [PAGE_LIMITS]\ncasfs chunk-paged-list STORE ROOT [--directory PATH_HEX] [--from N] [--limit N] [PAGE_LIMITS]\n",
    "casfs chunk-paged-mount-ro STORE ROOT MOUNTPOINT [PAGE_LIMITS] [TYPED_MOUNT_LIMITS]\ncasfs chunk-paged-checkout STORE ROOT NEW_DIRECTORY [RESTORE_LIMITS]\n",
    "casfs chunk-paged-publish STORE NAME EXPECTED|- ROOT [TYPED_LIMITS]\ncasfs chunk-paged-ref STORE NAME [TYPED_LIMITS]\ncasfs chunk-paged-recover STORE NAME [TYPED_LIMITS]\n",
    "casfs wal-info JOURNAL_DIR [--wal-max-record-bytes N] [--wal-max-bytes N] [--wal-max-records N]\n",
    "casfs journal-mount-new STORE BASE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER JOURNAL_DIR [WAL_LIMITS]\n",
    "casfs journal-mount-resume STORE BASE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER JOURNAL_DIR --workspace HEX32 --epoch HEX32 [WAL_LIMITS]\n",
    "casfs journal-export STORE BASE_ID PRIVATE_TMPFS_UPPER JOURNAL_DIR --workspace HEX32 --epoch HEX32 [WAL_LIMITS] [--export-max-logical-bytes N]\n",
    "casfs journal-check STORE BASE_ID PRIVATE_TMPFS_UPPER JOURNAL_DIR --workspace HEX32 --epoch HEX32 [WAL_LIMITS]\n",
    "casfs checkpoint-info SIDECAR_FILE MANIFEST_FILE [--rows N] [--expected-sidecar SHA256]\n",
    "casfs paged-mount-ro STORE ROOT_ID MOUNTPOINT [--page-max-objects N] [--page-max-bytes N]\n",
    "casfs paged-lookup STORE ROOT_ID NAME_HEX [--page-max-objects N] [--page-max-bytes N]\n",
    "casfs paged-list STORE ROOT_ID [--after-name NAME_HEX] [--limit N] [--page-max-objects N] [--page-max-bytes N]\n",
    "casfs cache-seed ORIGIN_STORE TREE_ID NEW_CACHE\n",
    "casfs chunked-cache-seed ORIGIN_STORE GENERATION NEW_LOCAL_STORE\n",
    "casfs chunk-put STORE FILE|-\ncasfs chunk-info STORE RECIPE_ID\ncasfs chunk-read STORE RECIPE_ID OFFSET LENGTH NEW_FILE\ncasfs chunk-verify STORE RECIPE_ID\n",
    "casfs chunkify STORE MANIFEST_ID [TARGET_STORE]\ncasfs chunked-copy SOURCE_STORE GENERATION TARGET_STORE [--publish NAME --expect EXPECTED|-]\ncasfs chunked-info STORE GENERATION [--verify-data]\ncasfs chunked-checkout STORE GENERATION NEW_DIRECTORY\ncasfs chunked-publish STORE NAME EXPECTED|- GENERATION\ncasfs chunked-ref STORE NAME\ncasfs chunked-recover STORE NAME\n",
    "casfs chunk-mount STORE GENERATION MOUNTPOINT PRIVATE_TMPFS_UPPER [--origin-store ORIGIN_STORE --origin-cache-dir PRIVATE_CACHE --origin-cache-bytes N] [--quota-bytes N] [--quota-inodes N] [--read-ahead-bytes N --read-ahead-chunks N --read-ahead-workers N]\ncasfs chunk-commit MOUNTPOINT PRIVATE_TMPFS_UPPER NAME EXPECTED|-\n",
    "casfs mount STORE TREE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER [--origin-store ORIGIN_STORE [--origin-coordination-dir PRIVATE_DIRECTORY | --origin-cache-dir PRIVATE_DIRECTORY --origin-cache-bytes BYTES]] [--metadata-object-bytes BYTES] [--metadata-history-bytes BYTES] [--quota-bytes N] [--quota-inodes N]\n",
    "casfs status MOUNTPOINT [PRIVATE_TMPFS_UPPER]\ncasfs unmount MOUNTPOINT [--if-mounted]\n",
    "casfs ref STORE NAME\ncasfs publish STORE NAME EXPECTED_OR_- NEXT_GENERATION\n",
    "casfs recover STORE NAME\n",
    "casfs commit MOUNTPOINT PRIVATE_TMPFS_UPPER NAME EXPECTED_OR_-\n",
    "casfs checkpoint STORE GENERATION\n",
    "casfs diff STORE LEFT_GENERATION RIGHT_GENERATION\n",
    "casfs merge STORE BASE_GENERATION OURS_GENERATION THEIRS_GENERATION [--publish REF --expect GENERATION_OR_-]\n",
    "casfs gc STORE [--json] [--apply] [--keep GENERATION] [--keep-paged ROOT] [--keep-chunks RECIPE] [--keep-chunked ROOT] [--keep-chunk-paged ROOT] [--max-objects N] [--max-metadata-bytes N]\n",
    "casfs fork STORE SOURCE_REF NEW_REF\n",
    "casfs rollback STORE NAME EXPECTED_GENERATION HISTORICAL_GENERATION\n",
    "casfs doctor STORE [--root GENERATION]... [--verify-data] [--max-roots N] [--max-objects N]\n",
    "casfs service-unit STORE GENERATION MOUNTPOINT PRIVATE_TMPFS_UPPER UNIT_FILE\n",
    "casfs reap MOUNTPOINT PRIVATE_TMPFS_UPPER\n",
);
fn invalid(s: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, s.into())
}

fn quoted(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < '\u{20}' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn hex(s: &OsStr) -> String {
    s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn line(s: &str) -> io::Result<()> {
    let o = io::stdout();
    let mut o = o.lock();
    o.write_all(s.as_bytes())?;
    o.write_all(b"\n")
}
fn id(s: &OsStr) -> io::Result<ObjectId> {
    ObjectId::from_str(s.to_str().ok_or_else(|| invalid("ASCII digest required"))?)
}
fn expected(a: &[OsString]) -> io::Result<Option<HashSet<ObjectId>>> {
    if a.is_empty() {
        return Ok(None);
    }
    if a.len() != 2 || a[0] != "--expect" {
        return Err(invalid("expected --expect DIGEST_LIST"));
    }
    let mut set = HashSet::new();
    let mut r = BufReader::new(File::open(&a[1])?);
    let mut s = String::new();
    loop {
        s.clear();
        let n = Read::by_ref(&mut r).take(67).read_line(&mut s)?;
        if n == 0 {
            break;
        }
        if n > 65 || (!s.ends_with('\n') && n > 64) {
            return Err(invalid("invalid digest list line length"));
        }
        if !set.insert(ObjectId::from_str(s.strip_suffix('\n').unwrap_or(&s))?) {
            return Err(invalid("duplicate digest"));
        }
    }
    Ok(Some(set))
}

fn fsck(p: &Path, expected: Option<&HashSet<ObjectId>>) -> io::Result<bool> {
    let r = casfs_cli::fsck(&layout(p)?, expected)?;
    let mut total = 0u64;
    let mut seen = HashSet::new();
    for e in &r.entries {
        let stat = if let Some(s) = &e.stat {
            let bytes = s
                .blocks
                .checked_mul(512)
                .ok_or_else(|| invalid("allocation overflow"))?;
            if seen.insert((s.dev, s.ino)) {
                total = total
                    .checked_add(bytes)
                    .ok_or_else(|| invalid("allocation sum overflow"))?
            }
            format!(
                ",\"bytes\":{},\"device\":{},\"inode\":{},\"blocks_512\":{},\"physical_bytes\":{}",
                s.bytes, s.dev, s.ino, s.blocks, bytes
            )
        } else {
            String::new()
        };
        line(&format!(
            "{{\"schema\":\"casfs.fsck.v1\",\"name_hex\":{},\"kind\":{}{}}}",
            quoted(&hex(&e.name)),
            quoted(e.kind.as_str()),
            stat
        ))?;
    }
    let clean = r.is_clean();
    line(&format!("{{\"schema\":\"casfs.fsck.summary.v1\",\"clean\":{clean},\"entries\":{},\"unique_inode_physical_bytes\":{total}}}",r.entries.len()))?;
    Ok(clean)
}
fn restore(p: &Path, d: &Path, e: Option<&HashSet<ObjectId>>) -> io::Result<u64> {
    let o = layout(p)?;
    if parent(d).canonicalize()?.starts_with(p.canonicalize()?) {
        return Err(invalid("restore destination inside source store"));
    }
    fs::DirBuilder::new().mode(0o700).create(d)?;
    let n = casfs_cli::restore(&o, &d.join("objects"), e)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(d.join("FORMAT"))?;
    f.write_all(FORMAT)?;
    f.sync_all()?;
    sync(d)?;
    sync(parent(d))?;
    Ok(n)
}
struct Cleanup(Option<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}
fn export(s: &Store, id: ObjectId, p: &Path) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    let mut cleanup = Cleanup(Some(p.to_path_buf()));
    s.get_to(id, &mut f)?;
    f.sync_all()?;
    sync(parent(p))?;
    cleanup.0 = None;
    Ok(())
}

fn runtime_command(args: &[OsString]) -> io::Result<bool> {
    use casfs_cow::{CasFsRuntime, SyncLimits};
    let (root, rest) = args.split_first().ok_or_else(|| invalid(USAGE))?;
    let (command, operands) = rest.split_first().ok_or_else(|| invalid(USAGE))?;
    let op = command.to_str().ok_or_else(|| invalid(USAGE))?;
    match (op, operands.len()) {
        ("put", 2)
        | ("get", 1)
        | ("snapshot", 0)
        | ("verify", 0)
        | ("gc", 0)
        | ("sync-from", 1) => {}
        _ => return Err(invalid(USAGE)),
    }
    if op == "sync-from" {
        let src = CasFsRuntime::open_existing(Path::new(&operands[0]))?;
        let snap = src.snapshot()?;
        let mut rt = CasFsRuntime::mount(Path::new(root))?;
        let stats = rt.sync(
            &snap,
            SyncLimits {
                max_rounds: 65_536,
                metadata_bytes: 256 << 20,
                chunk_bytes: 1 << 30,
            },
        )?;
        line(&format!(
            "{{\"rounds\":{},\"chunks\":{},\"chunk_bytes\":{}}}",
            stats.rounds, stats.chunks, stats.chunk_bytes
        ))?;
        return Ok(true);
    }
    let mut rt = if op == "put" {
        CasFsRuntime::mount(Path::new(root))?
    } else {
        CasFsRuntime::open_existing(Path::new(root))?
    };
    match op {
        "put" => {
            let data = if operands[1] == "-" {
                let mut bytes = Vec::new();
                io::stdin().lock().read_to_end(&mut bytes)?;
                bytes
            } else {
                fs::read(&operands[1])?
            };
            line(&rt.write(operands[0].as_bytes(), &data)?.to_string())?;
        }
        "get" => io::stdout()
            .lock()
            .write_all(&rt.snapshot()?.read(operands[0].as_bytes())?)?,
        "snapshot" => line(&rt.snapshot()?.manifest_id.to_string())?,
        "verify" => rt.verify_store()?,
        "gc" => {
            let report = rt.collect()?;
            line(&format!(
                "{{\"deleted_objects\":{}}}",
                report.deleted_objects
            ))?;
        }
        _ => unreachable!(),
    }
    Ok(true)
}

fn run(a: &[OsString]) -> io::Result<bool> {
    let cmd = a
        .first()
        .and_then(|s| s.to_str())
        .ok_or_else(|| invalid(USAGE))?;
    if matches!(cmd, "--help" | "-h" | "help") && a.len() == 1 {
        line(USAGE)?;
        return Ok(true);
    }
    if matches!(cmd, "--version" | "-V") && a.len() == 1 {
        line(&format!("{{\"schema\":\"casfs.version.v1\",\"version\":\"{}\",\"revision\":\"{}\",\"target\":\"{}\",\"digest_backend\":\"{}\",\"experimental\":true}}",
            env!("CARGO_PKG_VERSION"), env!("CASFS_BUILD_REVISION"), env!("CASFS_BUILD_TARGET"),
            casfs_core::digest_backend_name()))?;
        return Ok(true);
    }
    if cmd == "runtime" { return runtime_command(&a[1..]); }
    match cmd {
        "chunk-page"|"chunk-paged-info"|"chunk-paged-lookup"|"chunk-paged-list"|"chunk-paged-mount-ro"|"chunk-paged-checkout"|"chunk-paged-publish"|"chunk-paged-ref"|"chunk-paged-recover" if a.len()>=3 => return typed_paged::run(cmd,Path::new(&a[1]),&a[2..]),
        "workspace-bench" if a.len() >= 3 => return workspace_bench::run(Path::new(&a[1]), Path::new(&a[2]), &a[3..]),
        "process-memory" => return process_memory::run(&a[1..]),
        "chunked-push-roots" => return storage::transfer_roots(storage::Direction::Push, &a[1..]),
        "chunked-pull-roots" => return storage::transfer_roots(storage::Direction::Pull, &a[1..]),
        _ => {}
    }
    let p = a.get(1).map(PathBuf::from).ok_or_else(|| invalid(USAGE))?;
    let _operation_lease = if matches!(cmd, "snapshot" | "checkpoint" | "publish" | "recover"
        | "fork" | "rollback" | "merge" | "replay" | "journal-export" | "journal-check"
        | "get" | "verify" | "fsck" | "restore" | "checkout" | "inspect" | "metadata"
        | "paged-info" | "paged-list" | "paged-lookup" | "doctor" | "diff"
        | "chunk-info" | "chunk-read" | "chunk-verify" | "chunkify" | "chunked-info"
        | "chunked-checkout" | "chunked-publish" | "chunked-ref" | "chunked-recover" | "chunked-copy") {
        Some(Store::open(layout(&p)?)?.mutation_lease()?)
    } else { None };
    match cmd {
        "allocation" => return allocation::inventory(&a[1..]),
        "fiemap" => return allocation::extents(&p, &a[2..]),
        "chunkify" | "chunked-copy" | "chunked-info" | "chunked-checkout" | "chunked-publish" | "chunked-ref" | "chunked-recover" => return chunked::run(cmd, &p, &a[2..]),
        "chunk-put" | "chunk-info" | "chunk-read" | "chunk-verify" => chunks::run(cmd, &p, &a[2..])?,
        "compact" if a.len() == 2 => storage::compact(&p)?,
        "push" if a.len() == 4 => storage::transfer(storage::Direction::Push, &p, id(&a[2])?, Path::new(&a[3]))?,
        "pull" if a.len() == 4 => storage::transfer(storage::Direction::Pull, &p, id(&a[2])?, Path::new(&a[3]))?,
        "chunked-push" if a.len() == 4 => storage::transfer_chunked(storage::Direction::Push, &p, id(&a[2])?, Path::new(&a[3]))?,
        "chunked-pull" if a.len() == 4 => storage::transfer_chunked(storage::Direction::Pull, &p, id(&a[2])?, Path::new(&a[3]))?,
        "gc" => return gc::run(&p, &a[2..]),
        "diff" if a.len() == 4 => return snapshots::diff(&p, id(&a[2])?, id(&a[3])?),
        "merge" if a.len() == 5 || (a.len() == 9 && a[5] == "--publish" && a[7] == "--expect") => {
            let publish = if a.len() == 9 {
                Some((references::name(&a[6])?, references::expected(&a[8])?))
            } else { None };
            return snapshots::merge(&p, id(&a[2])?, id(&a[3])?, id(&a[4])?, publish)
        },
        "fork" if a.len() == 4 => {
            return snapshots::fork(&p, references::name(&a[2])?, references::name(&a[3])?)
        }
        "rollback" if a.len() == 5 => {
            return snapshots::rollback(&p, references::name(&a[2])?, id(&a[3])?, id(&a[4])?)
        }
        "doctor" => return snapshots::doctor(&p, &a[2..]),
        "wal-info" => journal::inspect(&p, &a[2..])?,
        "checkpoint-info" if a.len() >= 3 => {
            checkpoint::info(&p, Path::new(&a[2]), &a[3..])?;
        }
        "journal-mount-new" | "journal-mount-resume" if a.len() >= 6 => {
            journal::mount(&p, id(&a[2])?, Path::new(&a[3]), Path::new(&a[4]),
                Path::new(&a[5]), &a[6..], cmd == "journal-mount-resume")?;
        }
        "journal-export" if a.len() >= 5 => {
            journal::export(&p, id(&a[2])?, Path::new(&a[3]),
                Path::new(&a[4]), &a[5..])?;
        }
        "journal-check" if a.len() >= 5 => {
            journal::check(&p, id(&a[2])?, Path::new(&a[3]),
                Path::new(&a[4]), &a[5..])?;
        }
        "cache-seed" if a.len() == 4 => {
            line(&hydration::seed(&p, id(&a[2])?, Path::new(&a[3]))?)?;
        }
        "chunked-cache-seed" if a.len() == 4 => {
            line(&hydration::seed_chunked(&p, id(&a[2])?, Path::new(&a[3]))?)?;
        }
        "metadata" if a.len() >= 3 => {
            let store = Store::open(layout(&p)?)?;
            metadata::inspect(&store, id(&a[2])?, &a[3..])?;
        }
        "paged-info" | "paged-lookup" | "paged-list" if a.len() >= 3 => {
            paged::execute(cmd, &p, id(&a[2])?, &a[3..])?;
        }
        "paged-mount-ro" if a.len() >= 4 => {
            paged::mount(&p, id(&a[2])?, Path::new(&a[3]), &a[4..])?;
        }
        "chunk-mount" if a.len() >= 5 => {
            let started = std::time::Instant::now();
            let options = hydration::chunked_mount_options(&a[5..])?;
            let store = hydration::open(&p, &options, Path::new(&a[3]), Path::new(&a[4]))?;
            let root = id(&a[2])?;
            let _pin = casfs_cli::gc::LivePin::new(&p, &store, casfs_cli::gc::Root::ChunkedGeneration(root))?;
            let _origin_pin = if let Some(origin) = options.origin {
                let origin_store = Store::open(layout(origin)?)?;
                Some(casfs_cli::gc::LivePin::new(origin, &origin_store, casfs_cli::gc::Root::ChunkedGeneration(root))?)
            } else { None };
            let tree = casfs_core::chunked_generation::ChunkedGeneration::load(&store, root)?;
            mounts::mount_chunked(&p, store.clone(), &tree, root, Path::new(&a[3]), Path::new(&a[4]), started, options.quota, options.read_ahead)?;
            if options.origin.is_some() {
                line(&hydration::event(&store, root, "stopped", started.elapsed().as_nanos()))?;
            }
            line(&format!("{{\"schema\":\"casfs.chunked.mount.v1\",\"phase\":\"stopped\",\"generation\":\"{root}\"}}"))?;
        }
        "mount" if a.len() >= 5 => {
            let started = std::time::Instant::now();
            let options = hydration::mount_options(&a[5..])?;
            let origin = options.origin;
            let store = hydration::open(&p, &options,
                Path::new(&a[3]), Path::new(&a[4]))?;
            let root_id = id(&a[2])?;
            let _pin = casfs_cli::gc::LivePin::new(&p, &store, casfs_cli::gc::Root::Manifest(root_id))?;
            let _origin_pin = if let Some(origin) = origin {
                let origin_store = Store::open(layout(origin)?)?;
                Some(casfs_cli::gc::LivePin::new(origin, &origin_store, casfs_cli::gc::Root::Manifest(root_id))?)
            } else { None };
            let (tree, metadata) = metadata::load(&store, root_id, options.metadata_limits)?;
            mounts::mount(
                &p,
                store.clone(),
                &tree,
                root_id,
                Path::new(&a[3]),
                Path::new(&a[4]),
                started,
                &metadata,
                options.quota,
            )?;
            if origin.is_some() {
                line(&hydration::event(
                    &store,
                    root_id,
                    "stopped",
                    started.elapsed().as_nanos(),
                ))?;
            }
            line(&format!("{{\"schema\":\"casfs.mount.lifecycle.v1\",\"state\":\"stopped\",\"tree\":\"{root_id}\"}}"))?;
        }
        "status" if a.len() == 2 => return mounts::status(&p),
        "status" if a.len() == 3 => return control::status(&p, Path::new(&a[2])),
        "reap" if a.len() == 3 => return mounts::reap(&p, Path::new(&a[2])),
        "service-unit" if a.len() == 6 => {
            return service::generate(
                &p,
                id(&a[2])?,
                Path::new(&a[3]),
                Path::new(&a[4]),
                Path::new(&a[5]),
            );
        }
        "ref" if a.len() == 3 => return references::inspect(&p, references::name(&a[2])?),
        "recover" if a.len() == 3 => return references::recover(&p, references::name(&a[2])?),
        "publish" if a.len() == 5 => {
            return references::publish(
                &p,
                references::name(&a[2])?,
                references::expected(&a[3])?,
                id(&a[4])?,
            )
        }
        "chunk-commit" if a.len() == 5 => {
            return control::commit_chunked(&p, Path::new(&a[2]), references::name(&a[3])?, references::expected(&a[4])?);
        }
        "commit" if a.len() == 5 => {
            return control::commit(
                &p,
                Path::new(&a[2]),
                references::name(&a[3])?,
                references::expected(&a[4])?,
            )
        }
        "checkpoint" if a.len() == 3 => {
            let store = Store::open(layout(&p)?)?;
            let manifest = Manifest::load(&store, id(&a[2])?)?;
            line(&manifest.store(&store)?.to_string())?;
        }
        "unmount" if a.len() == 2 => {
            mounts::unmount(&p)?;
            line("{\"schema\":\"casfs.mount.lifecycle.v1\",\"state\":\"unmounted\"}")?;
        }
        "unmount" if a.len() == 3 && a[2] == "--if-mounted" => {
            let changed = mounts::unmount_if_present(&p)?;
            line(&format!("{{\"schema\":\"casfs.mount.lifecycle.v1\",\"state\":\"unmounted\",\"changed\":{changed}}}"))?;
        }
        "init" if a.len() == 2 => {
            init(&p)?;
            line("{\"schema\":\"casfs.cli.v1\",\"command\":\"init\",\"format\":\"casfs-cow.loose.v1\"}")?;
        }
        "put" if a.len() == 3 => {
            let s = Store::open(layout(&p)?)?;
            let id = if a[2] == "-" {
                s.put_reader(io::stdin().lock())?
            } else {
                s.put_reader(File::open(&a[2])?)?
            };
            line(&id.to_string())?;
        }
        "get" if a.len() == 3 || a.len() == 4 => {
            let s = Store::open(layout(&p)?)?;
            let id = id(&a[2])?;
            if a.len() == 3 || a[3] == "-" {
                let o = io::stdout();
                s.get_to(id, o.lock())?;
            } else {
                export(&s, id, Path::new(&a[3]))?;
            }
        }
        "verify" if a.len() == 3 => {
            let s = Store::open(layout(&p)?)?;
            let id = id(&a[2])?;
            let bytes = s.verify(id)?;
            line(&format!("{{\"schema\":\"casfs.cli.v1\",\"command\":\"verify\",\"id\":\"{id}\",\"bytes\":{bytes}}}"))?;
        }
        "fsck" => return fsck(&p, expected(&a[2..])?.as_ref()),
        "restore" if a.len() >= 3 => {
            let count = restore(&p, Path::new(&a[2]), expected(&a[3..])?.as_ref())?;
            line(&format!(
                "{{\"schema\":\"casfs.cli.v1\",\"command\":\"restore\",\"objects\":{count}}}"
            ))?;
        }
        "snapshot" if a.len() == 3 => {
            let store = Store::open(layout(&p)?)?;
            trees::check_capture_roots(&p, Path::new(&a[2]))?;
            let tree = Manifest::capture(&store, Path::new(&a[2]))?;
            line(&tree.store(&store)?.to_string())?;
        }
        "checkout" if a.len() == 4 => {
            let store = Store::open(layout(&p)?)?;
            trees::check_destination(&p, Path::new(&a[3]))?;
            let root_id = id(&a[2])?;
            let tree = Manifest::load(&store, root_id)?;
            tree.restore_new(&store, Path::new(&a[3]))?;
            line(&format!(
                "{{\"schema\":\"casfs.checkout.v1\",\"tree\":\"{root_id}\",\"entries\":{}}}",
                tree.entries().len()
            ))?;
        }
        "inspect" if a.len() == 3 => {
            let store = Store::open(layout(&p)?)?;
            trees::inspect(&store, id(&a[2])?)?;
        }
        "replay" if a.len() == 4 => {
            let store = Store::open(layout(&p)?)?;
            trees::check_destination(&p, Path::new(&a[3]))?;
            let trace = casfs_cli::replay::parse_trace(BufReader::new(File::open(&a[2])?))?;
            let report = casfs_cli::replay::replay(&store, &trace, Path::new(&a[3]))?;
            line(&report.to_json())?;
            return Ok(report.passed);
        }
        _ => return Err(invalid(USAGE)),
    }
    Ok(true)
}
fn error_record(e: &io::Error) -> String {
    if let Some(remote) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<control::RemoteError>())
    {
        return remote.0.clone();
    }
    let errno = e
        .raw_os_error()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "null".into());
    format!(
        "{{\"schema\":\"casfs.error.v1\",\"kind\":{},\"errno\":{errno},\"message\":{}}}",
        quoted(&format!("{:?}", e.kind())),
        quoted(&e.to_string())
    )
}
fn main() -> ExitCode {
    let a: Vec<_> = env::args_os().skip(1).collect();
    match run(&a) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}", error_record(&error));
            ExitCode::from(2)
        }
    }
}
