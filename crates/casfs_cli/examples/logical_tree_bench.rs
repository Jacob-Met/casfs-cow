//! Benchmark bounded, duplicate-content V1 generations through a real local-origin mount.
#[path = "logical_tree_bench/proc_memory.rs"]
mod proc_memory;

use casfs_core::manifest::{Entry, EntryKind, Manifest};
use casfs_core::{ObjectId, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, File};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs, io};
const SHARD: usize = 256;
const LIMIT: usize = 131072;
type Result<T> = io::Result<T>;
fn check(ok: bool, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
// Command output is quoted verbatim. Subobjects originate only from local encoders.
#[derive(Default)]
struct Fields(BTreeMap<&'static str, String>);
impl Fields {
    fn n(&mut self, k: &'static str, v: impl std::fmt::Display) {
        self.0.insert(k, v.to_string());
    }
    fn s(&mut self, k: &'static str, v: &str) {
        self.0.insert(k, quote(v));
    }
    fn obj(&mut self, k: &'static str, v: Fields) {
        self.0.insert(k, v.json());
    }
    fn json(self) -> String {
        let v: Vec<_> = self
            .0
            .into_iter()
            .map(|(k, v)| format!("{}:{v}", quote(k)))
            .collect();
        format!("{{{}}}", v.join(","))
    }
}
struct Recipe {
    binary: PathBuf,
    revision: String,
    files: usize,
    unique: usize,
    size: usize,
    plan: bool,
}
impl Recipe {
    fn parse(args: &[String]) -> Result<Self> {
        let bin = args
            .first()
            .ok_or_else(|| io::Error::other("expected casfs binary path"))?;
        let mut r = Self {
            binary: bin.into(),
            revision: String::new(),
            files: 4096,
            unique: 8,
            size: 1 << 20,
            plan: false,
        };
        let mut opts = args[1..].iter();
        let mut seen = BTreeSet::new();
        while let Some(key) = opts.next() {
            check(seen.insert(key), "duplicate option")?;
            if key == "--plan" {
                r.plan = true;
                continue;
            }
            let v = opts
                .next()
                .ok_or_else(|| io::Error::other("missing option value"))?;
            let num = || v.parse::<usize>().map_err(io::Error::other);
            match key.as_str() {
                "--revision" => r.revision = v.clone(),
                "--files" => r.files = num()?,
                "--unique" => r.unique = num()?,
                "--payload-bytes" => r.size = num()?,
                _ => return Err(io::Error::other(format!("unknown {key}"))),
            }
        }
        check(
            r.revision.len() == 40
                && r.revision
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "expected full revision",
        )?;
        check(
            r.files > 0 && r.files <= LIMIT && r.files + r.files.div_ceil(SHARD) <= LIMIT,
            "V1 cap is 131072 entries including dirs",
        )?;
        check(
            r.unique > 0
                && r.unique <= r.files
                && r.unique <= 256
                && (8..=8 << 20).contains(&r.size)
                && r.unique * r.size <= 256 << 20,
            "unique payload count or size out of bounds",
        )?;
        Ok(r)
    }
    fn fields(&self) -> Fields {
        let mut f = Fields::default();
        f.n("regular_files", self.files);
        f.n("directories", self.files.div_ceil(SHARD));
        f.n("manifest_entries", self.files + self.files.div_ceil(SHARD));
        f.n("unique_payload_objects", self.unique);
        f.n("payload_bytes", self.size);
        f.n("logical_file_bytes", self.files as u64 * self.size as u64);
        f.n("planned_unique_payload_bytes", self.unique * self.size);
        f.n("v1_entry_limit", LIMIT);
        f.s(
            "layout",
            "Independent regular file names cyclically reference deterministic dense objects",
        );
        f
    }
}
fn payload(i: usize, size: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(size);
    data.extend_from_slice(&(i as u64).to_le_bytes());
    let mut state = i as u64;
    while data.len() < size {
        state = state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = (state ^ (state >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        let word = (z ^ (z >> 31)).to_le_bytes();
        data.extend_from_slice(&word[..(size - data.len()).min(8)])
    }
    data
}
fn group(i: usize) -> String {
    format!("d{:05}", i / SHARD)
}
fn leaf(i: usize) -> String {
    format!("f{:03}", i % SHARD)
}
fn name(i: usize) -> String {
    format!("{}/{}", group(i), leaf(i))
}
fn run(c: &mut Command) -> Result<String> {
    let o = Command::new("timeout")
        .args(["-k", "2", "20"])
        .arg(c.get_program())
        .args(c.get_args())
        .output()?;
    check(
        o.status.success(),
        &format!(
            "{} exit {:?}: {}",
            c.get_program().to_string_lossy(),
            o.status.code(),
            String::from_utf8_lossy(&o.stderr)
        ),
    )?;
    String::from_utf8(o.stdout)
        .map(|s| s.trim_end().into())
        .map_err(io::Error::other)
}
fn cli(b: &Path, a: &str) -> Command {
    let mut c = Command::new(b);
    c.arg(a);
    c
}
fn mkdir(p: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(p)
}
// Extract unique scalar fields only from compact CASFS version/status rows; retain raw output too.
fn field<'a>(s: &'a str, k: &str) -> Result<&'a str> {
    let key = format!("\"{k}\":");
    let mut hits = s.match_indices(&key);
    let start = hits
        .next()
        .ok_or_else(|| io::Error::other(format!("missing {k}")))?
        .0
        + key.len();
    check(hits.next().is_none(), "ambiguous CLI field")?;
    Ok(s[start..].split([',', '}']).next().unwrap_or("").trim())
}
fn num(s: &str, k: &str) -> Result<u64> {
    field(s, k)?.parse().map_err(io::Error::other)
}
struct Inventory {
    ids: BTreeSet<String>,
    bytes: u64,
    allocated: u64,
}
fn inventory(objects: &Path) -> Result<Inventory> {
    let mut n = Inventory {
        ids: BTreeSet::new(),
        bytes: 0,
        allocated: fs::metadata(objects)?.blocks() * 512,
    };
    for e in fs::read_dir(objects)? {
        let e = e?;
        let st = fs::symlink_metadata(e.path())?;
        check(st.is_file(), "unexpected nonregular object")?;
        let id = e
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("invalid object name"))?;
        check(
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "unexpected object name",
        )?;
        n.ids.insert(id);
        n.bytes += st.len();
        n.allocated += st.blocks() * 512;
    }
    Ok(n)
}
struct Fixture {
    generation: ObjectId,
    ids: Vec<ObjectId>,
    origin: PathBuf,
}
fn prepare(r: &Recipe, work: &Path, f: &mut Fields) -> Result<Fixture> {
    let origin = work.join("origin");
    run(cli(&r.binary, "init").arg(&origin))?;
    let objects = origin.join("objects");
    let store = Store::open(&objects)?;
    let mut ids = Vec::new();
    let mut materialized = 0;
    for i in 0..r.unique {
        let id = store.put(&payload(i, r.size))?;
        let path = objects.join(id.to_string());
        let st = fs::metadata(&path)?;
        check(
            st.is_file() && st.len() == r.size as u64,
            "materialized payload size mismatch",
        )?;
        let hash = run(Command::new("sha256sum").arg(&path))?;
        check(
            hash.split_ascii_whitespace().next() == Some(id.to_string().as_str()),
            "origin sha256sum differs",
        )?;
        materialized += st.len();
        ids.push(id);
    }
    check(
        ids.iter().collect::<BTreeSet<_>>().len() == r.unique,
        "payload IDs collide",
    )?;
    let mut entries = Vec::with_capacity(r.files + r.files.div_ceil(SHARD));
    for i in 0..r.files {
        if i % SHARD == 0 {
            entries.push(Entry {
                path: group(i).into_bytes(),
                kind: EntryKind::Directory { mode: 0o755 },
            });
        }
        entries.push(Entry {
            path: name(i).into_bytes(),
            kind: EntryKind::Regular {
                mode: 0o444,
                id: ids[i % r.unique],
            },
        });
    }
    let generation = Manifest::from_entries(0o755, entries)?.store(&store)?;
    let inv = inventory(&objects)?;
    check(
        inv.ids.len() == ids.len() + 1 && inv.ids.contains(&generation.to_string()),
        "unexpected origin inventory",
    )?;
    f.n("materialized_origin_payload_bytes", materialized);
    f.n("origin_named_allocated_bytes", inv.allocated);
    f.n(
        "manifest_encoded_bytes",
        fs::metadata(objects.join(generation.to_string()))?.len(),
    );
    f.s("generation", &generation.to_string());
    f.s("probe_path", &name(r.files / 2));
    f.s(
        "probe_payload_sha256",
        &ids[(r.files / 2) % r.unique].to_string(),
    );
    Ok(Fixture {
        generation,
        ids,
        origin,
    })
}
fn mount_id_in(table: &str, path: &Path) -> Result<Option<u64>> {
    let mut matched = None;
    for line in table.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| io::Error::other("bad mountinfo"))?;
        if left.split_ascii_whitespace().nth(4) == path.to_str() {
            check(matched.is_none(), "ambiguous mount stack at owned point")?;
            matched = Some((left, right));
        }
    }
    let Some((left, right)) = matched else { return Ok(None) };
    check(
        right.split_ascii_whitespace().next() == Some("fuse.casfs-cow"),
        "unexpected filesystem",
    )?;
    let id = left.split_ascii_whitespace().next().unwrap_or("").parse().map_err(io::Error::other)?;
    Ok(Some(id))
}

fn mount_id(path: &Path) -> Result<Option<u64>> {
    mount_id_in(&fs::read_to_string("/proc/self/mountinfo")?, path)
}

#[cfg(test)]
mod mountinfo_tests {
    use super::*;

    #[test]
    fn only_a_single_casfs_mount_can_be_selected() {
        let point = Path::new("/test/mount");
        let first = "41 30 0:71 / /test/mount rw - fuse.casfs-cow casfs-cow rw";
        let second = "48 41 0:82 / /test/mount rw - fuse.casfs-cow casfs-cow rw";
        let foreign = "49 30 0:90 / /test/mount rw - tmpfs tmpfs rw";
        assert_eq!(mount_id_in("", point).unwrap(), None);
        assert_eq!(mount_id_in(first, point).unwrap(), Some(41));
        assert!(mount_id_in(foreign, point).is_err());
        for (lower, upper) in [(first, second), (first, foreign), (foreign, first)] {
            let err = mount_id_in(&format!("{lower}\n{upper}"), point).unwrap_err();
            assert!(err.to_string().contains("ambiguous mount stack"));
        }
    }
}

struct Mounted<'a> {
    r: &'a Recipe,
    f: &'a Fixture,
    cache: PathBuf,
    point: PathBuf,
    upper: PathBuf,
    mid: u64,
    pid: u32,
    memory: proc_memory::Observer,
}
impl Mounted<'_> {
    fn observe(&self, row: &mut Fields) -> Result<Inventory> {
        row.obj("daemon_memory_after", self.memory.sample());
        let raw = run(cli(&self.r.binary, "status")
            .arg(&self.point)
            .arg(&self.upper))?;
        check(
            field(&raw, "generation")? == quote(&self.f.generation.to_string())
                && field(&raw, "responsive")? == "true"
                && field(&raw, "mounted")? == "true"
                && num(&raw, "daemon_pid")? == self.pid as u64
                && num(&raw, "mount_id")? == self.mid
                && mount_id(&self.point)? == Some(self.mid),
            "live status identity mismatch",
        )?;
        let inv = inventory(&self.cache.join("objects"))?;
        row.s("status", &raw);
        row.n("cache_objects", inv.ids.len());
        row.n("cache_bytes", inv.bytes);
        row.n("origin_gets", num(&raw, "origin_gets")?);
        row.n("fetched_bytes", num(&raw, "fetched_bytes")?);
        Ok(inv)
    }
    fn listing(
        &self,
        path: &Path,
        want: BTreeSet<String>,
        label: &'static str,
        ops: &mut Fields,
    ) -> Result<()> {
        let t = Instant::now();
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(path)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("unexpected filename"))?;
            check(names.insert(name), "duplicate directory entry")?;
        }
        let mut row = Fields::default();
        row.n("elapsed_ns", t.elapsed().as_nanos());
        row.n("names", names.len());
        self.observe(&mut row)?;
        ops.obj(label, row);
        check(names == want, "directory contents differ")
    }
    fn probes(&self, metadata: bool, ops: &mut Fields) -> Result<()> {
        let i = self.r.files / 2;
        let p = self.point.join(name(i));
        if metadata {
            let expected = (0..self.r.files).step_by(SHARD).map(group).collect();
            self.listing(&self.point, expected, "root_readdir", ops)?;
            let base = i / SHARD * SHARD;
            let expected = (base..(base + SHARD).min(self.r.files)).map(leaf).collect();
            self.listing(&self.point.join(group(i)), expected, "shard_readdir", ops)?;
            let t = Instant::now();
            let st = fs::metadata(&p)?;
            let mut stat = Fields::default();
            stat.n("elapsed_ns", t.elapsed().as_nanos());
            stat.n("size", st.len());
            self.observe(&mut stat)?;
            ops.obj("regular_stat", stat);
            check(
                st.is_file() && st.len() == self.r.size as u64,
                "regular stat differs",
            )?;
        }
        let expected = payload(i % self.r.unique, self.r.size);
        let mut read = Fields::default();
        let mut data = Vec::with_capacity(self.r.size);
        let start = Instant::now();
        let mut file = File::open(&p)?;
        read.n("open_ns", start.elapsed().as_nanos());
        let mut first = [0u8; 1];
        file.read_exact(&mut first)?;
        read.n("demand_to_first_byte_ns", start.elapsed().as_nanos());
        data.push(first[0]);
        file.take(self.r.size as u64).read_to_end(&mut data)?;
        read.n("elapsed_ns", start.elapsed().as_nanos());
        let matches = data == expected;
        read.n("content_matches", matches);
        if matches {
            read.n("verified_bytes", data.len());
        }
        let inv = self.observe(&mut read)?;
        let id = self.f.ids[i % self.r.unique];
        let cache_match = inv.ids.contains(&id.to_string());
        let only_demand =
            !metadata && inv.ids == BTreeSet::from([id.to_string(), self.f.generation.to_string()]);
        let good_cold = metadata
            || (only_demand
                && read.0["origin_gets"] == "1"
                && read.0["fetched_bytes"] == self.r.size.to_string());
        ops.obj("read", read);
        check(
            matches && cache_match && good_cold,
            "first-demand data/cache/counters differ",
        )
    }
}

fn phase(
    r: &Recipe,
    f: &Fixture,
    work: &Path,
    upper_root: &Path,
    kind: &str,
    report: &mut Fields,
) -> Result<()> {
    let base = work.join(kind);
    mkdir(&base)?;
    let cache = base.join("cache");
    let point = base.join("point");
    let upper = upper_root.join(kind);
    mkdir(&point)?;
    mkdir(&upper)?;
    let gen = f.generation.to_string();
    let seed = run(cli(&r.binary, "cache-seed")
        .arg(&f.origin)
        .arg(&gen)
        .arg(&cache))?;
    report.s("seed", &seed);
    let seed_ids = BTreeSet::from([gen.clone()]);
    check(
        inventory(&cache.join("objects"))?.ids == seed_ids,
        "cache seed includes payloads",
    )?;
    let stdout = base.join("mount.log");
    let stderr = base.join("mount.err");
    let mut cmd = cli(&r.binary, "mount");
    cmd.arg(&cache)
        .arg(&gen)
        .arg(&point)
        .arg(&upper)
        .arg("--origin-store")
        .arg(&f.origin)
        .stdout(Stdio::from(File::create(&stdout)?))
        .stderr(Stdio::from(File::create(&stderr)?));
    let clock = Instant::now();
    let mut proc = cmd.spawn()?;
    let mut seen = None;
    let mut ops = Fields::default();
    let measured = (|| {
        loop {
            check(proc.try_wait()?.is_none(), "mount exited before readiness")?;
            if let Some(id) = mount_id(&point)? {
                if seen.is_none() {
                    seen = Some(id);
                    report.n("kernel_visible_ns", clock.elapsed().as_nanos());
                }
                check(seen == Some(id), "mount identity changed during startup")?;
                if upper.join(".casfs-control.sock").exists() {
                    break;
                }
            }
            check(
                clock.elapsed() < Duration::from_secs(25),
                "mount readiness timeout",
            )?;
            sleep(Duration::from_millis(1));
        }
        let mut mount = Mounted {
            r,
            f,
            cache,
            point: point.clone(),
            upper: upper.clone(),
            mid: seen.unwrap(),
            pid: proc.id(),
            memory: proc_memory::Observer::new(proc.id(), clock),
        };
        // Bind readiness to a completed responsive control RPC, before post-readiness inventory.
        let raw = run(cli(&r.binary, "status").arg(&point).arg(&upper))?;
        let ready = clock.elapsed().as_nanos();
        check(
            field(&raw, "responsive")? == "true"
                && num(&raw, "mount_id")? == mount.mid
                && field(&raw, "generation")? == quote(&gen)
                && num(&raw, "daemon_pid")? == proc.id() as u64,
            "wrong ready mount",
        )?;
        report.n("ready_ns", ready);
        report.n("mount_id", mount.mid);
        report.n("daemon_pid", mount.pid);
        report.s("status_at_ready", &raw);
        report.obj("daemon_memory_at_ready", mount.memory.at_ready());
        check(
            num(&raw, "origin_gets")? == 0
                && num(&raw, "fetched_bytes")? == 0
                && inventory(&mount.cache.join("objects"))?.ids == seed_ids,
            "cold seed hydrated before demand",
        )?;
        mount.probes(kind == "metadata", &mut ops)
    })();
    report.obj("operations", ops);
    let close = teardown(&r.binary, &point, &mut proc, seen, report);
    let lifecycle = fs::read_to_string(stdout)?;
    report.s("daemon_stdout", &lifecycle);
    report.s("daemon_stderr", &fs::read_to_string(stderr)?);
    report.n("upper_entries_remaining", fs::read_dir(&upper)?.count());
    close?;
    startup_metadata(&lifecycle, r, f, proc.id(), report)?;
    check(
        fs::read_dir(&upper)?.next().is_none(),
        "upper not empty after unmount",
    )?;
    measured
}
// Pre-metadata CLI builds have no startup event. Preserve that absence explicitly.
fn startup_components(line: Option<&str>, timing: Option<(u64, u64)>) -> Result<Fields> {
    let mut fields = Fields::default();
    let mut observed = 0;
    let mut sum = 0u64;
    for key in ["mount_preflight_ns", "overlay_construct_ns", "fuse_control_ready_ns"] {
        if let Some(event) = line.filter(|event| event.contains(&format!("\"{key}\":"))) {
            let duration = num(event, key)?;
            sum = sum.checked_add(duration).ok_or_else(|| io::Error::other("startup duration overflow"))?;
            fields.n(key, duration);
            observed += 1;
        } else {
            fields.0.insert(key, "null".to_owned());
        }
    }
    if let Some((handler_ns, metadata_ns)) = timing {
        let accounted = sum.checked_add(metadata_ns)
            .ok_or_else(|| io::Error::other("combined startup duration overflow"))?;
        check(accounted <= handler_ns, "metadata and startup components exceed handler-to-ready duration")?;
    }
    fields.n("available", observed == 3);
    Ok(fields)
}

#[cfg(test)]
mod startup_timing_tests {
    use super::*;

    #[test]
    fn four_disjoint_intervals_fit_jointly() {
        let row = r#"{"mount_preflight_ns":15,"overlay_construct_ns":14,"fuse_control_ready_ns":12}"#;
        assert!(startup_components(Some(row), Some((100, 59))).is_ok());
        // Both metadata and the three-component subtotal fit separately, but their sum does not.
        assert!(startup_components(Some(row), Some((100, 60))).is_err());
        assert!(startup_components(Some(row), Some((u64::MAX, u64::MAX))).is_err());
        let old = startup_components(Some("{}"), Some((50, 50))).unwrap();
        assert_eq!(old.0["available"], "false");
        assert_eq!(old.0["overlay_construct_ns"], "null");
    }
}

fn startup_metadata(
    lifecycle: &str,
    recipe: &Recipe,
    fixture: &Fixture,
    pid: u32,
    report: &mut Fields,
) -> Result<()> {
    let mut records = lifecycle.lines().filter(|line| {
        field(line, "schema").ok() == Some("\"casfs.mount.startup.v1\"")
    });
    let first = records.next();
    report.n("startup_metadata_available", first.is_some());
    let Some(line) = first else {
        report.obj("daemon_startup_components", startup_components(None, None)?);
        return Ok(());
    };
    check(records.next().is_none(), "duplicate mount startup record")?;
    let (outer, metadata) = line.split_once("\"metadata\":").ok_or_else(|| io::Error::other("startup metadata missing"))?;
    check(field(outer, "generation")? == quote(&fixture.generation.to_string())
          && field(outer, "phase")? == "\"ready\"" && num(outer, "daemon_pid")? == u64::from(pid),
          "startup identity mismatch")?;
    let mut evidence = Fields::default();
    for key in ["objects", "encoded_bytes", "entries", "elapsed_ns", "max_object_bytes", "max_history_bytes"] {
        evidence.n(key, num(metadata, key)?);
    }
    let encoded = fs::metadata(fixture.origin.join("objects").join(fixture.generation.to_string()))?.len();
    check(num(metadata, "entries")? == (recipe.files + recipe.files.div_ceil(SHARD)) as u64
          && num(metadata, "objects")? == 1 && num(metadata, "encoded_bytes")? == encoded
          && num(metadata, "elapsed_ns")? <= num(outer, "elapsed_ns")?
          && field(metadata, "eager")? == "true" && field(metadata, "regular_payloads_requested")? == "false",
          "startup metadata disagrees with materialized V1 generation")?;
    evidence.n("eager", true);
    evidence.n("regular_payloads_requested", false);
    let startup_ns = num(outer, "elapsed_ns")?;
    report.n("daemon_startup_elapsed_ns", startup_ns);
    report.obj("daemon_startup_components", startup_components(Some(line), Some((startup_ns, num(metadata, "elapsed_ns")?)))?);
    report.obj("startup_metadata", evidence);
    Ok(())
}

fn teardown(
    binary: &Path,
    point: &Path,
    proc: &mut Child,
    seen: Option<u64>,
    report: &mut Fields,
) -> Result<()> {
    let removal: Result<()> = (|| {
        if let Some(id) = mount_id(point)? {
            check(Some(id) == seen, "refused to remove unbound mount")?;
            run(cli(binary, "unmount").arg(point))?;
        }
        Ok(())
    })();
    let clock = Instant::now();
    while proc.try_wait()?.is_none() && clock.elapsed() < Duration::from_secs(5) {
        sleep(Duration::from_millis(10))
    }
    if proc.try_wait()?.is_none() {
        proc.kill()?;
    }
    let status = proc.wait()?;
    let residual = mount_id(point)?.is_some();
    if let Some(code) = status.code() {
        report.n("daemon_exit", code);
    }
    report.n("residual_mount", residual);
    removal?;
    check(status.success() && !residual, "mount cleanup failed")
}
fn execute(r: &Recipe, report: &mut Fields) -> Result<()> {
    let binary_version = run(&mut cli(&r.binary, "--version"))?;
    check(
        field(&binary_version, "revision")? == quote(&r.revision),
        "binary revision mismatch",
    )?;
    report.s("binary_version", &binary_version);
    report.s(
        "binary_sha256",
        run(Command::new("sha256sum").arg(&r.binary))?
            .split_ascii_whitespace()
            .next()
            .unwrap_or(""),
    );
    report.s(
        "kernel",
        &fs::read_to_string("/proc/sys/kernel/osrelease")?.trim(),
    );
    let cpu = fs::read_to_string("/proc/cpuinfo")?;
    if let Some(model) = cpu.lines().find_map(|l| {
        l.strip_prefix("model name")
            .and_then(|s| s.split_once(':'))
            .map(|p| p.1.trim())
    }) {
        report.s("cpu_model", model);
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let id = format!("lb-{}-{nonce:x}", std::process::id());
    let work = Path::new("/tmp").join(&id);
    let upper = Path::new("/dev/shm").join(&id);
    mkdir(&work)?;
    if let Err(e) = mkdir(&upper) {
        fs::remove_dir(&work)?;
        return Err(e);
    }
    let result = (|| {
        let mut fields = r.fields();
        let prepared = prepare(r, &work, &mut fields);
        report.obj("fixture", fields);
        let fixture = prepared?;
        let mut phases = Fields::default();
        for kind in ["direct", "metadata"] {
            let mut observation = Fields::default();
            let measured = phase(r, &fixture, &work, &upper, kind, &mut observation);
            if let Err(e) = &measured {
                observation.s("error", &e.to_string());
            }
            phases.obj(kind, observation);
            if let Err(e) = measured {
                report.obj("phases", phases);
                return Err(e);
            }
        }
        report.obj("phases", phases);
        Ok(())
    })();
    let prefix = format!("{}/", work.display());
    let live = fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .any(|line| {
            line.split_ascii_whitespace()
                .nth(4)
                .is_some_and(|x| x.starts_with(&prefix))
        });
    if !live {
        fs::remove_dir_all(&work)?;
        fs::remove_dir_all(&upper)?;
    }
    report.n(
        "cleanup_complete",
        !live && !work.exists() && !upper.exists(),
    );
    check(!live, "owned mount remains; retained its paths")?;
    result
}
fn entry(args: &[String], report: &mut Fields) -> Result<()> {
    let inner = args
        .first()
        .is_some_and(|x| x == "--inside-private-namespace");
    let args = if inner { &args[1..] } else { args };
    let mut r = Recipe::parse(args)?;
    report.s("schema", "casfs.logical-tree-benchmark.v1");
    report.s("revision", &r.revision);
    report.obj("recipe", r.fields());
    report.s(
        "cold_scope",
        "Fresh CAS payload cache and daemon; kernel page caches are not flushed",
    );
    report.s("allocation_scope","origin_named_allocated_bytes = st_blocks*512 for the origin objects directory and its regular files");
    report.s("daemon_memory_scope", "Linux /proc/PID/status at responsive readiness and after each named operation, before teardown. VmRSS is the kernel resident-set reading; VmHWM is the process lifetime high-water reading at that instant. kB means 1024 bytes. These reads are non-atomic. No continuous sampling or post-cleanup observation.");
    report.n("poll_interval_ms", 1);
    report.n("measurement_attempted", !r.plan);
    if r.plan {
        return Ok(());
    }
    r.binary = r.binary.canonicalize()?;
    if inner {
        return execute(&r, report);
    }
    let status = Command::new("timeout")
        .args([
            "-k",
            "2",
            "120",
            "unshare",
            "-Urnm",
            "--propagation",
            "private",
            "--",
        ])
        .arg(env::current_exe()?)
        .arg("--inside-private-namespace")
        .args(args)
        .output()?;
    if status.stdout.starts_with(b"{") {
        use std::io::Write;
        io::stdout().write_all(&status.stdout)?;
        io::stdout().flush()?;
        std::process::exit(status.status.code().unwrap_or(1));
    }
    Err(io::Error::other(format!(
        "private namespace runner exit {:?}: {}",
        status.status.code(),
        String::from_utf8_lossy(&status.stderr)
    )))
}
fn main() {
    let mut report = Fields::default();
    report.s("schema", "casfs.logical-tree-benchmark.v1");
    let args: Vec<_> = env::args().skip(1).collect();
    let result = entry(&args, &mut report);
    report.n(
        "functional_passed",
        result.is_ok() && !args.iter().any(|s| s == "--plan"),
    );
    if let Err(e) = &result {
        report.s("error", &e.to_string());
    }
    println!("{}", report.json());
    if result.is_err() {
        std::process::exit(1)
    }
}
