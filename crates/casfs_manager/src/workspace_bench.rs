//! Native workspace preparation and fixed offline workloads with explicit measurement scope.
use casfs_core::physical;
use std::{collections::{BTreeMap, HashSet}, ffi::{OsStr, OsString}, fs::{self, File},
    io::{self, Read}, os::unix::{ffi::OsStrExt, fs::DirBuilderExt, process::{CommandExt, ExitStatusExt}},
    path::{Path, PathBuf}, process::{Child, Command, Stdio}, thread, time::{Duration, Instant}};

extern "C" { fn kill(pid: i32, signal: i32) -> i32; }

#[derive(Clone, Copy, PartialEq)]
enum Backend { Casfs, Copy, Reflink, Overlay }
impl Backend {
    fn name(self) -> &'static str {
        match self { Self::Casfs => "casfs", Self::Copy => "copy", Self::Reflink => "reflink", Self::Overlay => "overlay" }
    }
}
struct Options {
    backend: Backend, workspaces: usize, jobs: usize, timeout: Duration,
    revision: OsString, upper_parent: PathBuf, cargo: String,
    origin_cache_bytes: Option<usize>, ahead: [Option<usize>; 3],
}
fn number(value: &OsStr) -> io::Result<usize> {
    let text = value.to_str().ok_or_else(|| super::invalid("decimal benchmark option required"))?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) { return Err(super::invalid("decimal benchmark option required")); }
    text.parse().map_err(|_| super::invalid("benchmark option overflow"))
}
fn options(args: &[OsString]) -> io::Result<Options> {
    let mut out = Options { backend:Backend::Casfs,workspaces:200,jobs:4,timeout:Duration::from_secs(120),
        revision:"HEAD".into(),upper_parent:"/dev/shm".into(),cargo:"check".into(),origin_cache_bytes:None,ahead:[None;3] };
    let pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() { return Err(super::invalid("benchmark options require values")); }
    let mut seen = HashSet::new();
    for pair in pairs {
        let flag = pair[0].to_str().ok_or_else(|| super::invalid("invalid benchmark option"))?;
        if !seen.insert(flag) { return Err(super::invalid("duplicate benchmark option")); }
        match flag {
            "--backend" => out.backend = match pair[1].to_str() {
                Some("casfs") => Backend::Casfs, Some("copy") => Backend::Copy,
                Some("reflink") => Backend::Reflink, Some("overlay") => Backend::Overlay,
                _ => return Err(super::invalid("benchmark backend must be casfs, copy, reflink or overlay")),
            },
            "--workspaces" => out.workspaces = number(&pair[1])?,
            "--jobs" => out.jobs = number(&pair[1])?,
            "--timeout-seconds" => out.timeout = Duration::from_secs(number(&pair[1])?.try_into().map_err(|_| super::invalid("timeout overflow"))?),
            "--revision" => out.revision = pair[1].clone(),
            "--upper-parent" => out.upper_parent = PathBuf::from(&pair[1]),
            "--origin-cache-bytes" => out.origin_cache_bytes = Some(number(&pair[1])?),
            "--read-ahead-bytes" => out.ahead[0] = Some(number(&pair[1])?),
            "--read-ahead-chunks" => out.ahead[1] = Some(number(&pair[1])?),
            "--read-ahead-workers" => out.ahead[2] = Some(number(&pair[1])?),
            "--cargo-command" if pair[1] == "check" || pair[1] == "test" => out.cargo = pair[1].to_string_lossy().into_owned(),
            _ => return Err(super::invalid("unknown or invalid benchmark option")),
        }
    }
    let ahead_fields=out.ahead.iter().filter(|v|v.is_some()).count();
    if ahead_fields!=0&&ahead_fields!=3 { return Err(super::invalid("all three read-ahead limits are required")); }
    if out.origin_cache_bytes==Some(0)||out.ahead.contains(&Some(0))
        ||out.ahead[1].is_some_and(|v|v>1<<20)||out.ahead[2].is_some_and(|v|v>256) {
        return Err(super::invalid("positive cache/read-ahead limits required; at most1048576 chunks and256 workers"));
    }
    if out.backend!=Backend::Casfs&&(out.origin_cache_bytes.is_some()||ahead_fields!=0) {
        return Err(super::invalid("origin-cache and read-ahead benchmark options require the casfs backend"));
    }
    if out.workspaces == 0 || out.workspaces > 200 || out.jobs == 0 || out.jobs > out.workspaces
        || out.timeout.is_zero() || out.timeout > Duration::from_secs(3600) {
        return Err(super::invalid("benchmark limits:1..200 workspaces,1..workspaces jobs,1..3600 seconds"));
    }
    Ok(out)
}

struct Process { child: Child, started: Instant, start_ticks: Option<u64> }
impl Process {
    fn spawn(command: &mut Command, stdout: &Path, stderr: &Path) -> io::Result<Self> {
        command.process_group(0).stdin(Stdio::null()).stdout(File::create(stdout)?).stderr(File::create(stderr)?);
        let started = Instant::now();
        let child = command.spawn()?;
        let start_ticks = physical::process::observe(&[physical::process::Target { pid:child.id(),expected_start_ticks:None }])
            .ok().and_then(|rows|rows.first().and_then(|row|row.start_ticks_before));
        Ok(Self { child,started,start_ticks })
    }
    fn cancel(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            if let Ok(pid) = i32::try_from(self.child.id()) {
                // Only the process group created for this still-owned child.
                if pid > 0 { unsafe { kill(-pid, 9); } }
            }
            let _ = self.child.kill(); let _ = self.child.wait();
        }
    }
}
impl Drop for Process { fn drop(&mut self) { self.cancel(); } }

struct Slot { path: PathBuf, daemon: Option<Process>, mount_id: Option<u64>, prepared: bool,
    detached: bool, ready_ns: u128, daemon_ready_ns: Option<u128> }
struct Work { index: usize, phase: usize, process: Process, began: Instant, times: Vec<u128> }
struct Outcome { index: usize, success: bool, phase: &'static str, code: Option<i32>, signal: Option<i32>, elapsed: u128, times: Vec<u128> }
const PHASES: [&str; 4] = ["checkout", "status", "diff", "cargo"];

#[derive(Default)]
struct MemoryPeak { role: &'static str, rss: Option<u64>, pss: Option<u64>, private: Option<u64>, shared: Option<u64>, hwm: Option<u64>, samples: usize }
fn high(current: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value { *current = Some(current.unwrap_or(0).max(value)); }
}
fn optional(value: Option<u64>) -> String { value.map_or("null".to_owned(),|v|v.to_string()) }
fn uint_field(text: &str, field: &str) -> Option<u128> {
    text.split_once(&format!("\"{field}\":"))?.1.split(|c:char|!c.is_ascii_digit()).next()?.parse().ok()
}
fn host() -> String {
    let read = |path: &str| -> Option<String> {
        let mut text=String::new(); File::open(path).ok()?.take(65536).read_to_string(&mut text).ok()?;Some(text)
    };
    let cpu=read("/proc/cpuinfo").and_then(|text|text.lines().find_map(|line|
        line.strip_prefix("model name").and_then(|s|s.split_once(':')).map(|(_,s)|s.trim().to_owned())));
    let kernel=read("/proc/sys/kernel/osrelease").map(|s|s.trim().to_owned());
    let cpu_allowed=read("/proc/self/status").and_then(|text|text.lines().find_map(|line|
        line.strip_prefix("Cpus_allowed_list:").map(|s|s.trim().to_owned())));
    format!("{{\"cpu_model\":{},\"kernel\":{},\"allowed_cpus\":{},\"available_parallelism\":{},\"physical_host_identity_verified\":false}}",
        cpu.map_or("null".to_owned(),|s|super::quoted(&s)),kernel.map_or("null".to_owned(),|s|super::quoted(&s)),
        cpu_allowed.map_or("null".to_owned(),|s|super::quoted(&s)),std::thread::available_parallelism().map_or("null".to_owned(),|n|n.to_string()))
}

struct Runner {
    options: Options, source: PathBuf, run: PathBuf, upper: PathBuf, exe: PathBuf,
    revision: String, slots: Vec<Slot>, began: Instant, deadline: Instant,
    snapshots: Vec<(&'static str, String)>, peak_bytes: u128, samples: usize, incomplete_samples: usize,
    memory_peak: BTreeMap<(u32,u64),MemoryPeak>, rss_gaps: usize, aggregate_rss_peak: Option<u64>, aggregate_pss_peak: Option<u64>,
    peak_workers: usize, peak_cargo: usize, observer_ns: u128, barrier_passed: bool,
    input_bytes: Option<u128>, prepared_bytes: Option<u128>, toolchain: Vec<(&'static str,String)>, hardware: String,
    generation: Option<String>, mount_status: Vec<String>, status_gaps: usize,
    outcomes: Vec<Outcome>, cleanup_errors: Vec<String>, cleaned: bool,
}
impl Runner {
    fn log(&self, name: &str, suffix: &str) -> PathBuf { self.run.join("logs").join(format!("{name}.{suffix}")) }
    fn wait(&self, process: &mut Process, deadline: Instant) -> io::Result<()> {
        loop {
            if let Some(status) = process.child.try_wait()? {
                return if status.success() { Ok(()) } else { Err(io::Error::other(format!("child exited with {status}"))) };
            }
            if Instant::now() >= deadline { process.cancel(); return Err(io::Error::new(io::ErrorKind::TimedOut,"benchmark child deadline")); }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn command(&self, command: &mut Command, label: &str) -> io::Result<String> {
        let stdout = self.log(label,"out");
        let mut process = Process::spawn(command,&stdout,&self.log(label,"err"))?;
        self.wait(&mut process,self.deadline)?;
        let mut text = String::new(); File::open(stdout)?.take(65537).read_to_string(&mut text)?;
        if text.len() > 65536 { return Err(super::invalid("benchmark control output exceeds bound")); }
        Ok(text)
    }
    fn casfs(&self, args: &[OsString], label: &str) -> io::Result<String> {
        self.command(Command::new(&self.exe).args(args),label)
    }
    fn git(path: &Path) -> Command {
        let mut command = Command::new("git");
        command.arg("-C").arg(path).args(["-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false"])
            .env("GIT_TERMINAL_PROMPT","0").env("GIT_OPTIONAL_LOCKS","0")
            .env("GIT_CONFIG_NOSYSTEM","1").env("GIT_CONFIG_GLOBAL","/dev/null");
        for name in ["GIT_DIR","GIT_WORK_TREE","GIT_COMMON_DIR","GIT_INDEX_FILE","GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_CONFIG","GIT_CONFIG_PARAMETERS","GIT_CONFIG_COUNT",
            "GIT_GRAFT_FILE","GIT_REPLACE_REF_BASE","GIT_PREFIX","GIT_INTERNAL_SUPER_PREFIX","GIT_SHALLOW_FILE"] {
            command.env_remove(name);
        }
        command
    }
    fn physical_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.source.clone(),self.run.join("outputs"),self.run.join("logs"),self.run.join("cargo-home")];
        match self.options.backend {
            Backend::Casfs => {
                roots.push(self.run.join("store")); roots.push(self.upper.clone());
                if self.options.origin_cache_bytes.is_some() { roots.push(self.run.join("origin"));roots.push(self.run.join("origin-cache")); }
            },
            Backend::Overlay => roots.push(self.upper.clone()),
            Backend::Copy | Backend::Reflink => roots.extend(self.slots.iter().map(|slot| slot.path.clone())),
        }
        roots
    }
    fn observe_mount_status(&mut self, phase: &'static str) {
        if self.options.backend!=Backend::Casfs
            ||(self.options.origin_cache_bytes.is_none()&&self.options.ahead[0].is_none()) { return; }
        let began=Instant::now();
        for index in 0..self.slots.len() {
            if !self.slots[index].prepared { continue; }
            if Instant::now()>=self.deadline {
                self.status_gaps+=self.slots[index..].iter().filter(|s|s.prepared).count();break;
            }
            let args=["status".into(),self.slots[index].path.as_os_str().to_owned(),self.upper.join(index.to_string()).into_os_string()];
            let result=self.casfs(&args,&format!("status-{phase}-{index}"));
            let (status,error)=match result {
                Ok(text) if text.trim().starts_with('{')&&text.trim().ends_with('}') => (text.trim().to_owned(),"null".to_owned()),
                Ok(_) => {self.status_gaps+=1;("null".to_owned(),super::quoted("unexpected status response"))},
                Err(error) => {self.status_gaps+=1;("null".to_owned(),super::quoted(&error.to_string()))},
            };
            self.mount_status.push(format!("{{\"phase\":{},\"workspace\":{index},\"observed_ns\":{},\"status\":{status},\"error\":{error}}}",
                super::quoted(phase),self.began.elapsed().as_nanos()));
        }
        self.observer_ns+=began.elapsed().as_nanos();
    }
    fn sample(&mut self, phase: &'static str) -> io::Result<()> {
        let began = Instant::now();
        let report = physical::inventory(&self.physical_roots(),physical::Limits::default())?;
        self.observer_ns += began.elapsed().as_nanos();
        self.samples += 1;
        if !report.complete { self.incomplete_samples += 1; }
        let bytes = report.union.allocated_bytes();
        if phase == "prepared" { self.prepared_bytes = Some(bytes); }
        if phase != "during" || bytes > self.peak_bytes {
            if phase == "during" { self.snapshots.retain(|(label,_)| *label != "sampled_peak"); }
            let label = if phase == "during" { "sampled_peak" } else { phase };
            self.snapshots.push((label,format!("{{\"observed_ns\":{},\"duration_ns\":{},\"inventory\":{}}}",
                self.began.elapsed().as_nanos(),began.elapsed().as_nanos(),super::allocation::inventory_json(&report))));
        }
        self.peak_bytes = self.peak_bytes.max(bytes);
        Ok(())
    }
    fn memory(&mut self, active: &mut [Work]) {
        let began = Instant::now();
        let mut targets = Vec::new();
        for (process,role) in self.slots.iter_mut().filter_map(|s|s.daemon.as_mut()).map(|p|(p,"mount_daemon"))
            .chain(active.iter_mut().map(|w|(&mut w.process,"workload_leader"))) {
            // Reaped children are never looked up again; a new PID owner must
            // not be attributed to this workload. The parent cannot reap any
            // of these still-owned children during the following observations.
            match process.child.try_wait() {
                Ok(None) => targets.push((physical::process::Target {pid:process.child.id(),expected_start_ticks:process.start_ticks},role)),
                Ok(Some(_)) => (), Err(_) => self.rss_gaps += 1,
            }
        }
        let mut sum_rss=Some(0u64);let mut sum_pss=Some(0u64);
        for chunk in targets.chunks(physical::process::MAX_TARGETS) {
            let targets: Vec<_> = chunk.iter().map(|&(target,_)|target).collect();
            match physical::process::observe(&targets) {
                Ok(rows) => for (row,(_,role)) in rows.into_iter().zip(chunk) {
                    if row.state != physical::process::State::Stable {
                        self.rss_gaps += 1;sum_rss=None;sum_pss=None;continue;
                    }
                    let Some(ticks)=row.start_ticks_before else { self.rss_gaps += 1;sum_rss=None;sum_pss=None;continue; };
                    let peak=self.memory_peak.entry((row.pid,ticks)).or_default();peak.role=role;peak.samples+=1;
                    high(&mut peak.hwm,row.vmhwm.ok());
                    let rollup=row.rollup.ok();
                    let rss=rollup.as_ref().and_then(|v|v.rss_bytes);let pss=rollup.as_ref().and_then(|v|v.pss_bytes);
                    let add=|left:Option<u64>,right:Option<u64>|left.zip(right).and_then(|(l,r)|l.checked_add(r));
                    high(&mut peak.rss,rss);high(&mut peak.pss,pss);
                    high(&mut peak.private,rollup.as_ref().and_then(|v|add(v.private_clean_bytes,v.private_dirty_bytes)));
                    high(&mut peak.shared,rollup.as_ref().and_then(|v|add(v.shared_clean_bytes,v.shared_dirty_bytes)));
                    sum_rss=add(sum_rss,rss);sum_pss=add(sum_pss,pss);
                    if rss.is_none()||pss.is_none() { self.rss_gaps += 1; }
                },
                Err(_) => { self.rss_gaps += targets.len();sum_rss=None;sum_pss=None; },
            }
        }
        high(&mut self.aggregate_rss_peak,sum_rss);high(&mut self.aggregate_pss_peak,sum_pss);
        self.observer_ns += began.elapsed().as_nanos();
    }
    fn prepare(&mut self) -> io::Result<()> {
        let clean = self.command(Self::git(&self.source).args(["status","--porcelain","--untracked-files=all"]),"source-status")?;
        if !clean.is_empty() { return Err(super::invalid("benchmark source must be clean")); }
        let input = physical::inventory(&[self.source.clone()],physical::Limits::default())?;
        self.input_bytes = input.complete.then_some(input.union.allocated_bytes());
        self.snapshots.push(("immutable_input",format!("{{\"observed_ns\":{},\"inventory\":{}}}",self.began.elapsed().as_nanos(),super::allocation::inventory_json(&input))));
        for (name,command) in [("git",Self::git(&self.source)),("cargo",Command::new("cargo")),("rustc",Command::new("rustc"))] {
            let mut command=command;let version=self.command(command.arg("--version"),&format!("version-{name}"))?;
            self.toolchain.push((name,version.trim().to_owned()));
        }
        let mut revision = self.options.revision.clone(); revision.push("^{commit}");
        self.revision = self.command(Self::git(&self.source).args([OsStr::new("rev-parse"),OsStr::new("--verify"),OsStr::new("--end-of-options"),&revision]),"revision")?.trim().to_owned();
        if !matches!(self.revision.len(),40|64) || !self.revision.bytes().all(|b|b.is_ascii_hexdigit()) { return Err(super::invalid("Git did not return a commit identity")); }
        let store = self.run.join("store"); let mut generation = String::new();
        if self.options.backend == Backend::Casfs {
            let authority=if self.options.origin_cache_bytes.is_some(){self.run.join("origin")}else{store.clone()};
            self.casfs(&["init".into(),authority.as_os_str().to_owned()],"init")?;
            let manifest = self.casfs(&["snapshot".into(),authority.as_os_str().to_owned(),self.source.as_os_str().to_owned()],"snapshot")?;
            let converted = self.casfs(&["chunkify".into(),authority.as_os_str().to_owned(),manifest.trim().into()],"chunkify")?;
            generation = converted.split_once("\"generation\":\"").and_then(|(_,v)|v.split('"').next()).ok_or_else(||super::invalid("missing typed generation"))?.to_owned();
            let _: casfs_core::ObjectId = generation.parse()?;
            self.generation=Some(generation.clone());
            self.casfs(&["chunked-publish".into(),authority.as_os_str().to_owned(),"baseline".into(),"-".into(),generation.clone().into()],"publish")?;
            self.casfs(&["gc".into(),authority.as_os_str().to_owned(),"--apply".into()],"initial-gc")?;
            if self.options.origin_cache_bytes.is_some() {
                self.casfs(&["chunked-cache-seed".into(),authority.into_os_string(),generation.clone().into(),store.as_os_str().to_owned()],"cache-seed")?;
                fs::DirBuilder::new().mode(0o700).create(self.run.join("origin-cache"))?;
            }
        }
        for index in 0..self.options.workspaces {
            if Instant::now() >= self.deadline { return Err(io::Error::new(io::ErrorKind::TimedOut,"workspace preparation deadline")); }
            let point = self.run.join("views").join(index.to_string()); fs::create_dir(&point)?;
            let upper = self.upper.join(index.to_string());
            self.slots.push(Slot { path:point.clone(),daemon:None,mount_id:None,prepared:false,detached:false,ready_ns:0,daemon_ready_ns:None });
            let started = Instant::now();
            match self.options.backend {
                Backend::Copy | Backend::Reflink => {
                    let flag = if self.options.backend == Backend::Copy { "--reflink=never" } else { "--reflink=always" };
                    self.command(Command::new("cp").args(["-a",flag,"--"]).arg(self.source.join(".")).arg(&point),&format!("prepare-{index}"))?;
                },
                Backend::Overlay => {
                    fs::DirBuilder::new().mode(0o700).create(&upper)?;
                    let work = self.upper.join(format!("work-{index}")); fs::DirBuilder::new().mode(0o700).create(&work)?;
                    for path in [&self.source,&upper,&work] {
                        if path.as_os_str().as_bytes().iter().any(|b|b",:\\".contains(b)) { return Err(super::invalid("overlay benchmark paths contain option delimiters")); }
                    }
                    let mut mount_options = OsString::from("lowerdir=");mount_options.push(&self.source);
                    mount_options.push(",upperdir=");mount_options.push(&upper);mount_options.push(",workdir=");mount_options.push(&work);mount_options.push(",userxattr");
                    self.command(Command::new("mount").args(["-t","overlay","overlay","-o"]).arg(mount_options).arg(&point),&format!("mount-{index}"))?;
                    self.slots[index].mount_id = Some(super::mounts::descriptor_mount_id(&File::open(&point)?)?);
                },
                Backend::Casfs => {
                    fs::DirBuilder::new().mode(0o700).create(&upper)?;
                    let mut command = Command::new(&self.exe);
                    command.arg("chunk-mount").arg(&store).arg(&generation).arg(&point).arg(&upper);
                    if let Some(bytes)=self.options.origin_cache_bytes {
                        command.arg("--origin-store").arg(self.run.join("origin"))
                            .arg("--origin-cache-dir").arg(self.run.join("origin-cache")).arg("--origin-cache-bytes").arg(bytes.to_string());
                    }
                    for (flag,value) in ["--read-ahead-bytes","--read-ahead-chunks","--read-ahead-workers"].into_iter().zip(self.options.ahead) {
                        if let Some(value)=value { command.arg(flag).arg(value.to_string()); }
                    }
                    let process = Process::spawn(&mut command,&self.log(&format!("mount-{index}"),"out"),&self.log(&format!("mount-{index}"),"err"))?;
                    self.slots[index].daemon = Some(process);
                },
            }
            self.slots[index].ready_ns = started.elapsed().as_nanos();
            self.slots[index].prepared = self.options.backend != Backend::Casfs;
        }
        if self.options.backend == Backend::Casfs {
            for index in 0..self.slots.len() {
                loop {
                    let daemon = self.slots[index].daemon.as_mut().expect("spawned mount");
                    if daemon.child.try_wait()?.is_some() { return Err(io::Error::other(format!("mount {index} exited before readiness"))); }
                    let mut text = String::new();File::open(self.log(&format!("mount-{index}"),"out"))?.take(65536).read_to_string(&mut text)?;
                    if text.contains("\"phase\":\"ready\"") {
                        self.slots[index].mount_id = super::mounts::mounted_id(&self.slots[index].path)?;
                        if self.slots[index].mount_id.is_none() { return Err(super::invalid("readiness lacks native mount identity")); }
                        self.slots[index].ready_ns = self.slots[index].daemon.as_ref().unwrap().started.elapsed().as_nanos();
                        self.slots[index].daemon_ready_ns = uint_field(&text,"elapsed_ns");
                        self.slots[index].prepared=true;break;
                    }
                    if Instant::now() >= self.deadline { return Err(io::Error::new(io::ErrorKind::TimedOut,"mount readiness deadline")); }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        let ids: HashSet<_> = self.slots.iter().filter_map(|slot|slot.mount_id).collect();
        if matches!(self.options.backend,Backend::Casfs|Backend::Overlay) && ids.len()!=self.options.workspaces {
            return Err(super::invalid("prepared mounts do not have distinct kernel identities"));
        }
        // Recheck every identity at the common barrier, after the last mount
        // became ready. Earlier observations alone do not prove coexistence.
        for slot in &mut self.slots {
            if let Some(expected)=slot.mount_id {
                if super::mounts::descriptor_mount_id(&File::open(&slot.path)?)?!=expected {
                    return Err(super::invalid("mount identity changed before common barrier"));
                }
            }
            if let Some(daemon)=slot.daemon.as_mut() {
                if daemon.child.try_wait()?.is_some() { return Err(io::Error::other("daemon exited before common barrier")); }
            }
        }
        self.barrier_passed=true;self.memory(&mut []);self.observe_mount_status("prepared");
        self.sample("prepared")?;
        super::line(&format!("{{\"schema\":\"casfs.workspace-bench.barrier.v1\",\"backend\":{},\"prepared_workspaces\":{},\"unique_mount_ids\":{},\"workload_workers\":{}}}",super::quoted(self.options.backend.name()),self.slots.len(),ids.len(),self.options.jobs))
    }
    fn launch_work(&self, index: usize, phase: usize, began: Instant, times: Vec<u128>) -> io::Result<Work> {
        let path = &self.slots[index].path;
        let mut command = if phase == 3 {
            let mut c = Command::new("cargo");
            c.arg(&self.options.cargo).args(["--offline","--locked"]).current_dir(path)
                .env("CARGO_HOME",self.run.join("cargo-home")).env("CARGO_TARGET_DIR",self.run.join("outputs").join(index.to_string()))
                .env("CARGO_BUILD_JOBS","1").env("CARGO_INCREMENTAL","0").env_remove("RUSTC_WRAPPER").env_remove("RUSTC_WORKSPACE_WRAPPER");c
        } else {
            let mut c = Self::git(path);
            match phase {
                0 => { c.args(["checkout","--detach","--force"]).arg(&self.revision); },
                1 => { c.args(["status","--porcelain","--untracked-files=all"]); },
                _ => { c.args(["diff","--exit-code","--no-ext-diff","HEAD"]); },
            };c
        };
        let label = format!("work-{index}-{}",PHASES[phase]);
        let process = Process::spawn(&mut command,&self.log(&label,"out"),&self.log(&label,"err"))?;
        Ok(Work {index,phase,process,began,times})
    }
    fn workloads(&mut self) -> io::Result<()> {
        let mut active = Vec::<Work>::new();let mut next = 0;let mut last_sample = Instant::now();
        while next < self.slots.len() || !active.is_empty() {
            while active.len() < self.options.jobs && next < self.slots.len() {
                active.push(self.launch_work(next,0,Instant::now(),Vec::new())?);next += 1;
            }
            self.peak_workers = self.peak_workers.max(active.len());
            self.peak_cargo = self.peak_cargo.max(active.iter().filter(|work|work.phase==3).count());
            if Instant::now() >= self.deadline { return Err(io::Error::new(io::ErrorKind::TimedOut,"workload deadline")); }
            let mut position = 0;
            while position < active.len() {
                if let Some(status) = active[position].process.child.try_wait()? {
                    let mut work = active.swap_remove(position);
                    work.times.push(work.process.started.elapsed().as_nanos());
                    let clean = work.phase != 1 || fs::metadata(self.log(&format!("work-{}-status",work.index),"out"))?.len()==0;
                    if status.success() && clean && work.phase < 3 {
                        active.push(self.launch_work(work.index,work.phase+1,work.began,work.times)?);
                    } else {
                        self.outcomes.push(Outcome{index:work.index,success:status.success()&&clean,phase:PHASES[work.phase],code:status.code(),signal:status.signal(),elapsed:work.began.elapsed().as_nanos(),times:work.times});
                    }
                } else { position += 1; }
            }
            if last_sample.elapsed() >= Duration::from_millis(250) {
                self.memory(&mut active);self.sample("during")?;last_sample = Instant::now();
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.memory(&mut []);self.observe_mount_status("finished");self.sample("finished")
    }
    fn cleanup(&mut self) {
        if self.cleaned { return; }self.cleaned = true;
        for index in (0..self.slots.len()).rev() {
            let point = self.slots[index].path.clone();
            // A setup error can occur before the readiness loop. A receipt
            // from our own child's private output is still an owned identity.
            if self.options.backend==Backend::Casfs && self.slots[index].mount_id.is_none() {
                let until=Instant::now()+Duration::from_secs(2);
                loop {
                    if let Ok(text)=fs::read_to_string(self.log(&format!("mount-{index}"),"out")) {
                        if let Some(id)=uint_field(&text,"mount_id").and_then(|id|id.try_into().ok()) {
                            self.slots[index].mount_id=Some(id);break;
                        }
                    }
                    let alive=self.slots[index].daemon.as_mut().is_some_and(|p|matches!(p.child.try_wait(),Ok(None)));
                    if !alive||Instant::now()>=until { break; }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            let expected=self.slots[index].mount_id;
            let observed=if expected.is_some() {
                File::open(&point).and_then(|file|super::mounts::descriptor_mount_id(&file)).ok()
            } else { None };
            let identity_matches=expected.is_some()&&observed==expected;
            if expected.is_some()&&!identity_matches {
                self.cleanup_errors.push(format!("workspace {index} mount identity changed before cleanup"));
            }
            let mut command = match self.options.backend {
                Backend::Casfs if identity_matches => { let mut c=Command::new(&self.exe);c.arg("unmount").arg(&point);Some(c) },
                Backend::Overlay if identity_matches => {
                    let mut c=Command::new("umount");c.arg("--").arg(&point);Some(c)
                },
                _ => None,
            };
            if let Some(command) = command.as_mut() {
                let label=format!("unmount-{index}");
                let result=Process::spawn(command,&self.log(&label,"out"),&self.log(&label,"err"))
                    .and_then(|mut p|self.wait(&mut p,Instant::now()+Duration::from_secs(10)));
                match result {
                    Ok(()) => match File::open(&point).and_then(|file|super::mounts::descriptor_mount_id(&file)) {
                        Ok(id) if Some(id)!=expected => self.slots[index].detached=true,
                        Ok(_) => self.cleanup_errors.push(format!("workspace {index} retained its mount identity")),
                        Err(error) => self.cleanup_errors.push(format!("workspace {index} detach identity: {error}")),
                    },
                    Err(error) => self.cleanup_errors.push(format!("workspace {index}: {error}")),
                }
            }
            if let Some(mut daemon)=self.slots[index].daemon.take() {
                // Kernel detach precedes userspace Drop, live-pin release and
                // control cleanup. A successful teardown waits for all of it.
                if let Err(error)=self.wait(&mut daemon,Instant::now()+Duration::from_secs(10)) {
                    self.cleanup_errors.push(format!("daemon {index} did not exit cleanly: {error}"));
                    daemon.cancel();
                }
            }
            if self.options.backend==Backend::Casfs {
                match super::mounts::mounted_id(&point) {
                    Ok(None) => self.slots[index].detached=true,
                    Ok(Some(_)) => self.cleanup_errors.push(format!("workspace {index} remains mounted")),
                    Err(error) => self.cleanup_errors.push(format!("workspace {index} detach observation: {error}")),
                }
            }
        }
        // Keep the roots until this observation so the disappearing tmpfs
        // allocation and persistent build outputs are recorded separately.
        if self.barrier_passed {
            if let Err(error)=self.sample("detached") { self.cleanup_errors.push(format!("post-detach inventory: {error}")); }
        }
        if self.cleanup_errors.is_empty() && self.upper.exists() {
            if let Err(error)=fs::remove_dir_all(&self.upper) { self.cleanup_errors.push(format!("upper cleanup: {error}")); }
        }
    }
    fn report(&self, error: Option<&io::Error>) -> io::Result<bool> {
        let success=error.is_none()&&self.cleanup_errors.is_empty()&&self.outcomes.len()==self.options.workspaces&&self.outcomes.iter().all(|row|row.success);
        let mut elapsed:Vec<_>=self.outcomes.iter().map(|row|row.elapsed).collect();elapsed.sort_unstable();
        let percentile=|p:usize|elapsed.get((elapsed.len()*p).div_ceil(100).saturating_sub(1)).copied().unwrap_or(0);
        let rows=self.outcomes.iter().map(|row|format!("{{\"workspace\":{},\"success\":{},\"last_phase\":{},\"exit_code\":{},\"signal\":{},\"elapsed_ns\":{},\"phase_elapsed_ns\":{:?}}}",row.index,row.success,super::quoted(row.phase),row.code.map_or("null".to_owned(),|v|v.to_string()),row.signal.map_or("null".to_owned(),|v|v.to_string()),row.elapsed,row.times)).collect::<Vec<_>>().join(",");
        let mounts=self.slots.iter().enumerate().map(|(i,s)|format!("{{\"workspace\":{i},\"prepared\":{},\"mount_id\":{},\"detached\":{},\"ready_observed_ns\":{},\"daemon_ready_ns\":{}}}",
            s.prepared,s.mount_id.map_or("null".to_owned(),|id|id.to_string()),s.detached,s.ready_ns,s.daemon_ready_ns.map_or("null".to_owned(),|n|n.to_string()))).collect::<Vec<_>>().join(",");
        let snapshots=self.snapshots.iter().map(|(phase,json)|format!("{{\"phase\":{},\"sample\":{json}}}",super::quoted(phase))).collect::<Vec<_>>().join(",");
        let memory=self.memory_peak.iter().map(|((pid,ticks),m)|format!(concat!("{{\"pid\":{pid},\"start_ticks\":{ticks},\"role\":{},\"samples\":{},",
            "\"sampled_rss_peak_bytes\":{},\"sampled_pss_peak_bytes\":{},\"sampled_private_peak_bytes\":{},\"sampled_shared_peak_bytes\":{},\"observed_vmhwm_bytes\":{}}}"),
            super::quoted(m.role),m.samples,optional(m.rss),optional(m.pss),optional(m.private),optional(m.shared),optional(m.hwm),pid=pid,ticks=ticks)).collect::<Vec<_>>().join(",");
        let cleanup=self.cleanup_errors.iter().map(|error|super::quoted(error)).collect::<Vec<_>>().join(",");
        let tools=self.toolchain.iter().map(|(name,version)|format!("{}:{}",super::quoted(name),super::quoted(version))).collect::<Vec<_>>().join(",");
        let cache=self.options.origin_cache_bytes.map_or("null".to_owned(),|bytes|format!(concat!(
            "{{\"backend\":\"local_directory\",\"capacity_bytes\":{bytes},\"shared_across_mounts\":true,",
            "\"initial_cache\":\"new empty directory; OS page cache uncontrolled\",\"origin_hex\":{},\"cache_hex\":{}}}"),
            super::quoted(&super::hex(self.run.join("origin").as_os_str())),super::quoted(&super::hex(self.run.join("origin-cache").as_os_str())),bytes=bytes));
        let ahead=match self.options.ahead { [Some(bytes),Some(chunks),Some(workers)] => format!(
            "{{\"bytes_per_mount\":{bytes},\"chunks_per_mount\":{chunks},\"workers_per_mount\":{workers}}}"),_=>"null".to_owned() };
        super::line(&format!(concat!("{{\"schema\":\"casfs.workspace-bench.v1\",\"success\":{},\"backend\":{},\"revision\":{},",
            "\"generation\":{},\"origin_cache\":{},\"read_ahead\":{},\"mount_status_gaps\":{},\"mount_status\":[{}],",
            "\"requested_workspaces\":{},\"prepared_workspaces\":{},\"configured_workers\":{},\"peak_active_workers\":{},\"peak_active_cargo_leaders\":{},\"common_barrier_passed\":{},",
            "\"cargo_command\":{},\"elapsed_ns\":{},\"workspace_completion_p50_ns\":{},\"workspace_completion_p99_ns\":{},",
            "\"timing_scope\":\"completion observations; polling and synchronous measurement overhead included\",\"observer_ns\":{},",
            "\"physical_samples\":{},\"incomplete_physical_samples\":{},\"sampled_named_allocation_peak_bytes\":{},",
            "\"immutable_input_named_bytes\":{},\"prepared_named_bytes\":{},\"build_outputs_included\":true,",
            "\"physical_peak_is_upper_bound\":false,\"exclusive_extent_ownership_proven\":false,\"qualification_passed\":false,",
            "\"memory_scope\":\"owned mount daemons and active workload leaders; descendants not enumerated\",\"memory_gaps\":{},",
            "\"sampled_aggregate_rss_peak_bytes\":{},\"sampled_aggregate_pss_peak_bytes\":{},",
            "\"memory_peak_fields_are_independent\":true,\"hardware\":{},\"toolchain\":{{{}}},",
            "\"source_hex\":{},\"run_hex\":{},\"upper_hex\":{},\"error\":{},\"cleanup_errors\":[{}],",
            "\"mounts\":[{}],\"workspaces\":[{}],\"memory\":[{}],\"physical\":[{}]}}"),
            success,super::quoted(self.options.backend.name()),super::quoted(&self.revision),
            self.generation.as_ref().map_or("null".to_owned(),|s|super::quoted(s)),cache,ahead,self.status_gaps,self.mount_status.join(","),
            self.options.workspaces,self.slots.iter().filter(|s|s.prepared).count(),self.options.jobs,self.peak_workers,self.peak_cargo,self.barrier_passed,
            super::quoted(&self.options.cargo),self.began.elapsed().as_nanos(),percentile(50),percentile(99),self.observer_ns,self.samples,self.incomplete_samples,self.peak_bytes,
            self.input_bytes.map_or("null".to_owned(),|n|n.to_string()),self.prepared_bytes.map_or("null".to_owned(),|n|n.to_string()),self.rss_gaps,
            optional(self.aggregate_rss_peak),optional(self.aggregate_pss_peak),self.hardware,tools,
            super::quoted(&super::hex(self.source.as_os_str())),super::quoted(&super::hex(self.run.as_os_str())),super::quoted(&super::hex(self.upper.as_os_str())),
            error.map_or("null".to_owned(),|e|super::quoted(&e.to_string())),cleanup,mounts,rows,memory,snapshots))?;
        Ok(success)
    }
}
impl Drop for Runner { fn drop(&mut self) { self.cleanup(); } }

pub(crate) fn run(source: &Path, destination: &Path, args: &[OsString]) -> io::Result<bool> {
    let options=options(args)?;let source=source.canonicalize()?;
    if !fs::symlink_metadata(source.join(".git"))?.is_dir() || source.join(".git/commondir").exists()
        || source.join(".git/objects/info/alternates").exists() { return Err(super::invalid("benchmark requires a standalone Git repository")); }
    let name=destination.file_name().ok_or_else(||super::invalid("new benchmark directory required"))?;
    let run=super::parent(destination).canonicalize()?.join(name);
    if run.starts_with(&source)||source.starts_with(&run) { return Err(super::invalid("benchmark source and result paths must be disjoint")); }
    fs::DirBuilder::new().mode(0o700).create(&run)?;
    for name in ["logs","views","outputs","cargo-home"] { fs::DirBuilder::new().mode(0o700).create(run.join(name))?; }
    let upper=if matches!(options.backend,Backend::Casfs|Backend::Overlay) {
        let parent=options.upper_parent.canonicalize()?;
        let mut found=None;
        for serial in 0..1000 {
            let path=parent.join(format!("casfs-bench-upper-{}-{serial}",std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) { Ok(())=>{found=Some(path);break;},Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>(),Err(e)=>return Err(e) }
        }
        found.ok_or_else(||super::invalid("private benchmark upper allocation exhausted"))?
    } else { let path=run.join("uppers");fs::DirBuilder::new().mode(0o700).create(&path)?;path };
    let began=Instant::now();let deadline=began+options.timeout;
    let mut runner=Runner {options,source,run,upper,exe:std::env::current_exe()?,revision:String::new(),slots:Vec::new(),began,deadline,
        snapshots:Vec::new(),peak_bytes:0,samples:0,incomplete_samples:0,memory_peak:BTreeMap::new(),rss_gaps:0,aggregate_rss_peak:None,aggregate_pss_peak:None,
        peak_workers:0,peak_cargo:0,observer_ns:0,barrier_passed:false,input_bytes:None,prepared_bytes:None,toolchain:Vec::new(),hardware:host(),
        generation:None,mount_status:Vec::new(),status_gaps:0,
        outcomes:Vec::new(),cleanup_errors:Vec::new(),cleaned:false};
    let result=runner.prepare().and_then(|_|runner.workloads());runner.cleanup();runner.report(result.as_ref().err())
}
