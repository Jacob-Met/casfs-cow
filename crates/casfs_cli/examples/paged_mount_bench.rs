//! Native consumer for a foreground, explicitly read-only paged mount.
#[path = "logical_tree_bench/proc_memory.rs"]
mod proc_memory;
#[path = "paged_mount_bench/linux.rs"]
mod linux;
use casfs_core::{paged::{store_directory, store_root, PagedEntry, PagedKind}, ObjectId, Store};
use std::{collections::{BTreeMap, BTreeSet}, env, ffi::OsStr, fs::{self, File},
    io::{self, Read}, os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, MetadataExt}},
    path::{Path,PathBuf}, process::{Child, Command, Stdio}, thread, time::{Duration,Instant}};
type Result<T> = io::Result<T>;
fn need(ok:bool, message:&str)->Result<()> {
    if ok { Ok(()) } else { Err(io::Error::other(message)) }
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

fn event(kind:&str,mut data:Fields) {
    data.s("schema","casfs.paged.mount-bench.v1");
    data.s("event",kind);
    println!("{}",data.json());
}

struct Options {binary:PathBuf,parent:PathBuf,revision:String,entries:usize}
impl Options {
    fn parse()->Result<Self>{
        let mut args=env::args_os().skip(1);
        let mut map=BTreeMap::new();
        while let Some(key)=args.next(){
            let k=key.to_str().ok_or_else(||io::Error::other("invalid flag"))?;
            need(matches!(k,"--binary"|"--parent"|"--revision"|"--entries"),"unknown benchmark option")?;
            let v=args.next().ok_or_else(||io::Error::other("flag needs a value"))?;
            need(map.insert(k.to_owned(),v).is_none(),"duplicate option")?;
        }
        let mut get=|key|map.remove(key).ok_or_else(||io::Error::other(format!("required {key}")));
        let binary=PathBuf::from(get("--binary")?).canonicalize()?;
        let parent=PathBuf::from(get("--parent")?).canonicalize()?;
        let revision=get("--revision")?.into_string().map_err(|_|io::Error::other("invalid revision"))?;
        need(idhex(&revision,40),"expected full git revision")?;
        let entries=get("--entries")?.to_str().and_then(|s|s.parse().ok()).ok_or_else(||io::Error::other("invalid count"))?;
        need(matches!(entries,513|131200|2000000),"use 513, 131200, or 2000000 entries")?;
        Ok(Self{binary,parent,revision,entries})
    }
}
fn idhex(s:&str,n:usize)->bool {s.len()==n && s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}

fn name(i:usize)->Vec<u8>{
    let mut n=format!("file-{i:08}").into_bytes();
    if matches!(i%128,0|127){n.push(0xff);}
    n
}
fn create_private(p:&Path)->Result<()> {fs::DirBuilder::new().mode(0o700).create(p)}
fn bounded_text(path:&Path)->Result<String>{
    let mut text=String::new();
    File::open(path)?.take(65537).read_to_string(&mut text)?;
    need(text.len()<=65536,"daemon diagnostic log exceeds 64 KiB")?;
    Ok(text)
}
// Manager output is single-line JSON using its canonical encoder. Reject
// absent or duplicate scalar keys before comparing their typed values.
fn scalar<'a>(line:&'a str,key:&str)->Result<&'a str>{
    let marker=format!("\"{key}\":");
    let mut parts=line.split(&marker);
    let _=parts.next();
    let tail=parts.next().ok_or_else(||io::Error::other(format!("missing JSON key {key}")))?;
    need(parts.next().is_none(),"duplicate JSON key")?;
    let end=tail.find([',','}']).unwrap_or(tail.len());
    Ok(tail[..end].trim())
}

struct Fixture {root:ObjectId, bodies:Vec<Vec<u8>>, ids:Vec<ObjectId>, objects:PathBuf}
fn fixture(opts:&Options,work:&Path)->Result<Fixture>{
    let output=Command::new(&opts.binary).arg("--version").output()?;
    need(output.status.success(),"manager --version failed")?;
    let version=std::str::from_utf8(&output.stdout).map_err(io::Error::other)?.trim();
    need(scalar(version,"revision")?==quote(&opts.revision),"manager binary revision mismatch")?;
    let managed=work.join("store");
    need(Command::new(&opts.binary).arg("init").arg(&managed).stdout(Stdio::null()).status()?.success(),"managed store init failed")?;
    let objects=managed.join("objects");
    let store=Store::open(&objects)?;
    let mut bodies=Vec::new();let mut ids=Vec::new();
    for i in 0..8u8 {
        let bytes:Vec<_>=(0..97+31*usize::from(i)).map(|j|i.wrapping_mul(37).wrapping_add(j as u8)).collect();
        ids.push(store.put(&bytes)?); bodies.push(bytes);
    }
    let distinct:BTreeSet<_>=ids.iter().collect();
    need(distinct.len()==8,"fixture payload IDs must be distinct")?;
    let mut logical=0u64;
    let dir=store_directory(&store,(0..opts.entries).map(|i|{
        let index=i%8;
        let len=bodies[index].len() as u64;
        logical+=len;
        Ok(PagedEntry{name:name(i),mode:0o444,kind:PagedKind::File{object:ids[index],len}})
    }))?;
    need(dir.direct_entries()==opts.entries as u64,"wrong writer count")?;
    let root=store_root(&store,0o555,&dir)?;
    let mut row=Fields::default();
    row.s("manager_version_raw",version);row.s("generation",&root.to_string());
    row.n("entries",dir.direct_entries());row.n("level",dir.level());row.n("logical_payload_bytes",logical);
    row.n("unique_payload_objects",8);row.n("repeated_payload_bindings",opts.entries-8);
    row.n("distinct_payload_bytes",bodies.iter().map(Vec::len).sum::<usize>());
    row.0.insert("payload_ids",array(ids.iter().map(ToString::to_string)));
    event("fixture",row);
    Ok(Fixture{root,bodies,ids,objects})
}
fn array(values:impl IntoIterator<Item=String>)->String{
    format!("[{}]",values.into_iter().map(|v|quote(&v)).collect::<Vec<_>>().join(","))
}

fn wait_ready(child:&mut Child,log:&Path,start:Instant)->Result<String>{
    loop{
        let text=bounded_text(log)?;
        for line in text.split_inclusive('\n').filter(|s|s.ends_with('\n')) {
            if scalar(line,"schema").ok()==Some("\"casfs.paged.mount.v1\"")
                && scalar(line,"event").ok()==Some("\"ready\"") {return Ok(line.trim_end().to_owned());}
        }
        if let Some(status)=child.try_wait()?{return Err(io::Error::other(format!("daemon exited before ready: {status}")));}
        need(start.elapsed()<Duration::from_secs(15),"timeout waiting for ready")?;
        thread::sleep(Duration::from_millis(3));
    }
}
fn verify_ready(raw:&str,fixture:&Fixture,pid:u32,point:&Path)->Result<linux::Mount>{
    let m=linux::mount_at(point)?.ok_or_else(||io::Error::other("ready without kernel mount"))?;
    need(m.filesystem=="fuse.casfs-cow" && m.options.split(',').any(|s|s=="ro"),"expected read-only CASFS mount")?;
    need(m.source.strip_prefix("casfs-cow:").is_some_and(|s|idhex(s,32)),"unexpected mount source")?;
    need(scalar(raw,"source")?==quote(&m.source) && scalar(raw,"mount_id")?==m.id.to_string(),"ready mount identity mismatch")?;
    need(scalar(raw,"generation")?==quote(&fixture.root.to_string()) && scalar(raw,"pid")?==pid.to_string(),"ready pid or generation mismatch")?;
    need(scalar(raw,"read_only")?=="true","ready omitted read-only state")?;
    let (_,tail)=raw.split_once("\"open_receipt\":{").ok_or_else(||io::Error::other("unavailable opening receipt"))?;
    let (receipt,_)=tail.split_once('}').ok_or_else(||io::Error::other("incomplete opening receipt"))?;
    need(scalar(receipt,"objects")?=="1" && scalar(receipt,"encoded_bytes")?=="59","unexpected descriptor-only receipt")?;
    Ok(m)
}
fn report_memory(stage:&str,data:Fields)->Result<()>{
    let complete=data.0.get("complete").is_some_and(|v|v=="true");
    let mut row=Fields::default();row.s("stage",stage);row.n("continuous_peak_verified",false);
    row.obj("observation",data);event("memory",row);need(complete,"incomplete owned-daemon procfs sample")
}

fn probes(f:&Fixture,point:&Path,entries:usize)->Result<Vec<(usize,u64)>>{
    let mut ordinals=vec![0,1,2,3,4,5,6,7,127,128,entries/2,entries-1];
    if entries>8192 {ordinals.extend([8191,8192]);}
    ordinals.sort_unstable();ordinals.dedup();
    let payloads:BTreeSet<String>=f.ids.iter().map(ToString::to_string).collect();
    let mut sentinels=Vec::new();let watch=linux::AccessWatch::new(&f.objects)?;
    for &i in &ordinals{
        let stat=fs::symlink_metadata(point.join(OsStr::from_bytes(&name(i))))?;
        need(stat.is_file() && stat.mode()&0o7777==0o444 && stat.nlink()==1 && stat.len()==f.bodies[i%8].len() as u64,"incorrect stat for raw binding")?;
        sentinels.push((i,stat.ino()));
    }
    let observed=watch.observed()?;
    need(!observed.is_empty() && observed.is_disjoint(&payloads),"stat read payloads or no metadata was observed")?;
    let mut row=Fields::default();
    row.0.insert("accessed_ids",array(observed));
    row.0.insert("ordinal_inode_pairs",format!("[{}]",sentinels.iter().map(|(n,i)|format!("[{n},{i}]")).collect::<Vec<_>>().join(",")));
    event("stat",row);
    let watch=linux::AccessWatch::new(&f.objects)?;
    for &i in &ordinals{
        let data=fs::read(point.join(OsStr::from_bytes(&name(i))))?;
        need(data==f.bodies[i%8],"mounted raw binding payload mismatch")?;
    }
    let observed=watch.observed()?;
    let actual:BTreeSet<_>=observed.intersection(&payloads).cloned().collect();
    need(actual==payloads,"positive reads lack all eight unique payloads in access record")?;
    let mut row=Fields::default();row.n("read_count",ordinals.len());row.0.insert("accessed_ids",array(observed));row.0.insert("accessed_payload_ids",array(actual));
    event("read",row);Ok(sentinels)
}

fn wait_child(child:&mut Child,duration:Duration)->Result<Option<std::process::ExitStatus>>{
    let end=Instant::now()+duration;
    loop {
        if let Some(s)=child.try_wait()?{return Ok(Some(s));}
        if Instant::now()>=end{return Ok(None);}
        thread::sleep(Duration::from_millis(5));
    }
}
unsafe extern "C" {fn kill(pid:i32,signal:i32)->i32;}
fn cleanup(opts:&Options,mut child:Child,point:&Path,identity:Option<&linux::Mount>)->Result<()>{
    let attempt:Result<bool>=(||{
        let actual=linux::mount_at(point)?;
        let Some(row)=actual else{return Ok(false);};
        need(identity==Some(&row),"mount identity unavailable or changed; skipping pathname unmount")?;
        let mut ctl=Command::new(&opts.binary).arg("unmount").arg(point).stdout(Stdio::null()).spawn()?;
        let status=wait_child(&mut ctl,Duration::from_secs(4))?;
        if status.is_none(){let _=ctl.kill();let _=ctl.wait();}
        need(status.is_some_and(|s|s.success()),"managed unmount failed or timed out")?;
        Ok(true)
    })();
    let mut status=wait_child(&mut child,Duration::from_secs(2))?;
    let mut signaled=false;
    if status.is_none() {
        // An unreaped directly owned process cannot have its PID reused.
        unsafe{kill(child.id() as i32,15);}
        signaled=true;
        status=wait_child(&mut child,Duration::from_secs(2))?;
    }
    let status=match status {
        Some(s)=>s,
        None=>{let _=child.kill();child.wait()?}
    };
    let gone=linux::mount_at(point)?.is_none();
    let mut row=Fields::default();row.n("pid",child.id());row.n("mount_gone",gone);
    row.s("daemon_exit",&status.to_string());row.n("sent_term",signaled);
    match &attempt {Ok(unmounted)=>row.n("unmounted",unmounted),Err(e)=>row.s("error",&e.to_string())}
    event("cleanup",row);
    need(attempt? && status.success() && gone && !signaled,"clean foreground shutdown not observed")
}

fn mounted(opts:&Options,work:&Path,f:&Fixture)->Result<()>{
    let point=work.join("point");
    create_private(&point)?;
    need(linux::mount_at(&point)?.is_none(),"private mountpoint already occupied")?;
    let log=work.join("daemon.stdout");
    let stderr=work.join("daemon.stderr");
    let watch=linux::AccessWatch::new(&f.objects)?;
    let clock=Instant::now();
    let mut child=Command::new(&opts.binary).arg("paged-mount-ro").arg(work.join("store")).arg(f.root.to_string()).arg(&point)
        .stdout(File::create(&log)?).stderr(File::create(&stderr)?).spawn()?;
    let mut identity=None;
    let result=(||{
        let ready=wait_ready(&mut child,&log,clock)?;
        let elapsed=clock.elapsed().as_nanos();
        let m=verify_ready(&ready,f,child.id(),&point)?;
        let mountinfo=m.raw.clone();identity=Some(m);
        let observed=watch.observed()?;
        need(observed==BTreeSet::from([f.root.to_string()]),"ready access set differs from descriptor alone")?;
        need(fs::metadata(f.objects.join(f.root.to_string()))?.len()==59,"invalid observed descriptor length")?;
        let mut row=Fields::default();row.s("manager_ready_raw",&ready);row.s("mountinfo_raw",&mountinfo);
        row.n("spawn_to_observed_ready_ns",elapsed);row.0.insert("accessed_ids",array(observed));event("ready",row);
        let mut observer=proc_memory::Observer::new(child.id(),clock);
        report_memory("ready",observer.at_ready())?;
        let sentinels=probes(f,&point,opts.entries)?;
        let started=Instant::now();
        let scan=linux::scan(&point,opts.entries,&sentinels)?;
        let mut row=Fields::default();row.n("elapsed_ns",started.elapsed().as_nanos());
        row.n("rows",scan.rows);row.n("dirent_bytes",scan.native_bytes);row.n("getdents64_calls_including_eof",scan.syscalls);
        row.n("first_file_ino",scan.first_ino);row.n("last_file_ino",scan.last_ino);row.n("last_file_cookie",scan.last_cookie);row.s("row_sha256",&scan.digest);
        event("listing",row);report_memory("after_workload",observer.sample())?;
        need(linux::mount_at(&point)?.as_ref()==identity.as_ref(),"mount identity changed during workload")
    })();
    let stopped=cleanup(opts,child,&point,identity.as_ref());
    let mut row=Fields::default();
    for (key,path) in [("daemon_stdout",&log),("daemon_stderr",&stderr)]{
        let text=bounded_text(path)?;
        row.s(key,&text);
    }
    event("daemon_logs",row);
    match (result,stopped) {
        (Err(a),Err(b))=>Err(io::Error::other(format!("{a}; cleanup: {b}"))),
        (Err(e),_)|(_,Err(e))=>Err(e),
        _=>Ok(()),
    }
}

fn run()->Result<()>{
    let opts=Options::parse()?;
    let work=opts.parent.join(format!("paged-mount-bench-{}",std::process::id()));
    create_private(&work)?;
    let run=fixture(&opts,&work).and_then(|f|mounted(&opts,&work,&f));
    // Never recurse into a remaining mount, including an unexpected replacement.
    let removed=if linux::mount_at(&work.join("point"))?.is_none() {
        fs::remove_dir_all(&work)?;true
    } else {false};
    run?;
    need(removed,"work directory retained because mount still present")
}

fn main(){
    let result=run();
    let mut row=Fields::default();row.n("ok",result.is_ok());
    if let Err(error)=&result{row.s("error",&error.to_string());}
    event("result",row);
    if result.is_err(){std::process::exit(1);}
}
