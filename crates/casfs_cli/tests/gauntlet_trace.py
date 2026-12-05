"""Bounded Linux x86-64 syscall observation of a newly launched fixture process tree.

Reads syscall metadata and /proc/<owned pid>/fd entries only. Does not attach to
pre-existing tasks or inspect/modify process memory. This evidence never assigns
allocation credits automatically.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import signal
import stat
import struct
import subprocess
import sys
import time

_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.ptrace.restype = ctypes.c_long
_OPTIONS = 1 | 2 | 4 | 8 | 16 | 0x100000  # TRACESYSGOOD, FORK, VFORK, CLONE, EXEC, EXITKILL
_WALL = 0x40000000
_X86_64 = 0xc000003e


def _ptrace(op, pid, addr=0, data=0):
    result = _LIBC.ptrace(ctypes.c_ulong(op), ctypes.c_int(pid),
                          ctypes.c_void_p(addr), ctypes.c_void_p(data))
    if result == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def _event_info(pid):
    buf = ctypes.create_string_buffer(88)
    _ptrace(0x420e, pid, len(buf), ctypes.addressof(buf))
    op, arch = struct.unpack_from("<B3xI", buf)
    if arch != _X86_64:
        raise RuntimeError("only native Linux x86-64 children are supported")
    if op == 1:
        nr, *args = struct.unpack_from("<7Q", buf, 24)
        if nr & 0x40000000:
            raise RuntimeError("x32 syscall ABI unsupported")
        return op, nr, args
    return op, struct.unpack_from("<q", buf, 24)[0], None


def _inode(pid, fd, roots, foreign=None):
    proc = f"/proc/{pid}/fd/{fd}"
    try:
        name = os.readlink(os.fsencode(proc))
        st = os.stat(proc)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if foreign is not None:
        tier, observations = foreign
        base, expected_dev = roots[tier]
        if st.st_dev == expected_dev and not name.startswith(base + b"/"):
            observations.setdefault("count", 0)
            observations["count"] += 1
            if len(observations["examples"]) < 8:
                observations["examples"].append({"pid":pid,"fd":fd,"dev":st.st_dev,
                                                 "ino":st.st_ino,"path_hex":name.hex()})
    for label, (base, device) in roots.items():
        if st.st_dev == device and name.startswith(base + b"/"):
            fields = dict(line.split(":", 1) for line in
                          Path(f"/proc/{pid}/fdinfo/{fd}").read_text().splitlines() if ":" in line)
            return {"tier": label, "path_hex": name[len(base)+1:].hex(),
                    "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size,
                    "nlink": st.st_nlink, "fd_pos": int(fields["pos"]),
                    "fd_flags": int(fields["flags"], 8), "blocks_bytes": st.st_blocks*512}
    return None


def _final_files(roots, wanted):
    out = {}
    for label, (base, device) in roots.items():
        for root, dirs, files in os.walk(base, followlinks=False):
            for name in files:
                path = os.path.join(root, name)
                st = os.lstat(path)
                key = (st.st_dev, st.st_ino)
                if not stat.S_ISREG(st.st_mode) or key not in wanted:
                    continue
                row = out.setdefault(key, {"paths_hex": [], "tier": label})
                row["paths_hex"].append(os.path.relpath(path, base).hex())
                if "sha256" not in row:
                    h = hashlib.sha256()
                    with open(path, "rb") as f:
                        if not os.path.samestat(st, os.fstat(f.fileno())):
                            raise RuntimeError("unstable final inode")
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    row.update(sha256=h.hexdigest(), size=st.st_size,
                               visible_blocks_bytes=st.st_blocks*512,nlink=st.st_nlink)
    return out


# Native x86-64 Unix syscalls. No tracee memory reads are used to interpret buffers.
_OPEN = {2:"open", 85:"creat", 257:"openat", 437:"openat2"}
_IO = {1:("write",0), 18:("pwrite64",0), 20:("writev",0), 77:("ftruncate",0),
       3:("close",0), 40:("sendfile",0), 275:("splice",2),
       285:("fallocate",0), 296:("pwritev",0), 326:("copy_file_range",2),
       328:("pwritev2",0)}
_NAMESPACE = {82:"rename", 87:"unlink", 263:"unlinkat", 264:"renameat", 316:"renameat2",
              86:"link", 265:"linkat", 76:"truncate"}
_MAX_EVENTS = 100000


def _key(row):
    return row["dev"], row["ino"]


def _merge(ranges, start, end):
    if start >= end:
        return ranges
    result = []
    for lo, hi in sorted([*ranges, [start, end]]):
        if result and lo <= result[-1][1]:
            result[-1][1] = max(result[-1][1], hi)
        else:
            result.append([lo,hi])
    return result


class Observer:
    def __init__(self, spec, log):
        self.roots = {k:(os.fsencode(os.path.realpath(v)),os.stat(v).st_dev)
                      for k,v in spec["roots"].items()}
        self.uppers = spec["uppers"]
        self.lower = set(spec["lower"])
        self.generated = None
        if spec.get("generated_report") or spec.get("native_producer_tier"):
            module = Path(__file__).with_name("gauntlet_generated.py")
            observer = runpy.run_path(str(module))["GeneratedReport"]
            native = spec.get("native_producer_tier")
            self.generated = observer(spec.get("generated_report") or {"tier": native},
                                      self.roots, self.lower, spec.get("report_guard_fd"), bool(native))
        self.log = log
        self.seq = 0
        self.files = {}
        self.known = {}
        self.pending = {}
        self.unsupported = set()
        self.lost_stops = 0
        self.foreign_target = {"count": 0, "examples": []}
        self.foreign = (self.generated.tier, self.foreign_target) if self.generated else None
        self.spawn_links = set()
        self.opaque = {}

    def vanished(self, pid, operation):
        self.lost_stops += 1
        self.pending.pop(pid, None)
        self.known.pop(pid, None)
        self.unsupported.add("tracee vanished before a kernel stop could be inspected or resumed")
        self.emit(pid, "vanished-tracee", operation_failed=operation, errno=errno.ESRCH)

    def inspect(self, pid, fd):
        try:
            r = _inode(pid,fd,self.roots,self.foreign)
        except (FileNotFoundError, ProcessLookupError):
            self.unsupported.add("descriptor disappeared during procfs observation")
            return None
        if r and r["tier"] in self.uppers:
            p = Path(self.uppers[r["tier"]]) / ".casfs-data" / f"inode-{r['ino']:016x}"
            try:
                st = p.lstat()
                if stat.S_ISREG(st.st_mode):
                    r["physical"] = [st.st_dev,st.st_ino,st.st_blocks*512]
            except FileNotFoundError:
                pass
        return r

    def emit(self, pid, operation, **fields):
        self.seq += 1
        if self.seq > _MAX_EVENTS:
            raise RuntimeError("trace event cap exceeded; coverage incomplete")
        self.log.write(json.dumps(dict(seq=self.seq,ns=time.monotonic_ns(),pid=pid,
                                       op=operation,**fields),separators=(",",":")) + "\n")

    def state(self, row):
        key = _key(row)
        state = self.files.setdefault(key, {"empty_origin":False,"ranges":[],"unknown":set(),
                                            "orphan_seen":False,"physical_observed_max":0})
        if row["nlink"] == 0:
            state["orphan_seen"] = True
        if row.get("physical"):
            state["physical_observed_max"] = max(state["physical_observed_max"],row["physical"][2])
        return state

    def active_names(self):
        result = {}
        for pid,fds in self.known.items():
            for fd in list(fds):
                try:
                    record = self.inspect(pid,fd)
                except (FileNotFoundError,ProcessLookupError):
                    continue
                if record:
                    result[f"{pid}/{fd}"] = record
        return result

    def entry(self, pid, nr, a):
        self.pending.pop(pid,None)
        if self.generated and (nr in (46,47,272,299,307,308,435,438) or (nr==56 and a[0] & 0x800000)):
            self.pending[pid] = ["opaque-descriptor-or-clone", a, nr]
        elif nr in _OPEN:
            self.pending[pid] = [_OPEN[nr],a,None]
        elif nr in _NAMESPACE:
            self.pending[pid] = [_NAMESPACE[nr],a,self.active_names()]
        elif nr in (206,209,425,426):
            self.unsupported.add("Linux AIO or io_uring used; asynchronous writes untracked")
        elif nr == 16:
            # FIDEDUPERANGE carries destination FDs in uninspected memory.
            if a[1] == 0xc0189436:
                self.unsupported.add("file deduplication ioctl destinations unobserved")
            r = self.inspect(pid, a[0])
            if r:
                self.pending[pid] = ["regular-file-ioctl", a, r]
        elif nr == 9 and (a[3] & 3) in (1, 3):
            r = self.inspect(pid,a[4])
            if r:
                self.pending[pid] = ["shared-mmap",a,r]
        elif nr in _IO:
            op, index = _IO[nr]
            r = self.inspect(pid,a[index])
            if r:
                self.known.setdefault(pid,set()).add(a[index])
                state = self.state(r)
                for other,(active,_,info) in self.pending.items():
                    if other != pid and active in {v[0] for v in _IO.values()} and _key(info)==_key(r):
                        state["unknown"].add("overlapping tracked fd operations")
                self.pending[pid] = [op,a,r]


    def exit(self, pid, result):
        pending = self.pending.pop(pid,None)
        if not pending:
            return
        op,a,before = pending
        if op == "opaque-descriptor-or-clone":
            if result >= 0 and not (before in (56,435) and (pid,result) in self.spawn_links):
                self.opaque[before] = self.opaque.get(before, 0) + 1
                self.unsupported.add("unclassified FD transfer or process clone")
            self.spawn_links.discard((pid,result))
            return
        if op in _OPEN.values():
            if result < 0:
                return
            r = self.inspect(pid,result)
            if not r:
                return
            self.known.setdefault(pid,set()).add(result)
            state = self.state(r)
            flags = a[1] if op == "open" else a[2] if op == "openat" else (
                    os.O_CREAT|os.O_TRUNC|os.O_WRONLY if op=="creat" else 0)
            fresh = bool(flags & os.O_CREAT and flags & os.O_EXCL)
            if r["size"]==0 and (fresh or flags & os.O_TRUNC):
                state["ranges"] = []
                state["empty_origin"] = True
                if state["orphan_seen"]:
                    state["unknown"].add("possible inode reuse")
            self.emit(pid,op,fd=result,flags=flags if op!="openat2" else None,after=r)
            return
        if op in _NAMESPACE.values():
            after = self.active_names() if result==0 else before
            changed = {k:[before.get(k),after.get(k)] for k in before.keys()|after.keys()
                       if before.get(k)!=after.get(k)}
            for _,r in changed.values():
                if r:
                    self.state(r)
            if result == 0 and op in ("unlink", "unlinkat", "rename", "renameat", "renameat2"):
                # Removed final names can free/recycle an inode between samples.
                # Pinning files here would change the allocations being measured.
                self.unsupported.add("namespace removal may recycle a closed inode")
            if op=="truncate" and result==0:
                self.unsupported.add("path truncate has no validated fd identity")
            self.emit(pid,op,rc=result,changed_fds=changed)
            return
        state = self.state(before)
        if op in ("shared-mmap", "regular-file-ioctl"):
            if result >= 0:
                reason = ("shared mapping may be made writable" if op == "shared-mmap"
                          else "file ioctl mutation not decoded")
                state["unknown"].add(reason)
            self.emit(pid,op,rc=result,before=before,argument=a[1] if op.endswith("ioctl") else a[2])
            return
        fd = a[2] if op in ("splice","copy_file_range") else a[0]
        if op=="close":
            if result==0:
                self.known.get(pid,set()).discard(fd)
            self.emit(pid,op,rc=result,before=before)
            return
        after = self.inspect(pid,fd)
        extent = None
        if result>=0:
            if not after or _key(after)!=_key(before):
                state["unknown"].add("fd identity changed during syscall")
            elif op=="ftruncate":
                size = a[1]
                if size==0 and after["size"]==0:
                    state["empty_origin"] = True
                state["ranges"] = [[lo,min(hi,size)] for lo,hi in state["ranges"] if lo<size]
            elif op in ("write","writev","pwrite64"):
                if op=="pwrite64":
                    offset = before["size"] if before["fd_flags"] & os.O_APPEND else a[3]
                else:
                    offset = after["fd_pos"]-result
                    start = before["size"] if before["fd_flags"] & os.O_APPEND else before["fd_pos"]
                    if start!=offset:
                        state["unknown"].add("fd position does not reconcile")
                if offset<0 or offset+result>after["size"]:
                    state["unknown"].add("invalid observed range")
                else:
                    extent = [offset,offset+result]
                    state["ranges"] = _merge(state["ranges"],*extent)
            else:
                state["unknown"].add("unsupported mutation: "+op)
        if after:
            self.state(after)
        self.emit(pid,op,rc=result,before=before,after=after,extent=extent)
        if self.generated:
            row = self.generated.observe(pid, fd, op, result, before, after, extent)
            if row:
                self.emit(pid, "generated-report-observation", sample=row)

    def finish(self):
        final = _final_files(self.roots,self.files)
        rows = []
        for key,state in self.files.items():
            end = final.get(key)
            reasons = set(state["unknown"]) | self.unsupported
            if not end:
                reasons.add("no stable final content")
            elif end["sha256"] in self.lower:
                reasons.add("exact immutable input hash")
            if not state["empty_origin"]:
                reasons.add("no verified empty origin")
            complete = bool(end and state["empty_origin"] and
                            (state["ranges"]==[[0,end["size"]]] or end["size"]==0))
            if not complete:
                reasons.add("incomplete whole-file write coverage")
            rows.append({"dev":key[0],"ino":key[1],"ranges":state["ranges"],
                         "local_unknowns":sorted(state["unknown"]),
                         "empty_origin":state["empty_origin"],"orphan_seen":state["orphan_seen"],
                         "physical_observed_max":state["physical_observed_max"],
                         "final":end,"reasons":sorted(reasons),"full_write_observed":not reasons,
                         "allocation_credit_proven":False})
        native_id = None
        if self.generated and self.generated.native and self.generated.attempts == 1:
            sample = self.generated.events[0]
            if sample.get("observed_generated_bytes", 0) > 0:
                native_id = sample.get("producer_sha256")
        return {"native_producer_sha256":native_id,"rows":rows,"unsupported":sorted(self.unsupported),"events":self.seq,
                "lost_kernel_stops": self.lost_stops,
                "generated_report": self.generated.receipt() if self.generated else None,
                "credited_bytes":0,"limitation":"Separate native evidence and physical lifetime reconciliation required; intermediate copy-up allocations may be unobserved."}


def _supervise(directory):
    spec = json.loads((directory/"request.json").read_text())
    with (directory/"events.jsonl").open("x",buffering=1) as log:
        obs = Observer(spec,log)
        if spec.get("report_guard_fd") is not None:
            os.set_inheritable(spec["report_guard_fd"], False)
        child = os.fork()
        if child==0:
            try:
                _ptrace(0,0)
                os.kill(os.getpid(),signal.SIGSTOP)
                os.chdir(spec["cwd"])
                os.execvpe(spec["argv"][0],spec["argv"],os.environ)
            except Exception as exc:
                os.write(2,("traced exec: "+repr(exc)+"\n").encode())
            os._exit(127)
        _,status = os.waitpid(child,0)
        if not os.WIFSTOPPED(status):
            raise RuntimeError("child tracing unavailable")
        _ptrace(0x4200,child,0,_OPTIONS)
        _ptrace(24,child)
        code = None
        initialized = time.monotonic_ns()
        spawned, reaped = {child}, set()
        def namespace(pid):
            return {name: {"dev":m.st_dev,"ino":m.st_ino} for name in ("mnt","user")
                    for m in [os.stat(f"/proc/{pid}/ns/{name}")]}
        ns = namespace(child)
        def start_ticks(pid):
            return int(Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ",1)[1].split()[19])
        issued = {child:start_ticks(child)}
        retired = {}
        while True:
            try:
                pid,s = os.waitpid(-1,_WALL)
            except ChildProcessError:
                break
            if os.WIFEXITED(s) or os.WIFSIGNALED(s):
                reaped.add(pid)
                if pid in issued:
                    retired[pid] = issued[pid]
                if pid==child:
                    code = os.waitstatus_to_exitcode(s)
                obs.emit(pid,"exit",rc=os.waitstatus_to_exitcode(s))
                obs.known.pop(pid,None)
                obs.pending.pop(pid,None)
                continue
            sig = os.WSTOPSIG(s)
            event = s >> 16
            deliver = 0
            if sig==(signal.SIGTRAP|128):
                try:
                    side,n,a = _event_info(pid)
                except ProcessLookupError:
                    obs.vanished(pid, "PTRACE_GET_SYSCALL_INFO")
                    continue
                if side==1:
                    obs.entry(pid,n,a)
                elif side==2:
                    obs.exit(pid,n)
            elif event in (1,2,3):
                new = ctypes.c_ulong()
                try:
                    _ptrace(0x4201,pid,0,ctypes.addressof(new))
                except ProcessLookupError:
                    obs.vanished(pid, "PTRACE_GETEVENTMSG")
                    continue
                # Children may share an FD table or open-file descriptions.
                # procfs pathname, stat and position are separate observations.
                obs.unsupported.add("multiple tracees can race procfs fd observations")
                try:
                    if new.value in spawned or namespace(new.value) != ns:
                        obs.unsupported.add("changed namespace or reused child process ID")
                    issued[new.value] = start_ticks(new.value)
                except (OSError, ValueError, IndexError):
                    obs.unsupported.add("cannot bind child identity")
                spawned.add(new.value)
                obs.spawn_links.add((pid,new.value))
                obs.known[new.value] = set(obs.known.get(pid,()))
                obs.emit(pid,"spawn",child=new.value)
            elif not event and sig not in (signal.SIGSTOP,signal.SIGTRAP):
                deliver = sig
            try:
                _ptrace(24,pid,0,deliver)
            except ProcessLookupError:
                obs.vanished(pid, "PTRACE_SYSCALL")
        coverage = obs.finish()
        coverage["supervision"] = {"root_pid":child,"spawned":sorted(spawned),"reaped":sorted(reaped),
            "wait_echild":True,"start_ns":initialized,"end_ns":time.monotonic_ns(),"namespace":ns,
            "opaque_syscalls":obs.opaque, "foreign_target":obs.foreign_target,
            "issued_tokens":sorted(issued.items()), "retired_tokens":sorted(retired.items()),
            "lost_stops":obs.lost_stops, "unsupported":sorted(obs.unsupported)}
        (directory/"result.json").write_text(json.dumps({"returncode":code,"coverage":coverage}))


def run_traced(argv,cwd,tracked_roots,timeout,*,env=None,evidence_dir,lower_hashes=(),upper_roots=None,generated_report=None,report_guard_fd=None,native_producer_tier=None):
    """Trace only this launched workload and descendants. tracked_roots maps labels
    to native or mounted fixture directories. Optional upper_roots maps those same
    labels to CASFS private upper directories for actual backing inode/block samples.
    evidence_dir must be new and outside all observed roots. stdout/stderr are bytes.
    generated_report optionally specifies {tier, sha256} for the Rust fixture's
    index.report. The digest must come from an independently validated native
    result. The slot target must start empty. Samples never grant peak credit.
    """
    if platform.machine()!="x86_64" or sys.platform!="linux":
        raise RuntimeError("native Linux x86-64 required for syscall metadata")
    roots = {str(k):str(Path(v).resolve(strict=True)) for k,v in tracked_roots.items()}
    uppers = {str(k):str(Path(v).resolve(strict=True)) for k,v in (upper_roots or {}).items()}
    dest = Path(evidence_dir).absolute()
    if not roots or not set(uppers)<=set(roots) or not argv or timeout<=0:
        raise ValueError("invalid trace inputs")
    for root in [*roots.values(),*uppers.values()]:
        if os.path.commonpath([str(dest.resolve()),root]) in (str(dest.resolve()),root):
            raise ValueError("evidence and measured trees must be disjoint")
    if generated_report is not None:
        if (set(generated_report) != {"tier", "sha256"} or generated_report["tier"] not in roots
                or generated_report["tier"] in uppers
                or not re.fullmatch("[0-9a-f]{64}", generated_report["sha256"])):
            raise ValueError("expected independent SHA-256 and direct target tier")
    if native_producer_tier is not None and (native_producer_tier not in roots or generated_report):
        raise ValueError("native producer requires its own output tier")
    if report_guard_fd is not None and (generated_report is None or native_producer_tier):
        raise ValueError("mounted report policy required for lifetime guard")
    dest.mkdir(mode=0o700)
    spec = {"argv":list(map(os.fsdecode,argv)), "cwd":str(Path(cwd).resolve(strict=True)),
            "roots":roots,"uppers":uppers,"lower":sorted(lower_hashes),"generated_report":generated_report,
            "report_guard_fd":report_guard_fd,"native_producer_tier":native_producer_tier}
    (dest/"request.json").write_text(json.dumps(spec))
    # Files preserve partial output and tolerate a descendant retaining stdout
    # across setsid(). Reading a fixed extent never waits for pipe EOF.
    timed_out = False
    with (dest / "stdout.raw").open("xb") as stdout, (dest / "stderr.raw").open("xb") as stderr:
        proc = subprocess.Popen(
            [sys.executable, "-B", os.path.abspath(__file__), "--supervise", str(dest)],
            start_new_session=True, stdout=stdout, stderr=stderr, env=env,
            pass_fds=() if report_guard_fd is None else (report_guard_fd,),
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def output(name):
        with (dest / name).open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            limit = 8 * 1024 * 1024
            return stream.read(min(size, limit)), size > limit

    out, out_cut = output("stdout.raw")
    err, err_cut = output("stderr.raw")
    path = dest/"result.json"
    if not (timed_out or out_cut or err_cut) and proc.returncode==0 and path.is_file():
        result = json.loads(path.read_text())
    else:
        result = {"returncode":None,"coverage":{"credited_bytes":0,"complete":False},
                  "error":("timeout" if timed_out else "output return limit exceeded" if out_cut or err_cut
                           else "trace unavailable or interrupted")}
    result.update(stdout=out,stderr=err,timed_out=timed_out,
                  observer_returncode=proc.returncode,events_path=str(dest/"events.jsonl"),
                  stdout_path=str(dest/"stdout.raw"),stderr_path=str(dest/"stderr.raw"),
                  output_truncated=out_cut or err_cut)
    return result


if __name__=="__main__":
    if len(sys.argv)!=3 or sys.argv[1]!="--supervise":
        sys.exit("use run_traced() with an exclusive evidence directory")
    _supervise(Path(sys.argv[2]))
