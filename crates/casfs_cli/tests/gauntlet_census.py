"""Point-only certification of a controlled report on a dedicated Linux tmpfs."""
import ctypes
import contextlib
import fcntl
import re
import hashlib
import os
from pathlib import Path
import stat
import struct


LIBC = ctypes.CDLL(None, use_errno=True)
MODIFY, ATTRIB, CLOSE_WRITE = 2, 4, 8
MOVED_FROM, MOVED_TO, CREATE, DELETE = 64, 128, 256, 512
DELETE_SELF, MOVE_SELF, UNMOUNT, OVERFLOW, IGNORED = 1024, 2048, 8192, 16384, 32768
NAME_MASK = MODIFY | ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE
BAD_SELF = DELETE_SELF | MOVE_SELF | UNMOUNT | OVERFLOW | IGNORED
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def check(condition, message):
    if not condition:
        raise ValueError(message)


def watch(fd, path, mask):
    wd = LIBC.inotify_add_watch(fd, os.fsencode(path), ctypes.c_uint32(mask))
    if wd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return wd


class ReportGuard:
    """An inotify queue spans the initially empty target through the closed census.

    Only the directory FD and notification queue remain open. No report FD is
    held across the workload. Install the inode watch from the stopped producer.
    """
    def __init__(self, target):
        self.target = Path(target).absolute()
        self.directory = os.open(self.target, OPEN_DIR)
        self.fd = -1
        self.done = False
        try:
            self.fd = LIBC.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            if self.fd < 0:
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error))
            self.wd = watch(self.fd, f"/proc/self/fd/{self.directory}", NAME_MASK | BAD_SELF)
            check(not os.listdir(self.directory), "target must begin empty")
        except BaseException:
            self.close()
            raise

    def close(self):
        for name in ("fd", "directory"):
            value = getattr(self, name, -1)
            if value >= 0:
                os.close(value)
                setattr(self, name, -1)

    def complete(self, inode_watch):
        check(self.fd >= 0 and not self.done, "missing or consumed notification guard")
        self.done = True
        check(inode_watch > 0 and inode_watch != self.wd, "no distinct pinned inode watch")
        names, inode_events = [], []
        while True:
            try:
                chunk = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            offset = 0
            while offset < len(chunk):
                wd, mask, _, size = struct.unpack_from("iIII", chunk, offset)
                offset += 16
                name = chunk[offset:offset + size].rstrip(b"\0")
                offset += size
                check(not mask & BAD_SELF, "notification queue overflow, moved root/inode, or lost watch")
                if wd == self.wd and name == b"index.report":
                    names.append(mask)
                elif wd == inode_watch:
                    inode_events.append(mask)
        check(names == [CREATE, MODIFY, CLOSE_WRITE], "unexpected report name/attribute/write lifetime")
        check(inode_events == [CLOSE_WRITE], "inode changed after witnessed write")
        return {"name_events": names, "inode_events": inode_events}


def register_inode(fd, report_fd):
    return watch(fd, f"/proc/self/fd/{report_fd}", MODIFY | ATTRIB | CLOSE_WRITE | BAD_SELF)


def hash_fd(fd):
    before = os.fstat(fd)
    check(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 128 << 20,
          "unbounded or nonregular executable image")
    digest, offset = hashlib.sha256(), 0
    while offset < before.st_size:
        part = os.pread(fd, min(1 << 17, before.st_size - offset), offset)
        check(part, "truncated executable image")
        digest.update(part)
        offset += len(part)
    after = os.fstat(fd)
    check((before.st_dev, before.st_ino, before.st_ctime_ns, before.st_size) ==
          (after.st_dev, after.st_ino, after.st_ctime_ns, after.st_size), "executable changed")
    return digest.hexdigest()


def producer_identity(pid):
    """Hash the running ELF and every file-backed executable mapping by verified inode."""
    proc = Path("/proc") / str(pid)
    env = (proc / "environ").read_bytes().split(b"\0")
    check(not any(s.startswith((b"LD_PRELOAD=", b"LD_AUDIT=")) for s in env),
          "injected loader environment")
    with (proc / "exe").open("rb") as image:
        check(os.pread(image.fileno(), 4, 0) == b"\x7fELF", "producer is not an ELF")
        primary = os.fstat(image.fileno())
        elf = hash_fd(image.fileno())
    seen, libs = {(primary.st_dev, primary.st_ino)}, []
    for raw in (proc / "maps").read_bytes().splitlines():
        fields = raw.split(None, 5)
        if b"x" not in fields[1]:
            continue
        check(b"w" not in fields[1], "writable executable map")
        if len(fields) == 6 and fields[5] in (b"[vdso]", b"[vsyscall]"):
            continue
        check(len(fields) == 6 and fields[5].startswith(b"/"), "unknown executable map")
        major, minor = (int(v, 16) for v in fields[3].split(b":"))
        key = (os.makedev(major, minor), int(fields[4]))
        if key in seen:
            continue
        with open(fields[5], "rb") as lib:
            st = os.fstat(lib.fileno())
            check((st.st_dev, st.st_ino) == key, "library path and mapping differ")
            libs.append(hash_fd(lib.fileno()))
        seen.add(key)
    runtime = hashlib.sha256(("\n".join([elf, *sorted(libs)]) + "\n").encode()).hexdigest()
    return {"producer_sha256": runtime, "elf_sha256": elf, "library_sha256": sorted(libs)}


def version(st):
    return [st.st_dev, st.st_ino, st.st_size, st.st_blocks, st.st_nlink, st.st_ctime_ns, st.st_mtime_ns]

def _fd_mount(fd):
    key = next(v.split()[1] for v in Path(f"/proc/self/fdinfo/{fd}").read_bytes().splitlines()
               if v.startswith(b"mnt_id:"))
    records = [r for r in Path("/proc/self/mountinfo").read_bytes().splitlines() if r.split()[0] == key]
    check(len(records) == 1, "pinned mount disappeared")
    left, right = records[0].split(b" - ",1)
    fields, tail = left.split(), right.split()
    return {"id":int(key),"dev":os.makedev(*map(int,fields[2].split(b":"))),
            "point":os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1],8)]), fields[4])),
            "root":fields[3].decode(),"optional":fields[6:],
            "filesystem":tail[0].decode(),"source":tail[1].decode(),
            "mount_options":set(fields[5].decode().split(",")),
            "sb_options":set(tail[2].decode().split(",")),"raw":records[0].decode()}


@contextlib.contextmanager
def readonly_targets(root, expected):
    """Seal the caller's verified, independently mounted target tmpfs.

    MS_REMOUNT changes the superblock. A writable descriptor or shared writable
    mapping vetoes it at the kernel. The pinned mount survives through restoration.
    """
    fd = os.open(root, OPEN_DIR)
    try:
        # This harness enters an unprivileged one-ID user namespace and creates
        # its own mount namespace there. No remount on a host/initial namespace.
        mapping = Path("/proc/self/uid_map").read_text().split()
        check(len(mapping) == 3 and mapping[0] == "0" and mapping[2] == "1",
              "requires a one-ID disposable user namespace")
        with open("/proc/self/ns/mnt", "rb") as mount_ns:
            owner = fcntl.ioctl(mount_ns.fileno(), 0xb701)  # NS_GET_USERNS
            try:
                check(os.path.samestat(os.fstat(owner),os.stat("/proc/self/ns/user")),
                      "mount namespace not owned by disposable user namespace")
            finally:
                os.close(owner)
        st = os.fstat(fd)
        record = _fd_mount(fd)
        check(record["id"] == expected["before_mount"]["id"] == expected["after_mount"]["id"]
              and st.st_dev == expected["dev"] == record["dev"] and st.st_ino == expected["ino"]
              and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
              and os.path.samefile(root,record["point"]) and record["root"] == "/" and record["source"] == "casfs-gauntlet-targets"
              and record["filesystem"] == "tmpfs" and not record["optional"],
              "cannot establish exclusive target mount boundary")
        flags = {"nosuid":2, "nodev":4, "noexec":8, "sync":16, "dirsync":128,
                 "noatime":1024, "nodiratime":2048, "relatime":1<<21, "strictatime":1<<24,
                 "lazytime":1<<25}
        opts = record["mount_options"]
        check(opts - {"ro","rw"} <= flags.keys() and {"nosuid","nodev"} <= opts,
              "unsupported target mount flags")
        original = sum(flags[k] for k in opts if k in flags)
        def remount(ro):
            rc = LIBC.mount(b"casfs-gauntlet-targets", os.fsencode(f"/proc/self/fd/{fd}"), b"tmpfs",
                            ctypes.c_ulong(32 | original | int(ro)), None)
            if rc != 0:
                error = ctypes.get_errno()
                raise OSError(error,os.strerror(error))
        proof = {"mount_id":record["id"],"before":record["raw"]}
        already = "ro" in record["sb_options"]
        if not already:
            check("rw" in opts and "rw" in record["sb_options"],"ambiguous initial target flags")
            remount(True)
        try:
            sealed = _fd_mount(fd)
            check(sealed["id"] == record["id"] and "ro" in sealed["sb_options"],
                  "target superblock was not sealed")
            proof["during"] = sealed["raw"]
            yield proof
            check("ro" in _fd_mount(fd)["sb_options"], "target seal lost during census")
        finally:
            if not already:
                remount(False)
                now = _fd_mount(fd)
                check(now["mount_options"] == opts and now["sb_options"] == record["sb_options"],
                      "target tmpfs flags did not restore")
                proof["after"] = now["raw"]
    finally:
        os.close(fd)


def verify_supervision(sup, namespace):
    check(sup["wait_echild"] and sup["namespace"] == namespace and
          not sup["opaque_syscalls"] and sup["lost_stops"] == 0 and
          sup["foreign_target"]["count"] == 0 and sup["issued_tokens"] == sup["retired_tokens"]
          and {pid for pid, ticks in sup["issued_tokens"] if ticks > 0}
              == set(sup["spawned"]) == set(sup["reaped"]), "incomplete process or target ownership")
    allowed = {"multiple tracees can race procfs fd observations", "namespace removal may recycle a closed inode"}
    check(set(sup["unsupported"]) <= allowed, "unclassified process or mutation in a sibling workload")


def _barrier(roots, slots, b):
    check(b["phase"] == "after_all_clients_joined", "workload barrier has not closed")
    ids = {s["slot"] for s in slots}
    count = b["expected_clients"]
    check(count > 0 and len(ids) == len(slots) == count, "missing or repeated slots")
    check(len(b["clients"]) == count and {x["slot"] for x in b["clients"]} == ids, "client set differs")
    check(len(b["mounts"]) == count and {x["slot"] for x in b["mounts"]} == ids, "mount set differs")
    for name in ("mnt", "user"):
        st = os.stat(f"/proc/self/ns/{name}")
        check(b["namespace"][name] == {"dev":st.st_dev,"ino":st.st_ino}, "namespace changed")
    indexed = {slot["slot"]:slot for slot in slots}
    for c in b["clients"]:
        slot = indexed[c["slot"]]
        native = slot["native_supervision"]
        sup = slot["trace"]["coverage"]["supervision"]
        check(sup == c["supervision"], "joined client proof differs")
        verify_supervision(sup, b["namespace"])
        verify_supervision(native, b["namespace"])
        check(native["end_ns"] <= sup["start_ns"] and
              c["started_ns"] <= sup["start_ns"] <= sup["end_ns"] <= c["ended_ns"],
              "client timing does not enclose supervised execution")
        check(c["ok"] and c["trace_returncode"] == c["observer_returncode"] == 0 and
              not c["timed_out"] and c["started_ns"] <= c["ended_ns"] <= b["observed_start_ns"],
              "an owned client did not join before the barrier")
    mount_ids = set()
    for m in b["mounts"]:
        before, after = m["before"], m["after"]
        check(before == after and after["filesystem"].startswith("fuse") and
              after["source"].startswith("casfs-cow:") and after["id"] not in mount_ids, "mount changed")
        mount_ids.add(after["id"])
        ticks = int(Path(f"/proc/{m['pid']}/stat").read_bytes().rsplit(b") ",1)[1].split()[19])
        check(ticks == m["start_ticks"], "daemon PID recycled")
        for name in ("mnt", "user"):
            ns = os.stat(f"/proc/{m['pid']}/ns/{name}")
            check(b["namespace"][name] == {"dev":ns.st_dev,"ino":ns.st_ino}, "daemon namespace differs")
    devices = set()
    for name, root in roots.items():
        v, st = b["tiers"][name], os.stat(root)
        pre, post = v["before_mount"], v["after_mount"]
        check(pre["id"] == post["id"] and pre["filesystem"] == post["filesystem"] == "tmpfs" and
              pre["source"] == post["source"] == f"casfs-gauntlet-{name}" and
              st.st_dev == v["dev"] and st.st_ino == v["ino"] and st.st_uid == os.geteuid() and
              stat.S_IMODE(st.st_mode) == 0o700 and st.st_dev not in devices, "tier ownership or mount changed")
        devices.add(st.st_dev)


def _trace(slot, namespace):
    trace, digest = slot["trace"], slot["native_digest"]
    cov = trace["coverage"]
    sup = cov["supervision"]
    check(trace["returncode"] == trace["observer_returncode"] == 0 and not trace["timed_out"] and
          not trace["output_truncated"], "incomplete client trace")
    check(cov["lost_kernel_stops"] == 0 and sup["wait_echild"] and sup["namespace"] == namespace and
          not sup["opaque_syscalls"] and set(sup["spawned"]) == set(sup["reaped"]), "trace ownership gap")
    allowed = {"multiple tracees can race procfs fd observations", "namespace removal may recycle a closed inode"}
    check(set(cov["unsupported"]) <= allowed, "unsupported mutation or descriptor lifetime")
    witness = cov["generated_report"]
    check(witness["empty_at_start"] and witness["attempts"] == 1 and len(witness["observations"]) == 1,
          "requires a single witnessed write into an empty target")
    row = witness["observations"][0]
    check(row["observed_generated_bytes"] > 0 and row["sha256"] == digest == witness["expected_sha256"]
          and row.get("producer_sha256") and row["producer_sha256"] == slot["producer_sha256"],
          "no authenticated native producer and independently reproduced bytes")
    matches = [r for r in cov["rows"] if (r["dev"],r["ino"]) == (row["dev"],row["ino"])]
    check(len(matches) == 1 and not matches[0]["orphan_seen"] and matches[0]["empty_origin"] and
          not matches[0]["local_unknowns"] and matches[0]["ranges"] == [[0,row["size"]]],
          "aliased mapping, partial coverage, or uncertain origin")
    writes, creates = [], []
    import json
    digest_stream = hashlib.sha256()
    with open(trace["events_path"], "rb") as raw:
        for line in raw:
            digest_stream.update(line)
            event = json.loads(line)
            op = event["op"]
            info = event.get("before") or event.get("after")
            if not isinstance(info, dict) or (info.get("dev"),info.get("ino")) != (row["dev"],row["ino"]):
                continue
            if op in ("open", "openat", "openat2", "creat"):
                flags = event.get("flags")
                check(type(flags) is int, "open flags unavailable")
                if flags & (os.O_ACCMODE | os.O_TRUNC):
                    check(flags & os.O_CREAT and event["after"]["size"] == 0, "second or noncreating writer")
                    creates.append((event["pid"], event["fd"]))
            elif op in ("write", "writev", "pwrite64"):
                check(event.get("rc") == row["size"] and event.get("extent") == [0,row["size"]],
                      "partial/incomplete report mutation")
                writes.append(event["pid"])
            elif op == "regular-file-ioctl" and event["argument"] in (0x5401, 0x5413) and event["rc"] == -25:
                # TCGETS/TIOCGWINSZ on a regular file return ENOTTY.
                continue
            elif op not in ("close",):
                raise ValueError(f"unsupported report operation {op} arg={event.get('argument')} rc={event.get('rc')}")
    check(creates == [(row["pid"],row["fd"])] and writes == [row["pid"]], "ambiguous writer or descriptor")
    if trace.get("events_sha256"):
        check(digest_stream.hexdigest() == trace["events_sha256"], "trace digest mismatch")
    return row


def _input_check(roots, baseline, candidates):
    """Exclude exact copied input objects and any occurrence of the report in a larger input."""
    objects = baseline["objects"]
    check(objects, "absent immutable input inventory")
    if not candidates:
        return set()
    longest = max(map(len,candidates))
    hits = set()
    base = Path(roots["cas"]) / "store" / "objects"
    directory = os.open(base, OPEN_DIR)
    try:
        for item in objects:
            ident = item["id"]
            check(len(ident) == 64 and all(c in "0123456789abcdef" for c in ident), "unsafe object ID")
            fd = os.open(ident, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK, dir_fd=directory)
            try:
                first = os.fstat(fd)
                check(stat.S_ISREG(first.st_mode), "nonregular immutable input")
                tail, h = b"", hashlib.sha256()
                while True:
                    block = os.read(fd, 131072)
                    if not block:
                        break
                    h.update(block)
                    span = tail + block
                    hits.update(data for data in candidates if data in span)
                    tail = span[-(longest - 1):] if longest > 1 else b""
                check(h.hexdigest() == ident and version(first) == version(os.fstat(fd)),
                      "immutable input changed")
            finally:
                os.close(fd)
    finally:
        os.close(directory)
    return hits


def _read_pin(fd, row):
    st = os.fstat(fd)
    check(stat.S_ISREG(st.st_mode) and version(st) == row["version"] and st.st_nlink == 1 and
          0 < st.st_size <= os.fstatvfs(fd).f_frsize and st.st_blocks*512 == row["observed_generated_bytes"],
          "pinned allocation changed")
    data = os.pread(fd, st.st_size, 0)
    check(hashlib.sha256(data).hexdigest() == row["sha256"] and
          os.lseek(fd, 0, os.SEEK_DATA) == 0 and os.lseek(fd, 0, os.SEEK_HOLE) == len(data),
          "pinned contents differ or sparse layout")
    return data


def _nonnegative(value):
    return type(value) is int and value >= 0


def summarize_allocation_tiers(expected_devices, physical, point_credit_bytes):
    """Sum distinct complete physical tiers at one endpoint, never across time."""
    tiers = {label: {"raw_bytes": None, "point_credit_bytes": 0, "charged_bytes": None}
             for label in expected_devices}
    gaps = []
    result = {"complete": False, "raw_bytes": None, "charged_bytes": None, "point_credit_bytes": 0,
              "peak_credit_bytes": 0, "tiers": tiers, "gaps": gaps}
    if not isinstance(physical, dict):
        gaps.append("physical census missing")
        return result
    points, filesystems = physical.get("roots"), physical.get("filesystems")
    if not isinstance(points, dict) or not isinstance(filesystems, list):
        gaps.append("physical root or filesystem inventory missing")
        return result
    if not expected_devices or points.keys() != expected_devices.keys():
        gaps.append("physical root labels differ from requested tiers")
    if (physical.get("point_reconciled") is not True or physical.get("scoped_observations_stable") is not True
            or physical.get("gaps")):
        gaps.append("physical inventories incomplete or unstable")
    devices, fsids = {}, {}
    for fs in filesystems:
        if not isinstance(fs, dict) or not _nonnegative(fs.get("dev")):
            gaps.append("filesystem observation lacks a valid device")
            continue
        dev = fs["dev"]
        devices.setdefault(dev, []).append(fs)
        after = fs.get("after")
        if isinstance(after, dict) and "fsid" in after:
            if _nonnegative(after["fsid"]):
                fsids.setdefault(after["fsid"], []).append(dev)
            else:
                gaps.append(f"invalid filesystem ID for device {dev}")
    expected = {}
    for label, dev in expected_devices.items():
        if _nonnegative(dev):
            expected.setdefault(dev, []).append(label)
    if devices.keys() != expected.keys():
        gaps.append("filesystem devices differ from requested tier devices")
    for name, dev in expected_devices.items():
        try:
            check(_nonnegative(dev) and expected[dev] == [name], "invalid or duplicate expected device")
            point = points.get(name)
            check(isinstance(point, dict) and _nonnegative(point.get("dev")) and point["dev"] == dev,
                  "physical root absent or on a different device")
            check(len(devices.get(dev, [])) == 1, "missing or duplicate filesystem for this device")
            fs = devices[dev][0]
            after = fs.get("after")
            check(isinstance(after, dict), "missing ending filesystem sample")
            if "fsid" in after:
                check(_nonnegative(after["fsid"]) and fsids.get(after["fsid"]) == [dev],
                      "unidentified or shared filesystem domain")
            used, regular, other = after.get("used_bytes"), fs.get("regular_bytes"), fs.get("other_inode_bytes")
            check(all(_nonnegative(n) for n in (used, regular, other)), "incomplete or negative byte counts")
            raw = max(used, regular + other)
            tiers[name].update(raw_bytes=raw, charged_bytes=raw)
        except (ValueError, TypeError, KeyError) as exc:
            gaps.append(f"{name}: {exc}")
    if not _nonnegative(point_credit_bytes):
        gaps.append("invalid point credit")
    elif point_credit_bytes:
        target = tiers.get("targets")
        if not target or target["raw_bytes"] is None or point_credit_bytes > target["raw_bytes"]:
            gaps.append("point credit exceeds the observed targets allocation")
    if gaps:
        return result
    if point_credit_bytes:
        tiers["targets"]["point_credit_bytes"] = point_credit_bytes
        tiers["targets"]["charged_bytes"] -= point_credit_bytes
    raw = sum(t["raw_bytes"] for t in tiers.values())
    result.update(complete=True, raw_bytes=raw, charged_bytes=raw-point_credit_bytes, point_credit_bytes=point_credit_bytes)
    return result


def _census_roots(roots, barrier, physical):
    """Bind physical root records to the actual paths, inodes and mounts supplied by the caller."""
    expected = {label: None for label in roots}
    gaps = []
    for label, path in roots.items():
        try:
            fd = os.open(path, OPEN_DIR)
            try:
                st, mounted = os.fstat(fd), _fd_mount(fd)
            finally:
                os.close(fd)
            prior = barrier["tiers"][label]
            point = physical["roots"][label]
            absolute = os.path.abspath(path)
            check(os.path.abspath(prior["path"]) == absolute and point["path"] == os.fsencode(absolute).hex(),
                  "requested root path differs from the barrier or physical root")
            check(all(_nonnegative(k) for k in (prior["dev"], point["dev"], prior["ino"], point["ino"]))
                  and st.st_dev == prior["dev"] == point["dev"] and st.st_ino == prior["ino"] == point["ino"],
                  "root device or inode differs")
            mounts = (mounted["id"], point["mount"], prior["before_mount"]["id"], prior["after_mount"]["id"])
            check(all(_nonnegative(m) for m in mounts) and len(set(mounts)) == 1, "root mount identity differs")
            expected[label] = st.st_dev
        except (OSError, KeyError, TypeError, ValueError) as exc:
            gaps.append(f"{label}: {exc}")
    return expected, gaps


def report_census(roots, slots, baseline, barrier):
    """Credit verified target blocks in this closed census only. physical(fds)
    is the caller's two-pass physical census, with FDs pinned across both passes.
    Every other allocation remains charged; peak_credit_bytes is always zero.
    """
    result = {"schema":"casfs.report-census.v1", "slots":[], "peak_credit_bytes":0,
              "point_credit_bytes":0, "tiers":{}, "gaps":[]}
    try:
        _barrier(roots, slots, barrier)
    except (KeyError, OSError, ValueError, TypeError) as exc:
        result["gaps"].append("barrier: " + str(exc))
    with contextlib.ExitStack() as stack:
        if not result["gaps"]:
            try:
                result["target_seal"] = stack.enter_context(readonly_targets(roots["targets"], barrier["tiers"]["targets"]))
            except (OSError, ValueError, KeyError) as exc:
                result["gaps"].append("target superblock seal: " + str(exc))
        candidates, identity = [], set()
        for slot in slots:
            item = {"slot":slot["slot"], "point_credit_bytes":0}
            result["slots"].append(item)
            try:
                check(not result["gaps"], "barrier incomplete")
                row = _trace(slot, barrier["namespace"])
                guard = slot["guard"]
                target = Path(slot["target"]).absolute()
                check(guard.target == target and os.path.samestat(os.stat(target),os.fstat(guard.directory)),
                      "target directory reassigned")
                rel = os.fsencode(target.relative_to(Path(roots["targets"]).absolute()) / "index.report").hex()
                fd = os.open("index.report", os.O_RDONLY|os.O_NOFOLLOW|os.O_NOATIME|os.O_NONBLOCK,
                             dir_fd=guard.directory)
                stack.callback(os.close,fd)
                data = _read_pin(fd,row)
                key = (row["dev"],row["ino"])
                check(key not in identity, "allocation counted twice")
                identity.add(key)
                candidates.append((item, row, guard, fd, data, rel))
            except (KeyError, OSError, ValueError, TypeError) as exc:
                item["reason"] = str(exc)
        try:
            physical = barrier["physical"]([c[3] for c in candidates])
        except (OSError, KeyError, TypeError, ValueError) as exc:
            physical = None
            result["gaps"].append("physical collection: " + str(exc))
        result["physical"] = physical
        expected, root_gaps = _census_roots(roots, barrier, physical)
        summary = summarize_allocation_tiers(expected, physical, 0)
        result["gaps"].extend("tier coverage: " + gap for gap in root_gaps + summary["gaps"])
        try:
            hits = _input_check(roots,baseline,{c[4] for c in candidates})
        except (KeyError, OSError, ValueError, TypeError) as exc:
            hits = set()
            result["gaps"].append("input validation: " + str(exc))
        inventory = {}
        try:
            check(isinstance(physical["files"], list), "missing inode inventory")
            for record in physical["files"]:
                key = (record["dev"], record["ino"])
                check(all(_nonnegative(n) for n in key) and key not in inventory, "invalid or duplicate inode identity")
                check(_nonnegative(record["allocated_bytes"]), "unknown inode allocation")
                inventory[key] = record
        except (KeyError, TypeError, ValueError) as exc:
            result["gaps"].append("inode inventory: " + str(exc))
        for item, row, guard, fd, data, rel in candidates:
            try:
                check(not result["gaps"] and data not in hits, "input copy or census gap")
                check(_read_pin(fd,row) == data and os.path.samestat(os.fstat(fd),
                      os.stat("index.report",dir_fd=guard.directory,follow_symlinks=False)), "identity changed")
                record = inventory[(row["dev"],row["ino"])]
                check(record["paths"] == [["targets",rel]] and record["links"] == 1 and
                      record["mount_ids"] == [row["mount_id"]] and record["fds"] == [["self",fd]] and
                      not record["maps"] and record["allocated_bytes"] == row["observed_generated_bytes"],
                      "physical inode lacks a unique live report provenance")
                events = guard.complete(row["inode_watch"])
                item.update(dev=row["dev"],ino=row["ino"],sha256=row["sha256"],producer_sha256=row["producer_sha256"],
                            notifications=events,point_credit_bytes=record["allocated_bytes"])
                result["point_credit_bytes"] += record["allocated_bytes"]
            except (KeyError, OSError, ValueError, TypeError) as exc:
                item["reason"] = str(exc)
        if result["point_credit_bytes"]:
            summary = summarize_allocation_tiers(expected, physical, result["point_credit_bytes"])
            if not summary["complete"]:
                for item in result["slots"]:
                    if item["point_credit_bytes"]:
                        item.update(point_credit_bytes=0, reason="credit rejected by the aggregate target allocation")
                result["gaps"].extend("tier coverage: " + gap for gap in summary["gaps"])
        result.update(tiers=summary["tiers"], point_credit_bytes=summary["point_credit_bytes"],
                      tier_coverage_complete=summary["complete"], raw_total_bytes=summary["raw_bytes"],
                      charged_total_bytes=summary["charged_bytes"])
    return result
