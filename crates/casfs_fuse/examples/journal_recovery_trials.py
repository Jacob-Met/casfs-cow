#!/usr/bin/env python3
"""Author-run process-death trials for journaled FUSE mounts (Linux, in-tree).

Capture the outer worker's mount namespace inode before unshare and pass it
as --parent-mount-namespace. Run inside the new mount namespace with a private,
size- and inode-capped tmpfs at --upper-parent. Keep --evidence outside scratch.
The oracle uses the repository's independent JED1 decoder.
"""
import argparse
import errno
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import random
import re
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from journal_mount_replay import crc
from journal_rename_replay import parse

BODY_CAP = 1024
WAL_CAP = 65536
RECORD_CAP = 64
INITIAL = b"0123456789abcdef"
OLD = b"replaced"
RAW_NAME = "tmp"
FINAL_NAME = "dst"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def seconds(deadline, cap=8):
    remaining = min(cap, deadline - time.monotonic())
    if remaining <= 0:
        raise TimeoutError("trial deadline expired")
    return remaining


def save(path, value):
    pending = path.with_suffix(".tmp")
    try:
        pending.write_text(json.dumps(value, sort_keys=True) + "\n")
        os.replace(pending, path)
        return True
    except Exception as exc:
        value["passed"] = False
        value.setdefault("evidence_error", []).append(f"{path.name}: {exc!r}")
        try:
            pending.unlink(missing_ok=True)
        except OSError as cleanup:
            value["evidence_error"].append(f"{pending.name}: {cleanup!r}")
        return False


def read_cap(path, maximum):
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    require(len(data) <= maximum, f"capture exceeded {maximum} bytes: {path}")
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mount_row(point):
    def unescape(field):
        return re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), field)
    found = []
    for raw in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = raw.split(b" - ", 1)
        a, b = left.split(), right.split()
        if unescape(a[4]) == os.fsencode(point):
            found.append(dict(id=int(a[0]), device=a[2].decode(), fs=b[0].decode(),
                              source=os.fsdecode(unescape(b[1])), flags=a[5].decode(),
                              optional=[x.decode() for x in a[6:]], raw=os.fsdecode(raw)))
    require(len(found) <= 1, "stacked mount at owned path")
    return found[0] if found else None


def check_upper(upper, parent_namespace):
    row = mount_row(upper)
    require(row and row["fs"] == "tmpfs" and not any(
        f.startswith(("shared:", "master:", "propagate_from:")) for f in row["optional"]),
        "--upper-parent must be a private tmpfs mountpoint")
    sv = os.statvfs(upper)
    size = sv.f_blocks * sv.f_frsize
    require(0 < size <= 128 << 20 and 0 < sv.f_files <= 65536,
            "tmpfs must have byte and inode ceilings <=128MiB and <=65536")
    ns = os.stat("/proc/self/ns/mnt").st_ino
    require(parent_namespace > 0 and ns != parent_namespace, "expected a new mount namespace")
    return dict(mount=row, namespace=ns, parent_mount_namespace=parent_namespace,
                size_bytes=size, max_inodes=sv.f_files)


def run(row, binary, argv, deadline):
    args = [str(binary), *map(str, argv)]
    with tempfile.TemporaryFile(dir=row["evidence"]) as out, tempfile.TemporaryFile(dir=row["evidence"]) as err:
        try:
            proc = subprocess.run(args, stdout=out, stderr=err, timeout=seconds(deadline), preexec_fn=child_file_cap)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = None
        out.seek(0)
        err.seek(0)
        stdout, stderr = out.read(65537), err.read(65537)
    item = dict(argv=args, exit=code, timed_out=code is None, stdout=stdout[:65536].decode(errors="replace"),
                stderr=stderr[:65536].decode(errors="replace"), complete=max(len(stdout), len(stderr)) <= 65536)
    row.setdefault("commands", []).append(item)
    require(code == 0 and item["complete"], f"command failed or capture exceeded bound: {argv[0]}")
    return item["stdout"]


def child_file_cap():
    # Known fixed-size workload and tiny WAL. Also bound each daemon spool
    # independently if an unexpected diagnostic repeats while we wait.
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    limit = 1 << 20 if hard == resource.RLIM_INFINITY else min(1 << 20, hard)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))


class Session:
    def __init__(self, binary, store, base, point, upper, wal, evidence, label, identity=None):
        self.point = point
        self.upper = upper
        argv = [str(binary), "journal-mount-resume" if identity else "journal-mount-new",
                str(store), base, str(point), str(upper), str(wal),
                "--wal-max-record-bytes", str(BODY_CAP), "--wal-max-bytes", str(WAL_CAP),
                "--wal-max-records", str(RECORD_CAP)]
        if identity:
            argv += ["--workspace", identity["workspace"], "--epoch", identity["epoch"]]
        self.stdout = evidence / (label + ".stdout")
        self.stderr = evidence / (label + ".stderr")
        self.info = dict(argv=argv, stdout=self.stdout.name, stderr=self.stderr.name)
        with self.stdout.open("xb") as out, self.stderr.open("xb") as err:
            self.proc = subprocess.Popen(argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                                         preexec_fn=child_file_cap)
        self.ready = None
        self.mount = None

    def wait_ready(self, base, deadline):
        end = time.monotonic() + seconds(deadline)
        while time.monotonic() < end:
            require(self.proc.poll() is None, "daemon exited before ready")
            for line in read_cap(self.stdout, 65536).splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    continue
                row = json.loads(line)
                if row.get("event") != "ready":
                    continue
                mount = mount_row(self.point)
                require(mount and mount["fs"] == "fuse.casfs-cow" and "rw" in mount["flags"].split(",")
                        and re.fullmatch(r"casfs-cow:[0-9a-f]{32}", mount["source"])
                        and row["schema"] == "casfs.journal.mount.v1" and row["pid"] == self.proc.pid
                        and row["base_generation"] == base and row["mount_id"] == mount["id"]
                        and row["source"] == mount["source"] and row["fenced"] is False,
                        "ready disagrees with actual owned mount")
                self.ready, self.mount = row, mount
                self.info.update(ready=row, mount=mount)
                return row
            time.sleep(0.002)
        raise TimeoutError("daemon readiness")

    def kill_owned(self, deadline):
        require(self.proc.poll() is None, "owned daemon exited before controller signal")
        self.info["kill_sent_ns"] = time.monotonic_ns()
        self.proc.kill()
        self.info["exit"] = self.proc.wait(timeout=seconds(deadline))
        self.info["exit_confirmed_ns"] = time.monotonic_ns()
        require(self.info["exit"] == -signal.SIGKILL, "daemon did not exit on SIGKILL")


def fixture(seed, case):
    rng = random.Random(f"casfs.recovery.v1/{seed}/{case}")
    checkpoint = rng.randbytes(16)
    # Every pwrite lies within one page and the accepted-body cap. The oracle
    # rejects short or split writes rather than silently broadening the model.
    ops = [(rng.randrange(0, 97), rng.randbytes(rng.randrange(8, 48))) for _ in range(25)]
    return checkpoint, ops, rng.randrange(0, 9), rng.choice([0, 50, 200, 500, 1200])


def client(point, conn, checkpoint, ops):
    def event(kind, **fields):
        conn.send(dict(kind=kind, t=time.monotonic_ns(), **fields))
    try:
        with (point / RAW_NAME).open("r+b", buffering=0) as f:
            ino = os.fstat(f.fileno()).st_ino
            victim = (point / FINAL_NAME).stat().st_ino
            require(os.pwrite(f.fileno(), checkpoint, 0) == len(checkpoint), "checkpoint short write")
            os.fsync(f.fileno())
            os.rename(point / RAW_NAME, point / FINAL_NAME)
            os.fsync(f.fileno())
            event("checkpoint", ino=ino, victim=victim)
            require(conn.recv() == "go", "missing controller acknowledgement")
            for index, (offset, payload) in enumerate(ops):
                event("intent", index=index)
                count = os.pwrite(f.fileno(), payload, offset)
                require(count == len(payload), "short workload write")
                event("write_return", index=index, count=count)
                os.fsync(f.fileno())
                event("fsync_ack", index=index)
    except OSError as exc:
        event("io_error", errno=exc.errno, detail=str(exc))
    except Exception as exc:
        event("client_error", detail=repr(exc))
    finally:
        conn.close()


def observed(point, conn):
    try:
        require(sorted(os.listdir(point)) == [FINAL_NAME], "unexpected recovered names")
        with (point / FINAL_NAME).open("rb", buffering=0) as f:
            s = os.fstat(f.fileno())
            data = f.read(4097)
        parent = point.stat()
        conn.send(dict(ino=s.st_ino, mode=stat.S_IMODE(s.st_mode), nlink=s.st_nlink,
                       size=s.st_size, data=data.hex(), regular=stat.S_ISREG(s.st_mode),
                       atime=s.st_atime_ns, mtime=s.st_mtime_ns, ctime=s.st_ctime_ns,
                       parent_mtime=parent.st_mtime_ns, parent_ctime=parent.st_ctime_ns))
    except Exception as exc:
        conn.send(dict(error=repr(exc)))
    finally:
        conn.close()


def child(target, *args):
    ctx = multiprocessing.get_context("fork")
    parent, peer = ctx.Pipe()
    proc = ctx.Process(target=target, args=(args[0], peer, *args[1:]))
    proc.start()
    peer.close()
    return proc, parent


def receive(conn, deadline):
    if not conn.poll(seconds(deadline)):
        raise TimeoutError("timed out waiting for client message")
    return conn.recv()


def capture_wal(directory, evidence, label):
    raw = read_cap(directory / "wal.log", WAL_CAP)
    (evidence / (label + ".wal")).write_bytes(raw)
    stats = {}
    for name in ("wal.lock", "wal.log"):
        s = (directory / name).lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "unexpected journal entry")
        stats[name] = dict(dev=s.st_dev, ino=s.st_ino, size=s.st_size, mode=stat.S_IMODE(s.st_mode))
    require(stats["wal.lock"]["size"] == 0, "unexpected lock content")
    return raw, dict(file=label + ".wal", sha256=sha(raw), stat=stats)


def sealed_prefix(raw):
    """Bound every frame; check incomplete header/trailer bytes against the only legal continuation."""
    require(84 <= len(raw) <= WAL_CAP, "WAL size")
    at, seq, epoch = 84, 1, raw[32:48]
    while at < len(raw):
        require(seq <= RECORD_CAP, "frame count")
        remaining = raw[at:]
        h = remaining[:40]
        length_bytes = h[32:36]
        low = max(1, int.from_bytes(length_bytes.ljust(4, b"\0"), "big"))
        high = int.from_bytes(length_bytes.ljust(4, b"\xff"), "big")
        require(low <= min(high, BODY_CAP, WAL_CAP - at - 60), "impossible frame size")
        canon = b"UWT1\1\1\0\0" + epoch + struct.pack(">QI", seq, low)
        canon += struct.pack(">I", crc(canon))
        require(h == canon[:len(h)], "invalid complete or partial frame header")
        if len(remaining) < 40 + low:
            break
        end = 40 + low
        trailer = b"UWS1" + struct.pack(">QI", seq, low)
        trailer += struct.pack(">I", crc(remaining[:end] + trailer))
        actual = remaining[end:end + 20]
        require(actual == trailer[:len(actual)], "invalid complete or partial trailer")
        if len(actual) < 20:
            break
        at += end + 20
        seq += 1
    # Frozen independent decoder verifies file identity/header, every complete
    # frame CRC and JED1 structure. A syntax error in a sealed body fails.
    ws, epoch, base, frames = parse(raw[:at])
    return ws, epoch, base, [frame for _, frame in frames], at


def model(raw, checkpoint, ops, events, ready, checkpoint_raw):
    ws, ep, base, frames, valid = sealed_prefix(raw)
    require((ws, ep, base) == (ready["workspace"], ready["epoch"], ready["base_generation"]), "WAL identity")
    require(raw.startswith(checkpoint_raw), "acknowledged checkpoint WAL changed")
    ck = events[0]
    require(ck["kind"] == "checkpoint" and ck["ino"] != ck["victim"], "initial inode identities")
    ino = ck["ino"]
    # The complete first two operations must already be in the checkpoint copy.
    *_, checkpoint_frames, checkpoint_valid = sealed_prefix(checkpoint_raw)
    require(checkpoint_valid == len(checkpoint_raw) and len(checkpoint_frames) == 2 and len(frames) >= 2,
            "checkpoint frame count")
    first, rename = frames[:2]
    require((first["tag"], first["ino"], first["prior"], first["offset"], first["data_hex"])
            == (2, ino, len(INITIAL), 0, checkpoint.hex()), "checkpoint write mismatch")
    require((rename["tag"], rename["ino"], rename["src_parent"], rename["dst_parent"], rename["victim"],
             rename["flags"], rename["src"], rename["dst"]) ==
            (4, ino, 1, 1, ck["victim"], 0, os.fsencode(RAW_NAME), os.fsencode(FINAL_NAME)), "rename preimage")
    intents = [e["index"] for e in events if e["kind"] == "intent"]
    returns = [e["index"] for e in events if e["kind"] == "write_return"]
    acks = [e["index"] for e in events if e["kind"] == "fsync_ack"]
    count = len(frames) - 2
    require(intents == list(range(len(intents))) and acks == list(range(len(acks))) and
            returns == list(range(len(returns))) and len(acks) <= len(returns) <= len(intents) and
            len(acks) <= count <= len(intents) <= len(ops) and len(intents) - len(acks) <= 1,
            "sealed prefix does not match acknowledged and issued operations")
    require(not any(e["kind"] == "client_error" for e in events), "client invariant failed")
    data = bytearray(checkpoint)
    require(first["mode"] == 0o640 and first["atime"] == 0 and first["mtime"] == first["ctime"],
            "checkpoint metadata mismatch")
    atime, mtime, ctime = first["atime"], first["mtime"], rename["move"]
    for frame, (offset, payload) in zip(frames[2:], ops):
        require((frame["tag"], frame["ino"], frame["prior"], frame["offset"], frame["data_hex"])
                == (2, ino, len(data), offset, payload.hex()), "sealed write disagrees with client intent")
        require(frame["mode"] == 0o640 and frame["atime"] == atime and frame["mtime"] == frame["ctime"],
                "sealed write metadata mismatch")
        mtime = ctime = frame["ctime"]
        if offset > len(data):
            data.extend(bytes(offset-len(data)))
        data[offset:offset+len(payload)] = payload
    return valid, dict(ino=ino, mode=0o640, regular=True, nlink=1, size=len(data), data=data.hex(),
        atime=atime, mtime=mtime, ctime=ctime, parent_mtime=rename["move"], parent_ctime=rename["move"]), dict(
        sealed=count, fsync_acknowledged=len(acks), pwrite_returned=len(returns), issued=len(intents),
        sealed_without_fsync_ack=count-len(acks),
        valid_bytes=valid, tail_bytes=len(raw)-valid, last_seq=len(frames))


def run_case(binary, store, base, work, ram, evidence, seed, number, deadline, cleanup_deadline):
    point, wal = work / "m", work / "wal"
    old, fresh = ram / "a", ram / "b"
    for path in (point, wal, old, fresh):
        path.mkdir(mode=0o700)
    checkpoint, ops, threshold, delay_us = fixture(seed, number)
    row = dict(case=number, seed=seed, threshold=threshold, delay_us=delay_us, events=[], evidence=str(evidence),
               sessions=[], wal={}, checkpoints=[], passed=False)
    session = None
    peers = []
    try:
        session = Session(binary, store, base, point, old, wal, evidence, "first")
        row["sessions"].append(session.info)
        ready = session.wait_ready(base, deadline)
        require(ready["last_seq"] == 0 and ready["repaired_tail_bytes"] == 0, "new WAL not empty")
        writer, conn = child(client, point, checkpoint, ops)
        peers.append((writer, conn))
        event = receive(conn, deadline)
        row["events"].append(event)
        require(event["kind"] == "checkpoint", "client failed before acknowledged checkpoint")
        checkpoint_raw, row["wal"]["checkpoint"] = capture_wal(wal, evidence, "checkpoint")
        row["checkpoints"].append(dict(fsync_before_and_after_rename=True, reported_ns=event["t"]))
        require(mount_row(point) == session.mount, "mount changed before trial")
        conn.send("go")
        # Observe issuance of a real syscall beyond the chosen acknowledgement
        # count. The socket send precedes entry to pwrite; it is not a WAL barrier.
        while True:
            event = receive(conn, deadline)
            row["events"].append(event)
            require(event["kind"] in ("intent", "write_return", "fsync_ack"), "client stopped before selected checkpoint")
            if event["kind"] == "intent" and event["index"] == threshold:
                break
        if delay_us:
            time.sleep(min(seconds(deadline), delay_us / 1_000_000))
        before_read = time.monotonic_ns()
        pre_signal = read_cap(wal / "wal.log", WAL_CAP)
        after_read = time.monotonic_ns()
        session.kill_owned(deadline)
        (evidence / "pre-signal.wal").write_bytes(pre_signal)
        row["wal"]["pre_signal"] = dict(file="pre-signal.wal", sha256=sha(pre_signal),
                                      begin_ns=before_read, end_ns=after_read, writer_quiesced=False)
        row["mount_after_kill"] = mount_row(point)
        # Drain acks even if the signal raced a successful syscall. Wait only
        # for this case's serial client. It can have at most one unreturned op.
        while True:
            try:
                row["events"].append(receive(conn, deadline))
            except EOFError:
                break
        writer.join(seconds(deadline))
        require(writer.exitcode == 0, "writer did not exit normally")
        for event in row["events"]:
            if event["kind"] == "io_error":
                require(event["t"] >= session.info["kill_sent_ns"]
                        and event["errno"] in (errno.EIO, errno.ENOTCONN, errno.ECONNABORTED),
                        "unexpected client failure")
        raw, row["wal"]["death"] = capture_wal(wal, evidence, "death")
        require(raw.startswith(pre_signal), "post-death WAL lost bytes observed before signal")
        valid, expected, projection = model(raw, checkpoint, ops, row["events"], ready, checkpoint_raw)
        row["projection"] = projection
        row["timing"] = dict(issued_before_signal=sum(e["kind"] == "intent" and e["t"] <= session.info["kill_sent_ns"]
                                                    for e in row["events"]),
                             fsync_ack_before_signal=sum(e["kind"] == "fsync_ack" and e["t"] <= session.info["kill_sent_ns"]
                                                         for e in row["events"]),
                             observed_internal_barrier=None)
        row["expected"] = expected
        dead_mount = row["mount_after_kill"]
        require(dead_mount is None or dead_mount == session.mount, "unexpected replacement after death")
        reaped = json.loads(run(row, binary, ["reap", point, old], deadline))
        require(reaped["changed"] and reaped["mount_id"] == session.mount["id"]
                and reaped["initial_generation"] == base and mount_row(point) is None
                and not any(old.iterdir()), "reap failed identity or cleanup")
        after_reap, row["wal"]["reap"] = capture_wal(wal, evidence, "reap")
        require(after_reap == raw and row["wal"]["reap"]["stat"] == row["wal"]["death"]["stat"],
                "reap changed the retained WAL or lock inode")
        session = Session(binary, store, base, point, fresh, wal, evidence, "resumed", ready)
        row["sessions"].append(session.info)
        resumed = session.wait_ready(base, deadline)
        # Linux may reuse a previously detached numeric mount ID. Each live
        # source was independently matched to its own actual mountinfo row.
        require(resumed["source"] != ready["source"]
                and (resumed["workspace"], resumed["epoch"]) == (ready["workspace"], ready["epoch"])
                and (resumed["last_seq"], resumed["valid_bytes"], resumed["repaired_tail_bytes"])
                == (projection["last_seq"], valid, projection["tail_bytes"]),
                "resume identity, prefix or compatible-tail repair disagrees")
        checker, reader = child(observed, point)
        peers.append((checker, reader))
        row["observed"] = receive(reader, deadline)
        checker.join(seconds(deadline))
        require(checker.exitcode == 0 and row["observed"] == expected, "recovered file/namespace disagrees")
        require(mount_row(point) == session.mount, "resumed mount identity changed")
        run(row, binary, ["unmount", point], deadline)
        session.info["exit"] = session.proc.wait(seconds(deadline))
        require(session.info["exit"] == 0 and mount_row(point) is None and not any(fresh.iterdir()),
                "normal resume teardown failed")
        final, row["wal"]["resumed"] = capture_wal(wal, evidence, "resumed")
        require(final == raw[:valid] and row["wal"]["resumed"]["stat"]["wal.lock"] ==
                row["wal"]["death"]["stat"]["wal.lock"] and
                row["wal"]["resumed"]["stat"]["wal.log"]["ino"] == row["wal"]["death"]["stat"]["wal.log"]["ino"],
                "resumed WAL differs from exact sealed prefix")
        row["passed"] = True
    except Exception as exc:
        row["error"] = repr(exc)
    finally:
        # A provisional report cannot certify success before owned cleanup.
        workload_passed = row["passed"]
        row["passed"] = False
        save(evidence / "case.json", row)
        try:
            if session and session.proc.poll() is None:
                session.kill_owned(cleanup_deadline)
        except Exception as exc:
            row.setdefault("cleanup_error", []).append(f"daemon: {exc!r}")
        for proc, pipe in peers:
            try:
                if proc.is_alive():
                    proc.kill()
                proc.join(seconds(cleanup_deadline))
                require(not proc.is_alive(), "owned client remained alive")
            except Exception as exc:
                row.setdefault("cleanup_error", []).append(f"client: {exc!r}")
            finally:
                try:
                    pipe.close()
                except OSError as exc:
                    row.setdefault("cleanup_error", []).append(f"client IPC: {exc!r}")
        try:
            if row.get("error") and (wal / "wal.log").is_file():
                _, row["wal"]["failure"] = capture_wal(wal, evidence, "failure")
        except Exception as exc:
            row.setdefault("evidence_error", []).append(f"failure WAL: {exc!r}")
        try:
            if session and session.ready and any(session.upper.iterdir()):
                current = mount_row(point)
                require(current is None or current == session.mount, "refusing cleanup of replacement")
                # Cleanup must be able to run even when the evidence filesystem
                # has no free data blocks or inodes for command-output spools.
                argv = list(map(str, (binary, "reap", point, session.upper)))
                result = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        timeout=seconds(cleanup_deadline))
                row["emergency_reap"] = dict(argv=argv, exit=result.returncode)
                require(result.returncode == 0, "authenticated cleanup reap failed")
        except Exception as exc:
            row.setdefault("cleanup_error", []).append(f"reap: {exc!r}")
        try:
            row["residual_mount"] = mount_row(point)
            require(row["residual_mount"] is None and not any(old.iterdir()) and not any(fresh.iterdir()),
                    "owned mount or upper artifacts remain")
            require(not row.get("cleanup_error"), "retaining scratch after cleanup failure")
            shutil.rmtree(work)
            shutil.rmtree(ram)
            row["scratch_removed"] = True
        except Exception as exc:
            row.setdefault("cleanup_error", []).append(f"scratch: {exc!r}")
        row["passed"] = workload_passed and not row.get("cleanup_error") and not row.get("evidence_error")
        save(evidence / "case.json", row)
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", type=Path, required=True)
    ap.add_argument("--work-parent", type=Path, required=True)
    ap.add_argument("--upper-parent", type=Path, required=True)
    ap.add_argument("--parent-mount-namespace", type=int, required=True,
                    help="outer worker mount namespace inode captured immediately before unshare")
    ap.add_argument("--evidence", type=Path, required=True)
    ap.add_argument("--cases", type=int, required=True)
    ap.add_argument("--case-offset", type=int, default=0)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--budget-seconds", type=float, required=True)
    a = ap.parse_args()
    if a.parent_mount_namespace <= 0:
        ap.error("--parent-mount-namespace must be a positive inode number")
    if not (1 <= a.cases <= 500 and 0 <= a.case_offset <= 1_000_000 and 8 <= a.budget_seconds <= 170):
        ap.error("require cases 1..500, case-offset 0..1000000, budget-seconds 8..170")
    os.umask(0o077)
    start = time.monotonic()
    # Reserve time inside the total budget for owned teardown and evidence.
    end = start + a.budget_seconds
    deadline = end - min(6, a.budget_seconds / 3)
    evidence = a.evidence.resolve()
    report = dict(schema="casfs.journal.recovery-trials.v1", requested=a.cases, offset=a.case_offset, evidence=str(evidence),
                  seed=a.seed, budget_seconds=a.budget_seconds, completed=0, attempted=0,
                  case_reports=[], passed=False, signals_after_issued_request_only=True,
                  scope="owned daemon process death; no observed internal WAL barrier or power-loss qualification")
    work = ram = None
    owns_evidence = False
    try:
        evidence.mkdir(mode=0o700)
        owns_evidence = True
        binary = a.binary.resolve(strict=True)
        upper = a.upper_parent.resolve(strict=True)
        report["upper"] = check_upper(upper, a.parent_mount_namespace)
        report["cpu"] = next(line.strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                             if line.startswith("model name"))
        report["kernel"] = os.uname().release
        with binary.open("rb") as f:
            digest = hashlib.sha256()
            for part in iter(lambda: f.read(1 << 20), b""):
                digest.update(part)
        report["binary_sha256"] = digest.hexdigest()
        report["version"] = json.loads(run(report, binary, ["--version"], deadline))
        work = Path(tempfile.mkdtemp(prefix="jt.", dir=a.work_parent.resolve(strict=True)))
        ram = Path(tempfile.mkdtemp(prefix="jt.", dir=upper))
        store, base_dir = work / "s", work / "base"
        base_dir.mkdir(mode=0o700)
        for name, data in [(RAW_NAME, INITIAL), (FINAL_NAME, OLD)]:
            path = base_dir / name
            path.write_bytes(data)
            path.chmod(0o640)
        run(report, binary, ["init", store], deadline)
        base = run(report, binary, ["snapshot", store, base_dir], deadline).strip()
        require(re.fullmatch("[0-9a-f]{64}", base), "invalid immutable generation")
        report["generation"] = base
        for i in range(a.case_offset, a.case_offset + a.cases):
            seconds(deadline)
            label = f"{i:06}"
            ev = evidence / label
            cw, cu = work / "c", ram / "u"
            for d in (ev, cw, cu):
                d.mkdir(mode=0o700)
            report["attempted"] += 1
            row = run_case(binary, store, base, cw, cu, ev, a.seed, i, deadline, end)
            report["case_reports"].append(dict(case=i, path=label + "/case.json", passed=row["passed"],
                                              projection=row.get("projection")))
            if not row["passed"]:
                report["case_failure"] = {key: row.get(key) for key in
                                          ("case", "error", "cleanup_error", "evidence_error")}
            require(row["passed"], f"failed trial {i}: see {label}/case.json")
            report["completed"] += 1
        report["passed"] = report["completed"] == a.cases
    except Exception as exc:
        report["error"] = repr(exc)
    finally:
        try:
            # A failed authenticated teardown may leave a FUSE mount. Never
            # descend through it or erase diagnostic state of an incomplete case.
            if work and ((work / "c").exists() or (ram and (ram / "u").exists())):
                report["retained_scratch"] = [str(work), str(ram)]
            else:
                if work:
                    shutil.rmtree(work)
                if ram:
                    shutil.rmtree(ram)
        except Exception as exc:
            report.update(passed=False, cleanup_error=repr(exc))
        report["elapsed_seconds"] = time.monotonic() - start
        if report["elapsed_seconds"] > a.budget_seconds:
            report.update(passed=False, budget_exceeded=True)
        if owns_evidence:
            save(evidence / "summary.json", report)
        else:
            report.update(passed=False, evidence_error=["evidence directory was not created"])
        print(json.dumps({key: report.get(key) for key in
                          ("schema", "requested", "completed", "attempted", "elapsed_seconds", "passed", "error",
                           "cleanup_error", "evidence_error", "case_failure")}), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
