#!/usr/bin/env python3
"""Process-death oracle for mounted commits. Run with a barrier-enabled casfs binary."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time


PHASES = ("DATA_SYNCED", "JOURNAL_BODY", "JOURNAL_SEALED", "REF_RENAMED", "DIR_SYNCED")
SEALED = set(PHASES[2:])
RENAMED = set(PHASES[3:])
HEADER = b"CASFSJ1\n"
FRAME_SIZE = 208
NAME = "work"
OLD = hashlib.shake_256(b"casfs crash old").digest(64 * 1024)
NEW = hashlib.shake_256(b"casfs crash new").digest(len(OLD))
SHA = lambda data: hashlib.sha256(data).hexdigest()


def emit(record):
    print(json.dumps(record, sort_keys=True, separators=(",", ":")), flush=True)


def command(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
    if result.returncode != expected:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result


def mountinfo(path):
    target = os.fsencode(path)
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        if line.split()[4] == target:
            return line.decode()
    return None


@contextlib.contextmanager
def capped(path):
    path.mkdir(mode=0o700)
    command("mount", "-t", "tmpfs", "-o", "size=32m,mode=0700,nodev,nosuid", "tmpfs", path)
    try:
        assert " - tmpfs " in mountinfo(path)
        yield
    finally:
        command("umount", path)


def usage(directory, covered=None):
    seen = set()
    allocated = 0
    pending = [directory]
    while pending:
        path = pending.pop()
        if covered and path == covered[0]:
            # Count the real directory on the fixture tmpfs via its pre-mount
            # descriptor. A stat or directory walk into the FUSE view would
            # block while the server is stopped and double-count its backing.
            metadata = os.fstat(covered[1])
        else:
            metadata = path.lstat()
            if stat.S_ISDIR(metadata.st_mode):
                pending.extend(path.iterdir())
        key = metadata.st_dev, metadata.st_ino
        if key not in seen:
            seen.add(key)
            allocated += metadata.st_blocks * 512
    fs = os.statvfs(directory)
    return {"allocated": allocated, "frsize": fs.f_frsize, "bfree": fs.f_bfree,
            "bavail": fs.f_bavail, "blocks": fs.f_blocks, "files": fs.f_files,
            "ffree": fs.f_ffree}


def observation(tier, upper, fixtures, covered=None):
    return {"store": usage(tier), "upper": usage(upper), "fixtures": usage(fixtures, covered)}


def wait_until(predicate, what):
    deadline = time.monotonic() + 10
    while not predicate():
        if time.monotonic() > deadline:
            raise TimeoutError(what)
        time.sleep(0.01)


def barrier(fd, daemon, phase):
    ready, _, _ = select.select([fd], [], [], 15)
    if not ready:
        raise TimeoutError(f"no {phase} barrier; daemon poll={daemon.poll()}")
    notice = os.read(fd, 128)
    assert notice == (phase + "\n").encode(), (phase, notice)
    def stopped():
        event = os.waitid(os.P_PID, daemon.pid, os.WSTOPPED | os.WNOHANG | os.WNOWAIT)
        return event and event.si_code == os.CLD_STOPPED and event.si_status == signal.SIGSTOP
    wait_until(stopped, f"daemon {daemon.pid} did not SIGSTOP at {phase}")


def oracle(checkout, expected, expected_root_mode=0o700):
    assert sorted(p.name for p in checkout.iterdir()) == ["alias", "equal", "payload"]
    assert stat.S_IMODE(checkout.stat().st_mode) == expected_root_mode
    for name, content in [("alias", expected), ("payload", expected), ("equal", OLD)]:
        path = checkout / name
        assert path.read_bytes() == content
        assert stat.S_IMODE(path.lstat().st_mode) == 0o640
    a, b, c = (os.lstat(checkout / n) for n in ("alias", "payload", "equal"))
    assert a.st_ino == b.st_ino != c.st_ino
    assert (a.st_nlink, b.st_nlink, c.st_nlink) == (2, 2, 1)


def seed(binary, store, source):
    source.mkdir(mode=0o700)
    for name in ("alias", "equal"):
        path = source / name
        path.write_bytes(OLD)
        path.chmod(0o640)
    os.link(source / "alias", source / "payload")
    oracle(source, OLD)
    command(binary, "init", store)
    parent = command(binary, "snapshot", store, source).stdout.strip()
    command(binary, "publish", store, NAME, "-", parent)
    # Only the regular primary changes. Hardlink membership and historical
    # metadata are constant; derive the expected generation independently.
    patch = (b"CASFSD\x00\x01" + bytes.fromhex(parent) + struct.pack(">HQ", 0o700, 1)
             + struct.pack(">I", 5) + b"alias" + b"\x02" + struct.pack(">H", 0o640)
             + hashlib.sha256(NEW).digest())
    return parent, SHA(patch)


def replay(binary, store, expected_root, expected_content, work):
    recover = command(binary, "recover", store, NAME)
    receipt = json.loads(recover.stdout)
    assert receipt["root"] == expected_root, receipt
    journal = store / "refs" / (".journal-" + NAME)
    mirror = store / "refs" / NAME
    before = (journal.read_bytes(), mirror.read_bytes())
    again = command(binary, "recover", store, NAME)
    second = json.loads(again.stdout)
    assert second["root"] == expected_root and second["sequence"] == receipt["sequence"]
    assert second["truncated_bytes"] == 0 and not second["repaired"]
    assert (journal.read_bytes(), mirror.read_bytes()) == before
    assert mirror.read_bytes() == expected_root.encode() + b"\n"
    assert json.loads(command(binary, "ref", store, NAME).stdout)["root"] == expected_root
    command(binary, "checkout", store, expected_root, work)
    oracle(work, expected_content)
    return {"first": receipt, "second": second, "returncodes": [recover.returncode, again.returncode]}


def kill_trial(binary, phase, fixtures, original, tier, ram, parent, next_id):
    baseline = observation(tier, ram, fixtures)
    store = tier / "store"
    upper = ram / "upper"
    view = fixtures / "mount"
    shutil.copytree(original, store)
    upper.mkdir(mode=0o700)
    view.mkdir(mode=0o700)
    mirror = store / "refs" / NAME
    journal = store / "refs" / (".journal-" + NAME)
    initial = journal.read_bytes()
    assert initial.startswith(HEADER) and (len(initial) - len(HEADER)) % FRAME_SIZE == 0
    read_fd, write_fd = os.pipe()
    daemon = client = None
    covered_fd = os.open(view, os.O_RDONLY | os.O_DIRECTORY)
    restored = fixtures / "restored"
    try:
        env = os.environ.copy()
        env.update(CASFS_TEST_BARRIER=phase, CASFS_TEST_BARRIER_FD=str(write_fd))
        # The daemon becomes a group leader in our session. The RPC client joins
        # that group; the harness and recovery processes are outside of it.
        args = [binary, "mount", store, parent, view, upper]
        daemon = subprocess.Popen(args, env=env, pass_fds=(write_fd,), process_group=0,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        os.close(write_fd)
        write_fd = None
        def mounted():
            if daemon.poll() is not None:
                raise AssertionError(("early daemon exit", daemon.returncode, daemon.communicate()))
            return mountinfo(view) and (upper / ".casfs-control.sock").exists()
        wait_until(mounted, "mount/control readiness")
        kernel_mount = mountinfo(view)
        kernel_fields, filesystem = kernel_mount.split(" - ", 1)
        fstype, source = filesystem.split()[:2]
        assert fstype == "fuse.casfs-cow" and re.fullmatch(r"casfs-cow:[0-9a-f]{32}", source)
        marker = (upper / ".casfs-session").read_text().splitlines()
        assert len(marker) == 9 and marker[0] == "CASFS_SESSION_1"
        assert int(marker[1]) == int(kernel_fields.split()[0]) and marker[7] == source
        assert marker[6] == os.fsencode(view.resolve()).hex() and marker[8] == parent
        with (view / "alias").open("r+b", buffering=0) as writer:
            count = writer.write(NEW)
            assert count == len(NEW)
            os.fsync(writer.fileno())
        client = subprocess.Popen([binary, "commit", view, upper, NAME, parent],
                                  process_group=daemon.pid, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        barrier(read_fd, daemon, phase)
        pgid = os.getpgid(daemon.pid)
        assert pgid == daemon.pid == os.getpgid(client.pid) and pgid != os.getpgrp()
        peak = observation(tier, ram, fixtures, (view, covered_fd))
        # A complete durable generation and payload must predate every journal
        # barrier, even when the named ref still points at its original root.
        assert SHA((store / "objects" / next_id).read_bytes()) == next_id
        assert (store / "objects" / SHA(NEW)).read_bytes() == NEW
        os.killpg(pgid, signal.SIGKILL)
        raw = []
        for proc in (daemon, client):
            stdout, stderr = proc.communicate(timeout=10)
            raw.append({"pid": proc.pid, "rc": proc.returncode, "stdout": stdout, "stderr": stderr})
            assert proc.returncode == -signal.SIGKILL, raw
        assert mountinfo(view) == kernel_mount or mountinfo(view) is None
        if mountinfo(view) is not None:
            command("fusermount3", "-u", "--", view)
        assert mountinfo(view) is None
        after_kill = journal.read_bytes()
        assert after_kill.startswith(initial)
        frame = after_kill[len(initial):]
        if phase == "DATA_SYNCED":
            assert not frame
        elif phase == "JOURNAL_BODY":
            assert 0 < len(frame) < FRAME_SIZE
        else:
            assert len(frame) == FRAME_SIZE
        raw_mirror = mirror.read_text().strip()
        assert raw_mirror == (next_id if phase in RENAMED else parent)
        winning = next_id if phase in SEALED else parent
        recovered = replay(binary, store, winning, NEW if phase in SEALED else OLD, restored)
        assert recovered["first"]["truncated_bytes"] == (len(frame) if phase == "JOURNAL_BODY" else 0)
        record = {"case": phase, "pgid": pgid, "processes": raw, "root_before_recovery": raw_mirror,
              "journal_before_sha256": SHA(initial), "journal_crash_sha256": SHA(after_kill),
              "frame_bytes": len(frame), "mountinfo": kernel_mount, "recover": recovered,
              "before": baseline, "barrier": peak,
              "after_recovery": observation(tier, ram, fixtures)}
    finally:
        if daemon and daemon.poll() is None:
            os.killpg(daemon.pid, signal.SIGKILL)
        for proc in (daemon, client):
            if proc and proc.poll() is None:
                proc.wait(timeout=5)
        if mountinfo(view) is not None:
            command("fusermount3", "-u", "--", view)
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)
        os.close(covered_fd)
        view.rmdir()
        if restored.exists():
            shutil.rmtree(restored)
        shutil.rmtree(upper)
        shutil.rmtree(store)
    record["after_cleanup"] = observation(tier, ram, fixtures)
    assert record["after_cleanup"] == baseline, (phase, baseline, record["after_cleanup"])
    emit(record)
    return frame


def tail_controls(binary, fixtures, original, tier, ram, parent, frame):
    assert len(frame) == FRAME_SIZE
    for name, suffix, valid in [
        ("truncated-header", frame[:3], True),
        ("truncated-seal", frame[:-1], True),
        ("torn-body", bytes([frame[0] ^ 1]) + frame[1:83], True),
        ("corrupt-complete", frame[:144] + bytes([frame[144] ^ 1]) + frame[145:], False),
    ]:
        before = observation(tier, ram, fixtures)
        store = tier / "control"
        restored = fixtures / "restored"
        shutil.copytree(original, store)
        refs = store / "refs"
        journal = refs / (".journal-" + NAME)
        mirror = refs / NAME
        initial = journal.read_bytes()
        with journal.open("ab", buffering=0) as writer:
            assert writer.write(suffix) == len(suffix)
            os.fsync(writer.fileno())
        tail_written = observation(tier, ram, fixtures)
        if valid:
            receipt = replay(binary, store, parent, OLD, restored)
            assert receipt["first"]["truncated_bytes"] == len(suffix)
            assert journal.read_bytes() == initial
            record = {"case": name, "tail_bytes": len(suffix), "tail_sha256": SHA(suffix), "recover": receipt}
        else:
            pair = (journal.read_bytes(), mirror.read_bytes())
            executions = []
            for _ in range(2):
                rejected = command(binary, "recover", store, NAME, expected=2)
                error = json.loads(rejected.stderr)
                assert error["kind"] == "InvalidData", error
                assert (journal.read_bytes(), mirror.read_bytes()) == pair
                executions.append({"rc": rejected.returncode, "error": error})
            record = {"case": name, "rejections": executions, "journal_preserved": SHA(pair[0]),
                      "mirror_preserved": SHA(pair[1])}
        record.update(before=before, tail_written=tail_written, after_recovery=observation(tier, ram, fixtures))
        if restored.exists():
            shutil.rmtree(restored)
        shutil.rmtree(store)
        record["after_cleanup"] = observation(tier, ram, fixtures)
        assert record["after_cleanup"] == before, name
        emit(record)


def main(binary):
    # The launcher always requests both a new user and mount namespace.
    with tempfile.TemporaryDirectory(prefix="casfs-kill-", dir="/tmp") as temp:
        root = Path(temp)
        tier, ram, fixtures = root / "cas-tier", root / "upper-tier", root / "fixture-tier"
        with capped(tier), capped(ram), capped(fixtures):
            empty = observation(tier, ram, fixtures)
            original = tier / "original"
            source = fixtures / "source"
            parent, next_id = seed(binary, original, source)
            emit({"kernel": os.uname().release, "binary_sha256": SHA(Path(binary).read_bytes()),
                  "parent": parent, "next": next_id, "old_payload": SHA(OLD), "new_payload": SHA(NEW),
                  "mountinfo": {"store": mountinfo(tier), "upper": mountinfo(ram), "fixtures": mountinfo(fixtures)},
                  "qualification": "SIGKILL process death on tmpfs; no power-loss simulation"})
            sealed = None
            for phase in PHASES:
                frame = kill_trial(binary, phase, fixtures, original, tier, ram, parent, next_id)
                if phase in SEALED:
                    if sealed is not None:
                        assert sealed == frame
                    sealed = frame
            tail_controls(binary, fixtures, original, tier, ram, parent, sealed)
            shutil.rmtree(original)
            shutil.rmtree(source)
            clean = observation(tier, ram, fixtures)
            assert empty == clean, (empty, clean)
            emit({"cases_passed": len(PHASES) + 4, "before_seed": empty, "after_seed_cleanup": clean})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 crash_recovery.py /absolute/path/to/casfs")
    script = os.path.abspath(__file__)
    binary = os.path.abspath(sys.argv[1])
    runner = "import runpy,sys;runpy.run_path(sys.argv[1])['main'](sys.argv[2])"
    os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private",
                          sys.executable, "-c", runner, script, binary])
