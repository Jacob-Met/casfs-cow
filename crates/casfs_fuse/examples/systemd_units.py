#!/usr/bin/env python3
"""Exercise two generated service units inside the disposable systemd_lab.sh root."""
import json
import errno
import os
from pathlib import Path
import subprocess
import sys
import shutil
import signal
import select
import time


def command(*args, rc=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=12)
    if result.returncode != rc:
        raise RuntimeError((args, result.returncode, result.stdout, result.stderr))
    return result.stdout.strip()


def unit_state(unit):
    props = ("MainPID", "ActiveState", "SubState", "ControlGroup", "Result",
             "ExecMainStatus", "NRestarts", "InvocationID", "FragmentPath", "Restart", "KillMode", "Type")
    raw = command("systemctl", "show", unit, "--property=" + ",".join(props))
    return dict(line.split("=", 1) for line in raw.splitlines())


def ready(binary, unit, point, upper, generation, previous=None):
    deadline = time.monotonic() + 8
    observation = {}
    while time.monotonic() < deadline:
        state = unit_state(unit)
        result = subprocess.run([binary, "status", point, upper], capture_output=True,
                                text=True, timeout=3)
        observation = {"state": state, "rc": result.returncode, "stdout": result.stdout,
                       "stderr": result.stderr}
        if state["ActiveState"] == "failed":
            raise AssertionError(observation)
        if (state["ActiveState"] == "active" and result.returncode == 0
                and state["InvocationID"] != previous):
            health = json.loads(result.stdout)
            kernel = json.loads(command(binary, "status", point))
            pid = int(state["MainPID"])
            assert health["daemon_pid"] == pid and health["generation"] == generation
            assert health["responsive"] and health["mounted"] and kernel["mounted"]
            assert health["mount_id"] == kernel["mount_id"] and kernel["filesystem"] == "fuse.casfs-cow"
            assert Path(f"/proc/{pid}/exe").samefile(binary)
            assert Path(f"/proc/{pid}/cgroup").read_text().strip() == "0::" + state["ControlGroup"]
            assert state["ControlGroup"].endswith(unit)
            assert state["FragmentPath"] == f"/units/{unit}" and state["Type"] == "exec"
            assert state["Restart"] == "on-failure" and state["KillMode"] == "control-group"
            return {"unit": unit, "state": state, "health": health, "kernel": kernel}
        time.sleep(.025)
    raise TimeoutError(observation)


def stopped(binary, unit, point, upper):
    state = unit_state(unit)
    assert state["ActiveState"] == "inactive" and state["MainPID"] == "0" and state["Result"] == "success"
    kernel = json.loads(command(binary, "status", point, rc=1))
    entries = sorted(path.name for path in upper.iterdir())
    assert not kernel["mounted"] and not entries, (state, kernel, entries)
    return {"unit": unit, "state": state, "kernel": kernel}


def install_unit(binary, tag, store, generation, point, upper):
    unit = f"casfs-{tag}.service"
    path = Path("/units", unit)
    args = (binary, "service-unit", store, generation, point, upper, path)
    assert not path.exists()
    command(*args)
    first = path.read_bytes()
    identity = path.stat()
    command(*args)
    current = path.stat()
    assert first == path.read_bytes()
    assert (identity.st_dev, identity.st_ino, identity.st_mtime_ns) == (
        current.st_dev, current.st_ino, current.st_mtime_ns)
    return unit


def run(binary):
    assert Path("/proc/1/exe").samefile("/usr/lib/systemd/systemd")
    assert Path("/run/systemd/container").read_text().strip() == "casfs-lab"
    root = Path('/var/lib/casfs spaces %n $HOME "quoted" \\\\tail')
    root.mkdir(mode=0o700)
    install_dir = Path("/opt/casfs bin %n $HOME")
    install_dir.mkdir(mode=0o700)
    installed = install_dir / "casfs"
    shutil.copy2(binary, installed)
    binary = str(installed)
    source, store = root / "source", root / "store"
    source.mkdir(mode=0o700)
    original = b"two systemd units share one immutable generation\n"
    (source / "document").write_bytes(original)
    command(binary, "init", store)
    generation = command(binary, "snapshot", store, source)
    upper_root = root / "uppers"
    upper_root.mkdir(mode=0o700)
    command("mount", "-t", "tmpfs", "-o", "size=16m,mode=0700", "casfs-service-uppers", upper_root)
    configs, receipts = [], []
    try:
        for tag in ("alpha", "beta"):
            point, upper = root / tag, upper_root / tag
            point.mkdir(mode=0o700)
            upper.mkdir(mode=0o700)
            unit = install_unit(binary, tag, store, generation, point, upper)
            configs.append((unit, point, upper))
        command("systemctl", "daemon-reload")
        command("systemctl", "start", *(cfg[0] for cfg in configs))
        holders = [ready(binary, *cfg, generation) for cfg in configs]
        receipts.append({"phase": "both-ready", "units": holders})
        assert holders[0]["health"]["mount_id"] != holders[1]["health"]["mount_id"]
        assert holders[0]["health"]["daemon_pid"] != holders[1]["health"]["daemon_pid"]
        a, b = configs
        assert (a[1] / "document").read_bytes() == (b[1] / "document").read_bytes() == original
        (a[1] / "document").write_bytes(b"alpha-private")
        (b[1] / "document").write_bytes(b"beta-private")
        assert (a[1] / "document").read_bytes() == b"alpha-private"
        assert (b[1] / "document").read_bytes() == b"beta-private"
        # Test a full stop/start separately from restart. Freed Linux mount IDs
        # can recycle, so restart identity uses the systemd invocation ID.
        command("systemctl", "stop", a[0])
        down = stopped(binary, *a)
        peer = ready(binary, *b, generation)
        assert peer["state"]["InvocationID"] == holders[1]["state"]["InvocationID"]
        assert (b[1] / "document").read_bytes() == b"beta-private"
        receipts.append({"phase": "alpha-stopped", "stopped": down, "peer": peer})
        command("systemctl", "start", a[0])
        again = ready(binary, *a, generation)
        assert again["state"]["InvocationID"] != holders[0]["state"]["InvocationID"]
        assert (a[1] / "document").read_bytes() == original
        command("systemctl", "restart", b[0])
        beta = ready(binary, *b, generation)
        assert beta["state"]["InvocationID"] != holders[1]["state"]["InvocationID"]
        assert (b[1] / "document").read_bytes() == original
        receipts.append({"phase": "restored", "alpha": again, "beta": beta})
        # Pin the attested service process. A real SIGKILL bypasses the daemon's
        # destructors, leaving cleanup and restart to the generated unit.
        (a[1] / "document").write_bytes(b"dirty before SIGKILL")
        (b[1] / "document").write_bytes(b"surviving peer")
        held = (a[1] / "document").open("rb", buffering=0)
        assert held.read() == b"dirty before SIGKILL"
        mount_info = Path(f"/proc/self/fdinfo/{held.fileno()}")
        old_mount_id = int(next(x.split()[1] for x in mount_info.read_text().splitlines()
                                if x.startswith("mnt_id:")))
        assert old_mount_id == again["kernel"]["mount_id"]
        victim = int(again["health"]["daemon_pid"])
        pin = os.pidfd_open(victim)
        try:
            assert Path(f"/proc/{victim}/exe").samefile(binary)
            watcher = select.poll()
            watcher.register(pin, select.POLLIN)
            signal.pidfd_send_signal(pin, signal.SIGKILL)
            assert watcher.poll(5000), "killed service process did not exit"
        finally:
            os.close(pin)
        try:
            recovered = ready(binary, *a, generation, previous=again["state"]["InvocationID"])
            assert recovered["kernel"]["mount_id"] != old_mount_id
            # The old descriptor can serve an already cached page, or fail its
            # read against the disconnected session. It must never retarget.
            try:
                old_bytes = os.pread(held.fileno(), 4096, 0)
            except OSError as exc:
                assert exc.errno in (errno.ENOTCONN, errno.ESTALE, errno.EIO), exc
                old_read = {"errno": exc.errno}
            else:
                assert old_bytes == b"dirty before SIGKILL"
                old_read = {"bytes_hex": old_bytes.hex()}
        finally:
            held.close()
        assert int(recovered["state"]["NRestarts"]) > int(again["state"]["NRestarts"])
        assert recovered["kernel"]["source"] != again["kernel"]["source"]
        assert (a[1] / "document").read_bytes() == original
        survivor = ready(binary, *b, generation)
        assert survivor["state"]["InvocationID"] == beta["state"]["InvocationID"]
        assert (b[1] / "document").read_bytes() == b"surviving peer"
        receipts.append({"phase": "sigkill-restart", "killed_pid": victim,
                         "previous": again, "automatic_restart": recovered, "survivor": survivor,
                         "retained_fd": {"mount_id": old_mount_id, "read": old_read}})
        command("systemctl", "stop", *(cfg[0] for cfg in configs))
        receipts.append({"phase": "all-stopped", "units": [stopped(binary, *c) for c in configs]})
    finally:
        # Preserve the first diagnostic even when cleanup finds a malformed unit.
        primary = sys.exc_info()[1]
        cleanup_errors = []
        for args in [*(("systemctl", "stop", c[0]) for c in configs), ("umount", upper_root)]:
            try:
                command(*args)
            except Exception as exc:
                cleanup_errors.append(str(exc))
        if cleanup_errors:
            if primary is None:
                raise RuntimeError(cleanup_errors)
            primary.add_note(str(cleanup_errors))
    return {"schema": "casfs.systemd-units.v1", "manager": os.readlink("/proc/1/exe"),
            "generation": generation, "receipts": receipts}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1]), sort_keys=True))
