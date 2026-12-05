#!/usr/bin/env python3
"""Run inside systemd_lab.sh. Verify the foreground FUSE process under a real manager."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def command(*args, expected=0):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8)
    if p.returncode != expected:
        raise RuntimeError((args, p.returncode, p.stdout, p.stderr))
    return p.stdout.strip()


def state(unit):
    value = command("systemctl", "show", unit, "-p", "MainPID", "-p", "ControlGroup",
                    "-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "ExecMainStatus")
    return dict(line.split("=", 1) for line in value.splitlines())


def ready(binary, unit, view):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        attrs = state(unit)
        if attrs["ActiveState"] == "failed":
            raise AssertionError(attrs)
        p = subprocess.run([binary, "status", str(view)], capture_output=True, text=True, timeout=2)
        if attrs["ActiveState"] == "active" and p.returncode == 0:
            mount = json.loads(p.stdout)
            pid = int(attrs["MainPID"])
            assert Path(f"/proc/{pid}/exe").samefile(binary)
            group = Path(f"/proc/{pid}/cgroup").read_text().strip()
            assert group == "0::" + attrs["ControlGroup"] and attrs["ControlGroup"].endswith(unit)
            assert mount["mounted"] and mount["filesystem"] == "fuse.casfs-cow"
            return {"state": attrs, "mount": mount, "cgroup": group,
                    "exec": os.readlink(f"/proc/{pid}/exe")}
        time.sleep(0.025)
    raise TimeoutError((unit, state(unit), p.stdout, p.stderr))


def main(binary):
    # Refuse to talk to a manager outside this lab's private root and namespaces.
    assert Path("/proc/1/exe").samefile("/usr/lib/systemd/systemd")
    assert Path("/run/systemd/container").read_text().strip() == "casfs-lab"
    assert state("casfs-lab-driver.service")["ActiveState"] == "active"
    work = Path("/var/lib/casfs-lab")
    work.mkdir()
    source, store, view, upper = [work / p for p in ("source", "store", "view", "upper")]
    for path in (source, view, upper):
        path.mkdir(mode=0o700)
    content = b"immutable service input\n"
    (source / "document").write_bytes(content)
    command(binary, "init", store)
    generation = command(binary, "snapshot", store, source)
    command("mount", "-t", "tmpfs", "-o", "size=8m,mode=0700", "casfs-lab-upper", upper)
    unit = "casfs-lab-view.service"
    after_stop = work / "after-stop.sh"
    lifecycle_log = work / "stops"
    after_stop.write_text(
        f'{binary} status {view} >> {lifecycle_log}\n'
        'test "$?" = 1 || exit 1\n'
        f'test -z "$(ls -A {upper})"\n')
    Path("/units", unit).write_text(
        "[Unit]\nDefaultDependencies=no\n[Service]\nType=exec\n"
        f"ExecStart={binary} mount {store} {generation} {view} {upper}\n"
        f"ExecStopPost=/bin/sh {after_stop}\nTimeoutStopSec=4s\n")
    command("systemctl", "daemon-reload")
    stopped = False
    try:
        command("systemctl", "start", unit)
        first = ready(binary, unit, view)
        assert (view / "document").read_bytes() == content
        (view / "document").write_bytes(b"private service bytes")
        assert (view / "document").read_bytes() == b"private service bytes"
        command("systemctl", "restart", unit)
        second = ready(binary, unit, view)
        # Kernel mount IDs can be recycled after a successful unmount. The unit\n        # records the actual detached state between stop and the next ExecStart.\n        assert [json.loads(row)["mounted"] for row in lifecycle_log.read_text().splitlines()] == [False]
        assert second["state"]["MainPID"] != first["state"]["MainPID"]
        assert (view / "document").read_bytes() == content
        command("systemctl", "stop", unit)
        stopped = True
        final = state(unit)
        assert final["ActiveState"] == "inactive" and final["MainPID"] == "0" and final["Result"] == "success"
        assert not json.loads(command(binary, "status", view, expected=1))["mounted"]
        assert not any(upper.iterdir())
        stops = [json.loads(row) for row in lifecycle_log.read_text().splitlines()]
        assert [row["mounted"] for row in stops] == [False, False]
    finally:
        if not stopped:
            command("systemctl", "stop", unit)
        command("umount", upper)
    return {"schema": "casfs.systemd-foreground.v1", "manager": os.readlink("/proc/1/exe"),
            "generation": generation, "first": first, "restart": second, "stopped": final,
            "post_stop": stops, "restored_immutable_after_restart": True, "upper_empty_after_stop": True}


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1]), sort_keys=True))
