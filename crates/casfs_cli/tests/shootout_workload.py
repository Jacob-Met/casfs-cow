"""Deterministic, dependency-free Git/Cargo workload for owned disposable workspaces."""

import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
import time


PACKAGE = "casfs_shootout_fixture"
FILES = {
    "Cargo.toml": (f'[package]\nname = "{PACKAGE}"\nversion = "0.0.0"\nedition = "2021"\n'
                   '\n[lib]\npath = "src/lib.rs"\n').encode(),
    "Cargo.lock": (f'version = 4\n\n[[package]]\nname = "{PACKAGE}"\n'
                   'version = "0.0.0"\n').encode(),
    ".gitignore": b"/target/\n",
    "src/lib.rs": b'pub const POLICY: &str = include_str!("../policy/value.txt");\n',
    "policy/value.txt": b"version 1\n",
}
AFTER = {**FILES, "policy/value.txt": b"version 2\n",
         "src/lib.rs": FILES["src/lib.rs"] + b"pub fn policy_len() -> usize { POLICY.len() }\n"}
COMMAND_TIMEOUT = 60
BARRIER_TIMEOUT = 90


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def build_environment(workspaces):
    """Build one environment for *all* workspaces including the native reference.

    Keep the encoded argument vector identical for every Cargo invocation.
    CARGO_ENCODED_RUSTFLAGS is authoritative and retains paths containing spaces.
    """
    inherited = os.environ
    removed = ("GIT_", "CARGO_TARGET_", "CARGO_PROFILE_", "CARGO_BUILD_", "RUSTC_")
    env = {k: v for k, v in inherited.items() if not k.startswith(removed)}
    for key in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS", "RUSTC", "RUSTDOCFLAGS"):
        env.pop(key, None)
    paths = sorted({str(Path(p).absolute()) for p in workspaces}, key=os.fsencode)
    if any("\x1f" in path for path in paths):
        raise ValueError("workspace path contains Cargo's encoded-flags delimiter")
    flags = [f"--remap-path-prefix={path}=/casfs-shootout/workspace" for path in paths]
    env.update({
        "LC_ALL": "C", "TZ": "UTC", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": "CASFS fixture", "GIT_COMMITTER_NAME": "CASFS fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2001-02-03T04:05:06Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:06Z",
        "CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
        "RUSTFLAGS": " ".join(flags), "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags),
    })
    return env


def _stop_group(child):
    # Keep the group leader unreaped throughout escalation so its ID cannot be reused.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
        if sig == signal.SIGTERM:
            time.sleep(0.3)
    child.wait(timeout=3)


def _command(work, env, argv):
    # Regular files avoid an unbounded pipe drain if a descendant survives the leader.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        start = time.monotonic_ns()
        child = subprocess.Popen(argv, cwd=work, env=env, stdout=stdout, stderr=stderr,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            # A pidfd signals actual exit without subprocess.wait(timeout)'s polling delay.
            descriptor = os.pidfd_open(child.pid)
            try:
                with selectors.DefaultSelector() as watch:
                    watch.register(descriptor, selectors.EVENT_READ)
                    if not watch.select(COMMAND_TIMEOUT):
                        raise subprocess.TimeoutExpired(argv, COMMAND_TIMEOUT)
            finally:
                os.close(descriptor)
            rc = child.wait()
        except BaseException:
            _stop_group(child)
            raise
        end = time.monotonic_ns()
        if rc:
            stderr.seek(max(0, stderr.tell() - 4096))
            raise RuntimeError(f"{argv!r} in {str(work)!r} exited {rc}: {stderr.read()!r}")
        stdout.seek(0)
        return stdout.read(), start, end


def _git(work, env, *args):
    return _command(work, env, ["git", *args])[0]


def prepare_fixture(source):
    source = Path(source).absolute()
    source.mkdir(parents=True, exist_ok=True)
    if source.is_symlink() or any(source.iterdir()):
        raise ValueError("fixture source must be an empty ordinary directory")
    env = build_environment([])
    _git(source, env, "init", "--quiet", "--template=", "--object-format=sha1",
         "--initial-branch=fixture")
    for key, value in [("core.logAllRefUpdates", "false"), ("gc.auto", "0"), ("core.filemode", "true")]:
        _git(source, env, "config", key, value)
    revisions = []
    for files, message in [(FILES, "Create the shootout library"), (AFTER, "Update the workspace policy")]:
        for name, data in files.items():
            path = source / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
        _git(source, env, "add", "--all")
        _git(source, env, "commit", "--quiet", "-m", message)
        revisions.append(_git(source, env, "rev-parse", "HEAD").decode("ascii").strip())
    before, after = revisions
    _git(source, env, "checkout", "--quiet", "--detach", before)
    # A portable index uses the object IDs and modes, without the source filesystem's stat cache.
    (source / ".git/index").unlink()
    _git(source, env, "read-tree", "HEAD")
    return {"before": before, "after": after,
            "expected_tracked": {name: {"sha256": sha256(data), "mode": 0o644}
                                 for name, data in sorted(AFTER.items())}}


def _verify_checkout(work, fixture, env):
    current = _git(work, env, "rev-parse", "HEAD").decode("ascii").strip()
    if current != fixture["after"]:
        raise RuntimeError("checkout did not reach the fixture's after commit")
    names = {os.fsdecode(x) for x in _git(work, env, "ls-files", "-z").split(b"\0") if x}
    if names != set(fixture["expected_tracked"]):
        raise RuntimeError("tracked path set diverges from fixture")
    for name, expected in fixture["expected_tracked"].items():
        path = work / name
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != expected["mode"]:
            raise RuntimeError(f"unexpected file type or mode at {name}")
        if sha256(path.read_bytes()) != expected["sha256"]:
            raise RuntimeError(f"tracked bytes differ at {name}")
    if _git(work, env, "status", "--porcelain=v1", "--untracked-files=no", "-z"):
        raise RuntimeError("tracked working tree is dirty")


def _artifacts(messages, target_dir):
    records = []
    finished = False
    for line in messages.splitlines():
        msg = json.loads(line)
        if msg.get("reason") == "build-finished":
            finished = msg.get("success") is True
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg["target"]
        if target["name"] != PACKAGE or not target["kind"] or not target["crate_types"]:
            raise RuntimeError(f"unexpected Cargo target {target!r}")
        files = []
        for filename in msg["filenames"]:
            path = Path(filename)
            if path.suffix != ".rmeta":
                continue
            relative = path.relative_to(target_dir)
            if not stat.S_ISREG(path.lstat().st_mode):
                raise RuntimeError(f"metadata output is not a regular file: {relative}")
            data = path.read_bytes()
            if not data:
                raise RuntimeError(f"empty Cargo metadata artifact: {relative}")
            files.append({"path": relative.as_posix(), "bytes": len(data), "sha256": sha256(data)})
        if not files:
            raise RuntimeError("Cargo did not identify a nonempty .rmeta output")
        records.append({"target": target["name"], "kind": sorted(target["kind"]),
                        "crate_types": sorted(target["crate_types"]),
                        "files": sorted(files, key=lambda f: f["path"])})
    if not records or not finished:
        raise RuntimeError("Cargo artifact or successful build-finished message is missing")
    return sorted(records, key=lambda r: r["target"])


def run_workspace(path, fixture, env, rounds=1, samples=8, start_event=None):
    """Execute the real workload. The orchestrator assigns each returned record its slot."""
    if type(rounds) is not int or rounds < 1 or type(samples) is not int or samples < 1:
        raise ValueError("rounds and samples must be positive integers")
    work = Path(path).absolute()
    if start_event is not None and not start_event.wait(timeout=BARRIER_TIMEOUT):
        raise TimeoutError("workspace start barrier did not open")
    records = []
    for n in range(1, rounds + 1):
        start = time.monotonic_ns()
        _git(work, env, "checkout", "--quiet", "--detach", fixture["before"])
        _, c_start, c_end = _command(work, env, ["git", "checkout", "--quiet", "--detach", fixture["after"]])
        target = work / "target" / f"check-r{n}"
        target.parent.mkdir(exist_ok=True)
        target.mkdir()  # A reused Cargo target would invalidate this build observation.
        output, b_start, b_end = _command(
            work, env, ["cargo", "check", "--offline", "--locked", "--message-format=json",
                        "--target-dir", str(target)],
        )
        artifacts = _artifacts(output, target)
        _verify_checkout(work, fixture, env)
        source = work / "src/lib.rs"
        stat_ns, read_ns = [], []
        expected = fixture["expected_tracked"]["src/lib.rs"]["sha256"]
        for _ in range(samples):
            t = time.monotonic_ns()
            info = source.stat()
            stat_ns.append(time.monotonic_ns() - t)
            t = time.monotonic_ns()
            with source.open("rb") as handle:
                content = handle.read()
            read_ns.append(time.monotonic_ns() - t)
            if len(content) != info.st_size or sha256(content) != expected:
                raise RuntimeError("warm Python stat/read sample differs from tracked checkout")
        records.append({"round": n, "start_ns": start, "end_ns": time.monotonic_ns(),
                        "checkout_start_ns": c_start, "checkout_end_ns": c_end,
                        "build_start_ns": b_start, "build_end_ns": b_end,
                        "checkout_ns": c_end - c_start, "build_ns": b_end - b_start,
                        "stat_ns": stat_ns, "read_ns": read_ns, "artifacts": artifacts,
                        "oracles_passed": True})
    return records
