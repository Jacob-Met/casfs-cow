"""Pinned repository preparation, native POSIX materialization and per-slot workload."""
import hashlib
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time


PACKAGE = Path(__file__).with_name("gauntlet_workload")
MAX_WORKSPACES = 200
RAW_NAME = os.fsdecode(b"profile-\xff\n.conf")
RAW_PATH = Path("examples") / RAW_NAME
BASE_COMMIT = "f7af912757108ce829c2a5d50794b68f6d1fc8b9"
CHECKOUT_COMMIT = "327a7758a46ee3e97e514b35156b1b71676e4d46"
SESSION_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "TZ": "UTC",
    "GIT_AUTHOR_NAME": "Index Policy Maintainer", "GIT_COMMITTER_NAME": "Index Policy Maintainer",
    "GIT_AUTHOR_EMAIL": "maintainer@example.invalid", "GIT_COMMITTER_EMAIL": "maintainer@example.invalid",
    "GIT_AUTHOR_DATE": "2001-02-03T04:05:06Z", "GIT_COMMITTER_DATE": "2001-02-03T04:05:06Z",
    "CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def execute(work, args, extra=None, log=None):
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_") or key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            env.pop(key)
    env.update(SESSION_ENV)
    env.update(extra or {})
    started = time.monotonic_ns()
    timeout = 75
    record = {"argv": list(map(str, args)), "cwd": str(work), "timeout_seconds": timeout,
              "timed_out": False, "rc": None, "stdout_hex": "", "stderr_hex": ""}
    try:
        process = subprocess.Popen(args, cwd=work, env=env, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
        record.update(rc=process.returncode, stdout_hex=stdout.hex(), stderr_hex=stderr.hex())
    except OSError as error:
        record["spawn_errno"] = error.errno
        raise
    finally:
        record["wall_ns"] = time.monotonic_ns() - started
        if log is not None:
            log.append(record)
    if record["rc"] or record["timed_out"]:
        raise RuntimeError(f"command failed with rc={record['rc']}: {args!r}, stderr={stderr[-2048:]!r}")
    return stdout


def git(work, *args):
    return execute(work, ["git", *args])


def policy(profile, limit, links):
    return f"profile={profile}\nmax_path_bytes={limit}\nallow_symlinks={str(links).lower()}\n".encode()


def tree_digest(root):
    """Hash raw path, kind, mode, symlink bytes, contents and in-tree aliases."""
    seen = {}
    h = hashlib.sha256()
    def field(b):
        h.update(len(b).to_bytes(8, "big"))
        h.update(b)
    for path in sorted(root.rglob("*"), key=lambda p: os.fsencode(p.relative_to(root))):
        name = os.fsencode(path.relative_to(root))
        metadata = path.lstat()
        field(name)
        field(metadata.st_mode.to_bytes(4, "big"))
        if stat.S_ISLNK(metadata.st_mode):
            field(os.fsencode(os.readlink(path)))
        elif stat.S_ISREG(metadata.st_mode):
            inode = metadata.st_dev, metadata.st_ino
            if inode in seen:
                field(b"H" + seen[inode])
            else:
                seen[inode] = name
                field(b"F" + hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def prepare(source):
    source = Path(source)
    if source.exists() and any(source.iterdir()):
        raise ValueError("fixture destination must be empty")
    shutil.copytree(PACKAGE, source, dirs_exist_ok=True)
    for p in source.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    source.chmod(0o755)
    examples = source / "examples"
    examples.mkdir(mode=0o755)
    raw = source / RAW_PATH
    raw.write_bytes(policy("strict", 80, False))
    raw.chmod(0o644)
    os.link(raw, examples / "strict.conf")
    (examples / "current").symlink_to(RAW_NAME)
    launcher = examples / "audit-staged.sh"
    launcher.write_bytes(b'#!/bin/sh\nset -eu\ngit ls-files --stage -z | cargo run --locked --offline --quiet\n')
    launcher.chmod(0o755)
    (source / "empty-reports").mkdir(mode=0o755)
    (source / ".gitignore").write_bytes(b"/target/\n")

    git(source, "init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=workload")
    git(source, "config", "core.logAllRefUpdates", "false")
    git(source, "config", "gc.auto", "0")
    git(source, "config", "core.filemode", "true")
    git(source, "add", "--all")
    git(source, "commit", "--quiet", "-m", "Add raw Git index policy scanner and profiles")
    base = git(source, "rev-parse", "HEAD").decode().strip()
    (source / "policy/default.conf").write_bytes(policy("release-review", 120, False))
    (source / "policy/release.md").write_text("Release review rejects staged symlinks and paths longer than 120 bytes.\n")
    git(source, "add", "policy")
    git(source, "commit", "--quiet", "-m", "Add release profile with explicit symlink review")
    checkout = git(source, "rev-parse", "HEAD").decode().strip()
    if (base, checkout) != (BASE_COMMIT, CHECKOUT_COMMIT):
        raise ValueError(f"fixture commit pin mismatch: {base}, {checkout}")
    git(source, "tag", "workload-v2", checkout)
    git(source, "checkout", "--quiet", "--detach", base)
    # Drop host dev/inode/ctime fields. Git reconstructs its stat cache on use.
    (source / ".git/index").unlink()
    git(source, "-c", "index.version=2", "read-tree", "HEAD")
    return {"base": base, "checkout": checkout, "fixture_sha256": tree_digest(source)}


def copy_native(source, destination):
    """Create independent conventional files and recreate native hardlink groups."""
    aliases = {}
    def copy_file(src, dst):
        meta = os.lstat(src)
        key = meta.st_dev, meta.st_ino
        if key in aliases:
            os.link(aliases[key], dst)
        else:
            shutil.copy2(src, dst)
            aliases[key] = dst
        return dst
    shutil.copytree(source, destination, symlinks=True, copy_function=copy_file)


def layout(work):
    raw = work / RAW_PATH
    sample = raw.lstat()
    alias = (work / "examples/strict.conf").lstat()
    assert sample.st_ino == alias.st_ino and sample.st_nlink == alias.st_nlink == 2
    target = os.fsencode(os.readlink(work / "examples/current"))
    assert target == os.fsencode(RAW_NAME)
    assert (work / "empty-reports").is_dir() and not list((work / "empty-reports").iterdir())
    executable = (work / "examples/audit-staged.sh").stat().st_mode & 0o7777
    assert executable == 0o755 and sample.st_mode & 0o7777 == 0o644
    return {"content": digest(raw.read_bytes()), "links": sample.st_nlink,
            "target_hex": target.hex(), "exec_mode": executable, "raw_mode": sample.st_mode & 0o7777}


def expected_report(index, profile, limit, links):
    """Independently evaluate the staged raw records under the slot's policy."""
    blobs, findings = set(), set()
    symlinks = modules = count = 0
    for line in index.removesuffix(b"\0").split(b"\0"):
        header, name = line.split(b"\t", 1)
        mode, oid, stage = header.split(b" ")
        count += 1
        if mode in (b"100644", b"100755"):
            blobs.add(oid)
        elif mode == b"120000":
            symlinks += 1
            if not links:
                findings.add((name, "symlink"))
        elif mode == b"160000":
            modules += 1
        if len(name) > limit:
            findings.add((name, "path-limit"))
        if stage != b"0":
            findings.add((name, "unmerged"))
    header = (f"profile={profile} entries={count} file_blobs={len(blobs)} symlinks={symlinks} "
              f"gitlinks={modules} findings={len(findings)}\n")
    return (header + "".join(f"{reason} {name.hex()}\n" for name, reason in sorted(findings))).encode()


class WorkloadFailure(RuntimeError):
    def __init__(self, slot, commands, error):
        super().__init__(str(error))
        self.receipt = {"ok": False, "slot": slot, "commands": commands,
                        "error": f"{type(error).__name__}: {error}"}


def run_workspace(work, slot, target):
    commands = []
    try:
        return _run_workspace(work, slot, target, commands)
    except Exception as error:
        raise WorkloadFailure(slot, commands, error) from error


def _run_workspace(work, slot, target, commands):
    if type(slot) is not int or not 0 <= slot < MAX_WORKSPACES:
        raise ValueError(f"slot must be in 0..{MAX_WORKSPACES - 1}")
    work, target = Path(work).absolute(), Path(target).absolute()
    if target.exists() and any(target.iterdir()):
        raise ValueError("each slot needs an empty, unshared Cargo target")
    def g(*args):
        return execute(work, ["git", *args], log=commands)
    base = g("rev-parse", "HEAD").decode().strip()
    checkout = g("rev-parse", "workload-v2").decode().strip()
    assert base != checkout
    assert g("status", "--porcelain=v1", "-z", "--untracked-files=no") == b""
    g("checkout", "--quiet", "--detach", "workload-v2")
    assert g("rev-parse", "HEAD").decode().strip() == checkout
    assert (work / "policy/release.md").is_file()
    profile, limit, links = f"review-slot-{slot:03}", 12 + slot % 21, bool(slot % 2)
    edited = policy(profile, limit, links)
    (work / "policy/default.conf").write_bytes(edited)
    status = g("status", "--porcelain=v1", "-z", "--untracked-files=no")
    assert status == b" M policy/default.conf\0", status
    diff = g("diff", "--no-ext-diff", "--binary", "--", "policy/default.conf")
    assert b"+profile=" + profile.encode() in diff
    raw_index = g("ls-files", "--stage", "-z")
    target.mkdir(parents=True, exist_ok=True)
    raw_input = target / "index.raw"
    output = target / "index.report"
    raw_input.write_bytes(raw_index)
    cargo_home = target / "cargo-home"
    scratch = target / "tmp"
    cargo_home.mkdir(mode=0o700)
    scratch.mkdir(mode=0o700)
    env = {"CARGO_TARGET_DIR": str(target), "CARGO_HOME": str(cargo_home),
           "TMPDIR": str(scratch), "INDEX_POLICY_INPUT": str(raw_input),
           "INDEX_POLICY_REPORT": str(output)}
    execute(work, ["cargo", "check", "--locked", "--offline", "--quiet"], env, commands)
    execute(work, ["cargo", "test", "--locked", "--offline", "--quiet"], env, commands)
    report = output.read_bytes()
    assert report == expected_report(raw_index, profile, limit, links)
    assert (work / "policy/default.conf").read_bytes() == edited
    semantic = {"slot": slot, "base": base, "head": checkout, "status_hex": status.hex(),
                "diff_sha256": digest(diff), "index_sha256": digest(raw_index),
                "policy_sha256": digest(edited), "report_sha256": digest(report), "posix": layout(work)}
    return {"ok": True, "semantic": semantic, "commands": commands}
