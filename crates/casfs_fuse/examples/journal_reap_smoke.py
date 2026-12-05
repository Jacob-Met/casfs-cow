#!/usr/bin/env python3
"""Bounded author check: kill after fsync, reap a seeded stage, resume privately."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile
import time


def command(argv, expected=0):
    p = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=12)
    row = dict(argv=list(map(str, argv)), exit=p.returncode, stdout=p.stdout, stderr=p.stderr)
    if p.returncode != expected:
        raise RuntimeError(row)
    return row


def mountinfo(point):
    wanted = os.fsencode(point)
    for line in Path('/proc/self/mountinfo').read_bytes().splitlines():
        if line.split()[4] == wanted:
            return line.decode()
    return None


def journal_files(path):
    result = {}
    for name in ('wal.lock', 'wal.log'):
        p = path / name
        raw = p.read_bytes()
        stat = p.stat()
        result[name] = dict(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw),
                            inode=stat.st_ino, mode=stat.st_mode, mtime_ns=stat.st_mtime_ns)
    return result


def start(binary, store, base, point, upper, journal, identity=None):
    argv = [str(binary), 'journal-mount-resume' if identity else 'journal-mount-new',
            str(store), base, str(point), str(upper), str(journal)]
    if identity:
        argv += ['--workspace', identity['workspace'], '--epoch', identity['epoch']]
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    prefix = bytearray()
    deadline = time.monotonic() + 10
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError('daemon exited before readiness')
            readable, _, _ = select.select([process.stdout], [], [], 0.1)
            if not readable:
                continue
            line = process.stdout.readline()
            prefix.extend(line)
            row = json.loads(line)
            if row.get('schema') == 'casfs.journal.mount.v1' and row.get('event') == 'ready':
                assert row['pid'] == process.pid and row['base_generation'] == base
                assert not row['fenced'] and mountinfo(point)
                return process, row, bytes(prefix), argv
        raise RuntimeError('daemon readiness timed out')
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)
        raise


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--binary', type=Path, required=True)
    ap.add_argument('--work-parent', type=Path, required=True)
    ap.add_argument('--upper-parent', type=Path, required=True)
    a = ap.parse_args()
    root = Path(tempfile.mkdtemp(prefix='jr.', dir=a.work_parent))
    ram = Path(tempfile.mkdtemp(prefix='jr.', dir=a.upper_parent))
    point, upper, fresh = root / 'mount', ram / 'old', ram / 'fresh'
    store, seed, journal = root / 'store', root / 'seed', root / 'wal'
    for p in (point, upper, fresh, seed, journal):
        p.mkdir(mode=0o700)
    report = dict(schema='casfs.journal-reap-smoke.v1', passed=False,
                  scope='SIGKILL after successful fsync; synthetic leftover staging file; no mid-request or power-loss qualification',
                  synthetic_pending=True, commands=[])
    process = None
    current_upper = upper
    expected = b'acknowledged journal bytes\x00\xff'
    try:
        report['version'] = json.loads(command([a.binary, '--version'])['stdout'])
        report['binary_sha256'] = hashlib.sha256(a.binary.read_bytes()).hexdigest()
        (seed / 'file').write_bytes(b'base')
        command([a.binary, 'init', store])
        base = command([a.binary, 'snapshot', store, seed])['stdout'].strip()
        process, ready, prefix, argv = start(a.binary, store, base, point, upper, journal)
        with (point / 'file').open('r+b', buffering=0) as f:
            f.write(expected)
            f.truncate(len(expected))
            os.fsync(f.fileno())
        assert (point / 'file').read_bytes() == expected
        before = journal_files(journal)
        raw_wal = (journal / 'wal.log').read_bytes()
        original_mount = mountinfo(point)
        process.kill()
        stdout, stderr = process.communicate(timeout=8)
        assert process.returncode == -signal.SIGKILL
        report['killed'] = dict(argv=argv, ready=ready, exit=process.returncode,
                                stdout=(prefix + stdout).decode(), stderr=stderr.decode(),
                                mountinfo_before=original_mount, mountinfo_after=mountinfo(point))
        process = None
        # This artifact is deliberately seeded after the actual daemon death.
        # The test does not claim to have interrupted a staged FUSE operation.
        pending = upper / '.casfs-data' / 'journal-pending'
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(b'uninstalled synthetic proposal')
            f.flush()
            os.fsync(f.fileno())
        report['pending'] = dict(mode=pending.stat().st_mode, links=pending.stat().st_nlink,
                                 bytes=pending.stat().st_size)
        reap = command([a.binary, 'reap', point, upper])
        report['commands'].append(reap)
        assert json.loads(reap['stdout'])['changed']
        assert mountinfo(point) is None and not list(upper.iterdir())
        assert journal_files(journal) == before
        report['wal_before'] = before
        report['wal_after_reap'] = journal_files(journal)
        report['wal_hex'] = raw_wal.hex()
        current_upper = fresh
        process, recovered, prefix, argv = start(a.binary, store, base, point, fresh, journal, ready)
        assert recovered['repaired_tail_bytes'] == 0
        assert (point / 'file').read_bytes() == expected
        report['recovered_data_hex'] = (point / 'file').read_bytes().hex()
        report['commands'].append(command([a.binary, 'unmount', point]))
        stdout, stderr = process.communicate(timeout=8)
        report['resumed'] = dict(argv=argv, ready=recovered, exit=process.returncode,
                                 stdout=(prefix + stdout).decode(), stderr=stderr.decode())
        assert process.returncode == 0 and mountinfo(point) is None
        assert not list(fresh.iterdir()) and journal_files(journal) == before
        process = None
        report['passed'] = True
    except BaseException as error:
        report['error'] = repr(error)
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=8)
        if mountinfo(point) is not None:
            attempt = subprocess.run([str(a.binary), 'reap', str(point), str(current_upper)],
                                     capture_output=True, text=True, timeout=10)
            report['cleanup_reap'] = dict(exit=attempt.returncode, stdout=attempt.stdout,
                                           stderr=attempt.stderr)
        report['residual_mount'] = mountinfo(point)
        if report['residual_mount'] is None:
            shutil.rmtree(root)
            shutil.rmtree(ram)
        report['workspace_removed'] = not root.exists() and not ram.exists()
        report['passed'] &= report['residual_mount'] is None and report['workspace_removed']
        print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
