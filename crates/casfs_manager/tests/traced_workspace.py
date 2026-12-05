#!/usr/bin/env python3
"""Run one unchanged gauntlet workload as a traceable child process."""
import importlib.util
import json
from pathlib import Path
import sys


def main(work, slot, target):
    path = Path(__file__).resolve().parents[3] / "crates/casfs_fuse/examples/gauntlet_fixture.py"
    spec = importlib.util.spec_from_file_location("fixture_child", path)
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    try:
        receipt = fixture.run_workspace(work, int(slot), target)
    except fixture.WorkloadFailure as error:
        receipt = error.receipt
    print(json.dumps(receipt, sort_keys=True), flush=True)
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: traced_workspace.py WORK SLOT TARGET")
    sys.exit(main(*sys.argv[1:]))
