# Workspace performance comparison

`tools/shootout.py` runs an ordinary two-commit Git checkout and offline Cargo
check through CASFS, full copies, required reflinks, and OverlayFS. It produces
experimental observations; it does not certify dedicated bare-metal host isolation or exclusive physical storage extents.

## Running and reporting

Use an isolated build worker with Rust, Git, GNU cp, FUSE3, `/dev/fuse`, and
private user/mount namespaces available:

```sh
python3 -B tools/shootout.py /absolute/path/to/casfs --workspaces 4 > raw.json
python3 -B crates/casfs_cli/tests/shootout_report.py raw.json --format json
python3 -B crates/casfs_cli/tests/shootout_report.py raw.json --format prometheus
```

`--workspaces 200` requests 200 workspaces. Client parallelism defaults to that
count; a smaller `--parallelism` cannot establish 200 concurrent workloads.
Modes run in the recorded order. `--modes casfs copy` selects an explicitly
partial comparison. A private capped tmpfs backs writable upper trees, with
128 MiB default capacity and an accepted range of 4 MiB through 1 GiB.
The launcher receipt separates namespace initialization failure from a failure
after the consumer starts. No production store or existing mount is an input.

`selected_modes_complete` requires every requested mode to finish its workload,
pass its native oracle, preserve the source, and clean up. `comparison_complete`
also requires all four modes. A requested mode that is blocked or fails makes
the command exit nonzero. A successful explicitly selected subset can exit zero
while the four-way comparison remains incomplete. Cleanup failures clear both
completion flags and retain their errors and remaining workspace paths.

## Native oracle

The fixture contains a small dependency-free Rust library, its lockfile, a
policy file, and real Git objects for two commits. There are no padding files.
Each workspace checks out the second commit and runs `cargo check --offline
--locked` into a fresh per-round target directory, with incremental compilation
disabled. Tracked content and modes must match the prepared native tree.

One identical `CARGO_ENCODED_RUSTFLAGS` vector remaps every workspace and native
reference to a common compilation path. The report hashes that complete vector
and records toolchain versions. Nonempty compiler-artifact files are compared
by target kind, relative path, length, and SHA-256 against the same-run native
reference. These are compiler metadata artifacts, not executed programs.
Equality across separate worker runs is not inferred.

## Measurement scope

Preparation time includes workspace creation. CASFS and OverlayFS additionally
report mount/readiness time; copies do not report fictional mount latency.
Shared CAS snapshot preparation is separate. The full workspace interval also
includes oracle checks. Git/Cargo timing brackets surround process creation,
execution, and reaping, so their overlap is an upper bound on simultaneous live
children. It does not prove simultaneous CPU execution. Common mountinfo
snapshots recheck every prepared mount before and after clients run.

Stat and read samples time Python stat and open/read/close operations on a warm
small file, including language overhead. They are not isolated syscall timings.
Reports include sample counts and nearest-rank p50/p95/p99. Host page-cache
warmth is unspecified; mode order is not randomized.

Summaries retain the source inventory digest, input commits, compiler flags digest,
toolchain versions, native reference artifacts and original report digest.
Incomplete daemon samples remain explicitly incomplete. Timings from completed
clients remain available when another client fails, with the mode still failed.

The denominator is one real source tree, including Git objects. Named endpoint
inventories charge `st_blocks * 512` for unique device/inode pairs, including
directories. CASFS counts CAS and upper storage; OverlayFS counts lower and
upper storage; copies and reflinks count their prepared native trees. Reflink
allocations remain charged because extent sharing is not proven. Shared
harness/oracle trees, the compiler installation, held-unlinked objects, hidden
filesystem allocation, and continuous peaks are outside these mode inventories.
They do not prove whole-operation physical savings or the strict duplicate bound.

RSS/PSS comes from the exact daemon's smaps_rollup with process-identity checks.
Incomplete samples remain in the raw report and cannot prove an all-daemon
threshold. Visible CPU identity inside virtualized runners is informational rather than bare-metal host attestation. Unsupported reflink or OverlayFS setup is
blocked explicitly. Failures after successful setup remain failures.

CASFS modes also retain bounded observations collected throughout the workspace
operations. The observer tracks only the explicitly launched daemon PIDs and
records observed RSS/PSS maxima, kernel-reported resident high-water values,
sampling gaps and incomplete readings. The structured report preserves this
receipt separately from the original setup/after endpoint statistics. No sampled
receipt certifies an exact continuous peak, and truncation of retained samples
remains visible. Prometheus output includes sampled per-daemon maxima and the
numbers of attempted, incomplete and discarded sample records.

## Cleanup and directory snapshots

The runner inventories after clients finish, closes owned mounts, reaps direct
daemons, and removes its temporary tree. It checks mount identity and retains
the fixture after incomplete cleanup. These actions are not a general FD or
memory leak proof. Immutable-source checks include names, kinds, bytes, modes,
symlink targets, inode identity, and named allocation. Stage B stays unapproved.
Prometheus output is offline text and starts no listener.

Directory handles now retain packed immutable name/inode snapshots. Equivalent
live snapshots can share that exact representation. New handles observe current
names; existing handles retain their original snapshot and cookies. FUSE emits
packed nul-terminated names without allocating a CString for every entry.
The paired directory benchmark is scoped to one daemon and does not establish
a per-mount memory ceiling or 200-workspace throughput.

## Logical-tree startup and daemon memory

The `logical_tree_bench` Rust example described in `HYDRATION.md` records memory
at responsive readiness and after each measured directory, stat, or read
operation. These observations belong to the directly launched FUSE daemon.
They exclude the benchmark process, origin preparation, and other processes.

Each observation retains the expected PID and process start tick, procfs
identity readings surrounding the status read, and the relevant raw `Pid`,
`VmRSS`, and `VmHWM` lines. Linux's `kB` values are converted to bytes by
multiplying by 1024. `VmRSS` is the kernel-reported resident value at that
endpoint. `VmHWM` is the kernel's resident high-water value reported then;
it includes earlier daemon activity but cannot cover work after the observation.
The separate procfs reads are not an atomic memory snapshot.

Missing fields, unexpected units, overflow, or changed process identity produce
an incomplete observation with null byte values and a retained error. They are
never substituted with zero. This consumer has no background memory sampler.
Endpoint receipts do not prove a continuous memory ceiling, complete lifetime
peak through cleanup, proportional memory ownership, or absence of leaks.

For comparisons, use the same instrumented consumer and fixture recipe against
both explicitly identified binaries on the same worker. Retain order and every
iteration; alternating baseline/candidate order helps expose ordering effects
but does not remove scheduler or cache variability. Fresh CAS payload caches do
not imply cold operating-system page caches. Keep individual readiness and
memory observations visible, particularly when a threshold is crossed in only
some iterations. Startup component timings are unavailable for older binaries.

Directory bindings now share one immutable raw-name allocation between the
forward directory index and reverse inode binding. A single reverse binding is
stored directly in its inode; multiple hard links use an ordered set, which
collapses back to one binding when aliases are removed. The representation
preserves the existing parent-inode/raw-name ordering and unlinked-open inode
behavior. Its effect on elapsed time and process memory must be measured at the
tested file and link counts; fewer data-structure allocations alone establish
no physical-storage sharing credit.
