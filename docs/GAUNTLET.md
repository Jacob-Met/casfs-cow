# Simultaneous mounted Git and Cargo workloads

Build the CLI with `cargo build --offline --locked --bin casfs`, then run:

```sh
python3 crates/casfs_manager/tests/hundred_mounts.py target/debug/casfs
```

The launcher creates a new Linux user and mount namespace and owns finite tmpfs
tiers for CAS, private uppers, compiler outputs, and fixtures. It requires a real
FUSE3 runtime, fusermount3, `/dev/fuse`, Git, Cargo, and the installed Rust
toolchain. Missing prerequisites cause a failed run, not a simulated mount.
No host filesystem is filled, and no existing mount or store is adopted.

## Workload and pairing

The vendored `index-policy` package is a functional Rust scanner for raw Git
index records. Its offline tests compare the scanner's output with an independent
Python interpretation of staged path bytes, modes, merge stages, and a selected
policy. The fixture pins two Git commits and includes permissions, raw names,
symlinks, hardlink aliases, and an empty directory. No padding file is added to
increase the denominator.

The default 100 slots first execute on independently materialized native trees.
The native trees and their build outputs are removed before measuring the CASFS
arm. The launcher then starts 100 separate foreground CASFS processes, requires
100 distinct kernel mount IDs at a shared barrier, and keeps them alive while all
slots perform Git checkout, status, and diff plus locked offline Cargo check and
test. Slot-specific policy edits make cross-workspace contamination observable.
The optional count supports up to 200 simultaneous mounts. Eight client workers
bound CPU pressure, and the receipt records both counts. Mount count does not
establish the number of compiler processes running at once. Each slot owns an unshared
target, Cargo home, and temporary directory.

The launcher compares deterministic semantic receipts while retaining raw argv,
stdout, stderr, exit code, timeout, and elapsed time for every client command.
The same kernel mount IDs and original daemon processes must remain live at the
end at the same slot. Teardown retains other slots' receipts when one cleanup
fails and bounds fallback waits. It reports an observed replacement identity
without unmounting that replacement; the check and unmount are not atomic.
Daemon output uses the private evidence tier so unread pipes cannot stall a daemon.
A descriptor preflight records the parent's soft limit and conservative reservation;
an insufficient limit blocks the run before creating measured filesystems.

The receipt records the binary's complete version output, selected digest backend,
binary hash and visible worker hardware. A bounded observer samples only the
owned daemon PIDs during the mounted workload, retaining process identities,
observed RSS/PSS maxima, kernel-reported resident high-water values and sampling
gaps. These observations do not certify an exact continuous memory ceiling.

## Physical accounting

The denominator is the physical allocation of one set of immutable input data
objects, before builds. It excludes the generation manifest and generated target
outputs. Shared input object IDs and hardlinks are counted once. The raw report
also includes all CAS metadata allocation and per-filesystem statvfs values.

An independent statvfs thread and an inode-scanning thread sample the backing
tiers throughout the mounted workload. Scans deduplicate `(st_dev, st_ino)` and
use `st_blocks * 512`; they record races and errors. Separate tier high-water
marks are summed conservatively. Every observed tier is charged, including
compiler targets and observer evidence. Initial emptiness alone does not justify
calling later allocation new output. There are currently no automatic output
credits. A small edit does not justify subtracting a whole file copied on write.

The strict sharing score is excess input allocation divided by the one-input
baseline, and must be less than 0.01. A true hardlink control must pass the same
score, and replacing even one consumer's shared lower with real copied files
must fail it. The paired native materialized inputs provide an additional copied
lower observation with equivalent workload semantics. Unknown or unexplained
allocation cannot be discarded to obtain a passing ratio.

The report distinguishes successful workloads from successful physical sharing.
`functional_passed` requires native-equivalent workloads and successful cleanup
of every mount and owned filesystem. A cleanup error resets both success flags.
The current sampler cannot establish the maximum of unobserved transients, so
`passed` remains false even if the observed sample score falls below 0.01. Such a
score is `inconclusive`; an excessive charged bound is `failed_conservative_bound`.
The report preserves independent inode-data and total-allocation scores. The
total bound takes the largest positive inode-data, all-inode, or statvfs change
for each charged tier before summing across tiers.

Optional positional count and worker arguments support 1–200 mounts and 1–16 workers:

```sh
python3 crates/casfs_manager/tests/hundred_mounts.py target/debug/casfs 200 8
```

The existing `qualification_count` field specifically identifies the 100-mount gate;
a count below 100 can never qualify the 100-mount gate. Sampling reports its
observed peaks and maximum time gap. A live post-workload inventory maps real
upper backing inodes to logical path bytes, hashes their contents, and identifies
exact immutable-input matches. These final hashes establish neither the contents
of earlier peaks nor credits for new output. These tmpfs tests do not establish
disk power-loss behavior, remote B2 behavior, or independent Stage-B approval.

## Syscall and extent diagnostics

Set `CASFS_TRACE_WORKLOADS=1` to launch each unchanged native and mounted workload
under the bounded syscall observer. Only each explicitly launched child tree is
traced. Receipts retain successful operations, file-descriptor identities, write
ranges, namespace transitions, actual upper inode allocations, and the complete
compressed event stream with SHA-256 digests. Trace records occupy an exclusive
capped evidence tier; its usage appears in every filesystem sample. The launcher
removes those files only after retaining their raw archives in the report.

The trace does not automatically subtract bytes from the sharing score. A final
file with a verified empty origin and complete observed writes still requires
independent native-output and physical-lifetime reconciliation. Exact immutable
input hashes, partial copy-up, unsupported mutation paths, writable mappings,
or uncertain descriptor identity remain charged. Tracing changes scheduling;
untraced and traced timings must be reported separately.

The observer tracks both each workspace and its initially empty, separate
target directory. The mounted arm can recognize one narrow generated artifact:
the policy test's `index.report`, with bytes independently established by the
corresponding native slot. It verifies a complete bounded write to an empty
inode, the controlled writer, the open descriptor and named file identities,
the exact report digest, and stable physical allocation on tmpfs. These are
point observations only. Their bytes are never subtracted from a peak or from
the strict score; compiler executables, copied inputs, and observer logs remain
uncredited. Renames, mappings, unsupported mutations and uncertain lifetimes
still limit provenance.

A tracee can disappear while the kernel reports a stopped event. The observer
records these lost kernel stops, marks the affected provenance unknown, and
continues draining the launched process tree. The report retains the gap; a
successful workload does not imply complete trace coverage. A failed observer
process still fails the traced workload. Retain the raw report before deriving
or presenting a compact summary so a reporting failure cannot discard evidence.

The extent helper calibrates hardlinks, ordinary copies, sparse writes, and real
reflinks when supported on each measured backing filesystem. The live final
inventory includes FIEMAP and SEEK_DATA/SEEK_HOLE observations. Only demonstrated
shared inodes or eligible shared extents can earn a physical-sharing credit;
unsupported or ambiguous extent information keeps the full `st_blocks` charge.
These quiescent file observations complement whole-tier peak measurements.

## Quiescent allocation census

After clients join, every mount remains live while the launcher records daemon
PID/start-time tokens, namespace identities, mount records and tier ownership.
The census combines named roots with explicitly supplied descriptors and
process holders. It deduplicates device/inode identities, includes retained
unlinked files and reports unreadable mappings, changing descriptor tables,
unstable inventories and unexplained statvfs residuals. It does not claim to
discover arbitrary external holders or transient peaks.

A notification guard begins on each empty target directory. A stopped report
writer supplies a pinned inode watch, complete write evidence and an identity
derived from its executable and executable libraries. Native execution supplies
the independent producer identity and expected report bytes. Copied input,
including a report embedded inside a longer immutable object, earns no credit.

At the endpoint, the collector temporarily seals the entire owned targets tmpfs
superblock read-only. A read-only bind mount is insufficient. Ownership errors,
live writable descriptors or mappings that prevent the seal, and failed seals
produce zero credit. The collector restores the original flags in a finally
block and retains before/during/after mount evidence. The workload sampler has
already stopped; this instrumented endpoint cannot alter an earlier peak.

Approved report descriptors stay pinned through physical measurement and
revalidation. Each credit joins one verified allocation to one inventory row.
All other files, metadata and unexplained allocations stay charged. The
separate `quiescent_census` receipt may report point credits; the existing
`sharing` score never subtracts them. Missing ownership or trace coverage and
failed physical reconciliation leave credits at zero. This does not qualify
continuous 100-mount sharing, whole-operation zero-copy, B2 or formal Stage B.

Every requested allocation tier must appear in the returned census. A missing
root, ambiguous device mapping, missing closing sample or invalid byte count
leaves the aggregate allocation unknown. The report retains the affected tier
and its diagnostic gap, emits no point credit and exposes no numeric total that
could be mistaken for complete accounting. Known per-tier observations remain
available for diagnosis; peak credits remain zero.

The `allocation_components` ledger partitions endpoint inode charges by validated
tier, slot, and directory component. It deduplicates device/inode identities across
all aliases. Cross-component hardlinks, descriptors without a named path, mappings,
and unknown placement retain their charges in explicit buckets. The ledger recomputes
per-device inode sums and signed statvfs residuals; incomplete coverage leaves the
total unknown. Directory placement identifies neither the writer nor duplicated
input bytes. Endpoint membership provides no allocation credit at an earlier peak,
and the original conservative sharing score remains unchanged.

To inspect a retained census offline, provide its historical roots explicitly:

```sh
python3 crates/casfs_fuse/examples/allocation_components.py REPORT.json \
  --root cas=/historical/cas --root upper=/historical/upper \
  --root targets=/historical/targets --root fixtures=/historical/fixtures \
  --root evidence=/historical/evidence
```

The command uses only the supplied receipt and verifies these paths against its
recorded root identities. It does not inspect a current filesystem or reconstruct
missing historical allocation observations.

## Runtime timestamps

Git's stat cache requires modification and change times to reflect successful
same-length edits. Mounted inodes now expose runtime nanosecond timestamps and
support explicit atime/mtime updates without copying file contents. New inode,
namespace, data, and permission mutations update the appropriate local clocks;
hardlink aliases observe the same inode clocks. Initial immutable lower inodes
start at the Unix epoch because manifest version 1 has no timestamp fields.
Committing and remounting retain that format's existing scope; runtime clocks
are not persisted in the generation. Explicit timestamp values must fit signed
64-bit nanoseconds from the Unix epoch.
