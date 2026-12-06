# CASFS copy-on-write workspaces

[![CI](https://github.com/Jacob-Met/casfs-cow/actions/workflows/ci.yml/badge.svg)](https://github.com/Jacob-Met/casfs-cow/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust: 2021](https://img.shields.io/badge/Rust-2021_Edition-orange.svg)](./Cargo.toml)

CASFS gives a Unix workspace an immutable, content-addressed history. Write files through the Rust API, pin a snapshot while later writes continue, and reopen the last committed namespace after the writer exits.

## Try the Rust API

From the repository root on Linux, with a Rust toolchain, C compiler, and OpenSSL development files (`pkg-config`, `libssl-dev`, `libfuse3-dev`), run:

```sh
cargo run --locked --example quickstart
cargo run --locked --example throughput
cargo test --locked -p casfs_cow --test oss_public_api
```

Both examples create private temporary stores and clean them up on exit. The quickstart prints the two manifest IDs and checks the old and reopened contents. Neither example requires mounting a kernel filesystem.

```rust
use casfs_cow::CasFsRuntime;
use std::{io, path::Path};

fn version_file(store: &Path) -> io::Result<()> {
    let mut runtime = CasFsRuntime::mount(store)?;
    runtime.write(b"notes/plan", b"draft")?;
    let draft = runtime.snapshot()?;
    runtime.write(b"notes/plan", b"approved")?;
    assert_eq!(draft.read(b"notes/plan")?, b"draft");
    Ok(())
}
```

## Storage architecture

A single writer stores file bytes by SHA-256 and publishes a manifest through the durable epoch head. A snapshot pins its manifest for garbage collection and resolves paths through an immutable directory index. Independent stores can exchange snapshots through bounded Merkle synchronization. The archive and recovery components provide delta packing, Reed–Solomon reconstruction and journal recovery. The workspace also includes a multipart object-storage transport.

## Reproduce the throughput sample

The example writes 16 distinct 64 KiB files as 16 namespace commits, opens one snapshot, then reads and checks every byte. Each timed phase covers 1 MiB. On a Linux tmpfs, the median of five warm default-profile runs was:

| Phase | MiB/s |
| --- | ---: |
| Write and publish | 140.47 |
| Snapshot read and byte comparison | 754.22 |

Run `cargo build --locked --example throughput` once, then run the following command. Compilation, input generation and snapshot creation are outside the timed phases. Results depend on the temporary filesystem and host load.

```sh
for run in 1 2 3 4 5; do cargo run --quiet --locked --example throughput; done
```

## Command-line workspaces

For immutable chunked namespaces with bounded directory routing, see
[typed paged generations](docs/typed-paged.md), including the native CLI,
resource limits, read-only mounts and collector compatibility rules.

The command line provides a local SHA-256 store, deterministic Unix tree snapshots, a native POSIX history replay harness, and foreground FUSE3 workspaces with private tmpfs writes. Build with `cargo build --locked --workspace`; the executable is `target/debug/casfs`. The default build requires Linux, a C compiler, and linkable OpenSSL libcrypto. Mounted workspaces additionally require the libfuse3 runtime, /dev/fuse, and fusermount3. Cargo downloads are not required. Run `cargo test --workspace --locked --all-targets` for the full regression suite.

### Optional portable hashing

The default build uses OpenSSL EVP for SHA-256. An explicit portable build uses
a bounded streaming Rust implementation and avoids loading libcrypto:

```sh
cargo build --locked -p casfs_manager --release --features casfs_core/portable-sha256
target/release/casfs --version
```

The version record identifies `digest_backend` as `openssl-evp` or
`portable-sha256`. Both use the same SHA-256 object names and store format.
The portable choice does not use OpenSSL provider configuration. Keep the default
backend when that provider behavior is required. Select the feature explicitly
when building each binary; an existing installation does not switch at runtime.

This option does not by itself establish a memory limit. Measurements must name
the binary, backend, build profile, input, and sampling method. Run the full
regression suite with each supported build configuration before distributing it.

## Workflow

```sh
casfs init ./objects-store
casfs put ./objects-store ./input.bin
# Use the printed 64-character digest as ID below.
casfs get ./objects-store ID ./restored.bin
casfs verify ./objects-store ID
casfs fsck ./objects-store
casfs restore ./objects-store ./recovered-store
```

Use `-` for put stdin or get stdout. An omitted get output also means stdout. File outputs and restore destinations must not already exist. An optional `--expect DIGEST_LIST` on fsck or restore accepts one lowercase 64-hex digest per line, with an optional final newline; duplicates, blank lines, uppercase and non-ASCII are rejected. Fsck inventories missing and surplus objects when that set is supplied. Restore selects those objects, leaving unrelated source evidence untouched. Without a list it restores all canonical objects; invalid canonical objects fail recovery. Noncanonical debris is inventoried by fsck and is not restored. Quiesce writers for a coherent offline inventory.

Exit status 0 means success; fsck returns 1 for an unclean inventory; operational or usage errors return 2 with a JSON error record on stderr, including the OS errno when available. Put prints a digest and newline. Get emits raw bytes. Other successful commands emit JSON or newline-delimited JSON. Fsck names use lowercase hexadecimal encoding of raw Unix filename bytes, preserving non-UTF-8 names.

## Scope and limitations

This version has sealed reference recovery, generated systemd services, and optional whole-object hydration from a local immutable origin. Authenticated remotes and the 100-mount physical-sharing requirement remain unqualified. It does not claim deployment readiness. Store and output-parent directories must be caller-owned and trusted; this is not a security boundary against a privileged process changing their contents. Init refuses foreign nonempty roots and does not repair interrupted initialization. Restore may leave an inspectable incomplete newly-created root after failure; it never replaces an existing destination or recursively deletes arbitrary caller paths. Physical-sharing claims require the separate dedicated-filesystem audit, not logical byte counts or this CLI's inode accounting alone.

Get verifies into an unlinked temporary snapshot before releasing bytes, using a fixed 64 KiB transfer buffer and up to one object's size in TMPDIR. The snapshot is closed on success/failure and unlinked immediately, so process termination releases its allocation. TMPDIR must have enough capacity; snapshot I/O and space are part of total allocation measurements. A destination failure can leave a verified prefix on stdout; file-output failure removes only the exclusively created output. Streaming put needs temporary space even for a repeated object; the slice API can skip this for an already verified digest. Read-only object modes express ownership discipline, not protection against the store owner deliberately chmodding files.

## Unix trees and reproducible histories

Keep the store outside the directory being captured. A source tree must be quiescent and readable throughout capture. The destination must be new and outside the store.

```sh
casfs snapshot ./objects-store ./my-tree
# Use the returned digest as TREE_ID.
casfs inspect ./objects-store TREE_ID
casfs checkout ./objects-store TREE_ID ./new-tree
casfs replay ./objects-store ./examples/replay/basic.trace ./new-replay
```

Tree snapshots preserve raw Unix names, directory and regular-file permissions, symlink targets, empty directories, and in-tree hard-link relationships. Checkout materializes a separate native tree whose files can change independently of the immutable CAS. Equal contents do not merge independent file inodes. See `docs/TREES.md` for the support envelope and `docs/REPLAY.md` for custom traces. Replay results qualify tree round trips and native histories; FUSE syscall behavior is exercised by a separate mounted differential suite.


## Private mounted workspaces

`casfs mount STORE TREE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER` runs in the foreground.
`casfs status MOUNTPOINT` reports the actual kernel mount, and `casfs unmount MOUNTPOINT`
requests a normal unmount with fusermount3. Use an empty, caller-owned mountpoint and
an empty mode-0700 directory on a real tmpfs filesystem. All three roots must be
disjoint. The manager holds an exclusive upper-directory lock for the session.
See `docs/MOUNTS.md` for an isolated example, lifecycle details, and limitations.

## Paged read-only generations

`casfs paged-mount-ro STORE ROOT_ID MOUNTPOINT` opens an explicitly selected
paged generation without enumerating all its names at startup. Lookup and
directory listing read bounded metadata pages on demand; data opens verify the
local payload. `paged-info`, `paged-lookup` and `paged-list` provide read-only
diagnostics for the same format. These generations are separate from V1 snapshots
and currently have no managed publication or writable overlay support. See
[paged metadata and mounts](docs/PAGED.md) for the format, limits and recorded
native coverage.

## Journaled regular-file edits

`casfs journal-mount-new` starts an opt-in writable V1 session with a separate
private transaction journal. It supports regular-file creation, writes, append,
truncate and regular-file attributes. Namespace changes such as rename, unlink,
hardlink creation and directory creation are unsupported in this mode, so it is
not suitable for workloads that require those operations.

`casfs wal-info` reports the workspace, epoch, base generation and framed record
prefix. `casfs journal-mount-resume` requires those identities and reconstructs
accepted edits in a fresh private tmpfs upper. The journal records are synced
before successful daemon replies; this does not make every buffered application
write immediately durable. See [journaled edits](docs/JOURNAL.md) for exact
commands, refusal behavior, replay boundaries and outstanding qualification.

## Hydrate from a local origin

Seed only generation metadata into a new cache, then supply the origin explicitly:

```sh
casfs cache-seed ./objects-store TREE_ID ./new-cache
casfs mount ./new-cache TREE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER --origin-store ./objects-store
casfs status MOUNTPOINT PRIVATE_TMPFS_UPPER
```

The first regular-file lookup or read can copy the complete missing object into
the cache. The origin remains immutable; cache allocations are real copies.
Status exposes successful transfers and copied bytes. See [local hydration](docs/HYDRATION.md)
for atomic seeding, counter definitions, cache-only remounts and scale limits.


## Commit a mounted generation

Close writable handles and mappings before committing. Initialize a named reference
with `casfs publish STORE work - TREE_ID`, then commit its mounted view with
`casfs commit MOUNTPOINT PRIVATE_TMPFS_UPPER work TREE_ID`. The JSON `root` is the
new immutable generation. `casfs ref STORE work` resolves it. Subsequent commits
use the last successful generation as the expected parent. A competing publisher
returns exit 1 and the actual reference value; it does not overwrite that winner.
See `docs/GENERATIONS.md` for the freeze/flush boundary, retries, and checkpoints.


## Recover a named generation

After a failed or interrupted publication, run `casfs recover STORE work` before
retrying or reopening the workspace. It verifies the sealed decision journal,
resolves and validates the complete generation, verifies each distinct regular
data object, and repairs the reference mirror. Use its JSON `root` with `mount`
or `checkout`. A sealed commit can survive even when its publisher never received
a success reply. `ref` remains a direct inspection of the current mirror; it does
not perform recovery. See `docs/RECOVERY.md` for the precise boundary, malformed
record handling, missing data behavior, and the SIGKILL/ENOSPC test procedures.

See `docs/LIFECYCLE.md` for installation, generated services, responsive status, and session-bound crash cleanup.

## Snapshot maintenance

`casfs diff STORE LEFT RIGHT` compares generation metadata, user attributes,
and hardlink classes. Attribute diagnostics include raw name bytes in hex,
value length, and value hash.
`casfs fork STORE SOURCE_REF NEW_REF` creates a reference to an observed sealed
source root. `casfs rollback STORE NAME EXPECTED TARGET` appends a decision
returning that reference to one of its own sealed historical roots.

`casfs merge STORE BASE OURS THEIRS --publish work --expect OURS` merges
independent changes and publishes the result with a compare-and-swap reference
update. Unambiguous exact-content file and directory moves carry changes from
the other branch. Conflicts use raw path bytes encoded as hex in JSON; a stale
expected reference leaves the winning generation unchanged. Independent user
attribute keys merge across root, directory, and file changes, including moves
and hardlink groups; incompatible changes to the same key report a conflict.

Snapshots and ordinary mounts preserve raw `user.*` attributes on roots,
directories, and regular files through commit, remount, and checkout. Manifests
without attributes retain their original V1 bytes. Attribute-bearing generations
use the versioned V2 manifest and delta encoding. Journal mounts read persisted
attributes; attribute mutation in a journal mount returns `EOPNOTSUPP`.

`casfs compact STORE` installs verified indexed packs and removes their loose
object names. `casfs gc STORE --json --apply` retains named history and active
mount roots while collecting unreachable loose objects and wholly unreachable
packs. Mixed packs are rewritten with only their retained members. Every new
pack is authenticated and made durable before any old pack is removed, and
collection can resume from a complete replacement left by an interrupted run.
The report separates removed pack allocation from newly allocated replacements;
subtract replacement allocation when evaluating net reclamation.

`casfs push STORE GENERATION OBJECT_DIRECTORY` transfers missing content-defined
chunks and complete generation ancestry to a disjoint, existing object
directory. `casfs pull NEW_STORE GENERATION OBJECT_DIRECTORY` verifies and
installs them in an initialized store. Repeat transfers reuse verified chunks;
`casfs checkout NEW_STORE GENERATION NEW_DIRECTORY` materializes the result.
Rust consumers can use `remote::PresignedObjectStore` with caller-signed HTTPS
URLs for the same generation protocol. The backend keeps signed URLs out of
process arguments and diagnostics.

Chunk recipes can also be used directly without reconstructing a whole-file
object. `casfs chunk-put STORE FILE` streams input through FastCDC and returns
the recipe ID; `FILE` may be `-` for standard input. `casfs chunk-info STORE
RECIPE_ID` authenticates the recipe metadata and reports its size and chunk
counts. `casfs chunk-read STORE RECIPE_ID OFFSET LENGTH NEW_FILE` writes only
the requested range to a new file outside the store, verifying each selected
chunk and clamping the range at EOF. It never overwrites an existing output.
`casfs chunk-verify STORE RECIPE_ID` additionally verifies the complete content
hash and canonical chunk boundaries. Info and range receipts explicitly leave
that whole-content claim unverified. Commands use the default 1 GiB logical
input and 131,072-chunk limits. Retain a recipe during collection with
`casfs gc STORE --apply --keep-chunks RECIPE_ID`.

Ordinary local mounts keep in-bounds edits to large, dense immutable files as
sparse dirty byte ranges over the verified lower file. Reads compose clean and
dirty ranges, and repeated writes to a dirty page reuse its allocation. Operations
that change the extent layout can materialize the composed file. V1 snapshots
still store the resulting whole-file content. `--quota-bytes` retains its logical namespace semantics,
including immutable lower data; it is not a limit on private upper allocation.

### Chunk-backed directory generations

`CASFSCG1` generations address each regular file by an authenticated FastCDC
recipe. They preserve raw paths, hardlink groups, symlinks, modes, and user
attributes. Their IDs are distinct from ordinary manifest and whole-file IDs.
The initial format stores complete generation metadata and has no delta encoding.
See the [chunk-backed generation contract](docs/CHUNKED_GENERATIONS.md) for
identity, retention, durability, and supported metadata semantics.

Initialize a destination store, then convert an existing verified generation:

```sh
casfs init CHUNK_STORE
casfs chunkify SOURCE_STORE MANIFEST_ID CHUNK_STORE
casfs chunked-info CHUNK_STORE CHUNK_GENERATION --verify-data
casfs chunked-publish CHUNK_STORE work - CHUNK_GENERATION
```

`chunkify` returns the new generation ID. Omitting its last argument converts
within the source store. Conversion streams each distinct regular content into
chunks and keeps source objects intact. `chunked-publish` compares the expected
reference and verifies data before publishing; `chunked-ref` inspects its head,
and `chunked-recover` explicitly repairs a recoverable reference mirror.
Typed references have their own history. Collection retains both their current
and sealed historical generations, together with live typed mounts. Unreferenced
ordinary objects can then be collected with the usual `gc --apply` command.
An unpublished typed root can be retained explicitly with `--keep-chunked`.

Copy an existing typed generation into another initialized local store with
`casfs chunked-copy SOURCE_STORE CHUNK_GENERATION TARGET_STORE`. This transfers
missing chunks, verifies target hits and complete recipe content, and installs
generation metadata last. Both loose and packed stores work; retry reuses valid
objects left by an interrupted transfer. The stores must be disjoint.
Add `--publish work --expect EXPECTED_OR_-` to publish the target reference while
the transfer's collection barrier is still held. A stale expected reference
returns exit 1 and leaves the current head intact. No whole-file CAS object is
assembled. `reused_chunk_checks` counts verified hits once per distinct recipe,
so a shared chunk can contribute a hit in more than one recipe.

`casfs chunked-push CHUNK_STORE CHUNK_GENERATION OBJECT_DIRECTORY` sends a typed
root through the object backend. `casfs chunked-pull TARGET_STORE CHUNK_GENERATION
OBJECT_DIRECTORY` fetches it into an initialized store. The CLI uses a directory
prefix; the library accepts the existing `ObjectBackend` interface. Transfers
reuse verified chunks and publish the typed root after its complete data graph.
Each call transfers one full typed generation; publish a target reference with
`chunked-publish` after pulling. Typed metadata has separate backend key namespaces
while payload chunk keys can be shared with ordinary generation transfers.

For a shared traversal of several typed roots, use `casfs chunked-push-roots
STORE OBJECT_DIRECTORY ROOT...` or `casfs chunked-pull-roots STORE OBJECT_DIRECTORY
ROOT...`. Each command accepts 1–256 root operands, preserves first-occurrence
order, and charges shared recipes and chunks once against its traversal budget.
Success JSON contains the acknowledged roots and transfer counters. Failure
JSON on stderr identifies the acknowledged prefix and active root. Roots are
published individually after verification; the operation is not atomic across
roots. A failed root can already exist from an earlier attempt. Retrying reuses
verified objects, and reference publication remains a separate operation.

Mount a typed generation with `casfs chunk-mount CHUNK_STORE CHUNK_GENERATION
MOUNTPOINT PRIVATE_TMPFS_UPPER`. While the mount is running, commit its current
view with `casfs chunk-commit MOUNTPOINT PRIVATE_TMPFS_UPPER work EXPECTED`.
The commit freezes mutations, stores dirty files as new recipes, and publishes
the typed reference atomically. Clean files retain their recipes and changed
files reuse existing chunks. Mounted reads verify selected chunks and compose
only the requested range; a whole-file CAS object is not required.

`casfs chunked-checkout CHUNK_STORE CHUNK_GENERATION NEW_DIRECTORY` performs a
verified native checkout. Use `chunk-commit` for typed mounts and `commit` for
ordinary mounts. Typed mounts use the default 1 GiB per-file chunk limit and
ordinary ephemeral uppers; typed journal replay remains unsupported.

For lazy typed reads, run `casfs chunked-cache-seed ORIGIN_STORE GENERATION NEW_LOCAL_STORE`.
This copies authenticated generation and recipe metadata without fetching payloads.
Use `chunk-mount NEW_LOCAL_STORE GENERATION MOUNTPOINT PRIVATE_TMPFS_UPPER` with
`--origin-store ORIGIN_STORE --origin-cache-dir PRIVATE_CACHE --origin-cache-bytes N`.
Both stores and the private cache must be disjoint. Namespace enumeration and
logical quotas use local recipe sizes; reads fetch verified chunks into the bounded cache.
The mount pins its initial root in both stores. Before publishing a commit, it promotes
all reachable chunks to authoritative local storage, so subsequent checkout needs no origin.
This promotion grows authoritative storage separately from the cache capacity budget.

`casfs allocation ROOT...` emits inode-deduplicated allocation and filesystem capacity JSON.
`casfs fiemap FILE` emits raw bounded extent mappings and flags. Both return exit 1 for
incomplete observations and retain explicit coverage/error fields; invalid requests return 2.
Allocation totals include named inode blocks. Extent rows do not prove exclusive ownership,
and capacity samples include unrelated activity on the same filesystem. Use `fiemap --sync`
only when intentionally requesting a data flush, which can change the allocation observed.

`casfs process-memory PID... [--expect PID:START_TICKS]...` observes up to 256
explicit process IDs. A pinned procfs directory and start-time checks bind each
row to one identity. Start ticks are Linux `/proc/PID/stat` field 22, not wall
clock timestamps. JSON preserves RSS, PSS, private/shared bytes, the RSS
high-water mark, sampling intervals, and per-source errors. Missing fields are
null; measured zero stays zero. Partial observations, exited tasks and identity
mismatches return exit 1 after writing the report. Invalid operands return 2.

Directory-origin mounts can keep fetched payloads in a separate bounded cache.
Seed the local generation metadata with `casfs cache-seed ORIGIN_STORE GENERATION
NEW_STORE`, then mount that store:

```sh
casfs mount STORE GENERATION MOUNTPOINT PRIVATE_TMPFS_UPPER \
  --origin-store ORIGIN_STORE \
  --origin-cache-dir PRIVATE_CACHE_DIRECTORY --origin-cache-bytes 67108864
```

Create the private cache directory before mounting and keep it disjoint from
both stores, the mountpoint, and the upper directory. This cache holds verified
read-through payloads; local metadata and committed objects remain in `STORE`.
Cache fills coordinate across processes, and least-recently-used unpinned
objects can be evicted. A live file descriptor protects its backing object.
When the requested object cannot fit alongside pinned data, the read reports
`ENOSPC`. Every process sharing a cache must use the same capacity. The cache
already coordinates fills, so omit `--origin-coordination-dir` in this mode.

`casfs status MOUNTPOINT PRIVATE_TMPFS_UPPER` includes cache capacity, charged
resident bytes, actual resident allocated bytes, and pinned and evictable bytes.
The capacity applies to block-rounded payload charges and excludes cache
metadata. This option uses a local directory
origin and does not qualify the live B2 transport or its latency targets.

`casfs doctor STORE [--root GENERATION]... [--verify-data]` diagnoses local
reference history, bounded generation reachability and named object allocation
without repairing or deleting files. Metadata-only and payload-verified results
are distinguished. See [snapshot maintenance](docs/SNAPSHOTS.md) for budgets,
concurrency, history, verification costs and reclamation limits.

## Workspace performance comparison

The native `casfs workspace-bench` command prepares a common set of workspaces,
checks simultaneous kernel mount identities where applicable, and runs the same
four phases in each workspace: detached Git checkout, clean status, clean diff,
and offline locked Cargo check or test. Use a clean standalone Git repository
with a real `.git` directory and self-contained or vendored Cargo dependencies.
The run directory must be new, its parent must exist, and it must be disjoint
from the source. Each workspace receives its own Cargo target directory.

```sh
unshare --user --map-root-user --mount --propagation private \
  casfs workspace-bench "$SOURCE_REPO" "$NEW_RUN_DIR" \
  --backend casfs --workspaces 200 --jobs 4 --revision "$COMMIT" \
  --cargo-command test --upper-parent /dev/shm --timeout-seconds 120
```

Run each backend with a fresh run directory. Supported backend names are `casfs`,
`copy`, `reflink`, and `overlay`. Reflink mode requires actual reflink support;
it does not fall back to ordinary copying. CASFS and OverlayFS use private upper
directories under `--upper-parent` (default `/dev/shm`). OverlayFS requests
`userxattr` and needs a usable mount namespace. The command itself does not
create a namespace or resource-control scope; supply those before invocation.

Defaults are 200 prepared workspaces, four active workload leaders, Cargo
`check`, revision `HEAD`, and a 120-second preparation/workload deadline.
Workspace and worker limits are 200, with workers no greater than workspaces;
the maximum deadline is 3,600 seconds. Teardown has separate bounded waits.
An initial barrier receipt distinguishes prepared workspaces from worker
concurrency. Final JSON includes completed phases, CPU/toolchain observations,
readiness times, measured physical roots, memory samples, errors and teardown.
Retained run logs and build outputs support replay. Successful teardown waits
for owned daemons to exit and releases their private uppers.

Measurements are explicitly scoped. Named inode blocks include the source,
backing store or copies, upper data, logs, Cargo home and compiler outputs.
Virtual mounted views are not counted as backing allocation. Traversal and
polling overhead contribute to observed completion times, and physical samples
do not bound an unsampled peak. Memory covers owned daemons and sampled active
workload leaders, excluding their descendants. Independent field peaks are not
a simultaneous memory total. The report does not certify exclusive physical
extents, or dedicated bare-metal host isolation.
Functional success and measurement completeness remain separate fields.

For a shared, initially empty directory-origin cache, add
`--origin-cache-bytes 2097152` to the `casfs` benchmark backend. The runner builds
the immutable typed generation in `NEW_RUN_DIR/origin`, seeds only generation
and recipe metadata in `NEW_RUN_DIR/store`, and creates a private shared cache
at `NEW_RUN_DIR/origin-cache`. Every mount uses that cache capacity. All three
storage directories, upper data and compiler outputs remain in the physical
inventory. The operating-system page cache is left in its natural state, and
this mode exercises a local directory origin.

The same backend accepts all three explicit read-ahead limits together, for
example `--read-ahead-bytes 262144 --read-ahead-chunks 4 --read-ahead-workers 1`.
These limits apply to each mount; they do not form a budget shared by separate
mount processes. Origin cache capacity is a separate disk budget. Cache and
read-ahead benchmark options are rejected for the other backends. Both features
are disabled by default.

When either option is enabled, the report includes per-daemon status before and
after the workloads, with observation errors retained. Shared cache occupancy
appears in each attached daemon's status and must not be summed across daemons.
The configuration, generation identity and named physical tiers are included
alongside the workload results. Status collection contributes to the reported
observation overhead and the preparation/workload deadline.

`tools/shootout.py` compares ordinary Git checkout and offline Cargo checks across
CASFS, copies, reflinks, and OverlayFS in private namespaces. It records observed
concurrency, native compiler-artifact oracles, named allocation, and daemon RSS/PSS.
See [PERFORMANCE.md](docs/PERFORMANCE.md) for the recipe, offline JSON/Prometheus
reporting, and the limits of these experimental measurements.
