# Local origin hydration

The optional origin is a trusted, immutable **local CASFS store**. It supplies
whole missing objects to a writable local cache. It does not implement B2,
HTTP, network replication, Merkle extents, or byte-range fetching.

## Seed and mount

Create an origin with the normal `init` and `snapshot` commands. Then prepare a
new cache containing only the exact generation metadata chain:

```sh
casfs cache-seed /private/origin TREE_ID /private/new-cache
casfs mount /private/new-cache TREE_ID /private/mount /private/tmpfs-upper \
  --origin-store /private/origin
casfs status /private/mount /private/tmpfs-upper
```

The new cache's parent must already exist and be trusted. Seeding validates the
full generation chain before creating a private staging directory. It copies
only selected metadata object IDs, preserves the requested generation ID,
and publishes with `RENAME_NOREPLACE`. An existing destination, even an empty
directory, is refused. Failure before publication removes the unpublished
stage. A failure syncing the parent after publication may leave a complete
cache visible; retry refuses that existing destination.

Seeding does not establish that every referenced payload exists. The cache and
origin must remain private and immutable objects must not be modified in place.
Origin, cache, mountpoint and upper must be disjoint directories. Normal
mountpoint ownership and private real-tmpfs upper requirements still apply.

Manifest and delta metadata must be present locally before mounting. Mount
initialization indexes the manifest without enumerating all origin payloads.
V1 regular entries do not record length: the first lookup or `stat` requiring a
regular file's attributes may fetch its whole object before an application
issues a read. This is demand hydration at object granularity, not byte-range
fetching.

An object fetched for one request becomes available to later requests and
clones of the same store. Concurrent requests for the same missing digest share
one fetch attempt. The pinned source object's length and hash are checked before
publication. Objects already in the cache retain normal hash checks; corruption
is not silently replaced by an origin copy. Fetching copies bytes into the
cache, so those allocations must be counted in physical measurements.
There is no eviction policy or speculative prefetch in this first slice.
At most eight transfers are active per configured store and its clones. Caller
filesystem capacity bounds storage; there is no separate cache byte quota.
The generated `service-unit` command currently emits cache-only mounts. The
origin option is available on the foreground `mount` command.

A changed mounted commit verifies all payloads referenced by its resulting
generation. It can therefore hydrate untouched files as well as modified files.
Those transfers appear in the same counters and must be included in storage
budgets. Demand-only mount startup does not imply demand-only commit work.

## Coordinate a shared local cache

Independent daemons can opt into a common advisory lock directory so a cold
object is fetched once by cooperating consumers of the same cache:

```sh
mkdir -m 700 /private/new-cache/flights
casfs mount /private/new-cache TREE_ID /private/mount /private/tmpfs-upper \
  --origin-store /private/origin \
  --origin-coordination-dir /private/new-cache/flights
```

Provision that directory before starting the daemons. It must belong to the
calling effective user, have mode 0700, reside on the cache's filesystem, and be
disjoint from both object directories, the mountpoint and the upper. The two
options can appear in either order. Coordination requires a local origin;
duplicate options, unknown options, and missing values are rejected.

All participating daemons must share the cache and coordination directory.
Ordinary mounts with only `--origin-store` retain their existing independent
fetch behavior. Up to 64 persistent lock files are created lazily; each missing
object selects a shard from its digest. Different digests can share a shard and
wait for each other. The elected caller verifies the cache again after acquiring
the lock before accessing the origin. Corrupt cached objects still fail verification.

Preserve the private directory and its lock files while consumers are active.
Replacing or unlinking a shard would create a separate lock identity. Each lock
uses a separate close-on-exec description and is released when that description
closes or its process exits. The feature coordinates cooperating processes on a
local Linux filesystem; it provides no multi-host lock, remote transport,
prefetch queue, cache eviction, or bound on origin I/O latency.

Count lock directory metadata, lock files and any transfer staging allocation in
storage measurements. Coordinating a fetch establishes no physical-sharing credit.

## Telemetry

`status MOUNTPOINT UPPER` retains `casfs.mount.status.v2` and adds `hydration`:

| Field | Meaning |
| --- | --- |
| `enabled` | This mounted store was configured with a local origin. |
| `transport` | `local-object`; this is not a network transport. |
| `cache_hits` | Verified demand opens served from the local namespace. |
| `cache_misses` | Demand opens that initially found no local object. |
| `origin_gets` | Successful complete transfers, including verified competing installs. |
| `fetched_bytes` | Bytes copied in successful transfers; not the physical cache delta. |
| `joined_waiters` | Concurrent requests that joined an existing fetch. |
| `coordination_enabled` | This store uses the explicitly supplied local lock directory. |
| `coordination_waits` | Demand leaders whose first nonblocking shard acquisition found a held lock; includes later unsuccessful operations. |
| `coordination_reuses` | Demand leaders that verified an already completed cache object after acquiring their shard and avoided an origin transfer. |
| `range_fetch` | Always false for this whole-object implementation. |

Counters are shared by store clones in one daemon. They are not application
read counts, page-cache statistics, speculative CoW donor probes, or proof of
physical sharing. A cache-only mount reports `enabled: false`.
Origin-enabled daemons emit `casfs.hydration.lifecycle.v1` JSON at `ready` and
`stopped`. `elapsed_ns` starts in the mount command handler before layout
validation and manifest loading. Readiness follows kernel mount and control
endpoint creation. External startup timings also include process creation and
observer latency.
The lifecycle event's `generation` is the original mount generation, including
at shutdown. The live status response reports the current generation after a
successful commit.

After needed payloads are cached, a new mount without `--origin-store` can read
them without accessing the origin. Uncached payloads still fail. Renaming an
origin directory is not an offline test: an open directory descriptor can
retain access to its original contents.

## Limits and qualification

### Bound and measure metadata startup

The mount command accepts optional decimal byte budgets for its initial metadata
load. The same budgets apply to the read-only `metadata` diagnostic:

```sh
casfs metadata /private/new-cache TREE_ID \
  --metadata-object-bytes 8388608 --metadata-history-bytes 16777216
casfs mount /private/new-cache TREE_ID /private/mount /private/tmpfs-upper \
  --origin-store /private/origin \
  --metadata-object-bytes 8388608 --metadata-history-bytes 16777216
```

The defaults remain 64 MiB per metadata object and 128 MiB for the complete
generation history. A caller may lower either budget, including to zero, but
cannot raise a format ceiling. Limits are inclusive. Duplicate, missing,
nondecimal, overflowing, and above-ceiling values are rejected. An over-budget
metadata load fails before the mount acquires its mountpoint or upper lease.
These options govern the initial load, not later commits or other commands.

Loading authenticates and eagerly validates the full selected generation chain.
It rejects a declared object length that exceeds the remaining byte budget before
reading that object's contents into the metadata buffer. This is a bound on
encoded metadata accepted for one load; decoded path indexes, allocator overhead,
other daemon state, and filesystem cache memory require separate measurement.
It is not a daemon RSS limit or a guarantee about physical device reads.

The diagnostic emits `casfs.metadata.v1` with a `metadata` object. Every mounted
daemon also emits a `casfs.mount.startup.v1` row at ready, after the kernel mount
and control endpoint exist. That row contains the same metadata object plus the
generation, daemon PID, and total handler-to-ready `elapsed_ns`:

| Metadata field | Meaning |
| --- | --- |
| `objects` | Validated generation objects, including the base manifest. |
| `encoded_bytes` | Sum of authenticated generation object lengths for this load. |
| `entries` | Entries in the fully validated resulting manifest. |
| `elapsed_ns` | Monotonic time spent loading and validating that metadata. |
| `max_object_bytes`, `max_history_bytes` | Effective byte budgets for this load. |
| `eager` | Always true; the manifest is materialized before mount. |
| `regular_payloads_requested` | Always false for metadata loading. |

The startup row's total elapsed time includes layout checks, metadata validation,
overlay construction, kernel mounting, and control endpoint creation. It excludes
process creation before the command handler. An external observer additionally
measures scheduling and polling delays. Neither duration includes the first
regular-file lookup or read that may hydrate a payload. The existing origin
hydration lifecycle rows remain available and retain their original scope.
Readiness log writes are best effort: a closed pipe or full log file does not
abort the live mount. Consumers must treat a missing or incomplete row as
unavailable timing evidence and use kernel and control observations for status.
The writes remain synchronous; a blocking pipe that is not drained can delay
request dispatch. The benchmark directs daemon logs to private regular files.

New startup rows also separate three nonoverlapping intervals:

| Top-level field | Measured interval |
| --- | --- |
| `mount_preflight_ns` | Entry to mount setup through mountpoint, upper, and tmpfs checks. |
| `overlay_construct_ns` | Constructing the in-memory overlay and its shared handle. |
| `fuse_control_ready_ns` | Starting FUSE through session and control endpoint creation. |

Metadata validation precedes these intervals. They exclude other command setup
and token generation, so their sum need not equal total handler time. The consumer
checks that the measured component sum does not exceed the total. Older daemon
versions do not supply these fields; a comparison retains that absence explicitly.
The full check includes metadata time plus all three intervals. Endpoint creation
does not measure a completed external control request; external `ready_ns` does.

The metadata diagnostic does not check payload availability. A valid tree can be
inspected when its referenced regular objects are absent. No origin is configured
for this command, and the operation creates no cache or mount.

V1 supports at most 131,072 entries and 64 MiB per metadata object, with at most
64 delta ancestors and 128 MiB of aggregate generation metadata. It eagerly
indexes entries in the daemon. These constraints do not satisfy the requested
multi-million-file, 10 GB workload or establish mount latency below 50 ms.
The benchmark reports requested scale, exercised scale, actual elapsed times,
cache/origin/upper allocations and unsupported requirements.

This slice does not grant the separate strict duplication threshold, continuous
peak allocation proof, whole-operation zero-copy, B2 acceptance, multi-host
replication, or independent Stage-B approval.

### Measure a generated logical tree

`logical_tree_bench` builds a deterministic V1 generation and exercises two real
local-origin FUSE mounts in a private Linux mount namespace. It requires a working
`casfs` binary, FUSE, user/mount namespaces, `timeout`, `sha256sum`, and writable
real tmpfs at `/dev/shm`:

```sh
cargo build --offline --locked --release -p casfs_manager
cargo build --offline --locked --release -p casfs_cli --example logical_tree_bench
target/release/examples/logical_tree_bench "$PWD/target/release/casfs" \
  --revision "$(git rev-parse HEAD)" \
  --files 40960 --unique 8 --payload-bytes 262144
```

The binary must report the supplied source revision. Add `--plan` to validate
the recipe and report requested counts without generating files or mounting.
A plan never reports a functional pass. The recipe includes one directory for
each group of at most 256 files and refuses any total above the V1 entry cap
before construction. It allows at most 256 unique payloads, 8 MiB per payload,
and 256 MiB of materialized unique payload data.

The example describes 10 GiB of logical content across 40,960 regular names and
160 directories. Those names reuse eight 256 KiB objects, so only 2 MiB of
distinct payload content is generated. It does not construct a native Git
checkout, a 10 GiB unique-content origin, or a multi-million-entry tree. The
report separates logical bytes, actual unique payload bytes, encoded metadata,
and measured named-origin allocation. Named allocation uses `st_blocks * 512`
and grants no cross-filesystem sharing credit.

The `direct` phase uses a fresh metadata-only cache and measures opening one
selected file, its first returned byte, and full payload validation. The
`metadata` phase uses another fresh cache, lists the root and selected directory,
stats the selected file, and then reads it. Cache inventory and hydration status
after each operation expose whether a lookup or stat already fetched the object.
Directory listing is not assumed to be free of payload hydration.

Each phase retains kernel visibility, responsive control status, PID and mount
identity, actual CLI output, operation timings, and cleanup results. External
durations start immediately before daemon spawn. `ready_ns` includes process
creation, polling, and the successful control request; `kernel_visible_ns` alone
is not a responsive-readiness result. Internal startup rows, when available,
provide separate metadata and handler timing. Coldness means a new daemon and
empty CAS payload cache; operating-system page caches are not evicted.

The JSON report names the observed CPU and kernel. Compare latency targets only
against that fixture and hardware. Missing observations remain unavailable,
and failed reads or cleanup prevent a functional pass. A successful generated
tree run does not establish the broader W11 scale, network, or physical goals.
