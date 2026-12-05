# Experimental paged directory metadata

`casfs_core::paged` provides opt-in immutable directory pages. Opening a
generation authenticates its fixed 59-byte descriptor. Lookup authenticates one
route through directory pages. Enumeration returns a bounded slice of one leaf
and an exclusive raw-name cursor. The reader has no whole-directory cache.

V1 manifests, deltas and writable mounts retain their existing behavior. Paged
generations support local core operations, read-only diagnostics and an explicit
read-only FUSE mount. Writable paged overlays, reference publication, capture,
hard-link groups, origin hydration and reachability inspection require further
integration. A paged root is not a V1 manifest. No general mount-latency or
daemon-memory threshold is established.

## Read-only diagnostics

These commands inspect the root directory of an explicitly supplied generation:

```sh
casfs paged-info STORE ROOT_ID --page-max-objects 1 --page-max-bytes 59
casfs paged-lookup STORE ROOT_ID 706f6c696379
casfs paged-list STORE ROOT_ID --limit 37
casfs paged-list STORE ROOT_ID --after-name NAME_HEX --limit 37
```

Names are hexadecimal Unix bytes, with either hex case accepted and lowercase
output. A component contains 1 through 255 bytes, excluding dot, dotdot, NUL and
slash. The lookup example requests `policy`. Commands do not traverse a path or
open symlink targets. The store must already exist.

Budget flags accept unsigned decimal integers including zero; defaults are five
objects and 327,680 encoded bytes. Limits apply independently to descriptor open
and the requested route. Output includes separate receipts and their checked
sum. An insufficient budget is an error, never an absent-name or EOF result.
Duplicate, unknown, missing and malformed options fail.

Listing returns at most one leaf slice. `--limit` accepts 1 through 128 and
defaults to 128. Resume from `next_after_name_hex` until `eof` is true. The next
cursor is the last returned name even on a nonempty final page; empty results
have a null cursor. An input cursor need not exist. Ordering is unsigned raw
byte order, without Unicode normalization or locale collation.

JSON schemas are `casfs.paged.info.v1`, `casfs.paged.lookup.v1` and
`casfs.paged.list.v1`:

| Field | Meaning |
| --- | --- |
| `generation`, `root_mode` | Authenticated descriptor identity and mode. |
| `directory` | Level, top page ID, declared direct-entry and subdirectory counts. |
| `open_receipt` | Objects and encoded bytes authenticated by descriptor open. |
| `operation_receipt` | Lookup/list reads; absent for info. |
| `total_receipt` | Checked sum for this command. |
| `limits` | Independently applied per-operation budgets. |
| `elapsed_ns` | Descriptor opening through preparation, excluding store-layout checks and output. |
| `local_only` | True; no origin fallback. |
| `complete_tree_verified`, `payloads_checked` | False; unrelated metadata and value objects are unexamined. |

Lookup adds `found` and an entry or null. Listing adds entries, cursors and `eof`.
Entries retain raw name hex, mode and kind. Files/symlinks expose object ID and
`declared_bytes`; directories expose another descriptor. Lengths and counts are
authenticated declarations, not proof of object availability or physical allocation.

Receipts count fully authenticated object bodies, including repeat reads across
separate operations. They exclude `FORMAT`, path checks, filesystem metadata,
and kernel/device traffic. A failed operation returns an error without claiming
that its partial work count was zero. Missing required pages are errors; an
authenticated index gap can establish that a name is absent.

## Core API and representation

`store_directory` consumes a strictly sorted iterator of `io::Result<PagedEntry>`.
It holds one leaf and at most one child group per level. `store_root` publishes a
descriptor referencing the resulting opaque `DirRef`. Construct nested directories
bottom up. An interrupted or invalid input can leave already stored immutable
pages; the writer does not create a workspace reference or authorize reclamation.

`PagedTree::open_local` exposes `root`, `root_mode` and `open_receipt`. Each
`lookup` and `read_dir_after` returns `PageRead<T>` with a value and receipt, using
the configured limits independently. The caller can select a child `DirRef`
returned in an entry. Core enumeration accepts a nonzero limit and still returns
only one leaf slice. `lookup_ranked` also returns the binding's zero-based
ordinal; `read_dir_at` routes directly to an ordinal without scanning its prefix.
Even a seek past EOF authenticates the top page before returning an empty batch.

`open_file(object, declared_len)` pins a local regular descriptor, checks its
declared length and verifies its complete digest before returning it at offset
zero. `read_symlink` similarly verifies a target of 1 through 4095 bytes and
rejects embedded NUL bytes. These explicitly requested payload operations are
separate from metadata page budgets. They do not hydrate missing objects.

| Encoded object | Layout |
| --- | --- |
| Generation, 59 bytes | `CASFSPG2`, root mode u16, directory reference. |
| Directory reference, 49 bytes | Level u8, top SHA-256 ID, direct-entry u64 and direct-subdirectory u64. |
| Leaf | `CASFSPD2`, level zero, row count u16, up to 128 entries. |
| Index | `CASFSPD2`, level 1 through 4, row count u16, up to 64 child ranges. |

Integers are big-endian. Names have a u8 length. Entries carry name, kind tag,
mode and a file object plus u64 length, directory reference, or symlink u16
length plus target-object ID. Tags are file=1, directory=2, symlink=3. Symlink
mode is 0777 and declared target length is 1 through 4095. Other modes fit 07777.
Equal payload IDs represent independent files; there is no alias tag.

Index children carry inclusive first/last names, page ID and direct counts.
Packing uses full groups of 128 leaf entries and 64 children except at the
rightmost tail. A whole directory has minimal height. Readers reject wrong
tags, trailing bytes, invalid names/modes, noncanonical occupancy, overlapping
ranges and inconsistent visited-child counts/bounds. Each page is capped at
65,536 encoded bytes and hash-verified before parsing. Per-operation limits also
bound object count and bytes. These are input bounds, not process RSS limits.

Root open validates only the descriptor. A successful lookup verifies its route,
not unrelated branches. Declared child and payload references are checked when
accessed. This partial integrity scope is explicit in every CLI result.

## Read-only FUSE mount

```sh
casfs paged-mount-ro STORE ROOT_ID MOUNTPOINT
casfs status MOUNTPOINT
casfs unmount MOUNTPOINT
```

The mount runs in the foreground. It accepts the same two page-budget flags as
`paged-info`, with budgets applied separately to each operation. The existing
managed store and an empty real mountpoint must be disjoint. The mountpoint must
be owned by the caller and not writable by other users. Linux, libfuse3,
`/dev/fuse`, `fusermount3` and mount permission are required. There is no writable
upper or commit endpoint. `nodev,nosuid,default_permissions,ro` apply.

The ready event uses `casfs.paged.mount.v1` and includes generation, daemon PID,
observed mount ID, unique kernel source, `read_only:true` and the descriptor's
`open_receipt`. Before emitting it, the manager checks the actual mount's source
and read-only option. The temporary descriptor used to observe mount identity is
closed before dispatch so an ordinary unmount can succeed. The underlying empty
mountpoint directory remains leased for the session. A successful stopped event
retains the same PID, mount ID, source and generation. These log writes are best
effort; an unwritable sink does not abort the session.

Ready timing fields describe descriptor open, mountpoint preflight and FUSE
startup through readiness separately. `elapsed_ns` includes other command work;
the three subintervals do not overlap. A ready event establishes neither complete
descendant availability nor payload integrity. `status` returns zero for a live
CASFS mount, one with `mounted:false` after unmount, and two for an operational
error.

Root inode 1 reserves a contiguous range for its direct bindings. Each child
directory receives its own range only when needed. Identical payload objects or
identical child-directory contents under different names remain independent
inode bindings. Kernel lookup references and open handles retain node metadata
and necessary ancestors; ordinary directory enumeration creates no lookup
references or table of every name. Range assignments persist until unmount, so
their memory cost grows with the number of directories whose children have been
numbered. This does not promise a constant memory ceiling for arbitrary access.

Directory handles use stable ordinal cookies. Offsets zero and one emit dot and
dotdot; offset two begins the first stored name. A binding at ordinal `j` carries
next cookie `j + 3`. Each request visits at most one leaf, so a short nonempty
reply can precede EOF. Rewind and prior cookies require no retained name history.
If the first available record cannot fit, enumeration returns an error rather
than reporting false EOF.

Stat uses authenticated declared lengths and modes without fetching payloads.
Directories report `2 + direct_subdirs` links; files and symlinks report one.
Timestamps begin at the Unix epoch. File `st_blocks` is a synthetic logical value
`ceil(declared_bytes / 512)`; directories and symlinks report zero. These virtual
attributes do not measure backing allocation or physical extent sharing.

An authenticated absent name produces `ENOENT`. A required unavailable or invalid
page, an exhausted page budget, or a missing/corrupt declared payload produces
`EIO`. Opening a regular file verifies the entire local object before serving
bytes; repeated opens may repeat that verification. The store retains the same
trusted private immutable-object assumptions as V1. Supported mutations and
write-intent opens return `EROFS`. Read-only file sync validates the handle and
has no data to flush.

Managed publication and snapshot operations currently accept V1 roots only.
`doctor` derives reachability from managed V1 references and does not inventory
live paged roots; its deletion-permission result remains false. No store sweep
is implemented. Paged mounts therefore add no online-reclamation, root-publication
or crash-recovery guarantee.

### Recorded mounted coverage

Fresh foreground processes mounted three generated local fixtures on an isolated
Linux build worker. The worker reported an Intel Xeon processor and four visible
CPUs. The loose objects were written to private tmpfs before measurement; these
results are not cold physical-disk or remote-storage measurements.

| Mounted bindings | Spawn to observed ready | Daemon RSS at ready | Daemon RSS after listing and reads |
| ---: | ---: | ---: | ---: |
| 513 | 3.291266 ms | 3,338,240 bytes | 3,383,296 bytes |
| 131,200 | 3.389972 ms | 3,330,048 bytes | 3,391,488 bytes |
| 2,000,000 | 3.538426 ms | 3,366,912 bytes | 3,428,352 bytes |

Each row used eight distinct payload objects totaling 1,644 bytes. At two million
bindings, each payload occurred 250,000 times, for 411,000,000 declared logical
bytes. The complete mounted listing produced 31,251 `getdents64` calls including
EOF and matched an independently reconstructed digest of all raw names, inode
numbers and continuation cookies. Selected stat calls read metadata only; actual
reads witnessed every distinct payload. Opening each root accessed just its
59-byte generation object. All three mounts shut down normally.

Process start-time fences and raw procfs records bound the two memory samples to
each daemon. Reported `VmHWM` equaled RSS at each listed observation and covers
that daemon through the sample. Sampling stopped before cleanup. These endpoint
observations establish no general memory ceiling, arbitrary-content startup
threshold, 200-client throughput or EPYC qualification.

Both workspace digest configurations passed at source `40d39d7848a3a84466594cb71fddf3cc2fefa0be`.
Its 513- and 131,200-entry native runs passed. The first bounded native contract
failed after successful unmount because its test expected status exit zero. The
existing CLI correctly returned one for an unmounted path; the test had discarded
that command's stdout, so the missing observation was not reconstructed.
Test-only successor `f69823d863f0946a962802bcb6be7b3c1ecce70c` captured and verified
the exit-one/`mounted:false` result in fresh sessions, and completed the two-million
entry run. Product source was identical across those revisions. A separate
writable V1 smoke run at the successor exercised two actual FUSE mounts and their
normal cleanup through the changed shared adapter. Frozen offline checks replayed
the read-only native observations; no independent Stage B verdict is implied.

## Streaming consumer

Build and run the ordinary filesystem consumer on an isolated build worker:

```sh
cargo build --offline --locked --release -p casfs_cli --example paged_stream
target/release/examples/paged_stream --entries 513 --batch 37 --native-reference
target/release/examples/paged_stream --entries 131200 --batch 128
target/release/examples/paged_stream --entries 2000000 --batch 128
```

The native-reference mode creates and inspects actual files. Larger runs create
streamed metadata entries referencing eight computed payload IDs. Those stages
store no CAS payload bodies and create no native reference files or mounts.
Reports keep those populations and byte counts separate.
Linux `IN_ACCESS` observations check accessed object names and encoded sizes for
selected operations. Bounded iteration is compared with an independently framed
SHA-256 sequence. Object access events establish an accessed-object set, not a
syscall count, physical device I/O, or an end-to-end FUSE qualification.

The retained native run for source `1becab2fa9dfbcbac95d3fbecd9280daf0341a18`
completed the default and portable workspace suites, the frozen API and CLI
contracts, and these three consumer recipes on a Linux build worker:

| Metadata entries | Native reference files | Metadata objects, including root | Scan batches | Root-open encoded bytes |
| ---: | ---: | ---: | ---: | ---: |
| 513 | 513 | 7 | 17 | 59 |
| 131,200 | 0 | 1,044 | 1,025 | 59 |
| 2,000,000 | 0 | 15,876 | 15,625 | 59 |

The 513 native files contained 105,313 bytes. A separate offline replay rebuilt
the canonical page IDs, generation IDs, row-stream digests and scan route costs,
then checked the recorded object access sets and cleanup events. This replay
preserves the worker's final reporting failure: its command-capture checker
mistook an argument list for a stream receipt. All 18 native command exits were
zero, but the original wrapper exit remains one. The first offline checker also
failed on its expected initial-cookie marker; a one-literal correction was
verified against the previously frozen consumer source before replay succeeded.
Neither reporting correction reran the native workload. These results establish
the recorded local metadata behavior, without qualifying a paged mount, physical
disk traffic, memory ceiling, network hydration or independent Stage B review.
