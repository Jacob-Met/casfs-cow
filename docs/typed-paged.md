# Typed paged generations

`CASFSTG1` stores a chunked namespace as authenticated, bounded directory pages.
Its 92-byte root names the root directory and its attributes. Leaves contain
typed entries; regular entries name a FastCDC recipe and its declared logical
length. Independent files can share a recipe without becoming hard links.
Explicit hard-link groups hold the shared inode identity and authenticated link
count.

The format supports bounded lookup, directory enumeration and a read-only FUSE
mount without decoding a flat manifest for the entire namespace. Converting a
flat chunked generation, verifying a whole graph, restoring a tree and collecting
garbage still traverse the required graph. Their costs and limits are separate
from the cost of opening the root or routing one lookup.

## Commands

The following examples use an existing `CASFSCG1` generation called
`CHUNKED_ROOT`, and the `CASFSTG1` identifier printed by conversion as
`PAGED_ROOT`. Replace these placeholders with the actual 64-character digests.

```sh
casfs chunk-page STORE CHUNKED_ROOT
casfs chunk-paged-info STORE PAGED_ROOT
casfs chunk-paged-info STORE PAGED_ROOT --verify-data
casfs chunk-paged-list STORE PAGED_ROOT --from 0 --limit 128
casfs chunk-paged-list STORE PAGED_ROOT --directory 737263 --limit 128
casfs chunk-paged-lookup STORE PAGED_ROOT 7372632f6c69622e7273
casfs chunk-paged-checkout STORE PAGED_ROOT NEW_DIRECTORY
casfs chunk-paged-mount-ro STORE PAGED_ROOT EMPTY_MOUNTPOINT
```

`737263` is the raw relative path `src`; `7372632f6c69622e7273` is
`src/lib.rs`. Path arguments are hex-encoded bytes so non-UTF-8 Unix names have
an unambiguous representation. A path is relative, at most 4,095 bytes and at
most 256 components. Empty components, `.` and `..`, NUL bytes and components
longer than 255 bytes are rejected. Omit `--directory` to list the root.
Lookup does not follow a symlink in an intermediate component.

| Command | Work performed |
| --- | --- |
| `chunk-page STORE CHUNKED_ROOT` | Load a bounded flat chunked generation, build sorted typed pages, verify metadata and publish the new root last. This does not verify all file payloads. |
| `chunk-paged-info STORE ROOT` | Authenticate and decode the root only. The receipt explicitly leaves complete-tree and payload verification false. |
| `chunk-paged-info STORE ROOT --verify-data` | Validate the entire typed graph and stream-verify every distinct recipe and its content. |
| `chunk-paged-lookup STORE ROOT PATH_HEX` | Route through the specified directories to one entry, with a receipt for each routing operation. |
| `chunk-paged-list STORE ROOT` | Return at most one leaf, beginning at the ordinal selected by `--from`. `--limit` defaults to 128 and accepts 1 through 128. |
| `chunk-paged-checkout STORE ROOT NEW_DIRECTORY` | Stream a verified tree into private staging and publish a new destination exclusively. |
| `chunk-paged-mount-ro STORE ROOT EMPTY_MOUNTPOINT` | Serve an immutable typed generation through the existing native read-only FUSE session and retain a live GC pin for the session. |

Listing is bounded by one leaf even when the requested limit crosses a page
boundary. Continue from the returned ordinal until the response indicates EOF;
a short non-EOF batch is valid. A linked entry identifies its group without
fetching the group just to format the diagnostic JSON. Such an entry does not
claim a size or link count that has not been read and authenticated.

The JSON output separates root/routing receipts, full-graph counters and data
verification. Root opening and ordinary lookup/listing do not prove that every
reachable descendant or payload is available. Packed stores can perform pack
index bookkeeping in addition to reading the encoded objects reported in these
receipts. A 92-byte decoded root is not a claim of 92 bytes of total physical I/O.

## Limits

Options accept decimal integers and reject duplicate or inappropriate flags.
Parsing occurs before opening the store. Explicit limits cannot remove fixed
format bounds: a leaf contains at most 128 rows and 64 KiB of encoded data, and
index pages have at most 64 children. A bounded operation returns an error when
it cannot finish within its configured limits.

### Per-operation routing

These options apply to `chunk-paged-info`, `chunk-paged-lookup`,
`chunk-paged-list` and `chunk-paged-mount-ro`:

| Flag | Default | Scope |
| --- | ---: | --- |
| `--page-max-objects N` | 5 | Authenticated metadata objects in one bounded page operation. |
| `--page-max-bytes N` | 327,680 | Encoded metadata bytes in one bounded page operation. |

A multi-component path performs multiple bounded routing operations. These
limits are not an aggregate budget for the entire lifetime of a mount. The root
has its own opening receipt. Listing a directory path and reading its next leaf
also have distinct routing costs.

### Whole typed graph

These options apply to `chunk-page`, `chunk-paged-publish`,
`chunk-paged-ref`, `chunk-paged-recover` and `chunk-paged-info --verify-data`:

| Flag | Default | Scope |
| --- | ---: | --- |
| `--typed-max-entries N` | 4,000,000 | Submitted rows during construction; expanded namespace bindings during marking. |
| `--typed-max-objects N` | 4,000,000 | Retained graph objects across the operation. |
| `--typed-max-metadata-bytes N` | 1,073,741,824 | Encoded authenticated metadata in the traversal. |
| `--typed-max-steps N` | 8,000,000 | Bounded traversal work, including shared-directory expansion. |

The graph receipt distinguishes distinct leaf rows from expanded logical
bindings. Reusing a directory page does not make repeated namespace bindings
free. Verification tracks semantic roles independently even when object hashes
coincide, checks directory counts and cycles, and validates each hard-link
group's canonical primary path and expanded link count. Payload verification
deduplicates recipes; its verified logical byte counter counts unique recipe
streams, not the sum of every file name in the namespace.

The manager uses the existing default per-recipe bounds of 1 GiB and 131,072
chunk rows for typed operations. These bounds are separate from the graph
limits. They are not raised by increasing a typed graph limit.

### Checkout

`chunk-paged-checkout` accepts these limits:

| Flag | Default | Scope |
| --- | ---: | --- |
| `--restore-max-entries N` | 4,000,000 | Installed bindings, excluding the destination root. |
| `--restore-max-logical-bytes N` | 1,099,511,627,776 | Declared regular-file bytes across all bindings, including hard-link aliases. |
| `--restore-max-path-bytes N` | 1,073,741,824 | Cumulative relative-path bytes. |
| `--restore-max-groups N` | 131,072 | Tracked explicit hard-link groups. |
| `--restore-max-xattr-bytes N` | 1,073,741,824 | Encoded user attributes for installed inodes. |

Restore retains one leaf and a traversal stack, streams verified content, and
stages linked inodes separately so an alias can appear before its primary name.
It preserves the represented modes, user attributes, links and raw symlink
targets. It does not replace an existing destination. A failed restore removes
its owned staging rather than exposing a partially restored destination. The
usage receipt separates namespace logical bytes from bytes actually streamed
into new inodes.

### Read-only mount

`chunk-paged-mount-ro` also accepts:

| Flag | Default | Scope |
| --- | ---: | --- |
| `--mount-max-identities N` | 262,144 | Stable identity records, retained across FUSE FORGET. |
| `--mount-max-nodes N` | 262,144 | Live inode records, reclaimable after FORGET where eligible. |
| `--mount-max-handles N` | 4,096 | Open handles. |
| `--mount-max-recipe-chunks N` | 524,288 | Aggregate active recipe rows. |
| `--mount-max-attribute-bytes N` | 67,108,864 | Active attribute storage. |

The mount is kernel read-only and mutation requests return `EROFS`. It authenticates
recipe length when a regular file is opened. Explicit groups share inode
identity; independent files sharing a recipe remain independent. A single-chunk
read can use the verified object descriptor. A range crossing chunks uses a
memfd containing the requested range. These statements describe the current
adapter, not a general claim that every read path performs no copying.

The ready record includes the actual kernel mount identity, encoded-root
receipt, elapsed time and configured resource limits. It is emitted only after
the owned mount is observed read-only. The stopped record follows session exit
and verification that that mount identity is gone. Neither record certifies a
general mount-latency target or physical EPYC qualification.

## Durable references and garbage collection

Typed paged references have their own sealed history under `.chunk-paged-refs`.
The expected value is a root digest, or `-` for an absent reference:

```sh
casfs chunk-paged-publish STORE workspace - PAGED_ROOT
casfs chunk-paged-ref STORE workspace
casfs chunk-paged-publish STORE workspace PAGED_ROOT NEW_PAGED_ROOT
casfs chunk-paged-recover STORE workspace
casfs gc STORE --keep-chunk-paged PAGED_ROOT
```

Publication verifies the candidate's metadata and local content before publishing
the reference. It rechecks the expected value under the reference publication
protocol. A known stale expectation returns an unsuccessful compare-and-swap
result without upgrading the store capability. A later race can still lose the
compare-and-swap after the verified candidate has enabled that capability.
Publication of multiple roots is not one atomic transaction.

Reference lookup/recovery verifies the chosen local graph and payloads while
recovering its sealed history. Its JSON distinguishes the selected current root,
sequence and any repaired or truncated history. A missing current reference
has an unsuccessful exit status. Reference history retained by the existing
collector keeps its referenced generations reachable, not just the latest
head.

GC understands typed paged explicit roots, live pins and durable reference
history. A mounted typed generation stays reachable through its live pin until
the owning session closes. Creating an unreferenced root alone does not keep it
alive: publish it, keep it mounted, or supply `--keep-chunk-paged` when collecting.
GC retains shared metadata, recipes, payload chunks, user attributes and symlink
targets while preserving the existing collector's global limits. The collector
defaults remain 262,144 objects and 256 MiB of metadata; typed graph defaults do
not override those collector limits. Exhausting a marking limit fails before
unlinking candidate objects.

### Compatibility fence

Publishing the first typed paged reference atomically changes `FORMAT` from:

```text
casfs-cow.loose.v1
sha256
```

to:

```text
casfs-cow.loose.v1
sha256
chunk-paged-refs.v1
```

Current clients accept both exact encodings. Older clients reject the capability
encoding, so an older collector cannot silently ignore `.chunk-paged-refs` and
delete its live graph. This is a persistent store capability; deleting the last
typed reference does not downgrade it. Creation and ordinary use of a legacy
store do not upgrade its format. Do not manually remove the capability line to
make an older collector accept such a store.

Before changing `FORMAT`, publication installs a durable barrier reference named
`casfs-internal-chunk-paged-guard-v1` in the legacy `.chunk-refs` namespace. Its
sealed root is a fixed authenticated capability object that an older chunked
generation decoder rejects. This also protects against an older collector that
read the legacy `FORMAT` before being preempted and obtains its collection lease
after the upgrade: its normal reference scan encounters the barrier and marking
fails before unlinking. The name is reserved by the manager and must not be
retargeted or removed. Its one object and encoded bytes count against GC limits.

The current collector rechecks `FORMAT` after obtaining the collection lease,
authenticates the barrier and its sealed history, and retains its object. A
capability-enabled store with a missing or retargeted barrier fails collection.
An interrupted upgrade can leave the valid barrier with legacy `FORMAT`; the
current collector understands this intermediate state and the upgrade is
idempotent. Older collectors conservatively refuse it.

The upgrade validates the owned private store and regular `FORMAT` file, holds
the store mutation lease, installs and syncs the barrier, writes and syncs an
exclusively created private temporary file, renames it atomically, and syncs the
parent directory. Unknown format encodings are rejected. The capability is
enabled after candidate verification and before typed reference publication, so
a crash may leave the capability present without a newly published reference;
it cannot expose a typed reference to a collector that only understands the
legacy format.

## Current boundaries

This interface offers immutable local typed trees, streaming checkout,
whole-graph verification, references, GC retention and read-only FUSE. The
existing writable flat/chunked mount commands remain separate. This interface
does not provide writable paged FUSE, a typed paged metadata journal, arbitrary
path-copy editing, typed paged remote transfer, or a B2-backed typed paged mount.
Sparse hole topology is not encoded in the typed regular recipe representation.
Performance receipts identify their fixture, cache conditions and hardware;
small root bytes or bounded route depth alone do not establish a universal
sub-10-ms mount or sub-50-ms full operation.
