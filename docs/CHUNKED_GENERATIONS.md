# Chunk-backed generation contract

`casfs_core::chunked_generation::ChunkedGeneration` is a distinct directory
generation type. Its content-addressed object begins with the eight ASCII bytes
`CASFSCG1`, followed by one canonical full `Manifest` metadata encoding. The
outer SHA-256 is the generation identity. There is no parent pointer or delta
encoding in this version.

## Metadata and identity

The embedded metadata retains the ordinary canonical ordering, raw path bytes,
root and entry modes, backward primary-index aliases, symlink targets, and user
attribute rules. Metadata without attributes uses the existing V1 encoding;
metadata with attributes uses V2. The embedded metadata is not a separate CAS
object or an ordinary generation root.

| Entry | Meaning in a typed generation |
| --- | --- |
| Directory | Mode and canonical path |
| Regular | Mode and the SHA-256 identity of a FastCDC recipe object |
| Symlink | Mode and raw target bytes |
| Alias | Direct reference to an earlier primary inode |

A recipe ID is not a whole-file ID. Its recipe determines the ordered chunk
identities and lengths. `ChunkIndex` authenticates that recipe and each requested
chunk before exposing data. Partial reads do not establish the recipe's claimed
whole-content hash. Full verification and checkout additionally check that hash,
the assembled length, and canonical FastCDC boundaries.

The public typed entry API calls the regular-file field `recipe`. Ordinary
`Manifest::decode` rejects the outer envelope. Code must not strip the envelope
and pass its regular IDs to an ordinary whole-file reader.

## Retention and durability

The graph is generation → unique recipes → unique chunks. A recipe's claimed
whole-content hash is not a retention edge and need not name any physical object.
Metadata bytes and distinct object identities have separate aggregate budgets;
repeated references do not consume additional distinct-object slots.

The core writes chunk objects before the recipe, and writes recipes before a
generation root. A failed operation may leave unreachable complete objects.
Publication returns only after the referenced data has been verified. The
manager keeps the shared store mutation barrier through publication, excluding
collection while a new root becomes reachable.

Typed named references use `.chunk-refs` and the existing sealed reference
journal and compare-and-swap protocol. Ordinary named references remain in
`refs`. GC reads both histories and marks their roots with the appropriate type.
A live typed mount also registers its initial generation as a typed live root.
This initial root stays pinned until unmount because dirty views can continue
reading clean bytes from the initial recipes after a commit.

## Mounted operations

`chunk-mount` builds the namespace without fetching whole-file payloads. Reads
use authenticated ranges. Dirty byte ranges overlay their initial recipes;
cross-boundary replies compose only the requested range. The explicit Rust
compatibility method `read_fd` may materialize a whole-file anonymous descriptor;
the mounted read path uses bounded `read_span` calls.

`chunk-commit` requires no writable handles, freezes mutations, drains prior
kernel writes, snapshots recipes and metadata, and publishes a typed reference.
Untouched files reuse their recipe identities. Newly changed byte versions are
streamed through FastCDC in full. A further snapshot of the same byte version
reuses its recipe after authenticating metadata and checking every chunk still
exists with valid bytes. Content mutation attempts invalidate this cached identity.
The original lower and private upper remain the read sources, allowing a collected
speculative recipe to be rebuilt. Commit cost can still scale with logical length
even when physical storage growth is small. Failed or stale publication leaves the
previous named generation authoritative and resumes the writable view.

Typed snapshots retain the ordinary manifest metadata scope and ephemeral writable uppers.
Bounded directory origins keep metadata authoritative and fetch payload chunks lazily;
publication first promotes a complete local graph. Journal replay, typed deltas, and persistent hole maps are not part of
`CASFSCG1`. In particular, zero bytes can deduplicate without promising the same
`SEEK_DATA`/`SEEK_HOLE` layout after a remount.
