# Holding a stopped journal during state capture

`casfs_core::wal::StoppedWal` provides read-only ownership of an existing journal. It scans the sealed prefix, runs the caller's replay callback, records the SHA-256 of the accepted bytes, and retains the journal's exclusive lease until the guard is dropped. Callers can finish private state reconstruction and inspect that state while cooperating writers remain excluded.

The guard is a preparation primitive. It does not activate a checkpoint, change an epoch, publish a reference, pin a CAS object against reclamation, or make several workspaces atomic.

## Public interface

| Method | Result |
| --- | --- |
| `StoppedWal::replay_existing(dir, expected, limits, apply)` | Acquire the existing lease and scan once; return a guard only after successful framing validation, callbacks, digest completion, and ownership checks. |
| `summary()` | The immutable `WalSummary` observed during that scan, including the original compatible tail length. |
| `sealed_prefix()` | SHA-256 of the exact accepted file header and sealed frames, ending at `summary().valid_bytes`. |
| `directory_identity()` | Device and inode numbers of the held directory, for comparison with a directory already pinned by the caller. |
| `verify_held()` | Recheck the held directory, lock and log bindings, their required ownership and permissions, and the original log size and change timestamp. |

The guard exposes no file descriptor, append method, repair operation, iterator that can outlive ownership, or conversion into a writable journal. Dropping it closes its owned handles and releases the lease.

## Capture order

1. Establish the expected workspace, epoch and base generation, and allocate disposable private replay state.
2. Acquire `StoppedWal` and replay accepted bodies into that private state. If another cooperating writer or inspector owns the lease, acquisition fails instead of waiting for a partial view.
3. Compare `directory_identity()` with any directory identity already pinned during the caller's preflight. A match must be required when the caller intends both layers to refer to the same directory.
4. Finish typed replay, remove unreachable replay-only inodes, and capture the required logical state while keeping the guard alive.
5. Call `verify_held()` immediately before accepting the captured result. On failure, discard the private result.
6. Release the guard after the caller has finished the operation that needs this fixed journal prefix.

Every callback effect must remain private until the complete scan succeeds. A malformed later frame, callback failure, or digest-provider failure can occur after earlier callbacks ran. An error returns no guard and releases the acquired ownership; it does not undo changes made by caller callbacks.

If the result will become a durable checkpoint, the caller still needs a separate protocol for object closure, durable data and metadata, recovery selection, epoch changes, and reclamation. The WAL lease alone supplies none of those guarantees.

## Exact prefix and compatible tails

The prefix digest includes the original 84-byte WAL header. Each subsequent frame enters the digest only after its complete header, body, checksum and seal validate. The digest uses the actual bytes read, including the actual seal. It never substitutes a newly encoded frame or a synthesized header.

A compatible incomplete frame contributes neither bytes to the digest nor a replay callback. This includes a complete body followed by a partial seal. The reported `tail_bytes` counts the original unaccepted suffix, which remains on disk. No create, append, truncate or sync operation is performed by the read-only guard. Normal writable resume remains responsible for any supported tail repair.

The same scan checks the supplied identity before invoking the first callback. Framing validation and a digest do not establish typed operation semantics, base-generation correctness, payload integrity or authorship. Those properties require the caller's additional verification.

## Bounds and interference

The guard uses the existing `WalLimits`: at most 1 MiB per body, 64 GiB per journal and 2²⁴ records, with the existing lower default file and record limits. Scanning uses one bounded body buffer, a small buffered reader, fixed framing buffers and incremental digest state. It does not allocate a buffer for the complete journal. The guard retains the directory, lock and log handles; caller-private reconstruction can consume additional resources outside these bounds.

The lease excludes cooperating processes that open and lock the same stable lock inode. Ownership checks also reject observed replacement of the named directory, lock or log, and changes in the original log size or change timestamp. They do not make a later publication atomic against arbitrary non-cooperating mutation. Callers must keep the private journal directory and its stable names under their control for the operation's lifetime.

Read-only file access can update filesystem access timestamps. The no-write guarantee concerns journal content, length, names and explicit writes; it does not promise an unchanged read-atime.

Legacy inspection and writable resume continue to use their existing framing path without computing a prefix digest. They do not acquire new digest-provider failure modes merely because this guard is available.
