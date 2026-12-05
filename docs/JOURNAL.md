# Recovering workspace edits with a local journal

An experimental journaled mount can reconstruct supported edits from an immutable local V1 base generation and an append-only write-ahead log (WAL). Use it to create, write, truncate, rename, link and remove regular files, create directories and remove empty directories, or change a regular file's mode or explicit access and modification times. Reads and directory enumeration leave access times unchanged in this mode.

An editor can save by creating a temporary regular file, writing it and renaming it over an existing regular file. Both parent directories must exist at the time of the move. Directory rename, changes to directory or symlink attributes, creating new symlink hard links, and committing a named generation remain unsupported. Git checkout and Cargo builds can encounter unsupported operations. The journal commands accept local V1 input only. Paged generations and origin-backed hydration have separate interfaces.

## Rename and replacement

Use ordinary `rename` (flags zero) to move a regular file to an unused name or replace another regular file. `RENAME_NOREPLACE` (flag one) succeeds only if the destination is absent. For two regular-file names that already address the same inode, ordinary rename succeeds without changing names, timestamps or the WAL sequence. `RENAME_NOREPLACE` returns `EEXIST` for those names. Exchange and whiteout flags are unsupported.

After replacement, the destination name addresses the source inode. A process that already had the old destination open still accesses the displaced inode through its descriptor. Reads, writes, appends, syncs and supported attribute changes continue to apply to that inode. Other hard links to it keep their binding. If it loses its last name, the live mount retains its bytes until the last open handle and kernel lookup reference are gone. A later mount reconstructs the surviving names. Open file descriptions from the previous mount do not survive.

## Hard links, removal and directories

Creating a hard link adds a name for an existing, still-linked regular inode. The names share content, mode, timestamps and link count; separate files with identical bytes remain separate inodes. Removing a regular-file name decrements that inode's link count. A retained writable descriptor remains usable after its last name is removed, and supported edits to it are journaled. Recreating the removed name allocates a new inode. An inode with no remaining name cannot be resurrected by this path-based hard-link interface.

`mkdir` creates an empty directory under an existing parent. `rmdir` removes an empty directory and rejects a nonempty one with `ENOTEMPTY`. Its parent loses one immediate child directory. A descriptor to the removed directory can retain its attributes with link count zero. Directory handles retain the listing captured when they were opened; reopen a linked directory to observe later additions or removals. Recreating a removed directory's old name allocates a new directory inode. Directory hard links remain unsupported.

Each accepted link, unlink, directory creation or directory removal is one sealed transaction. It updates the parent directory's modification and change times and the affected inode's change time. New directories receive their recorded creation time for all three timestamps. During replay, regular files that lose their last name remain available for later descriptor-based edits, then are pruned before the recovered namespace is exposed. Removed empty directories require no later replay edits.

## Symbolic links

A journaled mount can create a symlink, remove its name, or rename it, including replacement between a symlink and a regular file. The target is opaque: these namespace operations never open, canonicalize or follow it. Relative, absolute, dangling and non-UTF-8 targets are accepted when their raw length is between one and 4,095 bytes and they contain no NUL. A new symlink has mode 0777. The encoded operation must also fit the configured WAL body limit.

A symlink moved over a regular file can leave that regular inode accessible through a previously opened descriptor. Subsequent supported edits to that descriptor are journaled and replayed before an unlinked inode is pruned. Existing symlink aliases from the base generation retain their shared inode identity. This interface does not create new symlink hard links, and it does not change a symlink target in place; replace the binding with a new symlink instead.

Detached export preserves reachable symlink targets and aliases in V1. It neither copies the target contents nor charges them to the regular-file logical-byte budget. A later checkout recreates the target bytes, so resolving that symlink follows the checkout environment's ordinary path rules.

## Start, stop and resume

Keep the journal directory pathname stable for the duration of a journal command. Concurrently renaming or replacing that directory is outside this interface's supported ownership protocol.

Use four disjoint directories for the managed store, mountpoint, tmpfs upper and journal. Use a caller-owned empty mountpoint that other users cannot write, an empty caller-owned mode-0700 upper on tmpfs, and a caller-owned mode-0700 journal directory. Choose a filesystem for the journal and base store that provides the persistence you need. Keeping the WAL on tmpfs, for example, makes recovery dependent on that tmpfs surviving. Keep the base generation and its required objects available for every resume.

The following commands use shell variables for those paths and the full V1 generation ID. Run the mount in the foreground.

```sh
casfs journal-mount-new "$store" "$base" "$point" "$upper" "$journal"
```

Save the `workspace`, `epoch` and `base_generation` from the `ready` event in the `casfs.journal.mount.v1` stream. Each new WAL has a randomly generated 16-byte workspace ID and 16-byte epoch, both reported as 32 hexadecimal digits. The event includes the daemon PID, kernel mount ID, source token, last sealed sequence, valid byte count and fencing status. A working mount can survive loss of its telemetry output. From another terminal, check status and unmount normally.

```sh
casfs status "$point" "$upper"
casfs unmount "$point"
```

After the foreground process exits, inspect the retained journal. This also retrieves its workspace, epoch and base ID if the ready record was unavailable.

```sh
casfs wal-info "$journal"
casfs journal-mount-resume "$store" "$base" "$point" "$fresh_upper" "$journal" \
  --workspace "$workspace" --epoch "$epoch"
```

Supply an empty private tmpfs upper for resume. The mount reconstructs the view there by loading the exact base and replaying the validated edits in sequence. New writes continue the same epoch and sequence. The usual successful shutdown removes the control socket, ephemeral upper data and session record. The journal directory retains `wal.lock` and `wal.log`. Preserve both files. The stable lock inode provides exclusive ownership across cooperating processes, including inspectors. Inspecting or resuming an active WAL returns a busy-lock error. The separate `reap` command handles recognized dead-session upper artifacts. It does not recover the WAL.

When an authenticated dead session leaves `.casfs-data/journal-pending`, `reap` can remove that exact staging name along with the recognized inode payloads. The staging entry must be a regular file owned by the upper's owner, have mode 0600 and have one link. The existing exclusive upper lease, pinned-entry identity and same-mount checks still apply. Unknown names, symlinks and unexpected staging metadata cause refusal before cleanup. The retained journal is outside these upper artifacts and remains available for explicit resume into a fresh upper.

During resume or export, replay retains each inode displaced from its last name and any staged payload it owns through the final sealed record. Later records can still refer to that inode because the original process held it open. The log does not record close or forget events. A series of replacements can therefore need more tmpfs space and inode metadata during replay than it needed on the live mount, even when the final tree is small. Choose a quota-bounded tmpfs with room for the retained data and temporary copies. A full tmpfs can prevent recovery. Resume removes the replay-only inodes under the exclusive WAL lock before repairing an incomplete tail. A cleanup failure at this point leaves the tail intact and prevents mount startup. Export prunes these inodes before computing its final logical-byte budget.

## Check a stopped journal

Use `journal-check` to validate the typed operations in a stopped journal without mounting the recovered view or exporting a generation:

```sh
casfs journal-check STORE BASE_ID PRIVATE_TMPFS_UPPER JOURNAL_DIR \
  --workspace HEX32 --epoch HEX32
```

The identity arguments and private-upper requirements are the same as for export. The command reconstructs the complete sealed prefix, validates each operation against the preceding namespace and inode state, prunes replay-only unlinked regular files, and counts the resulting view. It leaves a compatible incomplete tail intact. A complete invalid operation fails the check even when framing-only `wal-info` accepts its CRC and sequence. The scratch upper is released before a successful result is returned.

The `casfs.journal.check.v1` receipt reports the prefix sequence and byte counts plus a `counts` object. `entries` excludes the root and counts every reachable name; `directory_entries`, `regular_entries` and `symlink_entries` partition those names. `inodes` includes the root, and regular and symlink inode counts count each identity once. `alias_entries` counts additional names for an existing inode. `logical_regular_bytes` counts each independent reachable regular inode once; hard-link aliases do not add bytes, while separate inodes with equal content do. Directories, symlink targets and pruned victims add no regular-file bytes.

This command performs no CAS object publication, named-reference publication or WAL repair. It can write temporary replay data in the supplied upper. Untouched lower regular objects are checked with filesystem metadata for counting, without hashing their contents; the receipt therefore sets `untouched_regular_payloads_verified` to `false`. Replaying an edit may still need to verify and copy a touched lower file. A successful check establishes typed replay of this observed prefix, and does not reserve it against a later writer or establish that every untouched payload is intact.

The WAL and metadata limits still apply. The export logical-byte option is not accepted by `journal-check`; a large sparse view can be counted without exporting its dense contents. These limits are not a bound on total copying or peak memory during replay. Use the private tmpfs quota to constrain scratch storage.

## Export a stopped journal

To save a stopped workspace as an immutable generation, supply its original local V1 base and both identities. Use an empty, caller-owned mode-0700 staging directory on tmpfs, disjoint from the journal and store. Export runs offline and requires exclusive access to the existing journal lock.

```sh
casfs journal-export "$store" "$base" "$fresh_upper" "$journal" \
  --workspace "$workspace" --epoch "$epoch"
```

The command accepts the same three WAL limit flags and ranges as a journaled mount. It validates the framing and replays each complete typed edit into the private upper. The exported view corresponds to the sealed sequence in the receipt, even if another process subsequently resumes the journal. A compatible incomplete frame at EOF is excluded from the view. Its bytes remain on disk and are reported as `tail_bytes`. A complete corrupt frame or an invalid typed edit causes export to fail.

The CLI stores a detached, canonical V1 manifest and hashes each distinct regular payload before reporting success. The generation preserves paths, raw names, logical file contents, modes, symlinks and hard-link relationships. V1 omits timestamps and physical sparse allocation. A failed export may leave complete, unreferenced immutable objects in the store.

Export writes a dirty file's logical bytes into a dense CAS object, including zero bytes represented by holes in the upper. Before that step, it sums the logical sizes of the reachable regular inodes. Hard-link aliases count once; separate files with identical content count separately. The default ceiling is 1,073,741,824 bytes (1 GiB). Set `--export-max-logical-bytes N` to choose an inclusive ceiling from zero through 68,719,476,736 bytes (64 GiB). Zero permits only zero-length regular files. An over-budget view fails with `InvalidInput` before any snapshot payload is stored.

This ceiling bounds the final view's dense materialization and subsequent payload verification. It is not a bound on all replay I/O: replaying edits of a lower file may already verify or copy its retained prefix, and repeated edits can copy the same data again. Budget the temporary upper, CAS space and work needed to replay the WAL separately. The receipt reports the selected ceiling in `limits.max_logical_bytes`.

Export creates no FUSE mount and changes neither the WAL nor named references. Continue to use the original base, workspace and epoch for resume. Export does not rotate the journal. To publish the exported generation as a **new** reference in a separate operation, set `exported_generation` to the generation ID from the successful receipt, then run the usual conditional publication command.

```sh
casfs publish "$store" recovered - "$exported_generation"
```

## Durability and cost of a write

One transaction covers one accepted FUSE request. For an append, the daemon records the resolved byte offset and actual accepted bytes. For a kernel attribute request that combines size, mode and timestamps, the daemon records one edit. A large write can return a positive short count. The data allowance per record is the smaller of 65,536 bytes and the configured record-body limit minus 59 bytes. Application writes may span multiple transactions.

1. Under the overlay lock, the daemon checks the operation and WAL budget, then prepares the proposed file contents in a fresh private staging inode when needed.
2. It appends the typed edit and its seal, then calls `sync_data` on the WAL.
3. It installs the staged result and returns success to FUSE. An I/O error during append or sync, or failure to install an already sealed edit, fences further mutations. A frame can survive even when the caller lost the reply. A blind retry of an append could therefore repeat the data.

The durable unit is a **daemon-acknowledged operation**. Application buffers, kernel-cached writes that have yet to reach FUSE, writable mappings and open file descriptions require separate reasoning. A file `fsync` or `fdatasync` checks journal health and syncs the backing file. Each accepted edit already has its own WAL sync. The backing upper remains ephemeral, and the reference publication journal remains separate. Power-loss durability and the planned 500-SIGKILL recovery qualification remain unverified.

Staging keeps an outstanding read descriptor valid while installing a new file version. First edits of a lower object can copy its entire retained prefix. Subsequent edits of an upper file use its reported `SEEK_DATA` and `SEEK_HOLE` ranges, copying data in bounded buffers and retaining holes. A small overwrite of a large dense file can still copy a large data extent. The old and new backing files can coexist, and the log also contains the accepted write bytes. Budget tmpfs space and journal space separately.

## Limits and recovery decisions

The journal commands accept the following optional decimal integer flags. The values are inclusive. Set inspection, resume and export budgets high enough to cover the existing file.

| Flag | Default | Accepted range and unit |
| --- | --- | --- |
| `--wal-max-record-bytes` | 1,048,576 | 60–1,048,576 bytes per opaque transaction body for a mount or export, 1–1,048,576 for inspection |
| `--wal-max-bytes` | 268,435,456 | 84–68,719,476,736 bytes of encoded file length, including the file header and framing |
| `--wal-max-records` | 1,048,576 | 0–16,777,216 transactions. Zero permits only an empty journal. |

A legal edit that would exceed the journal length or record-count limit returns `ENOSPC` before appending. The on-disk WAL can also encounter a filesystem allocation error after appending has begun. In that case the handle is fenced and the actual prefix must be inspected after shutdown. This implementation has no rotation or compaction.

The 84-byte `CASFSUW1` header binds format version, flags, workspace, epoch and base digest. Every transaction adds a 40-byte `UWT1` header and a 20-byte `UWS1` trailer around its nonempty body. Frames carry an epoch, contiguous sequence starting at one and body length. The format uses big-endian integers and CRC32C (Castagnoli) for the file header, frame header and completed transaction. The overlay validates each canonical `JED1` body against the reconstructed state. CRC32C detects encoding damage. It provides neither authentication nor a way to detect removal of a complete sealed suffix.

A rename body has 58 fixed bytes plus the two raw basenames. Its fields appear in this order.

| Field | Encoding and meaning |
| --- | --- |
| Magic and opcode | Four bytes `JED1`, then one byte `4` |
| Binding identities | Four `u64` values for the source inode, source parent, destination parent and expected victim inode. Zero denotes an absent victim. |
| Flags | One `u8`, zero or one. Flag one requires an absent victim. |
| Timestamps | Two signed `i64` nanosecond values. The detach time becomes the displaced inode's change time and must be zero when there is no victim. The move time sets the source inode's change time and both parents' modification and change times. |
| Source and destination names | A `u16` byte length followed by that many raw source bytes, then a `u16` byte length followed by the raw destination bytes. |

The subsequent binding records use the same integer byte order and ordinary raw-component rules. A hard link references an existing linked inode. Creation records require the next fresh inode number. Removal records require the exact current parent/name binding.

| Opcode | Operation | Fields after magic and opcode |
| --- | --- | --- |
| 5 | Regular-file hard link | Inode `u64`, parent `u64`, time `i64`, name length `u16`, name bytes |
| 6 | Regular-file unlink | The same field layout as opcode 5 |
| 7 | Directory creation | Inode `u64`, parent `u64`, mode `u16`, time `i64`, name length `u16`, name bytes |
| 8 | Empty-directory removal | The same field layout as opcode 5 |
| 9 | Symlink creation | Inode `u64`, parent `u64`, time `i64`, name length `u16`, name bytes, target length `u16`, target bytes |
| 10 | Symlink unlink | The same field layout as opcode 5; requires a symlink inode |
| 11 | Rename involving a symlink | The opcode-4 layout, with source-kind and victim-kind bytes immediately after flags |

Opcode 11 uses kind 1 for a regular file and kind 2 for a symlink. Victim kind 0 requires an absent victim. At least one side must be a symlink, and both kind fields must match the reconstructed bindings. Regular-only rename retains opcode 4 and its original restrictions. Ordinary same-inode rename remains a no-op with no journal record.

Older binaries reject opcodes they do not recognize during typed replay, even when their framing-only `wal-info` accepts the sealed bytes. Retain a binary supporting every recorded operation for resume or export. Adding a new operation does not rewrite older records or change their identities.

`wal-info` scans under the exclusive lock and leaves the file contents alone. Its `casfs.wal.info.v1` result includes `last_seq`, `valid_bytes`, `tail_bytes`, `framing_complete` and `transaction_semantics_checked: false`. A complete frame sequence can still contain an edit the overlay will reject.

Resume checks the expected identity and replays into the private upper before exposing a mount. It can truncate a final, incomplete frame only when the bytes present at EOF agree with a possible valid next frame and all preceding transactions replay successfully. It syncs the accepted prefix before continuing, and reports the number of trimmed bytes as `repaired_tail_bytes`. A short or invalid file header, a complete bad CRC, an invalid sequence or length, a contradictory partial trailer, or an invalid typed edit causes failure. Recovery stops at the error and preserves the WAL evidence.

## Bounded process-death trials

`crates/casfs_fuse/examples/journal_recovery_trials.py` exercises a supplied binary on real FUSE mounts. Run it in a disposable Linux mount namespace with private propagation. Capture the outer mount namespace inode before entering that namespace and pass it as `--parent-mount-namespace`. The driver checks that this identity differs from its current mount namespace. Its upper parent must itself be a private tmpfs mountpoint, with at most 128 MiB and 65,536 inodes. Work, upper and evidence directories must be dedicated to the trial.

For an already prepared namespace and a built binary, a 50-case shard uses:

```sh
python3 crates/casfs_fuse/examples/journal_recovery_trials.py \
  --binary "$casfs_binary" \
  --work-parent "$trial_work" --upper-parent "$trial_upper" \
  --evidence "$new_evidence_directory" \
  --cases 50 --case-offset 0 --seed 20261203 \
  --budget-seconds 120 --parent-mount-namespace "$outer_mount_namespace_inode"
```

Every case starts with a fresh journal and mount. The client writes and syncs a checkpoint, renames its temporary file over an existing file, and syncs again. It then issues a seeded sequence of small writes. The controller kills only that case's daemon at a seeded delay after an observed write intent. It records application events and WAL bytes, reaps the stopped workspace, resumes with a fresh upper, and compares the mounted result with a separate byte-level model of the sealed prefix. A successful application `fsync` must be represented in that prefix. A sealed write without an application `fsync` acknowledgement may also be present.

The driver retains checkpoint, pre-signal, post-death, post-reap and post-resume WAL bytes, mount identities, process exits, observed bytes and metadata, and per-case outcomes. It stops on the first failure or its time budget. Use disjoint case offsets and the same source revision and seed for a larger series; count only verified, complete cases. A pilot on a different revision is a separate result.

This workload exercises process death with the WAL storage still available. Its random portion consists of regular-file writes after the checkpoint; it does not randomly crash every supported namespace operation. A scheduled delay does not prove that a particular internal append or sync boundary was interrupted. Report the observed number and lengths of incomplete tails separately, and do not infer power-loss durability from these trials.
