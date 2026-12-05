# Snapshot maintenance and read-only diagnosis

These commands operate on immutable generations and sealed named-reference
decisions. They do not journal dirty tmpfs files, recover uncommitted workspace
writes, atomically snapshot several live mounts, or implement live garbage
collection. Keep the store private and use the normal reference publication
protocol for every writer.

## Compare generations

```sh
casfs diff STORE LEFT_GENERATION RIGHT_GENERATION
```

The `casfs.diff.v1` result compares authenticated manifest metadata without
reading regular payloads. Raw paths are represented in hexadecimal. It reports
content IDs, types, permissions, symlink targets, root mode and hardlink
relationships. Hardlink equivalence is derived from path classes rather than
unstable manifest alias indexes. A valid comparison exits zero even when the
generations differ. Missing or invalid generation metadata exits two.

## Fork a named reference

```sh
casfs publish STORE main - FIRST_GENERATION
casfs fork STORE main working
```

Fork requires a source whose visible reference agrees with a sealed journal
head and whose inspected history is clean. It chooses that immutable root at
the source observation point; a later source update does not change the fork.
The new name must be absent. Publication uses the existing compare-and-swap
journal protocol, and an existing destination returns exit one without
overwriting its sealed head. The destination's existing journal may be replayed
and its mirror repaired before a publication conflict is returned, following
the normal publication protocol. The `casfs.fork.v1` receipt includes `source_root`, the new name,
`forked` and the observed destination root.

The source is not repaired implicitly. Run the separately mutating `recover`
command when recovery is needed. The fork verifies generation payloads before
acknowledging publication, so it does not copy object data but its work can be
proportional to the verified data size. No sub-millisecond guarantee is made.

## Roll back a named reference

```sh
casfs publish STORE working FIRST_GENERATION SECOND_GENERATION
casfs rollback STORE working SECOND_GENERATION FIRST_GENERATION
```

The expected current head is mandatory. The target must already appear in a
sealed decision for that same reference; merely possessing another valid tree
does not make it historical. Rollback appends a new sealed decision through the
same publication protocol. It does not erase history, delete newer objects, or
alter a live mount that already chose its generation. The receipt reports
`rolled_back`, `previous`, `requested`, `expected` and the resulting `root`.
A head conflict returns exit one. Invalid history or invalid referenced data
returns exit two.

## Diagnose without repair

```sh
casfs doctor STORE
casfs doctor STORE --root GENERATION --verify-data
```

Doctor reads reference histories, visible reference mirrors, requested roots,
generation ancestry and the top-level object namespace. It never creates a
lock, migrates a legacy journal, repairs a mirror, fetches from an origin or
deletes a file. Ordinary access times remain subject to filesystem policy.
Use a quiescent store for a coherent report; this is not one atomic snapshot
of all references, objects, live mounts and external readers.

Roots include explicit `--root` arguments, sealed historical roots and visible
references. Metadata traversal retains payload IDs from ancestor generations,
including files later replaced or removed. Without `--verify-data`, payload
hashes are not checked and `closure.data_verified` is false. Named payload
presence can still be checked by the object inventory. With `--verify-data`,
each known local payload is hashed once per inspection scope; an attached
origin cannot silently supply missing data.

The `casfs.doctor.v1` envelope contains `references`, `closure` and `inventory`.
`healthy` is limited to the selected checks and inspected roots. Exit zero
means those checks completed without findings; exit one reports findings or
an incomplete bounded inspection. Invalid arguments or an operational failure
return exit two. Read `complete`, `issues`, `issues_truncated` and
`data_verified` before interpreting a result.

Default closure budgets are 256 roots, 262,144 unique object IDs, 256 MiB of
metadata, 64 GiB of payload verification and 4,096 history steps. Budget
exhaustion reports an incomplete scope. The result distinguishes requested
root count from the roots accepted for inspection. V1's existing per-generation
entry, size and ancestry limits still apply. Object inventory is also capped at
262,144 immediate directory entries; examples are limited to 64 names.

`--max-roots N` and `--max-objects N` can lower those defaults for a smaller
inspection budget. Explicit roots are deduplicated in caller order and take
priority over sorted inferred roots. `requested_root_count` counts the unique
union of explicit and inferred roots, not the number of command-line flags.
When reference, closure or inventory scope is incomplete, both
`missing_referenced_objects` and `unreferenced_objects` are null;
`unobserved_referenced_objects` only counts known IDs not seen in that scan.
`outside_known_closure_objects` and its examples describe observed
names outside the currently known closure, not proven unreachable objects.

`unique_named_physical_bytes` sums `st_blocks * 512` once per device/inode pair
in that top-level object namespace, including its directory inode. It does not
measure shared physical extents, nested unexpected directories, held unlinked
files, page cache, live upper filesystems or a continuous peak. No
`--verify-extents` claim is made by this command.

`unreferenced_objects` means names outside this inspected root set. It is not
an orphan or reclamation proof: other users, live mounts, open handles,
unregistered roots or an incomplete report can still require those objects.
Every report states `safe_to_delete: false`; no deletion command is supplied.
Unreferenced objects alone do not make a complete report unhealthy: a local
store can legitimately contain objects outside registered and requested roots.

The existing reference WAL protects named generation decisions after durable
CAS publication. It is not a write-ahead log of file writes, directory changes
or live file descriptions in the ephemeral upper. Dirty-upper recovery,
power-loss validation, the 500-kill workload, multi-mount atomicity, live epoch
GC and independent Stage-B acceptance remain separate unqualified work.
