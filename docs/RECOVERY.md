# Sealed generation recovery

`casfs recover STORE NAME` reopens a named immutable generation from a different
process. It holds the same per-reference lock as publishers, validates the
decision chain, validates the resolved manifest and its bounded ancestry, and
streams SHA-256 verification of every distinct regular data object. Only after
those checks can it truncate an incomplete final frame or repair the reference
mirror. It never reconstructs missing data from checksums or silently drops a
corrupt complete record.

The JSON response has schema `casfs.recovery.v1`, `name`, `root`, `sequence`,
`truncated_bytes`, `repaired`, `verified_objects`, and `verified_bytes`. The last
two counters cover unique regular payload digests and their bytes; manifest
encodings and aliases do not increase those counters. Manifest ancestry is
verified separately. Exit 0 means a valid root is present, exit 1 means the name
has no root, and exit 2 is an integrity, usage, or operating-system error. Normal
JSON errors preserve the OS errno when one exists.

Use the returned root with `casfs mount STORE ROOT MOUNTPOINT PRIVATE_TMPFS_UPPER`
or `casfs checkout STORE ROOT NEW_DIRECTORY`. A fresh process and fresh empty
upper reopen the committed tree. Recovery does not salvage uncommitted ephemeral
upper writes, reuse a killed daemon's upper, or remove an existing mount.

## Publication and acknowledgement

All writers must use the same protocol in a trusted private store. A publisher
stores and syncs its immutable data and generation, then takes the stable
per-reference flock. It replays a previous sealed decision and repairs the mirror
before comparing the expected parent. A stale mirror therefore cannot let a
second publisher overwrite a previously sealed winner.

The next decision body is appended, followed by its checksum and seal; the
journal is synced. The publisher then writes and syncs a temporary reference,
renames it over the visible mirror, syncs the reference directory, and only then
acknowledges success. The decision becomes authoritative when its complete
validated frame survives. A failed or killed call can therefore have committed.
After any uncertain outcome, recover first and compare the returned root before
retrying; a retry with the old expected root can correctly report a conflict.

`casfs ref STORE NAME` reads the mirror without replay or repair. It is useful for
inspection but may lag a sealed decision after a crash. An unchanged mounted
commit consults recovery before reporting its parent current. Publishing or
committing a changed tree verifies referenced data before sealing its decision.

## Version 1 journal format

Each name has `.journal-NAME` beside its visible `NAME` mirror and stable
`.lock-NAME`. Names use the existing ASCII validation. A journal begins with the
eight bytes `CASFSJ1` followed by LF. It contains fixed 208-byte frames:

| Bytes | Meaning |
|---|---|
| 0–7 | Unsigned big-endian sequence number |
| 8–71 | Previous generation, 64 lowercase hex characters or 64 hyphens for absent |
| 72–135 | Next generation, same encoding |
| 136–199 | Lowercase hex SHA-256 of header, name, NUL, and the frame's first 136 bytes |
| 200–207 | ASCII `SEALED1` followed by LF |

The mandatory baseline frame has sequence zero and no previous generation.
Subsequent frames must form a consecutive expected-parent chain. The checksum
binds the record to the reference name as well as its contents. These checks
detect corruption; they do not authenticate an untrusted store owner.

An absent journal is initialized atomically from the existing valid mirror, or
from an absent root for a new name. Recovery validates legacy referenced data
before initializing a journal. The complete initialized journal is written and
synced under a private temporary name, renamed, and directory-synced. Temporary
files left by a killed process are not decision records.

A nonempty tail shorter than a complete frame is unsealed. Once the last sealed
head and its data pass validation, recovery truncates that tail and syncs the
journal. A complete frame with an invalid checksum, seal, sequence, previous
root, or encoding fails closed and remains available for inspection. Invalid
headers and incomplete baseline records also fail closed. Missing or corrupt
referenced objects prevent mirror repair and tail truncation. Recovery never
deletes data objects or arbitrary temporary files.

## Qualification boundary

The author crash suite starts a real FUSE daemon and commit client in a dedicated
process group. Explicit diagnostic barriers emit a receipt to an inherited pipe
and stop the process at data-synced, journal-body, journal-sealed, reference-rename,
and directory-sync boundaries. The external supervisor sends SIGKILL to the
group, then runs recovery from fresh processes and compares checkout contents,
metadata, aliases, and the recovered generation. Tests also truncate actual
journal bytes and reject a corrupt complete frame with the same recovery path.

Diagnostic barriers are inactive unless both `CASFS_TEST_BARRIER` and
`CASFS_TEST_BARRIER_FD` are set. They are test instrumentation, not a supported
runtime control interface; do not set them in normal service environments.

Capacity tests first establish an isolated mount namespace and a dedicated
finite tmpfs filesystem. They consume real blocks, record statvfs and
`st_blocks * 512`, require the OS ENOSPC errno, release their own filler, retry,
and reopen the result. They must refuse to fill an unverified or host-root
filesystem. These bounded process-crash and capacity tests do not establish
power-loss persistence, storage-controller behavior, or the 100-live-mount
qualification. Use a durable backing filesystem for persistent stores.
