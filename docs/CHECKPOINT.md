# Inspecting detached checkpoint state metadata

A checkpoint sidecar records inode identities, the next inode number and three timestamps for each distinct inode in a canonical full V1 manifest. These fields distinguish states with identical V1 content, modes and aliases. Changing only a root timestamp or allocator position changes the sidecar while leaving the manifest unchanged.

The core CheckpointSidecar API encodes and validates this metadata. The checkpoint-info command reads a sidecar and its full V1 manifest from regular files:

    casfs checkpoint-info state.cp image.manifest --rows 8
    casfs checkpoint-info state.cp image.manifest --expected-sidecar SHA256

The --rows option selects the first zero through 64 inode rows to display; the default is zero. Every row is validated regardless of how many are displayed. The --expected-sidecar option compares a trusted digest with SHA-256 of the complete sidecar, including its checksum trailer. Invalid or duplicate options fail before inputs are opened. Inspection does not access a store, journal or named references.

This interface provides a codec and inspector for detached metadata. Creating an image from an actual stopped journal, activating it for recovery and switching writer epochs require additional ownership and durability protocols. Existing journal resume continues to use its original base and WAL.

## Validation and provenance

Inspection validates the checksum, canonical encoding, row cardinality and types, unique positive inode IDs, allocator bounds and binding to the canonical full V1 manifest. Re-encoding the decoded value must reproduce every input byte. Sparse or reordered inode numbers and every signed 64-bit timestamp are permitted; there is no ordering requirement between the three clocks.

The casfs.checkpoint.info.v1 receipt reports the sidecar and image-manifest digests, byte and row counts, next inode number, declared source WAL identity and prefix, and requested rows. Inode IDs and timestamps are decimal strings to preserve all 64 bits. Bounded sizes and sequence counts are JSON numbers. The expected_id_matched field is null without an expected digest, or true after a successful comparison.

The source_history_verified and regular_payloads_verified fields are always false. An unkeyed checksum detects accidental changes but does not authenticate an author. A structurally valid sidecar may claim different inode IDs, clocks, allocator positions or history. A trusted expected digest detects substitution of that artifact. Historical equivalence requires replaying the actual source WAL under its stopped-journal lease and comparing the recovered inode state and manifest. Referenced regular payloads also require separate verification.

## Version 1 layout

All integers use big-endian byte order. Timestamps use signed two's-complement i64 nanoseconds. The header is exactly 176 bytes; ranges below are inclusive.

| Bytes | Value |
| --- | --- |
| 0–7 | ASCII CASFSCP1 |
| 8–9 | Version 1, u16 |
| 10–15 | Six reserved zero bytes |
| 16–31; 32–47 | Source workspace and epoch, 16 bytes each |
| 48–79 | Source WAL base digest |
| 80–87; 88–95 | Claimed last sealed sequence and prefix byte length, u64 each |
| 96–127 | Claimed SHA-256 of the sealed prefix, including its WAL header |
| 128–159 | SHA-256 of the exact canonical full V1 manifest bytes |
| 160–167 | Next inode number, u64 |
| 168–171 | Row count, u32 |
| 172–175 | Four reserved zero bytes |

Each 40-byte row contains a kind byte, seven reserved zero bytes, an inode ID, and access, modification and change timestamps. Kind 1 is a directory, 2 a regular file and 3 a symlink. Row zero is the implicit root, kind 1 and inode ID 1. Remaining rows follow canonical manifest entry order and omit aliases. Aliases take their primary entry's identity; independent inodes with equal contents or targets retain separate rows.

The final 32 bytes contain SHA-256 over the header and every row. The external sidecar ID hashes the entire encoded file, including this trailer. Extra or trailing bytes are rejected.

## Bounds and recovery scope

There are one through 131,073 rows and at most 131,072 V1 entries. Exact sidecar size is 208 + 40 × row_count: 248 through 5,243,128 bytes. The manifest limit is 64 MiB. The allocator is greater than every inode ID; it may equal the maximum u64 and may contain gaps. V1 permits no directory aliases.

The declared source sequence is at most 2²⁴. Its sealed-prefix length is between 84 bytes and 64 GiB and must fit that sequence count and the WAL frame-size bounds. Sequence zero requires exactly the 84-byte WAL header. These checks do not establish that the claimed source bytes exist or were observed.

The sidecar contains logical inode state, with no live descriptors, lookup references, physical sparse extent map, writer-selection decision, reclamation pin or multi-workspace publication. A later preparation and activation protocol must establish those separate invariants before changing the authoritative recovery path.

The [stopped WAL guard](STOPPED_WAL.md) retains the existing exclusive journal lease through private state capture and records an exact sealed-prefix digest. Its framing and ownership checks are one part of a future preparation protocol; they do not by themselves connect a detached sidecar to verified replayed inode state.
