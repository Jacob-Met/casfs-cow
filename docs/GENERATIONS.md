# Immutable generations and named references

Mounted commits reuse IDs for unchanged immutable objects. Changed upper data is
ingested once, and a canonical path delta records metadata edits against its
parent generation. Deletes and renames change the resulting namespace; hardlink
relationships survive independently of equal file contents. Existing mount,
checkout and inspect commands accept either full tree IDs or delta generation IDs.

## Commands

```sh
casfs publish STORE work - INITIAL_TREE
casfs ref STORE work
casfs mount STORE INITIAL_TREE MOUNTPOINT PRIVATE_TMPFS_UPPER
# Run the foreground mount in another terminal or background process.
# Close writable handles and mappings after editing its files.
casfs commit MOUNTPOINT PRIVATE_TMPFS_UPPER work INITIAL_TREE
```

The commit JSON's `root` is the next generation. The session advances its parent
after successful publication. A subsequent commit expects that returned ID.
`-` means the named reference must not exist; it never means force overwrite.
Reference names contain 1–128 ASCII letters, digits, dots, underscores or hyphens,
and begin with a letter or digit.

`ref` returns exit 0 with `root` for an existing reference, or exit 1 and null for
a missing name. `publish` and `commit` return exit 1 for an expected-parent
conflict. Their JSON reports the actual `root`; commit also reports its `prepared`
generation when capture already completed. Conflicting immutable objects can
remain in the store. The winning reference and session parent are not overwritten.
Remount the winning generation to rebase; this version does not merge conflicts.

An unchanged commit returns exit 0 with `unchanged:true`, creates no generation
object, and reports no publication winner. Direct `publish` rejects replacing a
reference with its own expected ID. Operational errors return exit 2 with the
normal JSON error record, including EBUSY for an active writable handle.

## Capture and durability boundary

The private control endpoint first rejects live writable handles and freezes new
mutating filesystem operations. Read operations remain available. The client
checks the endpoint's kernel mount ID, runs syncfs, and confirms capture. The
server exports the now-stable namespace, stores its immutable generation, then
publishes the reference. Disconnects and protocol errors thaw the session.
Clients performing mutations during the short freeze receive EBUSY and must retry.
Writable mappings count as active writers until the kernel releases their handle.

Use a durable filesystem for STORE. Each new CAS object is synced before its
generation is stored. Named publication holds a per-reference advisory lock,
replays any sealed decision before checking the expected parent, and appends and
syncs the next sealed decision before updating the reference mirror. The mirror
is a synced temporary file atomically renamed over the previous mirror, followed
by references-directory fsync. A failed or killed publisher may have durably
committed before sending a reply. Run `casfs recover STORE NAME` to determine the
authoritative outcome before retrying. See `docs/RECOVERY.md` for the journal
format and integrity checks.

The private upper remains ephemeral. Publishing does not mutate old CAS data or
other mounted generations. A successful commit remains addressable after its
mount exits. The separate crash and capacity suites exercise actual SIGKILL, truncated logs,
and ENOSPC. Those tests do not qualify disk power-loss behavior; tmpfs cannot
prove persistence across machine restart.

## Format and bounded ancestry

Full trees retain the CASFSM version-1 format. Deltas begin with CASFSD version 1,
then identify their parent, root mode, and sorted raw-byte path edits. Edit kinds
are deletion, directory, regular file, symlink and alias to a primary path. Load
validates the reconstructed canonical manifest. Unchanged file contents are
referenced by existing IDs; a metadata-only edit does not reimport their bytes.

Loading is bounded to 64 delta ancestors and 128 MiB of encoded ancestry.
`casfs checkpoint STORE GENERATION` resolves metadata and prints a full-tree ID
without reading or reimporting unchanged file contents. Publish that checkpoint
with the current generation as expected parent, then mount the checkpoint to start
a shorter chain. Checkpoints preserve the tree and hardlink topology while giving
it a full representation independent of delta ancestry.
