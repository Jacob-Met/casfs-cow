# Foreground FUSE3 workspaces

`casfs mount STORE TREE_ID MOUNTPOINT PRIVATE_TMPFS_UPPER` presents a stored tree as a writable namespace until the foreground process exits. Each session owns a separate empty tmpfs upper. An ordinary first write copies the complete regular file. A shrinking truncate copies only its retained prefix, and truncation to zero copies no payload bytes. Independent inodes with equal bytes remain distinct. Hardlink aliases share one mutable inode within the session. Open handles retain their inode through unlink and rename replacement.

## Requirements and operation

Use Linux with libfuse3, `/dev/fuse`, `fusermount3`, and FUSE mount permission. Mountpoint and upper must be real empty directories owned by the caller and not writable by others. The upper must have mode 0700 on actual tmpfs. All roots must be disjoint; the mountpoint cannot already be another filesystem mount. The CAS remains trusted and private, with no external inode mutation.

The manager checks the pinned upper descriptor's mount ID against the kernel mount table and holds an exclusive directory flock for the session. This prevents cooperating managers from sharing an upper. One foreground callback loop serves each mount. Kernel mode checks use `default_permissions`; `nodev,nosuid` apply and `allow_other` is disabled.

Create test mounts inside a private user and mount namespace using `unshare --user --map-root-user --mount --propagation private`. Create an empty ordinary mountpoint and a separate capped tmpfs upper, for example `mount -t tmpfs -o size=64M,mode=0700 tmpfs UPPER`. Start the mount command in the background and keep the process alive while clients use the view. Concurrent sessions require separate mountpoints and uppers.

## Lifecycle

`casfs status MOUNTPOINT` emits kernel-backed JSON with mount ID, filesystem, source and options. It returns exit 0 for a live CASFS mount, exit 1 with `mounted:false` for an unmounted directory, and exit 2 for operational errors. Poll status before accessing a new mount. Raw mountpoint bytes are hexadecimal.

`casfs unmount MOUNTPOINT` accepts the legacy source `casfs-cow` or a valid session-token source `casfs-cow:<32 lowercase hexadecimal digits>` with filesystem `fuse.casfs-cow`, invokes `fusermount3 -u`, and verifies removal of the kernel mount ID. It does not force or lazily detach mounts. Close clients before retrying a busy unmount. The foreground process emits a `stopped` record on successful return. Normal signals use libfuse cleanup. SIGKILL can leave a disconnected mount or upper files. See [managed lifecycle](LIFECYCLE.md) for session-bound status and reaping.

## Small immutable rewrites

A complete write, or a composed replacement of at most 64 KiB, can reuse an
already verified full CAS object. A second bounded optimization recognizes a
nonempty prefix of at most 256 bytes whose donor has exactly one additional
arbitrary byte. It checks at most 256 candidate digests against a set of at most
4096 original manifest object IDs. It neither scans the store nor keeps a cache
of input payload bytes. A miss uses ordinary copy-on-write behavior.

The logical inode records the shorter length independently of the donor's
physical length. FUSE receives a duplicated descriptor together with a bounded
offset and byte count from one locked inode view. EOF, append, promotion and
snapshot operations use the logical length. An in-flight reply owns its pinned
descriptor across later rewrites. The inode still reports its real donor block
allocation; the virtual `st_blocks` value is not a private-allocation counter.

Committing a prefix creates or reuses a complete CAS object containing exactly
the visible bytes. The generation never records the longer donor as the prefix's
content identifier. That new object's real allocation belongs to the CAS tier.
The legacy Rust `read_fd` API also materializes this bounded object when needed
because a bare descriptor must have an exact EOF. Mounted reads use `read_span`
and do not trigger that compatibility materialization. Reading through the
compatibility API therefore has an explicit storage side effect.

This optimization does not cover arbitrary ranges, long prefixes, or all
partial writes. It does not establish zero-copy for the whole operation or the
strict duplicate-input bound across 100 mounts. Failed donor verification is an
error; unknown physical allocation remains charged by the gauntlet.

## Qualification limits

The adapter supplies backing descriptors through libfuse's read-buffer API. Successful kernel splice observation is a separate gate; flags, readable bytes or low allocation alone cannot prove zero-copy. The offline verifier does not replace mounted POSIX comparisons and backing-allocation measurements.

This slice does not qualify every syscall, persistent upper recovery, atomic named delta commits, xattrs, ACLs, owner or timestamp preservation, sparse extents, authenticated remotes, or the 100-live-mount workload. Upper data and mutable namespace are ephemeral; clean teardown removes them.
