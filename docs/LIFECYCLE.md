# Installed CLI and session lifecycle

Install with `cargo install --offline --locked --path crates/casfs_manager --root "$HOME/.local"`.
The executable is `$HOME/.local/bin/casfs`. Linux, a C compiler, OpenSSL libcrypto,
libfuse3, access to `/dev/fuse`, and `fusermount3` are required. Installation does
not configure privileges or change system services.

`casfs mount STORE GENERATION POINT UPPER` runs in the foreground. POINT and
UPPER must be empty real directories owned by the caller. UPPER must have mode
0700 and reside on actual tmpfs. Keep STORE, POINT, and UPPER disjoint. Store and
directory parents are trusted. Advisory locks and private directories do not
isolate hostile processes with the owner's privileges.

## Observe and stop

`casfs status POINT` reports kernel mount information. A disconnected FUSE mount
can still appear mounted. `casfs status POINT UPPER` requires a responsive
control socket belonging to that exact kernel mount. Its `casfs.mount.status.v2`
response contains the current generation, daemon PID, mount ID, and read-only,
writable, and directory open-description counts. Duplicated process descriptors
share a FUSE description; these are not process-FD counts. O_PATH inspection
does not open a FUSE description. A mounted commit updates the generation.

An absent mount returns status 1. Operational failures return status 2 with a
`casfs.error.v1` JSON record and an OS errno when available. Missing sockets,
wrong uppers, and unresponsive daemons do not produce a healthy status record.
Control replies have a bounded read timeout. Kernel status is a point-in-time
observation and does not certify future responsiveness.

`casfs unmount POINT` requests a normal, non-lazy unmount. Open descriptors can
make it busy. `casfs unmount POINT --if-mounted` is idempotent when no mount is
present and refuses another filesystem. Clean shutdown removes the daemon's
payloads, socket, and private session record.

## Generate a service

Create an existing user-unit directory, then substitute actual paths and the
generation digest for the uppercase arguments:

```sh
casfs service-unit STORE GENERATION POINT UPPER "$HOME/.config/systemd/user/casfs-work.service"
systemctl --user daemon-reload
systemctl --user start casfs-work.service
casfs status POINT UPPER
systemctl --user stop casfs-work.service
```

Generation writes a unit without enabling or starting it. An identical repeat
preserves its inode and modification time and reports `changed:false`. A
different existing file is never overwritten. The canonical executable path is
recorded; regenerate deliberately after moving it. Unit names must be concrete
ASCII `.service` names. Data paths support systemd quoting, percent specifiers,
and literal dollars. Executable paths containing quotes, backslashes, or control
bytes are rejected before publishing.

The unit uses Type=exec, foreground SIGTERM shutdown, path dependency ordering,
a 15-second stop timeout, and restart-on-failure with a two-second delay and
at most three starts per 30 seconds. Responsive status checks readiness;
systemd's active state alone does not prove FUSE readiness. There is no separate
ExecStop. ExecStopPost runs `reap` after exit, explicitly discarding uncommitted
ephemeral changes before restart from the configured generation.

The unit does not add a private mount namespace or disable fusermount privileges.
Those settings can prevent an unprivileged mount or hide it from its consumer.
Device access remains an administrator prerequisite.

## Recover a killed daemon

`casfs reap POINT UPPER` explicitly discards one dead ephemeral session. Its
exclusive upper lock conflicts with a live daemon. The private mode-0600
`.casfs-session` record binds the initial generation, mount namespace, upper
device/inode, raw point path, mount ID, and random 128-bit token. The kernel
source is `casfs-cow:TOKEN`; mount IDs alone can be recycled.

Recovery preflights the entire upper before detach or deletion. Only its record,
control socket, and regular `inode-` files under its private data directory are
accepted. Unknown entries, symlinks, foreign overmounts, namespace changes, and
identity mismatches cause refusal. Recovery does not search for processes or
send signals. Empty upper plus absent mount is a no-op; nonempty state without
a record is never adopted.

A proven dead session is lazily detached so stale descriptors do not prevent
restart. Old descriptors remain bound to the disconnected old view and fail
with its kernel error; they cannot access the replacement view. Recognized
payloads and socket are removed, then the verified record last. Interrupted
cleanup can be retried. Unknown entries remain for owner inspection. These
guarantees assume cooperating owner processes.

The unprivileged fusermount helper detaches by pathname. Mount topology must
remain stable during that operation. Existing covering and nested mounts are
refused, but a noncooperating owner or privileged process can race the check by
changing mounts. This is not a race-free detach boundary against such a process.

Cleanup does not publish a generation. Commit before shutdown to retain changes;
use `casfs recover STORE NAME` for sealed reference recovery. Tmpfs is not
expected to survive power loss. Cleanup reports the initial generation;
responsive status reports the current generation after commit.

## Verification boundary

Worker fixtures exercise real FUSE, native errno comparisons, duplicate starts,
retained descriptors, killed daemons, and independent sibling sessions.
Disposable systemd instances exercise generated units and crash restart.
These gates do not establish B2 availability, whole-operation zero-copy, or the
required sub-one-percent duplicate-input physical-allocation qualification.
Accounting charges every observed tier, including trace evidence, build targets,
and session records. A lifecycle pass is not a sharing pass.
