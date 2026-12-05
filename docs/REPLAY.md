# Native POSIX trace replay

`casfs replay STORE TRACE_FILE NEW_PARENT` accepts a user-supplied trace and creates disposable native and candidate roots under a new parent. Both roots execute the same actual Linux filesystem operations. At checkpoints the candidate is captured into CAS, restored into a fresh directory and compared against an independent traversal of the native reference. The JSON report records agreement and mismatches. A mismatch is a failing command; operational errors are JSON records on stderr.

Each noncomment line starts with `ok` or `errno:N`, followed by an operation and its arguments separated by whitespace. Paths, symlink targets and data use lowercase hexadecimal bytes; `-` denotes empty data. Handles, offsets and lengths are decimal integers. Modes are octal. Paths must be relative and cannot escape the disposable roots. Trace symlink targets are restricted to keep subsequent operations contained. This trace restriction is separate from the snapshot format's support for opaque absolute or dangling symlink targets.

| Operation | Arguments |
|---|---|
| `mkdir`, `create` | path, mode |
| `open` | path, handle |
| `close` | handle |
| `write` | handle, offset, data |
| `read` | handle, offset, length |
| `truncate` | path, length |
| `ftruncate` | handle, length |
| `chmod` | path, mode |
| `link`, `rename` | source path, destination path |
| `symlink` | target bytes, link path |
| `unlink`, `rmdir` | path |
| `checkpoint` | none |

A terminal checkpoint is implicit. Numeric errno expectations are Linux-specific. The supplied `examples/replay/basic.trace` exercises rename replacement with a held destination descriptor, unlink while open, truncation and extension, aliases, mode changes, missing-name errors and a dangling symlink. Entering an incorrect errno expectation is a useful negative control: the replay must fail even if both roots agree with each other.

The oracle compares actual byte counts and data, errno, entry kinds and modes, raw names, symlink text, file contents and hard-link topology. Numeric inode IDs differ between roots and are normalized into alias groups. Open handles remain live across rename, unlink and truncation. This qualifies the supported native histories and CAS restoration surface. It does not establish mounted FUSE behavior or a zero-copy allocation ratio. Dedicated-filesystem accounting and later mounted differential qualification remain separate gates.
