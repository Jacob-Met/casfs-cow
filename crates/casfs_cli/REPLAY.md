# Offline POSIX replay

Run `casfs replay STORE TRACE NEW_PARENT` using a managed CAS and a new directory name outside that store. The process retains disposable trees for inspection. Use an existing private parent directory and a quiescent store. The runner requires permission to enumerate and read all visible trace entries at each observation. File creation applies the caller's umask.

Each nonblank line begins with `ok` or `errno:N`, where N is the expected positive Linux errno in decimal. Whole-line comments begin with `#`. Paths, relative symlink targets, and data use even-length lowercase hex. Use `-` for empty data. A path must contain only nonempty ordinary components and cannot contain NUL. Absolute paths, `.` and `..` are rejected in all operands, including symlink targets. The runner starts from empty trees, so safe relative target chains remain confined. Handles, offsets and lengths are unsigned decimal integers. Modes are octal, up to 0777. The whole trace is validated before any replay tree is created. Limits are 8 MiB of trace text, 1024 instructions, and a maximum file size of 16 MiB.

| Instruction | Linux action |
| --- | --- |
| `mkdir PATH MODE` / `rmdir PATH` | Create or remove a directory. |
| `create PATH MODE` | Create an empty file exclusively. |
| `open PATH FD` / `close FD` | Open a read/write descriptor under a new symbolic ID, or close a live descriptor. |
| `write FD OFFSET DATA` / `read FD OFFSET LENGTH` | Perform one pwrite/pread. The report retains the count and SHA-256 of returned read bytes. |
| `truncate PATH LENGTH` / `ftruncate FD LENGTH` | Change file length through its name or retained descriptor. |
| `chmod PATH MODE` | Change file permissions, following an in-tree symlink. |
| `link OLD NEW` / `rename OLD NEW` | Create a hard link or rename, including Linux rename-overwrite semantics. |
| `symlink TARGET NEW` / `unlink PATH` | Create a relative symlink or remove one directory entry. |
| `checkpoint` | Capture the candidate, store and reload its manifest, restore it, and compare it to native traversal. Requires `ok`. |

A failed open does not establish a handle. Duplicate live handles, use after close, and traces expecting a close failure are rejected. Different symbolic handles may refer to one inode.

The reference history uses a new native directory. The candidate begins as a restoration of that empty root. Each instruction runs on both live trees and must produce the expected errno and equivalent results. Independent traversal checks lstat type and mode, file contents, symlink target bytes, non-directory link counts, and alias equivalence across names and open descriptors. Because inode numbers vary between trees, equivalence uses the ordered members of each inode group. Open-but-unlinked descriptors participate until closed. Directory link counts, filesystem-specific allocation and timestamps are outside the semantic comparison.

Each explicit checkpoint and the final instruction also checks a newly restored CAS tree using those same native observations of visible names. When all handles are closed, the next instruction continues on that restored tree. While handles remain open, replay preserves their live tree and compares the separate restoration. Stored checkpoint digests, instruction lines, raw errno values and read/write results appear in the JSON report. A failed semantic comparison includes its first difference. Setup, capture and observation errors exit without a passing report. External qualification records the fixture hash, revision, mountinfo and per-filesystem physical allocation. These histories exercise native Linux operations and CAS manifests; kernel-mounted FUSE behavior requires a mounted backend.
