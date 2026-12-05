# Loose object format v1

A managed root contains a regular `FORMAT` file with exactly these UTF-8 bytes:

```text
casfs-cow.loose.v1
sha256
```

Both lines include a newline. A real `objects/` directory contains flat objects named by the lowercase, 64-hex SHA-256 of their entire bytes. Empty objects are valid. Digests have no prefix, extension or path separators. Equal byte sequences share one canonical name. Object size is not encoded in the name. Mode 0400 is used for published files and private directories start at 0700 subject to umask. The low-level Store API still opens an existing loose-object directory; only the manager interprets the outer format marker. This preserves Genesis API compatibility.

A streaming installer creates a unique `.put-PID-SEQUENCE` name with create-new semantics and mode 0600, writes and hashes through a bounded buffer, removes write bits, fsyncs the file, publishes with a same-filesystem hard link without replacement, removes its temporary name and fsyncs the object directory before returning. When publication loses a race, it verifies the winner before reporting success. Failures before publication leave no canonical object. A crash can leave a temporary file; fsck reports it without mutating it. A directory-fsync failure can occur after publication and must be reported as an error with uncertain durability. No recovery or power-loss proof is implied by process-level tests.

Canonical reads rehash bytes. A missing path is NotFound; a nonregular object or hash mismatch is invalid data. Verified export stages a private unlinked snapshot before passing bytes to the caller. Errors are never treated as successful deduplication or repaired silently. Fsck records raw names, kind, length, device, inode and kernel blocks in 512-byte units. Sum allocation once per device/inode identity. These figures do not identify shared reflink extents, include invisible open files or account for filesystem metadata; independent statvfs and extent evidence remain required for physical qualification.

A v1 store can be reopened by another process without a process-local index. Unknown format markers fail closed. Future layout changes need a distinct format marker and explicit migration. No automatic garbage collection or overwrite is part of v1.
