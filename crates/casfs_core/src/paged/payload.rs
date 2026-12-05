//! Open only payloads explicitly requested by the caller. A verified regular
//! handle always refers to the same inode that was hashed, even after unlink.
use super::{invalid, PagedTree};
use crate::{pack::LocalObject, ObjectId};
use std::{fs::File, io};

impl PagedTree<'_> {
    fn payload(&self, id: ObjectId, len: u64) -> io::Result<LocalObject> {
        let object = self.store.local_object(id)?;
        if object.len() != len { return Err(invalid("paged payload declared length mismatch")); }
        Ok(object)
    }

    /// Verify a local regular object against both its identity and the
    /// binding's declared length. The returned file is positioned at zero.
    pub fn open_file(&self, object: ObjectId, len: u64) -> io::Result<File> {
        if len > u64::MAX / 8 {
            return Err(invalid("paged file length exceeds SHA-256 capacity"));
        }
        self.payload(object, len)?.verified_file(object)
    }

    /// Read exactly one verified, bounded raw symlink target. The returned
    /// bytes have no NUL terminator and may contain non-UTF-8 names.
    pub fn read_symlink(&self, object: ObjectId, len: u16) -> io::Result<Vec<u8>> {
        if !(1..=4095).contains(&len) {
            return Err(invalid("invalid paged symlink length"));
        }
        let payload = self.payload(object, u64::from(len))?;
        let mut target = Vec::with_capacity(usize::from(len));
        payload.read(object, &mut target)?;
        if target.contains(&0) {
            return Err(invalid("paged symlink target contains NUL"));
        }
        Ok(target)
    }
}
