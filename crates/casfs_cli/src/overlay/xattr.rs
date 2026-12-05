//! Open descriptions and hard links share their inode's ordinary Linux user
//! attributes. Name changes preserve the inode and its attributes.
use super::{errno, realtime_ns, Data, Overlay};
use std::io;

/// Validate the ordinary Linux namespace without interpreting its raw suffix.
pub fn check_user_xattr_name(name: &[u8]) -> io::Result<()> {
    if name.len() > 255 { return Err(errno(34)); }
    let suffix = name.strip_prefix(b"user.").ok_or_else(|| errno(95))?;
    if suffix.is_empty() || suffix.contains(&0) { return Err(errno(22)); }
    Ok(())
}

impl Overlay {
    pub fn user_xattr(&self, ino: u64, name: &[u8]) -> io::Result<&[u8]> {
        check_user_xattr_name(name)?;
        self.node(ino)?.user_xattrs.as_ref()
            .and_then(|attrs| attrs.get(name))
            .map(Vec::as_slice)
            .ok_or_else(|| errno(61))
    }

    pub fn user_xattr_names(&self, ino: u64) -> io::Result<impl Iterator<Item = &[u8]>> {
        Ok(self.node(ino)?.user_xattrs.iter()
            .flat_map(|attrs| attrs.keys().map(Vec::as_slice)))
    }

    fn check_xattr_change(&self, ino: u64, name: &[u8]) -> io::Result<()> {
        self.ensure_mutable()?;
        check_user_xattr_name(name)?;
        if self.journal.is_some() { return Err(errno(95)); }
        if matches!(self.node(ino)?.data, Data::Link(_)) { return Err(errno(1)); }
        Ok(())
    }

    pub fn set_user_xattr(&mut self, ino: u64, name: &[u8], value: &[u8], flags: i32) -> io::Result<()> {
        const CREATE: i32 = 1;
        const REPLACE: i32 = 2;
        if flags & !(CREATE | REPLACE) != 0 { return Err(errno(22)); }
        if value.len() > 65_536 { return Err(errno(7)); }
        self.check_xattr_change(ino, name)?;
        let node = self.nodes.get_mut(&ino).expect("validated xattr inode");
        let exists = node.user_xattrs.as_ref().is_some_and(|attrs| attrs.contains_key(name));
        if exists && flags & CREATE != 0 { return Err(errno(17)); }
        if !exists && flags & REPLACE != 0 { return Err(errno(61)); }
        if !exists {
            let list_bytes = node.user_xattrs.iter()
                .flat_map(|attrs| attrs.keys())
                .map(|key| key.len() + 1)
                .sum::<usize>();
            if list_bytes + name.len() + 1 > 65_536 { return Err(errno(7)); }
        }
        node.user_xattrs.get_or_insert_with(Default::default).insert(name.to_vec(), value.to_vec());
        node.times.changed = realtime_ns();
        Ok(())
    }

    pub fn remove_user_xattr(&mut self, ino: u64, name: &[u8]) -> io::Result<()> {
        self.check_xattr_change(ino, name)?;
        let node = self.nodes.get_mut(&ino).expect("validated xattr inode");
        let attrs = node.user_xattrs.as_mut().ok_or_else(|| errno(61))?;
        attrs.remove(name).ok_or_else(|| errno(61))?;
        if attrs.is_empty() { node.user_xattrs = None; }
        node.times.changed = realtime_ns();
        Ok(())
    }
}
