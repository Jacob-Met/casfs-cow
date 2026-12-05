//! Inode-addressed operations used by the low-level FUSE session. The kernel
//! may request attributes by node ID without providing a path or a file handle.
use super::*;

impl Overlay {
    pub(super) fn node(&self, ino: u64) -> io::Result<&Node> {
        self.nodes.get(&ino).ok_or_else(|| errno(116))
    }

    /// Return one live name by following reverse links. A deleted inode can
    /// still serve attributes and handle I/O but has no live pathname.
    pub fn inode_path(&self, mut ino: u64) -> io::Result<Vec<u8>> {
        let mut components = Vec::new();
        let mut len = 0;
        while ino != ROOT {
            let (parent, name) = self
                .node(ino)?
                .links
                .first()
                .ok_or_else(|| errno(2))?;
            len += name.len() + if components.is_empty() { 0 } else { 1 };
            if len > 4095 {
                return Err(errno(36));
            }
            components.push(name.as_ref());
            ino = *parent;
        }
        let mut path = Vec::with_capacity(len);
        for name in components.into_iter().rev() {
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        Ok(path)
    }

    pub fn child_path(&self, parent: u64, name: &[u8]) -> io::Result<Vec<u8>> {
        self.directory(parent)?;
        namespace::component(name)?;
        let mut path = self.inode_path(parent)?;
        if !path.is_empty() {
            path.push(b'/');
        }
        if path.len() + name.len() > 4095 {
            return Err(errno(36));
        }
        path.extend_from_slice(name);
        Ok(path)
    }

    /// One successful lookup grants one kernel reference. If the ENTRY reply
    /// is interrupted before delivery, its caller must undo this with forget.
    pub fn lookup(&mut self, parent: u64, name: &[u8]) -> io::Result<Attr> {
        let directory = self.directory(parent)?;
        let ino = match name {
            b"." => parent,
            b".." => directory.parent,
            name => {
                namespace::component(name)?;
                *directory.names.get(name).ok_or_else(|| errno(2))?
            }
        };
        let attr = self.inode_attr(ino)?;
        self.remember(ino)?;
        Ok(attr)
    }

    /// Flat origin files may need payload hydration just to learn their size.
    /// Typed generations read file sizes from authoritative local recipes.
    pub fn directory_plus_enabled(&self) -> bool {
        self.chunk_limits.is_some() || !self.store.origin_enabled()
    }

    /// Grant a lookup only if a saved non-dot directory entry still names the
    /// same inode. A missing or replaced binding is a stale snapshot entry;
    /// a payload or attribute error on an unchanged binding remains an error.
    pub fn lookup_snapshot(&mut self, parent: u64, name: &[u8], expected_ino: u64)
        -> io::Result<Option<Attr>>
    {
        namespace::component(name)?;
        if self.directory(parent)?.names.get(name).copied() != Some(expected_ino) {
            return Ok(None);
        }
        let attr = self.inode_attr(expected_ino)?;
        self.remember(expected_ino)?;
        Ok(Some(attr))
    }

    /// Grant the reference for positive non-lookup ENTRY or CREATE replies.
    /// Readdir without PLUS and ordinary attribute replies do not grant one.
    pub fn remember(&mut self, ino: u64) -> io::Result<()> {
        if ino == ROOT {
            return Ok(());
        }
        let n = self.nodes.get_mut(&ino).ok_or_else(|| errno(116))?;
        n.lookups = n.lookups.checked_add(1).ok_or_else(|| errno(75))?;
        Ok(())
    }

    /// Drop the kernel's counted references. Links, open handles, and kernel
    /// references independently retain the inode and any private upper bytes.
    pub fn forget(&mut self, ino: u64, count: u64) -> io::Result<()> {
        if ino == ROOT {
            return Ok(());
        }
        let n = self.nodes.get_mut(&ino).ok_or_else(|| errno(116))?;
        n.lookups = n.lookups.checked_sub(count).ok_or_else(|| errno(22))?;
        if n.lookups == 0 && n.opens == 0 && n.links.is_empty() {
            self.remove_payload(ino)?;
            self.nodes.remove(&ino);
        }
        Ok(())
    }
}
