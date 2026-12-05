//! Per-mount logical quotas cover distinct live inodes, including open or
//! lookup-pinned unlinked nodes. Cache an upper bound and remeasure under the
//! overlay lock before denying growth. Failed, short and shrinking operations
//! never undercharge, and final unlink/FORGET can release their actual usage.
use casfs_cli::overlay::Overlay;
use std::io;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MountQuotaLimits {
    pub bytes: Option<u64>,
    pub inodes: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Usage { bytes: u64, inodes: u64 }

impl Usage {
    fn after(self, bytes: u64, inodes: u64, limits: MountQuotaLimits) -> Option<Self> {
        let bytes = self.bytes.checked_add(bytes)?;
        let inodes = self.inodes.checked_add(inodes)?;
        if limits.bytes.is_some_and(|cap| bytes > cap)
            || limits.inodes.is_some_and(|cap| inodes > cap)
        {
            return None;
        }
        Some(Self { bytes, inodes })
    }
}

#[derive(Default)]
pub(super) struct Quota {
    limits: MountQuotaLimits,
    upper_bound: Usage,
}

impl Quota {
    pub fn open(limits: MountQuotaLimits, overlay: &Overlay) -> io::Result<Self> {
        let mut quota = Self { limits, upper_bound: Usage::default() };
        if quota.enabled() {
            if overlay.journal_status().is_some() || !overlay.directory_plus_enabled() {
                return Err(io::Error::new(io::ErrorKind::Unsupported,
                    "logical quotas require local file sizes and an ordinary writable overlay"));
            }
            quota.refresh(overlay)?;
            quota.upper_bound.after(0, 0, limits).ok_or_else(|| io::Error::from_raw_os_error(122))?;
        }
        Ok(quota)
    }

    fn enabled(&self) -> bool {
        self.limits.bytes.is_some() || self.limits.inodes.is_some()
    }

    fn refresh(&mut self, overlay: &Overlay) -> io::Result<()> {
        let (bytes, inodes) = overlay.mount_quota_usage()?;
        self.upper_bound = Usage { bytes, inodes };
        Ok(())
    }

    fn reserve(&mut self, overlay: &Overlay, bytes: u64, inodes: u64) -> io::Result<()> {
        if bytes == 0 && inodes == 0 { return Ok(()); }
        if let Some(next) = self.upper_bound.after(bytes, inodes, self.limits) {
            self.upper_bound = next;
            return Ok(());
        }
        self.refresh(overlay)?;
        self.upper_bound = self.upper_bound.after(bytes, inodes, self.limits)
            .ok_or_else(|| io::Error::from_raw_os_error(122))?;
        Ok(())
    }

    pub fn reserve_binding(&mut self, overlay: &mut Overlay, path: &[u8], bytes: u64) -> io::Result<()> {
        if !self.enabled() { return Ok(()); }
        match overlay.getattr(path, None) {
            // Existing CREATE may reopen/truncate; MKDIR/SYMLINK will return
            // their normal collision. None increases usage.
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.reserve(overlay, bytes, 1),
            Err(e) => Err(e),
        }
    }

    pub fn reserve_resize(&mut self, overlay: &mut Overlay, ino: u64, size: u64) -> io::Result<()> {
        if self.limits.bytes.is_some() {
            let attr = overlay.inode_attr(ino)?;
            if attr.mode & 0o170000 == 0o100000 {
                self.reserve(overlay, size.saturating_sub(attr.size), 0)?;
            }
        }
        Ok(())
    }

    pub fn fallocate(&mut self, overlay: &mut Overlay, handle: u64, mode: i32,
                     offset: i64, len: i64) -> io::Result<()> {
        if self.limits.bytes.is_some() && mode != 3 {
            // Check access and range validity before charging or rejecting growth.
            overlay.write_with_flags(handle, 0, &[], 0)?;
            if offset < 0 || len <= 0 { return Err(io::Error::from_raw_os_error(22)); }
            let end = offset.checked_add(len).ok_or_else(|| io::Error::from_raw_os_error(27))? as u64;
            let attr = overlay.getattr(b"", Some(handle))?;
            if end > attr.size && mode & 1 != 0 {
                // These reservations survive beyond EOF, outside the mounted
                // logical-byte census; never grant uncharged tmpfs allocations.
                return Err(io::Error::from_raw_os_error(95));
            }
            if matches!(mode, 0 | 16) { self.reserve(overlay, end.saturating_sub(attr.size), 0)?; }
        }
        overlay.fallocate(handle, mode, offset, len)
    }

    pub fn clone_whole(&mut self, overlay: &mut Overlay, source: u64, destination: u64,
                       length: u64) -> io::Result<bool> {
        overlay.try_clone_whole_file(source, destination, length, |view, growth| {
            if self.limits.bytes.is_some() { self.reserve(view, growth, 0)?; }
            Ok(())
        })
    }

    pub fn write(&mut self, overlay: &mut Overlay, handle: u64, offset: u64,
                 bytes: &[u8], flags: i32) -> io::Result<usize> {
        if self.limits.bytes.is_some() && !bytes.is_empty() {
            // Check write access, including the mount fence. Request flags
            // reflect F_SETFL; mmap writeback already clears O_APPEND.
            overlay.write_with_flags(handle, offset, &[], flags)?;
            let old_size = overlay.getattr(b"", Some(handle))?.size;
            let position = if flags & 0o2000 != 0 { old_size } else { offset };
            let end = position.checked_add(bytes.len() as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(27))?;
            self.reserve(overlay, end.saturating_sub(old_size), 0)?;
        }
        overlay.write_with_flags(handle, offset, bytes, flags)
    }
}
