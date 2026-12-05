//! Pack one bounded READDIRPLUS reply. Lookup grants only belong to the
//! kernel after libfuse accepts the entire reply; a failed request revokes
//! every grant, including multiple names for the same inode.
use super::{Attributes, errno};
use casfs_cli::overlay::Attr;
use std::{ffi::{c_char, c_int, c_void, CStr}, io, panic::{catch_unwind, AssertUnwindSafe}};

extern "C" {
    fn casfs_pack_plus(req: *mut c_void, buf: *mut u8, capacity: usize, name: *const c_char,
                       snapshot_ino: u64, cookie: u64, attr: *const Attributes) -> usize;
    fn casfs_send_plus(req: *mut c_void, buf: *const u8, size: usize) -> c_int;
}

#[derive(Default)]
pub(super) struct Counters {
    pub requests: u64,
    pub replies: u64,
    pub lookup_grants: u64,
    pub rollbacks: u64,
    pub stale_rows: u64,
}

pub(super) struct Page {
    req: *mut c_void,
    bytes: Vec<u8>,
    used: usize,
    rows: usize,
    stale: u64,
    grants: Vec<u64>,
}

impl Page {
    pub fn new(req: *mut c_void, requested: usize) -> io::Result<Self> {
        // FUSE permits a short nonempty reply. One small page bounds memory
        // independently of the kernel buffer size and directory cardinality.
        let size = requested.min(128 * 1024);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(io::Error::other)?;
        bytes.resize(size, 0);
        let mut grants = Vec::new();
        grants.try_reserve_exact(128).map_err(io::Error::other)?;
        Ok(Self { req, bytes, used: 0, rows: 0, stale: 0, grants })
    }

    pub fn fits(&self, name: &CStr) -> io::Result<bool> {
        if self.rows >= 128 { return Ok(false); }
        // libfuse owns the wire alignment. A sizing probe has no lookup
        // side effects; in particular a full page cannot hydrate the next row.
        let size = unsafe { casfs_pack_plus(self.req, std::ptr::null_mut(), 0, name.as_ptr(),
                                             0, 0, std::ptr::null()) };
        if size == 0 { return Err(io::Error::from_raw_os_error(5)); }
        if size > self.bytes.len() - self.used && self.used == 0 {
            return Err(io::Error::from_raw_os_error(22));
        }
        Ok(size <= self.bytes.len() - self.used)
    }

    pub fn add(&mut self, name: &CStr, ino: u64, cookie: u64,
               attr: Option<Attr>, granted: bool) -> io::Result<()> {
        if granted { self.grants.push(ino); }
        let attr = attr.map(Attributes::from);
        let tail = &mut self.bytes[self.used..];
        let size = unsafe {
            casfs_pack_plus(self.req, tail.as_mut_ptr(), tail.len(), name.as_ptr(), ino, cookie,
                            attr.as_ref().map_or(std::ptr::null(), |a| a))
        };
        if size == 0 || size > tail.len() { return Err(io::Error::from_raw_os_error(5)); }
        self.used += size;
        self.rows += 1;
        self.stale += u64::from(attr.is_none());
        Ok(())
    }

    /// Returns the original errno only if no libfuse reply was attempted.
    /// The serial dispatcher consumes this page's rollback list exactly once.
    pub fn deliver(&mut self, fill: impl FnOnce(&mut Self) -> io::Result<()>,
                   counters: &mut Counters) -> c_int {
        self.complete(fill, counters, |page| unsafe {
            casfs_send_plus(page.req, page.bytes.as_ptr(), page.used) == 0
        })
    }

    fn complete(&mut self, fill: impl FnOnce(&mut Self) -> io::Result<()>,
                counters: &mut Counters, send: impl FnOnce(&Self) -> bool) -> c_int {
        counters.requests = counters.requests.saturating_add(1);
        let result = catch_unwind(AssertUnwindSafe(|| fill(self)));
        let rc = match result {
            Ok(Ok(())) => {
                if send(self) {
                    counters.replies = counters.replies.saturating_add(1);
                    counters.lookup_grants = counters.lookup_grants.saturating_add(self.grants.len() as u64);
                    counters.stale_rows = counters.stale_rows.saturating_add(self.stale);
                    self.grants.clear();
                }
                0 // An interrupted reply also consumes fuse_req_t.
            }
            Ok(Err(e)) => -errno(e),
            Err(_) => -5,
        };
        counters.rollbacks = counters.rollbacks.saturating_add(self.grants.len() as u64);
        rc
    }

    pub fn rollback(&mut self, mut forget: impl FnMut(u64)) {
        for ino in self.grants.drain(..) { forget(ino); }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_or_partial_failure_revokes_every_alias_grant() {
        for (filled, sent) in [(false, false), (true, false), (true, true)] {
            let mut page = Page::new(std::ptr::null_mut(), 256).unwrap();
            let mut counters = Counters::default();
            let mut attempted = false;
            let rc = page.complete(|p| {
                p.grants.extend_from_slice(&[7, 9, 7]);
                p.stale = 1;
                if filled { Ok(()) } else { Err(io::Error::from_raw_os_error(2)) }
            }, &mut counters, |_| { attempted = true; sent });
            assert_eq!(attempted, filled);
            assert_eq!(rc, if filled { 0 } else { -2 });
            let mut revoked = Vec::new();
            page.rollback(|ino| revoked.push(ino));
            assert_eq!(counters.requests, 1);
            if sent {
                assert!(revoked.is_empty());
                assert_eq!((counters.replies, counters.lookup_grants, counters.stale_rows, counters.rollbacks),
                           (1, 3, 1, 0));
            } else {
                assert_eq!(revoked, [7, 9, 7]);
                assert_eq!((counters.replies, counters.lookup_grants, counters.stale_rows, counters.rollbacks),
                           (0, 0, 0, 3));
            }
        }
    }
}
