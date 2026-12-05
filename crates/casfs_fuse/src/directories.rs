//! Directory handles retain the namespace captured by opendir. Share an exact
//! still-live snapshot when multiple readers open an unchanged directory. The
//! backend may also mutate through its public Arc<Mutex<Overlay>>, so an inode
//! number or an adapter-side invalidation counter alone is insufficient.
use std::{
    collections::HashMap,
    io,
    rc::{Rc, Weak},
};

#[derive(Clone, Copy)]
struct Entry {
    offset: usize,
    ino: u64,
}

pub(super) struct Snapshot {
    ino: u64,
    names: Vec<u8>,
    entries: Vec<Entry>,
}

impl Snapshot {
    fn prefix(ino: u64, previous: Option<&Self>, count: usize) -> Self {
        let mut snapshot = Self {
            ino,
            names: Vec::new(),
            entries: Vec::new(),
        };
        if let Some(old) = previous {
            let end = old.entries.get(count).map_or(old.names.len(), |e| e.offset);
            snapshot.names.extend_from_slice(&old.names[..end]);
            snapshot.entries.extend_from_slice(&old.entries[..count]);
        }
        snapshot
    }

    fn append(&mut self, name: &[u8], ino: u64) -> io::Result<()> {
        if name.contains(&0) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        self.entries.push(Entry {
            offset: self.names.len(),
            ino,
        });
        self.names.extend_from_slice(name);
        self.names.push(0);
        Ok(())
    }

    fn matches(&self, index: usize, name: &[u8], ino: u64) -> bool {
        let Some(entry) = self.entries.get(index) else {
            return false;
        };
        let end = self.entries
            .get(index + 1)
            .map_or(self.names.len(), |e| e.offset);
        entry.ino == ino && &self.names[entry.offset..end - 1] == name
    }
}

/// Compare borrowed names directly against a live handle. Allocate only once
/// a difference is observed, then copy the common prefix from the old packed
/// table and append the remaining entries as the backend visits them.
pub(super) struct Capture {
    ino: u64,
    previous: Option<Rc<Snapshot>>,
    matched: usize,
    replacement: Option<Snapshot>,
}

impl Capture {
    pub(super) fn visit(&mut self, name: &[u8], ino: u64) -> io::Result<()> {
        if let Some(snapshot) = self.replacement.as_mut() {
            return snapshot.append(name, ino);
        }
        if self.previous.as_ref()
            .is_some_and(|old| old.matches(self.matched, name, ino))
        {
            self.matched += 1;
            return Ok(());
        }
        let mut snapshot = Snapshot::prefix(self.ino, self.previous.as_deref(), self.matched);
        snapshot.append(name, ino)?;
        self.replacement = Some(snapshot);
        Ok(())
    }

    pub(super) fn finish(self) -> Rc<Snapshot> {
        if let Some(mut snapshot) = self.replacement {
            // A directory can remain open for the lifetime of the mount.
            snapshot.names.shrink_to_fit();
            snapshot.entries.shrink_to_fit();
            return Rc::new(snapshot);
        }
        if let Some(previous) = self.previous {
            if self.matched == previous.entries.len() {
                return previous;
            }
            return Rc::new(Snapshot::prefix(self.ino, Some(&previous), self.matched));
        }
        Rc::new(Snapshot::prefix(self.ino, None, 0))
    }
}

#[derive(Default)]
pub(super) struct Directories {
    pub(super) plus: crate::plus::Counters,
    pub(super) copy_range: crate::copy_range::Counters,
    handles: HashMap<u64, Rc<Snapshot>>,
    // At most one weak hint for each directory with a current open handle.
    recent: HashMap<u64, Weak<Snapshot>>,
}

impl Directories {
    pub(super) fn capture(&self, ino: u64) -> Capture {
        Capture {
            ino,
            previous: self.recent.get(&ino).and_then(Weak::upgrade),
            matched: 0,
            replacement: None,
        }
    }

    pub(super) fn insert(&mut self, handle: u64, snapshot: Rc<Snapshot>) {
        self.recent.insert(snapshot.ino, Rc::downgrade(&snapshot));
        self.handles.insert(handle, snapshot);
    }

    pub(super) fn close(&mut self, handle: u64) -> io::Result<()> {
        let snapshot = self
            .handles
            .remove(&handle)
            .ok_or_else(|| io::Error::from_raw_os_error(9))?;
        if Rc::strong_count(&snapshot) == 1
            && self
                .recent
                .get(&snapshot.ino)
                .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), Rc::as_ptr(&snapshot)))
        {
            self.recent.remove(&snapshot.ino);
        }
        Ok(())
    }

    pub(super) fn visit_plus(
        &self, parent: u64, handle: u64, offset: u64,
        mut visit: impl FnMut(&std::ffi::CStr, u64, u64) -> io::Result<bool>,
    ) -> io::Result<()> {
        let snapshot = self.handles.get(&handle).filter(|s| s.ino == parent)
            .ok_or_else(|| io::Error::from_raw_os_error(9))?;
        let start = usize::try_from(offset).map_err(|_| io::Error::from_raw_os_error(75))?;
        for (i, row) in snapshot.entries.iter().enumerate().skip(start) {
            let end = snapshot.entries.get(i + 1).map_or(snapshot.names.len(), |r| r.offset);
            let name = std::ffi::CStr::from_bytes_with_nul(&snapshot.names[row.offset..end])
                .map_err(|_| io::Error::from_raw_os_error(5))?;
            if !visit(name, row.ino, i as u64 + 1)? { break; }
        }
        Ok(())
    }

    pub(super) fn emit(
        &self,
        handle: u64,
        offset: u64,
        mut fill: impl FnMut(*const std::ffi::c_char, u64, u64) -> bool,
    ) -> io::Result<()> {
        let snapshot = self
            .handles
            .get(&handle)
            .ok_or_else(|| io::Error::from_raw_os_error(9))?;
        let start = usize::try_from(offset).map_err(|_| io::Error::from_raw_os_error(75))?;
        for (i, entry) in snapshot.entries.iter().enumerate().skip(start) {
            // Every offset begins a checked NUL-terminated name in this pinned
            // allocation. It remains live through the synchronous filler call.
            let name = snapshot.names[entry.offset..].as_ptr().cast();
            if !fill(name, entry.ino, i as u64 + 1) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn names(inode: u64) -> Vec<(Vec<u8>, u64)> {
        vec![
            (b".".to_vec(), 7),
            (b"..".to_vec(), 1),
            (vec![0xff, b'\n'], inode),
        ]
    }

    fn capture(views: &Directories, names: &[(Vec<u8>, u64)]) -> io::Result<Rc<Snapshot>> {
        let mut collecting = views.capture(7);
        for (name, ino) in names {
            collecting.visit(name, *ino)?;
        }
        Ok(collecting.finish())
    }

    #[test]
    fn prefix_growth_shrink_and_empty_snapshots_preserve_old_cookies() {
        let mut views = Directories::default();
        let original = names(11);
        let first = capture(&views, &original).unwrap();
        views.insert(1, first.clone());
        let mut same = views.capture(7);
        for (name, ino) in &original {
            same.visit(name, *ino).unwrap();
            assert!(same.replacement.is_none());
        }
        assert!(Rc::ptr_eq(&first, &same.finish()));
        let shorter = capture(&views, &original[..1]).unwrap();
        assert_eq!(shorter.entries.len(), 1);
        assert_eq!(shorter.names, b".\0");
        views.insert(2, shorter);
        let longer = capture(&views, &original).unwrap();
        assert_eq!(longer.names, first.names);
        assert_eq!(longer.entries.len(), 3);
        views.insert(3, longer);
        let empty = capture(&views, &[]).unwrap();
        assert!(empty.entries.is_empty());
        assert!(empty.names.is_empty());
        views.insert(4, empty.clone());
        assert!(Rc::ptr_eq(&capture(&views, &[]).unwrap(), &empty));
        assert_eq!(first.entries.len(), 3);
        assert_eq!(first.entries[2].ino, 11);
    }

    #[test]
    fn only_equal_live_views_share_storage_and_cookies_resume_exactly() {
        let mut views = Directories::default();
        let first = capture(&views, &names(11)).unwrap();
        views.insert(100, first);
        let next = capture(&views, &names(11)).unwrap();
        assert!(Rc::ptr_eq(&views.handles[&100], &next));
        views.insert(101, next);

        // Replacing a file with another inode under the same name changes the view.
        let changed = capture(&views, &names(12)).unwrap();
        assert!(!Rc::ptr_eq(&views.handles[&100], &changed));
        views.insert(102, changed);
        let mut seen = Vec::new();
        views
            .emit(100, 1, |name, ino, cookie| {
                seen.push((
                    unsafe { CStr::from_ptr(name) }.to_bytes().to_vec(),
                    ino,
                    cookie,
                ));
                false
            })
            .unwrap();
        views
            .emit(100, 2, |name, ino, cookie| {
                seen.push((
                    unsafe { CStr::from_ptr(name) }.to_bytes().to_vec(),
                    ino,
                    cookie,
                ));
                true
            })
            .unwrap();
        assert_eq!(seen, [(b"..".to_vec(), 1, 2), (vec![0xff, b'\n'], 11, 3)]);
        views
            .emit(102, 2, |_, ino, _| {
                assert_eq!(ino, 12);
                true
            })
            .unwrap();
        views
            .emit(100, 3, |_, _, _| panic!("past the last cookie"))
            .unwrap();

        // Closing old views must not erase the newest hint or retain stale weak keys.
        views.close(100).unwrap();
        views.close(101).unwrap();
        assert!(views.recent.contains_key(&7));
        views.close(102).unwrap();
        assert!(views.recent.is_empty());
        assert_eq!(views.close(100).unwrap_err().raw_os_error(), Some(9));
        assert!(capture(&views, &[(b"a\0b".to_vec(), 7)]).is_err());
    }
}
