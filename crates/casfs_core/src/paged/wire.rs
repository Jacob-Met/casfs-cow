//! Canonical V2 generation, leaf and index encoding. Unsigned integers are
//! big-endian and names are compared in unsigned byte order.
use super::*;

const GENERATION: &[u8; 8] = b"CASFSPG2";
const DIRECTORY: &[u8; 8] = b"CASFSPD2";

pub(super) struct Input<'a>(pub(super) &'a [u8]);

impl<'a> Input<'a> {
    pub(super) fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let value = self
            .0
            .get(..n)
            .ok_or_else(|| invalid("short paged metadata"))?;
        self.0 = &self.0[n..];
        Ok(value)
    }

    pub(super) fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("requested exact size"))
    }

    pub(super) fn byte(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub(super) fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub(super) fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub(super) fn id(&mut self) -> io::Result<ObjectId> {
        Ok(ObjectId(self.array()?))
    }

    pub(super) fn name(&mut self) -> io::Result<Vec<u8>> {
        let n = self.byte()?;
        let raw = self.take(usize::from(n))?;
        if !valid_name(raw) {
            return Err(invalid("invalid paged basename"));
        }
        Ok(raw.to_vec())
    }

    pub(super) fn dir(&mut self) -> io::Result<DirRef> {
        let dir = DirRef {
            level: self.byte()?,
            top: self.id()?,
            direct_entries: self.u64()?,
            direct_subdirs: self.u64()?,
        };
        dir.validate(true)?;
        Ok(dir)
    }

    pub(super) fn finish(self) -> io::Result<()> {
        if !self.0.is_empty() {
            return Err(invalid("trailing paged metadata"));
        }
        Ok(())
    }
}

pub(super) fn decode_root(bytes: &[u8]) -> io::Result<(u16, DirRef)> {
    let mut input = Input(bytes);
    if input.take(8)? != GENERATION {
        return Err(invalid("invalid paged generation magic"));
    }
    let mode = input.u16()?;
    if mode > 0o7777 {
        return Err(invalid("invalid paged root mode"));
    }
    let dir = input.dir()?;
    input.finish()?;
    Ok((mode, dir))
}

pub(super) fn put_dir(out: &mut Vec<u8>, dir: &DirRef) {
    out.push(dir.level);
    out.extend_from_slice(&dir.top.0);
    out.extend_from_slice(&dir.direct_entries.to_be_bytes());
    out.extend_from_slice(&dir.direct_subdirs.to_be_bytes());
}

pub(super) fn encode_root(mode: u16, dir: &DirRef) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROOT_BYTES as usize);
    out.extend_from_slice(GENERATION);
    out.extend_from_slice(&mode.to_be_bytes());
    put_dir(&mut out, dir);
    out
}

pub(super) fn put_name(out: &mut Vec<u8>, name: &[u8]) {
    out.push(name.len() as u8);
    out.extend_from_slice(name);
}

fn header(level: u8, rows: usize) -> Vec<u8> {
    let mut out = DIRECTORY.to_vec();
    out.push(level);
    out.extend_from_slice(&(rows as u16).to_be_bytes());
    out
}

pub(super) fn encode_leaf(entries: &[PagedEntry]) -> Vec<u8> {
    let mut out = header(0, entries.len());
    for entry in entries {
        put_name(&mut out, &entry.name);
        let tag = match entry.kind {
            PagedKind::File { .. } => 1,
            PagedKind::Directory(_) => 2,
            PagedKind::Symlink { .. } => 3,
        };
        out.push(tag);
        out.extend_from_slice(&entry.mode.to_be_bytes());
        match &entry.kind {
            PagedKind::File { object, len } => {
                out.extend_from_slice(&object.0);
                out.extend_from_slice(&len.to_be_bytes());
            }
            PagedKind::Directory(dir) => put_dir(&mut out, dir),
            PagedKind::Symlink { object, len } => {
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&object.0);
            }
        }
    }
    out
}

pub(super) fn encode_index(level: u8, edges: &[Edge]) -> Vec<u8> {
    let mut out = header(level, edges.len());
    for edge in edges {
        put_name(&mut out, &edge.first);
        put_name(&mut out, &edge.last);
        out.extend_from_slice(&edge.child.top.0);
        out.extend_from_slice(&edge.child.direct_entries.to_be_bytes());
        out.extend_from_slice(&edge.child.direct_subdirs.to_be_bytes());
    }
    out
}

pub(super) fn decode_page(
    bytes: &[u8],
    dir: &DirRef,
    bounds: Option<&(Vec<u8>, Vec<u8>)>,
) -> io::Result<Page> {
    let mut input = Input(bytes);
    if input.take(8)? != DIRECTORY || input.byte()? != dir.level {
        return Err(invalid("paged directory magic or level mismatch"));
    }
    let n = usize::from(input.u16()?);
    let page = if dir.level == 0 {
        decode_leaf(&mut input, n, dir)?
    } else {
        decode_index(&mut input, n, dir)?
    };
    input.finish()?;
    if let Some((first, last)) = bounds {
        if page.bounds() != Some((first, last)) {
            return Err(invalid("paged child range mismatch"));
        }
    }
    Ok(page)
}

fn decode_leaf(input: &mut Input<'_>, n: usize, dir: &DirRef) -> io::Result<Page> {
    if n > LEAF_ROWS || n as u64 != dir.direct_entries {
        return Err(invalid("paged leaf occupancy mismatch"));
    }
    let mut entries: Vec<PagedEntry> = Vec::with_capacity(n);
    let mut subdirs = 0;
    for _ in 0..n {
        let name = input.name()?;
        if entries.last().is_some_and(|e| e.name >= name) {
            return Err(invalid("paged leaf names out of order"));
        }
        let tag = input.byte()?;
        let mode = input.u16()?;
        let kind = match tag {
            1 => PagedKind::File {
                object: input.id()?,
                len: input.u64()?,
            },
            2 => {
                subdirs += 1;
                PagedKind::Directory(input.dir()?)
            }
            3 => PagedKind::Symlink {
                len: input.u16()?,
                object: input.id()?,
            },
            _ => return Err(invalid("unknown paged entry kind")),
        };
        let entry = PagedEntry { name, mode, kind };
        entry.validate()?;
        entries.push(entry);
    }
    if subdirs != dir.direct_subdirs {
        return Err(invalid("paged leaf subdir count mismatch"));
    }
    Ok(Page::Leaf(entries))
}

fn decode_index(input: &mut Input<'_>, n: usize, dir: &DirRef) -> io::Result<Page> {
    let child_capacity = capacity(dir.level - 1);
    let expected = dir.direct_entries.div_ceil(child_capacity);
    if n == 0 || n > FANOUT || n as u64 != expected {
        return Err(invalid("paged index occupancy mismatch"));
    }
    let mut edges: Vec<Edge> = Vec::with_capacity(n);
    let mut remaining = dir.direct_entries;
    let mut subdirs = 0u64;
    for _ in 0..n {
        let first = input.name()?;
        let last = input.name()?;
        if first > last || edges.last().is_some_and(|e| e.last >= first) {
            return Err(invalid("paged index range overlap or disorder"));
        }
        let child = DirRef {
            level: dir.level - 1,
            top: input.id()?,
            direct_entries: input.u64()?,
            direct_subdirs: input.u64()?,
        };
        child.validate(false)?;
        if child.direct_entries != remaining.min(child_capacity)
            || (child.direct_entries == 1) != (first == last)
        {
            return Err(invalid("paged index child range or occupancy mismatch"));
        }
        remaining -= child.direct_entries;
        subdirs = subdirs
            .checked_add(child.direct_subdirs)
            .ok_or_else(|| invalid("paged subdir count overflow"))?;
        edges.push(Edge { first, last, child });
    }
    if remaining != 0 || subdirs != dir.direct_subdirs {
        return Err(invalid("paged index count mismatch"));
    }
    Ok(Page::Index(edges))
}
