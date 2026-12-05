use super::*;
use std::{collections::HashSet, io::Write};

pub(super) struct BoundedBytes(pub Vec<u8>);
impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_BYTES - self.0.len() {
            return Err(invalid("manifest exceeds 64 MiB"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn write_bytes(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| invalid("field too long"))?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(bytes)
}

pub(super) struct Decoder<'a>(pub(super) &'a [u8]);
impl<'a> Decoder<'a> {
    pub(super) fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(invalid("truncated manifest"));
        }
        let (field, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(field)
    }
    pub(super) fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("field has fixed width"))
    }
    pub(super) fn mode(&mut self) -> io::Result<u16> {
        let mode = u16::from_be_bytes(self.array()?);
        if mode > 0o7777 {
            return Err(invalid("invalid permission bits"));
        }
        Ok(mode)
    }
    pub(super) fn index(&mut self) -> io::Result<usize> {
        usize::try_from(u64::from_be_bytes(self.array()?)).map_err(|_| invalid("index overflow"))
    }
    pub(super) fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n == 0 || n > MAX_PATH {
            return Err(invalid("invalid path or symlink target length"));
        }
        self.take(n)
    }
}

pub(super) fn valid_path(path: &[u8]) -> bool {
    let mut depth = 0;
    path.split(|&c| c == b'/').all(|p| {
        depth += 1;
        depth <= MAX_DEPTH
            && !p.is_empty()
            && p.len() <= 255
            && p != b"."
            && p != b".."
            && !p.contains(&0)
    })
}

impl Manifest {
    /// Canonical V1 bytes for a tree without attributes, V2 otherwise.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = BoundedBytes(Vec::new());
        out.write_all(if self.xattrs.is_empty() { MAGIC } else { XATTR_MAGIC })?;
        out.write_all(&self.root_mode.to_be_bytes())?;
        out.write_all(&(self.entries.len() as u64).to_be_bytes())?;
        for e in &self.entries {
            write_bytes(&mut out, &e.path)?;
            match &e.kind {
                EntryKind::Directory { mode } => {
                    out.write_all(&[1])?;
                    out.write_all(&mode.to_be_bytes())?;
                }
                EntryKind::Regular { mode, id } => {
                    out.write_all(&[2])?;
                    out.write_all(&mode.to_be_bytes())?;
                    out.write_all(&id.0)?;
                }
                EntryKind::Symlink { mode, target } => {
                    out.write_all(&[3])?;
                    out.write_all(&mode.to_be_bytes())?;
                    write_bytes(&mut out, target)?;
                }
                EntryKind::Alias { primary } => {
                    out.write_all(&[4])?;
                    out.write_all(&(*primary as u64).to_be_bytes())?;
                }
            }
        }
        if !self.xattrs.is_empty() {
            xattrs::write_rows(&mut out, self.xattrs.len(), self.xattrs.iter().map(|(p,a)| (p,Some(a))))?;
        }
        Ok(out.0)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("manifest exceeds 64 MiB"));
        }
        let mut input = Decoder(bytes);
        let magic = input.take(8)?;
        if magic != MAGIC && magic != XATTR_MAGIC {
            return Err(invalid("invalid manifest magic or version"));
        }
        let root_mode = input.mode()?;
        let count = input.index()?;
        if count > MAX_ENTRIES || count > input.0.len() / 8 {
            return Err(invalid("invalid manifest entry count"));
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(count);
        let mut directories = HashSet::new();
        let mut previous: &[u8] = &[];
        for index in 0..count {
            let path = input.bytes()?;
            if path <= previous || !valid_path(path) {
                return Err(invalid("invalid or unordered raw path"));
            }
            if let Some(split) = path.iter().rposition(|&b| b == b'/') {
                if !directories.contains(&path[..split]) {
                    return Err(invalid("missing directory parent"));
                }
            }
            let kind = match input.array::<1>()?[0] {
                1 => {
                    directories.insert(path);
                    EntryKind::Directory {
                        mode: input.mode()?,
                    }
                }
                2 => EntryKind::Regular {
                    mode: input.mode()?,
                    id: ObjectId(input.array()?),
                },
                3 => {
                    let mode = input.mode()?;
                    let target = input.bytes()?;
                    if mode != 0o777 || target.contains(&0) {
                        return Err(invalid("invalid symlink metadata"));
                    }
                    EntryKind::Symlink {
                        mode,
                        target: target.to_vec(),
                    }
                }
                4 => {
                    let primary = input.index()?;
                    if primary >= index
                        || !matches!(
                            entries[primary].kind,
                            EntryKind::Regular { .. } | EntryKind::Symlink { .. }
                        )
                    {
                        return Err(invalid("invalid hardlink primary"));
                    }
                    EntryKind::Alias { primary }
                }
                _ => return Err(invalid("unknown manifest entry kind")),
            };
            entries.push(Entry {
                path: path.to_vec(),
                kind,
            });
            previous = path;
        }
        let mut table = ManifestXattrs::new();
        if magic == XATTR_MAGIC { xattrs::read_rows(&mut input, &mut table, false)?; }
        if !input.0.is_empty() {
            return Err(invalid("trailing manifest bytes"));
        }
        let manifest = Manifest { root_mode, entries, xattrs: table };
        manifest.validate_xattrs()?;
        Ok(manifest)
    }
}
