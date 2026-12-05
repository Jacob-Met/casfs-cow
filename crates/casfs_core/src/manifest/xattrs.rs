//! Canonical user namespace attributes. Only the inode's primary path owns a
//! row. The empty path identifies the root. Names and values are raw bytes.
use super::{codec::{self, Decoder}, invalid, EntryKind, Manifest, MAX_ENTRIES, MAX_PATH};
use std::{collections::BTreeMap, io::{self, Write}};

pub type UserXattrs = BTreeMap<Vec<u8>, Vec<u8>>;
pub type ManifestXattrs = BTreeMap<Vec<u8>, UserXattrs>;

pub(super) const MAX_VALUE: usize = 65536;

pub(crate) fn valid_name(name: &[u8]) -> bool {
    name.starts_with(b"user.") && name.len() > 5 && name.len() <= 255 && !name.contains(&0)
}

impl Manifest {
    /// Nonempty attributes for a primary, alias or the root (empty path).
    pub fn xattrs(&self, path: &[u8]) -> Option<&UserXattrs> {
        if path.is_empty() { return self.xattrs.get(path); }
        let i = self.entries.binary_search_by(|e| e.path.as_slice().cmp(path)).ok()?;
        let key = match self.entries[i].kind {
            EntryKind::Alias { primary } => self.entries[primary].path.as_slice(),
            _ => path,
        };
        self.xattrs.get(key)
    }

    pub fn xattr_table(&self) -> &ManifestXattrs { &self.xattrs }

    /// Replace all rows. The table uses canonical primary names and excludes
    /// empty rows, aliases and symlinks, which cannot own user attributes.
    pub fn with_xattrs(mut self, table: ManifestXattrs) -> io::Result<Self> {
        if table.is_empty() { self.xattrs.clear(); return Ok(self); }
        self.xattrs = table;
        self.validate_xattrs()?;
        self.encode()?; // enforce the combined entry and attribute wire limit
        Ok(self)
    }

    pub(super) fn validate_xattrs(&self) -> io::Result<()> {
        for (path, attrs) in &self.xattrs {
            if !path.is_empty() {
                let i = self.entries.binary_search_by(|e| e.path.cmp(path)).map_err(|_| invalid("unknown xattr owner"))?;
                if !matches!(self.entries[i].kind, EntryKind::Directory { .. } | EntryKind::Regular { .. }) {
                    return Err(invalid("invalid xattr owner"));
                }
            }
            if attrs.is_empty() { return Err(invalid("empty xattr owner row")); }
            let mut names = 0;
            for (name, value) in attrs {
                names += name.len() + 1;
                if !valid_name(name) || value.len() > MAX_VALUE || names > MAX_VALUE {
                    return Err(invalid("user xattr exceeds Linux bounds"));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn write_rows<'a>(
    out: &mut impl Write, count: usize,
    rows: impl Iterator<Item = (&'a Vec<u8>, Option<&'a UserXattrs>)>,
) -> io::Result<()> {
    out.write_all(&(count as u32).to_be_bytes())?;
    for (path, attrs) in rows {
        codec::write_bytes(out, path)?;
        let n = attrs.map_or(0, |a| a.len());
        out.write_all(&(n as u32).to_be_bytes())?;
        if let Some(attrs) = attrs {
            for (key, value) in attrs {
                codec::write_bytes(out, key)?;
                codec::write_bytes(out, value)?;
            }
        }
    }
    Ok(())
}

fn field<'a>(input: &mut Decoder<'a>, maximum: usize) -> io::Result<&'a [u8]> {
    let n = u32::from_be_bytes(input.array()?) as usize;
    if n > maximum { return Err(invalid("xattr field exceeds its bound")); }
    input.take(n)
}

// Full tables and delta edits share a wire layout. A zero-length row removes
// an existing owner in a delta and is invalid in a full table.
pub(super) fn read_rows(input: &mut Decoder<'_>, table: &mut ManifestXattrs, delta: bool) -> io::Result<()> {
    let count = u32::from_be_bytes(input.array()?) as usize;
    let max = if delta { 2 * MAX_ENTRIES + 1 } else { MAX_ENTRIES + 1 };
    if count == 0 || count > max || count > input.0.len() / 8 { return Err(invalid("invalid xattr row count")); }
    let mut prior_path = None;
    for _ in 0..count {
        let path = field(input, MAX_PATH)?;
        if (!path.is_empty() && !codec::valid_path(path)) || prior_path.is_some_and(|p| p >= path) {
            return Err(invalid("invalid or unordered xattr owner"));
        }
        prior_path = Some(path);
        let n = u32::from_be_bytes(input.array()?) as usize;
        if n == 0 {
            if !delta || table.remove(path).is_none() { return Err(invalid("xattr deletion without prior owner")); }
            continue;
        }
        if n > MAX_VALUE / 7 || n > input.0.len() / 14 { return Err(invalid("invalid xattr name count")); }
        let mut attrs = UserXattrs::new();
        let mut names = 0;
        let mut prior = None;
        for _ in 0..n {
            let name = field(input, 255)?;
            names += name.len() + 1;
            if !valid_name(name) || names > MAX_VALUE || prior.is_some_and(|p| p >= name) {
                return Err(invalid("invalid or unordered user xattr"));
            }
            let value = field(input, MAX_VALUE)?;
            attrs.insert(name.to_vec(), value.to_vec());
            prior = Some(name);
        }
        if table.get(path) == Some(&attrs) { return Err(invalid("redundant xattr edit")); }
        table.insert(path.to_vec(), attrs);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{manifest::{Entry, EntryKind}, ObjectId};

    #[test]
    fn canonical_wire_and_alias_ownership() -> io::Result<()> {
        let plain = Manifest::from_entries(0o750, vec![
            Entry { path: b"a".to_vec(), kind: EntryKind::Regular { mode: 0o400, id: ObjectId::of(b"x") } },
            Entry { path: b"b".to_vec(), kind: EntryKind::Alias { primary: 0 } },
        ])?;
        let v1 = plain.encode()?;
        assert_eq!(&v1[..8], b"CASFSM\0\x01");
        let row = UserXattrs::from([(b"user.raw\xff".to_vec(), vec![0, 42, 255]), (b"user.empty".to_vec(), vec![])]);
        let table = ManifestXattrs::from([(Vec::new(), row.clone()), (b"a".to_vec(), row.clone())]);
        let decorated = plain.clone().with_xattrs(table.clone())?;
        let encoded = decorated.encode()?;
        assert_eq!(&encoded[..8], b"CASFSM\0\x02");
        let decoded = Manifest::decode(&encoded)?;
        assert_eq!(&table, decoded.xattr_table());
        assert_eq!(decoded.xattrs(b"a"), decoded.xattrs(b"b"));
        assert_eq!(decoded.with_xattrs(ManifestXattrs::new())?.encode()?, v1);
        let mut alias_owner = table;
        alias_owner.insert(b"b".to_vec(), row);
        assert!(plain.with_xattrs(alias_owner).is_err());
        Ok(())
    }

    #[test]
    fn empty_values_and_linux_name_limits() -> io::Result<()> {
        let plain = Manifest::from_entries(0o700, vec![])?;
        let mut key = b"user.".to_vec();
        key.resize(255, 0xff);
        let row = UserXattrs::from([(key.clone(), vec![0xff; 65536])]);
        let m = plain.clone().with_xattrs(ManifestXattrs::from([(vec![], row)]))?;
        assert_eq!(Manifest::decode(&m.encode()?)?, m);
        key.push(b'x');
        for (name, value) in [(key, vec![]), (b"user.".to_vec(), vec![]), (b"user.a".to_vec(), vec![0; 65537])] {
            assert!(plain.clone().with_xattrs(ManifestXattrs::from([(vec![], UserXattrs::from([(name, value)]))])).is_err());
        }
        Ok(())
    }
}
