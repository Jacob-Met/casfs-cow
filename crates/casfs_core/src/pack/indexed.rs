//! A pack is one regular file. Its SHA-256-bound index describes contiguous
//! payloads in strictly increasing ID order. Lookup uses binary search; reads
//! use positional I/O so readers can share the same pinned file description.
use crate::{checksum::Crc32c, digest::IncrementalHash, pinned, ObjectId, Pending, Store};
use std::{
    fs::{self, File, Metadata},
    io::{self, BufReader, ErrorKind, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
};

const MAGIC: &[u8; 8] = b"CASFSPK1";
const HEADER: usize = 64;
const ROW: usize = 56;
const MAX_COUNT: u32 = 1 << 20;
const MAX_BYTES: u64 = 64 << 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackLimits {
    pub max_objects: u32,
    pub max_object_bytes: u64,
    /// Entire pack including the header and index.
    pub max_pack_bytes: u64,
}

impl Default for PackLimits {
    fn default() -> Self {
        Self { max_objects: 131_072, max_object_bytes: 1 << 30, max_pack_bytes: 8 << 30 }
    }
}

impl PackLimits {
    pub(super) fn maximum() -> Self { Self { max_objects: MAX_COUNT, max_object_bytes: MAX_BYTES, max_pack_bytes: MAX_BYTES } }

    pub(super) fn check(self) -> io::Result<()> {
        if self.max_objects > MAX_COUNT || self.max_object_bytes > MAX_BYTES
            || !(HEADER as u64..=MAX_BYTES).contains(&self.max_pack_bytes)
        {
            return Err(input("unsupported pack limits"));
        }
        Ok(())
    }
}

fn input(s: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidInput, s) }
fn invalid(s: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidData, s) }

#[derive(Debug, Clone, Copy)]
struct Entry {
    id: ObjectId,
    offset: u64,
    size: u64,
    crc: u32,
}

impl Entry {
    fn wire(self) -> [u8; ROW] {
        let mut row = [0; ROW];
        row[..32].copy_from_slice(&self.id.0);
        row[32..40].copy_from_slice(&self.offset.to_be_bytes());
        row[40..48].copy_from_slice(&self.size.to_be_bytes());
        row[48..52].copy_from_slice(&self.crc.to_be_bytes());
        row
    }

    fn parse(row: &[u8; ROW]) -> io::Result<Self> {
        if row[52..] != [0; 4] { return Err(invalid("unknown pack index flags")); }
        Ok(Self {
            id: ObjectId(row[..32].try_into().unwrap()),
            offset: u64::from_be_bytes(row[32..40].try_into().unwrap()),
            size: u64::from_be_bytes(row[40..48].try_into().unwrap()),
            crc: u32::from_be_bytes(row[48..52].try_into().unwrap()),
        })
    }
}

// File contents are caller-immutable. Reject observed changes during or after
// index validation. These stamps supplement the mandatory per-object hashes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    bytes: u64,
    links: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

fn stamp(meta: &Metadata) -> Stamp {
    Stamp {
        device: meta.dev(), inode: meta.ino(), bytes: meta.len(), links: meta.nlink(),
        mtime: (meta.mtime(), meta.mtime_nsec()), ctime: (meta.ctime(), meta.ctime_nsec()),
    }
}

impl Stamp {
    // Unlink changes ctime but cannot replace the bytes of an already-pinned
    // descriptor. Reopen still requires exact equality with the cached stamp.
    fn still_pinned(self, now: Stamp) -> bool {
        self == now || (now.links < self.links && self.device == now.device
            && self.inode == now.inode && self.bytes == now.bytes && self.mtime == now.mtime)
    }
}

#[derive(Debug)]
pub(super) struct PackIndex {
    stamp: Stamp,
    entries: Vec<Entry>,
}

impl PackIndex {
    pub(super) fn ids(&self) -> impl ExactSizeIterator<Item = ObjectId> + '_ {
        self.entries.iter().map(|e| e.id)
    }

    fn entry(&self, id: ObjectId) -> Option<&Entry> {
        self.entries.binary_search_by_key(&id, |e| e.id).ok().map(|i| &self.entries[i])
    }

    pub(super) fn object_len(&self, id: ObjectId) -> Option<u64> {
        self.entry(id).map(|e| e.size)
    }

    /// Reuse verified offsets only for the same immutable file version.
    pub(super) fn pin(self: &Arc<Self>, path: &Path) -> io::Result<PackReader> {
        let file = pinned::regular_reader(path)?;
        if stamp(&file.metadata()?) != self.stamp { return Err(invalid("cached pack identity changed")); }
        Ok(PackReader { file, index: Arc::clone(self) })
    }
}

#[derive(Debug)]
pub struct PackReader {
    file: File,
    index: Arc<PackIndex>,
}

impl PackReader {
    /// Verify the complete bounded index before exposing any ID or offset.
    pub fn open(path: &Path, limits: PackLimits) -> io::Result<Self> {
        Self::open_with_count_limit(path, limits, usize::MAX)?.ok_or_else(|| invalid("pack count exceeds address space"))
    }

    /// Inspect an installed pack while respecting the caller's remaining
    /// object budget. None means its declared index exceeds that budget.
    pub fn open_managed(path: &Path, remaining: usize) -> io::Result<Option<Self>> {
        Self::open_with_count_limit(path, PackLimits::maximum(), remaining)
    }

    fn open_with_count_limit(path: &Path, limits: PackLimits, remaining: usize) -> io::Result<Option<Self>> {
        limits.check()?;
        let mut file = pinned::regular_reader(path)?;
        let meta = file.metadata()?;
        if !(HEADER as u64..=limits.max_pack_bytes).contains(&meta.len()) {
            return Err(invalid("pack file outside byte budget"));
        }
        let mut h = [0; HEADER];
        file.read_exact(&mut h)?;
        if &h[..8] != MAGIC || h[8..12] != 1u32.to_be_bytes() {
            return Err(invalid("unsupported pack magic or version"));
        }
        let count = u32::from_be_bytes(h[12..16].try_into().unwrap());
        let index = u64::from_be_bytes(h[16..24].try_into().unwrap());
        let total = u64::from_be_bytes(h[24..32].try_into().unwrap());
        if count > limits.max_objects || index < HEADER as u64 || total != meta.len()
            || index.checked_add(u64::from(count) * ROW as u64) != Some(total)
        {
            return Err(invalid("inconsistent pack index location, count or length"));
        }
        if count as usize > remaining { return Ok(None); }
        file.seek(SeekFrom::Start(index))?;
        let mut reader = BufReader::new(&file);
        let mut entries: Vec<Entry> = Vec::new();
        entries.try_reserve_exact(count as usize).map_err(io::Error::other)?;
        let mut digest = IncrementalHash::new()?;
        digest.update(&h[..32])?;
        let mut next = HEADER as u64;
        for _ in 0..count {
            let mut row = [0; ROW];
            reader.read_exact(&mut row)?;
            digest.update(&row)?;
            let e = Entry::parse(&row)?;
            if e.offset != next || e.size > limits.max_object_bytes
                || entries.last().is_some_and(|prior| prior.id >= e.id)
            {
                return Err(invalid("unordered IDs or invalid pack index extent"));
            }
            next = next.checked_add(e.size).filter(|end| *end <= index)
                .ok_or_else(|| invalid("pack object extent crosses the index"))?;
            entries.push(e);
        }
        drop(reader);
        let (actual, _) = digest.finish()?;
        if next != index || actual.0.as_slice() != &h[32..] || stamp(&file.metadata()?) != stamp(&meta) {
            return Err(invalid("incomplete, changed or hash-mismatched pack index"));
        }
        Ok(Some(Self { file, index: Arc::new(PackIndex { stamp: stamp(&meta), entries }) }))
    }

    pub(super) fn into_index(self) -> Arc<PackIndex> {
        self.index
    }

    pub fn ids(&self) -> impl ExactSizeIterator<Item = ObjectId> + '_ {
        self.index.ids()
    }

    pub fn object_len(&self, id: ObjectId) -> Option<u64> {
        self.index.object_len(id)
    }

    fn lookup(&self, id: ObjectId) -> io::Result<&Entry> {
        self.index.entry(id).ok_or_else(|| io::Error::new(ErrorKind::NotFound, "object not in pack"))
    }

    fn checked_copy(&self, entry: &Entry, mut output: impl Write) -> io::Result<()> {
        if !self.index.stamp.still_pinned(stamp(&self.file.metadata()?)) { return Err(invalid("pack changed")); }
        let mut digest = IncrementalHash::new()?;
        let mut crc = Crc32c::new();
        let mut done = 0u64;
        let mut buf = [0u8; 65536];
        while done < entry.size {
            let size = (entry.size - done).min(buf.len() as u64) as usize;
            let bytes = &mut buf[..size];
            self.file.read_exact_at(bytes, entry.offset + done)?;
            digest.update(bytes)?;
            crc.update(bytes);
            output.write_all(bytes)?;
            done += size as u64;
        }
        let (id, count) = digest.finish()?;
        if crc.finish() != entry.crc || id != entry.id || count != entry.size
            || !self.index.stamp.still_pinned(stamp(&self.file.metadata()?))
        {
            return Err(invalid("pack object checksum, length or SHA-256 mismatch"));
        }
        Ok(())
    }

    pub(super) fn read_into_private(&self, id: ObjectId, output: impl Write) -> io::Result<u64> {
        let e = self.lookup(id)?;
        self.checked_copy(e, output)?;
        Ok(e.size)
    }

    /// Hash and CRC-check one packed object without materializing its bytes.
    pub fn verify(&self, id: ObjectId) -> io::Result<u64> {
        self.read_into_private(id, io::sink())
    }

    /// Return verified bytes; the caller's memory limit is checked before allocation.
    pub fn get(&self, id: ObjectId, max_bytes: u64) -> io::Result<Vec<u8>> {
        let e = self.lookup(id)?;
        if e.size > max_bytes { return Err(input("pack object exceeds requested memory limit")); }
        let n = usize::try_from(e.size).map_err(|_| input("object exceeds address space"))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(n).map_err(io::Error::other)?;
        self.checked_copy(e, &mut bytes)?;
        Ok(bytes)
    }

    /// Verify into an unlinked temporary file before writing to the destination.
    /// A destination I/O failure can still leave a verified prefix there.
    pub fn copy_to(&self, id: ObjectId, mut destination: impl Write) -> io::Result<u64> {
        let e = self.lookup(id)?;
        let (pending, mut snapshot) = Pending::create(&std::env::temp_dir(), "pack-read")?;
        pending.unlink()?;
        self.checked_copy(e, &mut snapshot)?;
        snapshot.rewind()?;
        io::copy(&mut snapshot, &mut destination)
    }
}

struct ChecksummedWriter<'a> {
    file: &'a mut File,
    crc: Crc32c,
}

impl Write for ChecksummedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.crc.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.file.flush() }
}

impl PackReader {
    /// Build a deterministic single-file pack from unique local loose IDs.
    /// Inputs stay in place. The destination parent must already exist and be
    /// caller-controlled. A parent sync failure after installation can leave
    /// a complete visible pack; an existing destination is never overwritten.
    pub fn build(
        store: &Store,
        ids: impl IntoIterator<Item = ObjectId>,
        destination: &Path,
        limits: PackLimits,
    ) -> io::Result<Self> {
        let _sources = store.mutation_lease()?;
        Self::build_held(store, ids, destination, limits)
    }

    pub(super) fn build_held(
        store: &Store,
        ids: impl IntoIterator<Item = ObjectId>,
        destination: &Path,
        limits: PackLimits,
    ) -> io::Result<Self> {
        if store.origin_enabled() { return Err(input("pack source must be a local store")); }
        Self::publish_pack(ids, destination, limits, |id, budget, output| {
            let source = pinned::regular_reader(&store.path(id))?;
            let before = source.metadata()?;
            if before.len() > budget { return Err(input("pack source exceeds byte budget")); }
            let mut writer = ChecksummedWriter { file: output, crc: Crc32c::new() };
            let size = pinned::read_verified(source, &before, id, &mut writer)?;
            Ok((size, writer.crc.finish()))
        })
    }

    /// Copy selected members directly from this verified index into a new
    /// immutable pack. Each selected payload is size-bounded and checked
    /// against its CRC and SHA-256 while streaming. The source stays intact.
    /// Success includes fsync of the new file and its parent directory. An
    /// existing destination is never replaced. A collector can call this
    /// while holding its exclusive store lease; no additional lease is taken.
    pub fn copy_subset(
        &self,
        ids: impl IntoIterator<Item = ObjectId>,
        destination: &Path,
        limits: PackLimits,
    ) -> io::Result<Self> {
        Self::publish_pack(ids, destination, limits, |id, budget, output| {
            let entry = self.lookup(id)?;
            if entry.size > budget { return Err(input("pack source exceeds byte budget")); }
            self.checked_copy(entry, output)?;
            Ok((entry.size, entry.crc))
        })
    }

    fn publish_pack(
        ids: impl IntoIterator<Item = ObjectId>,
        destination: &Path,
        limits: PackLimits,
        copy: impl Fn(ObjectId, u64, &mut File) -> io::Result<(u64, u32)>,
    ) -> io::Result<Self> {
        limits.check()?;
        let name = destination.file_name().ok_or_else(|| input("expected pack file name"))?;
        let parent = destination.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let directory = File::open(parent)?;
        if !directory.metadata()?.is_dir() { return Err(input("invalid pack parent directory")); }
        let base = pinned::fdpath(&directory);
        let target = base.join(name);
        match fs::symlink_metadata(&target) {
            Ok(_) => return Err(io::Error::new(ErrorKind::AlreadyExists, "pack destination exists")),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut sorted = Vec::new();
        for id in ids {
            if sorted.len() >= limits.max_objects as usize {
                return Err(input("pack input exceeds object count limit"));
            }
            sorted.try_reserve(1).map_err(io::Error::other)?;
            sorted.push(id);
        }
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(input("duplicate pack input ID"));
        }
        let index_bytes = sorted.len() as u64 * ROW as u64;
        let payload_end = limits.max_pack_bytes.checked_sub(index_bytes)
            .filter(|&end| end >= HEADER as u64)
            .ok_or_else(|| input("pack index exceeds byte budget"))?;

        let (pending, mut output) = Pending::create(&base, "pack")?;
        output.write_all(&[0; HEADER])?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(sorted.len()).map_err(io::Error::other)?;
        let mut offset = HEADER as u64;
        for id in sorted {
            let budget = limits.max_object_bytes.min(payload_end - offset);
            let (size, crc) = copy(id, budget, &mut output)?;
            entries.push(Entry { id, offset, size, crc });
            offset += size;
        }
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&1u32.to_be_bytes());
        header[12..16].copy_from_slice(&(entries.len() as u32).to_be_bytes());
        header[16..24].copy_from_slice(&offset.to_be_bytes());
        header[24..32].copy_from_slice(&(offset + index_bytes).to_be_bytes());
        let mut digest = IncrementalHash::new()?;
        digest.update(&header[..32])?;
        for entry in entries {
            let row = entry.wire();
            digest.update(&row)?;
            output.write_all(&row)?;
        }
        let (index_id, _) = digest.finish()?;
        header[32..].copy_from_slice(&index_id.0);
        output.rewind()?;
        output.write_all(&header)?;
        output.set_permissions(fs::Permissions::from_mode(0o444))?;
        output.sync_all()?;
        let built = output.metadata()?;

        // No crash window can expose a canonical pack with a second staging
        // hard link. A competing destination still yields AlreadyExists.
        pending.publish_in(&directory, name)?;
        directory.sync_all()?;
        let reader = Self::open(&target, limits)?;
        let installed = reader.file.metadata()?;
        if (installed.dev(), installed.ino()) != (built.dev(), built.ino()) {
            return Err(invalid("published pack identity changed"));
        }
        Ok(reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, sync::atomic::Ordering};

    struct Fixture(PathBuf, Store);
    impl Fixture {
        fn new() -> io::Result<Self> {
            let serial = crate::TEMP.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("casfs-pack-{}-{serial}", std::process::id()));
            fs::create_dir(&dir)?;
            fs::create_dir(dir.join("objects"))?;
            Ok(Self(dir.clone(), Store::open(dir.join("objects"))?))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn verified_subset_survives_source_unlink_and_never_replaces_destination() -> io::Result<()> {
        let f = Fixture::new()?;
        let first = f.1.put(b"first retained payload")?;
        let last = f.1.put(b"second retained payload")?;
        let garbage = f.1.put(b"obsolete packed bytes")?;
        let source = f.0.join("original");
        let destination = f.0.join("retained");
        let limits = PackLimits::default();
        let old = PackReader::build(&f.1, [first, last, garbage], &source, limits)?;
        let new = old.copy_subset([last, first], &destination, limits)?;
        assert_eq!(new.ids().count(), 2);
        assert!(new.object_len(garbage).is_none());
        assert_eq!(old.copy_subset([first], &destination, limits).unwrap_err().kind(), ErrorKind::AlreadyExists);
        fs::remove_file(source)?;
        assert_eq!(old.get(garbage, 100)?, b"obsolete packed bytes");
        assert_eq!(new.get(first, 100)?, b"first retained payload");
        assert_eq!(PackReader::open(&destination, limits)?.get(last, 100)?, b"second retained payload");
        Ok(())
    }

    #[test]
    fn subset_checks_selected_payload_before_publication() -> io::Result<()> {
        let f = Fixture::new()?;
        let id = f.1.put(b"immutable data")?;
        let source = f.0.join("original");
        let damaged = f.0.join("damaged");
        let destination = f.0.join("unpublished");
        let limits = PackLimits::default();
        PackReader::build(&f.1, [id], &source, limits)?;
        let mut bytes = fs::read(source)?;
        bytes[HEADER] ^= 1;
        fs::write(&damaged, bytes)?;
        let bad = PackReader::open(&damaged, limits)?;
        assert_eq!(bad.copy_subset([id], &destination, limits).unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(!destination.exists());
        Ok(())
    }

    fn rehash_index(bytes: &mut [u8]) -> io::Result<()> {
        let start = u64::from_be_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let mut h = IncrementalHash::new()?;
        h.update(&bytes[..32])?;
        h.update(&bytes[start..])?;
        let (id, _) = h.finish()?;
        bytes[32..64].copy_from_slice(&id.0);
        Ok(())
    }

    #[test]
    fn open_rejects_rehashed_overlaps_order_flags_and_gaps() -> io::Result<()> {
        let f = Fixture::new()?;
        let a = f.1.put(b"first payload")?;
        let b = f.1.put(b"second payload")?;
        let name = f.0.join("pack");
        let limits = PackLimits::default();
        let pack = PackReader::build(&f.1, [b,a], &name, limits)?;
        assert_eq!(pack.ids().count(), 2);
        let good = fs::read(&name)?;
        let index = u64::from_be_bytes(good[16..24].try_into().unwrap()) as usize;
        let alternate = f.0.join("alternate");
        for position in [index + ROW + 39, index + 47, index + 53] {
            let mut bytes = good.clone();
            bytes[position] ^= 1;
            rehash_index(&mut bytes)?;
            fs::write(&alternate, bytes)?;
            assert!(PackReader::open(&alternate, limits).is_err());
        }
        let mut bad = good.clone();
        bad.copy_within(index..index+32, index+ROW);
        rehash_index(&mut bad)?;
        fs::write(&alternate,bad)?;
        assert!(PackReader::open(&alternate,limits).is_err());
        Ok(())
    }

    #[test]
    fn verified_output_is_untouched_on_crc_or_payload_sha_failure() -> io::Result<()> {
        let f = Fixture::new()?;
        let id = f.1.put(b"0123456789")?;
        let name = f.0.join("pack");
        let limits = PackLimits::default();
        PackReader::build(&f.1, [id], &name, limits)?;
        let good = fs::read(&name)?;
        let index = HEADER + 10;
        for change_crc in [false,true] {
            let mut bytes = good.clone();
            bytes[HEADER] ^= 1;
            if change_crc {
                let mut crc = Crc32c::new();
                crc.update(&bytes[HEADER..index]);
                bytes[index+48..index+52].copy_from_slice(&crc.finish().to_be_bytes());
                rehash_index(&mut bytes)?;
            }
            let altered = f.0.join("altered");
            fs::write(&altered, bytes)?;
            let pack = PackReader::open(&altered, limits)?;
            let mut output = b"prior".to_vec();
            assert_eq!(pack.copy_to(id, &mut output).unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(output, b"prior");
        }
        Ok(())
    }
}
