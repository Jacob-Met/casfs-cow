//! FastCDC chunk packs with bounded Zstandard dictionary chains. Format v1 uses
//! little-endian integers and fixed-width lowercase SHA-256 content IDs.
//! Opening validates structure, reading validates every content ID on the path.
pub use casfs_prolly::{chunks, Digest};
use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind};

pub const MAX_CHUNK: usize = 32768;
pub const MAX_DEPTH: u8 = 2;
const MAX_RECORDS: usize = 65536;
const MAX_PACK: usize = 512 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"CSDPACK1";
const HEADER: usize = 12;
const RECORD_HEADER: usize = 64 + 4 + 4 + 4 + 1;
const NO_PARENT: u32 = u32::MAX;
const RAW: u8 = 0;
const ZSTD: u8 = 1;

fn bad(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

// Four bands of two independent minima over overlapping eight-byte shingles.
// Inserted prefixes do not alter the signatures of the remaining shingles.
fn sketch(src: &[u8]) -> [(u64, u64); 4] {
    let mut minima = [u64::MAX; 8];
    for window in src.windows(8) {
        let shingle = u64::from_le_bytes(window.try_into().unwrap());
        for (i, m) in minima.iter_mut().enumerate() {
            *m = (*m).min(mix(
                shingle ^ (i as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15)
            ));
        }
    }
    std::array::from_fn(|i| (minima[i * 2], minima[i * 2 + 1]))
}

struct Record {
    id: Digest,
    len: usize,
    parent: Option<usize>,
    depth: u8,
    codec: u8,
    payload: Vec<u8>,
}

pub struct Pack {
    records: Vec<Record>,
    ids: HashMap<Digest, usize>,
    // Each bucket retains only the latest eligible member. Candidate decoding
    // touches at most four dictionaries, independent of pack size.
    bands: HashMap<(usize, u64, u64), usize>,
    encoded_len: usize,
    bands_ready: bool,
}

impl Default for Pack {
    fn default() -> Self {
        Self {
            records: vec![],
            ids: HashMap::new(),
            bands: HashMap::new(),
            encoded_len: HEADER,
            bands_ready: true,
        }
    }
}

impl Pack {
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn encoded_len(&self) -> usize {
        self.encoded_len
    }
    pub fn delta_count(&self) -> usize {
        self.records.iter().filter(|r| r.parent.is_some()).count()
    }

    pub fn insert(&mut self, src: &[u8]) -> io::Result<Digest> {
        if src.len() > MAX_CHUNK {
            return Err(bad("oversize FastCDC chunk"));
        }
        let id = Digest::of(src);
        if self.ids.contains_key(&id) {
            return Ok(id);
        }
        if self.records.len() == MAX_RECORDS {
            return Err(bad("pack record limit"));
        }
        self.prepare_bands()?;
        let signature = sketch(src);
        let compressed = zstd::bulk::compress(src, 3)?;
        let (mut payload, mut codec) = if compressed.len() < src.len() {
            (compressed, ZSTD)
        } else {
            (src.to_vec(), RAW)
        };
        let mut parent = None;
        let mut depth = 0;
        let mut tried = HashSet::new();
        if src.len() >= 8 {
            for (band, &(x, y)) in signature.iter().enumerate() {
                if let Some(&index) = self.bands.get(&(band, x, y)) {
                    if !tried.insert(index) {
                        continue;
                    }
                    let dictionary = self.decode(index)?;
                    let candidate =
                        zstd::bulk::Compressor::with_dictionary(3, &dictionary)?.compress(src)?;
                    if candidate.len() < payload.len() {
                        payload = candidate;
                        codec = ZSTD;
                        parent = Some(index);
                        depth = self.records[index].depth + 1;
                    }
                }
            }
        }
        let size = self.encoded_len + RECORD_HEADER + payload.len();
        if size > MAX_PACK {
            return Err(bad("pack byte limit"));
        }
        let index = self.records.len();
        self.records.push(Record {
            id,
            len: src.len(),
            parent,
            depth,
            codec,
            payload,
        });
        self.encoded_len = size;
        self.ids.insert(id, index);
        if depth < MAX_DEPTH && src.len() >= 8 {
            for (band, &(x, y)) in signature.iter().enumerate() {
                self.bands.insert((band, x, y), index);
            }
        }
        Ok(id)
    }

    fn prepare_bands(&mut self) -> io::Result<()> {
        if self.bands_ready {
            return Ok(());
        }
        let mut bands = HashMap::new();
        for (index, row) in self.records.iter().enumerate() {
            if row.len < 8 || row.depth == MAX_DEPTH {
                continue;
            }
            let bytes = self.decode(index)?;
            for (band, (x, y)) in sketch(&bytes).into_iter().enumerate() {
                bands.insert((band, x, y), index);
            }
        }
        self.bands = bands;
        self.bands_ready = true;
        Ok(())
    }

    fn decode(&self, index: usize) -> io::Result<Vec<u8>> {
        let row = &self.records[index];
        let decoded = match (row.codec, row.parent) {
            (RAW, None) => row.payload.clone(),
            (ZSTD, None) => zstd::bulk::decompress(&row.payload, row.len)?,
            (ZSTD, Some(parent)) => {
                let dictionary = self.decode(parent)?;
                zstd::bulk::Decompressor::with_dictionary(&dictionary)?
                    .decompress(&row.payload, row.len)?
            }
            _ => return Err(bad("invalid record codec")),
        };
        if decoded.len() != row.len || Digest::of(&decoded) != row.id {
            return Err(bad("chunk digest or length mismatch"));
        }
        Ok(decoded)
    }

    pub fn read(&self, id: Digest) -> io::Result<Vec<u8>> {
        let index = *self
            .ids
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "unknown content ID"))?;
        self.decode(index)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        for r in &self.records {
            out.extend_from_slice(r.id.to_string().as_bytes());
            out.extend_from_slice(&(r.len as u32).to_le_bytes());
            out.extend_from_slice(&r.parent.map_or(NO_PARENT, |p| p as u32).to_le_bytes());
            out.extend_from_slice(&(r.payload.len() as u32).to_le_bytes());
            out.push(r.codec);
            out.extend_from_slice(&r.payload);
        }
        out
    }

    /// Open a pack without decompressing records. The first subsequent insert
    /// reconstructs the sketch index from verified, eligible dictionaries.
    pub fn open(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_PACK {
            return Err(bad("oversize pack"));
        }
        let mut cursor = bytes;
        if take(&mut cursor, MAGIC.len())? != MAGIC {
            return Err(bad("wrong pack version"));
        }
        let n = number(&mut cursor)? as usize;
        if n > MAX_RECORDS || n > cursor.len() / RECORD_HEADER {
            return Err(bad("invalid record count"));
        }
        let mut pack = Self::default();
        for index in 0..n {
            let id = std::str::from_utf8(take(&mut cursor, 64)?)
                .map_err(|_| bad("invalid digest"))?
                .parse::<Digest>()?;
            let len = number(&mut cursor)? as usize;
            let base = number(&mut cursor)?;
            let stored = number(&mut cursor)? as usize;
            let codec = take(&mut cursor, 1)?[0];
            if len > MAX_CHUNK
                || stored > len
                || !matches!(codec, RAW | ZSTD)
                || (codec == RAW && (stored != len || base != NO_PARENT))
                || (codec == ZSTD && stored == 0)
            {
                return Err(bad("invalid compressed record"));
            }
            let parent = (base != NO_PARENT).then_some(base as usize);
            let depth = match parent {
                None => 0,
                Some(p) if p < index && pack.records[p].depth < MAX_DEPTH => {
                    pack.records[p].depth + 1
                }
                Some(_) => return Err(bad("invalid delta dependency")),
            };
            if pack.ids.insert(id, index).is_some() {
                return Err(bad("duplicate content ID"));
            }
            let payload = take(&mut cursor, stored)?.to_vec();
            pack.records.push(Record {
                id,
                len,
                parent,
                depth,
                codec,
                payload,
            });
        }
        if !cursor.is_empty() {
            return Err(bad("trailing pack data"));
        }
        pack.encoded_len = bytes.len();
        pack.bands_ready = false;
        Ok(pack)
    }
}

fn take<'a>(cursor: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (head, tail) = cursor
        .split_at_checked(n)
        .ok_or_else(|| bad("truncated pack"))?;
    *cursor = tail;
    Ok(head)
}
fn number(cursor: &mut &[u8]) -> io::Result<u32> {
    Ok(u32::from_le_bytes(take(cursor, 4)?.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dictionary() -> Vec<u8> {
        let mut seed = 73u64;
        (0..16384)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    }

    #[test]
    fn round_trip_and_dictionary_replacement() {
        let mut pack = Pack::default();
        let mut data = dictionary();
        let mut history = Vec::new();
        for i in 0..24 {
            data[521 + i * 67] ^= i as u8 + 1;
            let id = pack.insert(&data).unwrap();
            history.push((id, data.clone()));
        }
        assert!(pack.delta_count() >= 20);
        assert!(pack.records.iter().all(|r| r.depth <= MAX_DEPTH));
        let encoded = pack.encode();
        assert_eq!(pack.encoded_len(), encoded.len());
        let mut opened = Pack::open(&encoded).unwrap();
        for (id, expected) in &history {
            assert_eq!(opened.read(*id).unwrap(), *expected);
        }
        assert_eq!(opened.insert(&data).unwrap(), history.last().unwrap().0);
        data[17] ^= 0xee;
        assert_eq!(opened.insert(&data).unwrap(), pack.insert(&data).unwrap());
        assert_eq!(opened.encode(), pack.encode());
        let mut corrupt = encoded;
        corrupt[HEADER + RECORD_HEADER + 37] ^= 1;
        let bad_pack = Pack::open(&corrupt).unwrap();
        assert!(
            bad_pack.read(history[1].0).is_err(),
            "a modified base must invalidate its dependent"
        );
    }

    #[test]
    fn invalid_parents_and_lengths_fail_closed() {
        let mut p = Pack::default();
        let mut d = dictionary();
        let mut headers = vec![];
        for j in 0..4 {
            d[123 + j] += 1;
            headers.push(p.encoded_len());
            p.insert(&d).unwrap();
        }
        let encode = p.encode();
        for end in [0, 7, 11, HEADER + RECORD_HEADER, encode.len() - 1] {
            assert!(Pack::open(&encode[..end]).is_err());
        }
        for (i, base) in [(1, 1), (1, 2)] {
            let mut x = encode.clone();
            let start = headers[i] + 68;
            x[start..start + 4].copy_from_slice(&(base as u32).to_le_bytes());
            assert!(Pack::open(&x).is_err());
        }
        let mut deep = encode.clone();
        for i in 1..4 {
            let start = headers[i] + 68;
            deep[start..start + 4].copy_from_slice(&((i - 1) as u32).to_le_bytes());
        }
        assert!(Pack::open(&deep).is_err());
        let mut big = encode.clone();
        big[HEADER + 64..HEADER + 68].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Pack::open(&big).is_err());
        let mut tail = encode;
        tail.push(10);
        assert!(Pack::open(&tail).is_err());
        assert!(p.insert(&vec![0; MAX_CHUNK + 1]).is_err());
    }

    #[test]
    fn repeated_content_empty_and_chunk_boundaries() {
        let mut p = Pack::default();
        let empty = p.insert(&[]).unwrap();
        let input = include_bytes!("lib.rs").repeat(11);
        let ids: Vec<_> = chunks(&input)
            .map(|chunk| p.insert(chunk).unwrap())
            .collect();
        let count = p.len();
        for chunk in chunks(&input) {
            p.insert(chunk).unwrap();
        }
        assert_eq!(p.len(), count);
        let opened = Pack::open(&p.encode()).unwrap();
        let restored: Vec<u8> = ids
            .into_iter()
            .flat_map(|id| opened.read(id).unwrap())
            .collect();
        assert_eq!(restored, input);
        assert_eq!(opened.read(empty).unwrap(), []);
        assert!(opened.read(Digest::of(b"absent")).is_err());
    }
}
