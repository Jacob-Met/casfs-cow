//! Systematic (14,10) Reed-Solomon stripes for immutable pack bytes. A trusted
//! manifest supplies per-shard SHA-256 digests, converting detected corruption
//! into located erasures. All recovered shards and the original payload are
//! authenticated before an in-place repair is published.
use sha2::{Digest as _, Sha256};

pub const DATA: usize = 10;
pub const PARITY: usize = 4;
pub const TOTAL: usize = DATA + PARITY;
pub type Id = [u8; 32];
pub type Shards = [Option<Vec<u8>>; TOTAL];
const MAGIC: &[u8; 8] = b"CASRS104";
const RECORD_SIZE: usize = 8 + 8 + 32 + 32 * TOTAL;
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidManifest,
    ManifestMismatch,
    TooFewVerifiedShards(Report),
    ReconstructionMismatch(usize),
    PayloadMismatch,
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Report {
    /// A set bit identifies a shard that was absent when reading began.
    pub missing: u16,
    /// A set bit identifies a supplied shard with the wrong size or digest.
    pub corrupt: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    len: usize,
    payload: Id,
    digests: [Id; TOTAL],
}
impl Manifest {
    pub fn payload_len(&self) -> usize {
        self.len
    }
    pub fn shard_len(&self) -> usize {
        self.len.div_ceil(DATA)
    }
    pub fn payload_id(&self) -> Id {
        self.payload
    }
    pub fn shard_ids(&self) -> &[Id; TOTAL] {
        &self.digests
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RECORD_SIZE);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&(self.len as u64).to_le_bytes());
        b.extend_from_slice(&self.payload);
        for id in &self.digests {
            b.extend_from_slice(id);
        }
        b
    }
    pub fn id(&self) -> Id {
        hash(&self.encode())
    }
    /// The expected manifest ID comes from the trusted parent object.
    pub fn open(bytes: &[u8], expected: Id) -> Result<Self, Error> {
        if bytes.len() != RECORD_SIZE || &bytes[..8] != MAGIC {
            return Err(Error::InvalidManifest);
        }
        if hash(bytes) != expected {
            return Err(Error::ManifestMismatch);
        }
        let len = usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
            .map_err(|_| Error::InvalidManifest)?;
        let payload = bytes[16..48].try_into().unwrap();
        let digests = std::array::from_fn(|i| bytes[48 + i * 32..80 + i * 32].try_into().unwrap());
        Ok(Self {
            len,
            payload,
            digests,
        })
    }
}

const fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    while b != 0 {
        if b & 1 != 0 {
            out ^= a;
        }
        let top = a & 0x80 != 0;
        a <<= 1;
        if top {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    out
}
const fn inverse(a: u8) -> u8 {
    assert!(a != 0);
    let mut x = a;
    let mut n = 254;
    let mut out = 1;
    while n != 0 {
        if n & 1 != 0 {
            out = multiply(out, x);
        }
        x = multiply(x, x);
        n >>= 1;
    }
    out
}
const fn generator() -> [[u8; DATA]; TOTAL] {
    // Disjoint x=10..13 and y=0..9 make every square minor of this Cauchy
    // parity block invertible. Any ten rows of [I; C] therefore span the data.
    let mut g = [[0; DATA]; TOTAL];
    let mut i = 0;
    while i < TOTAL {
        let mut j = 0;
        while j < DATA {
            g[i][j] = if i < DATA {
                (i == j) as u8
            } else {
                inverse((i ^ j) as u8)
            };
            j += 1;
        }
        i += 1;
    }
    g
}
const GEN: [[u8; DATA]; TOTAL] = generator();

const fn nibble_tables() -> [[[u8; 16]; 2]; 256] {
    let mut t = [[[0; 16]; 2]; 256];
    let mut c = 0;
    while c < 256 {
        let mut x = 0;
        while x < 16 {
            t[c][0][x] = multiply(c as u8, x as u8);
            t[c][1][x] = multiply(c as u8, (x << 4) as u8);
            x += 1;
        }
        c += 1;
    }
    t
}
static NIBBLES: [[[u8; 16]; 2]; 256] = nibble_tables();

#[derive(Clone, Copy)]
struct Kernel {
    avx2: bool,
}
impl Kernel {
    fn native() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self {
                avx2: std::is_x86_feature_detected!("avx2"),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self { avx2: false }
        }
    }
    fn add(self, dst: &mut [u8], src: &[u8], coef: u8) {
        assert_eq!(dst.len(), src.len());
        if coef == 0 {
            return;
        }
        if coef == 1 {
            for (d, s) in dst.iter_mut().zip(src) {
                *d ^= *s;
            }
            return;
        }
        let t = &NIBBLES[coef as usize];
        #[cfg(target_arch = "x86_64")]
        if self.avx2 {
            // Runtime feature check and equal, nonaliasing Rust slices establish
            // the intrinsic requirements. The vector loop leaves a scalar tail.
            let done = unsafe { vector_add(dst, src, t) };
            scalar_add(&mut dst[done..], &src[done..], t);
            return;
        }
        scalar_add(dst, src, t);
    }
}
fn scalar_add(dst: &mut [u8], src: &[u8], t: &[[u8; 16]; 2]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= t[0][(s & 15) as usize] ^ t[1][(s >> 4) as usize];
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn vector_add(dst: &mut [u8], src: &[u8], t: &[[u8; 16]; 2]) -> usize {
    use std::arch::x86_64::*;
    let lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(t[0].as_ptr().cast()));
    let hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(t[1].as_ptr().cast()));
    let mask = _mm256_set1_epi8(15);
    let end = src.len() / 32 * 32;
    for i in (0..end).step_by(32) {
        let v = _mm256_loadu_si256(src.as_ptr().add(i).cast());
        let a = _mm256_shuffle_epi8(lo, _mm256_and_si256(v, mask));
        let b = _mm256_shuffle_epi8(hi, _mm256_and_si256(_mm256_srli_epi16::<4>(v), mask));
        let p = dst.as_mut_ptr().add(i).cast();
        _mm256_storeu_si256(
            p,
            _mm256_xor_si256(_mm256_loadu_si256(p), _mm256_xor_si256(a, b)),
        );
    }
    end
}

pub fn encode(data: &[u8]) -> (Manifest, Shards) {
    encode_with(data, Kernel::native())
}
fn encode_with(data: &[u8], k: Kernel) -> (Manifest, Shards) {
    let width = data.len().div_ceil(DATA);
    let mut bytes: [Vec<u8>; TOTAL] = std::array::from_fn(|_| vec![0; width]);
    if width != 0 {
        for (row, src) in bytes[..DATA].iter_mut().zip(data.chunks(width)) {
            row[..src.len()].copy_from_slice(src);
        }
    }
    let (systematic, parity) = bytes.split_at_mut(DATA);
    for (row, out) in GEN[DATA..].iter().zip(parity) {
        for (coef, input) in row.iter().zip(systematic.iter()) {
            k.add(out, input, *coef);
        }
    }
    let manifest = Manifest {
        len: data.len(),
        payload: hash(data),
        digests: std::array::from_fn(|i| hash(&bytes[i])),
    };
    (manifest, bytes.map(Some))
}

fn inverse_basis(rows: &[usize; DATA]) -> [[u8; DATA]; DATA] {
    let mut a = [[0u8; DATA * 2]; DATA];
    for i in 0..DATA {
        a[i][..DATA].copy_from_slice(&GEN[rows[i]]);
        a[i][DATA + i] = 1;
    }
    for col in 0..DATA {
        let pivot = (col..DATA)
            .find(|&r| a[r][col] != 0)
            .expect("Cauchy MDS basis");
        a.swap(col, pivot);
        let scale = inverse(a[col][col]);
        for x in &mut a[col] {
            *x = multiply(*x, scale);
        }
        let pivot_row = a[col];
        for (i, row) in a.iter_mut().enumerate() {
            if i != col {
                let f = row[col];
                if f != 0 {
                    for (dst, src) in row.iter_mut().zip(pivot_row) {
                        *dst ^= multiply(f, src);
                    }
                }
            }
        }
    }
    std::array::from_fn(|i| a[i][DATA..].try_into().unwrap())
}

/// Verify and read an entire stripe, healing all located erasures in place.
/// More than four losses and failed verification leave every input unchanged.
pub fn read(manifest: &Manifest, shards: &mut Shards) -> Result<(Vec<u8>, Report), Error> {
    read_with(manifest, shards, Kernel::native())
}
fn read_with(m: &Manifest, shards: &mut Shards, k: Kernel) -> Result<(Vec<u8>, Report), Error> {
    let width = m.shard_len();
    let mut report = Report::default();
    let mut survivors = Vec::with_capacity(TOTAL);
    for (i, shard) in shards.iter().enumerate() {
        match shard {
            None => report.missing |= 1 << i,
            Some(b) if b.len() != width || hash(b) != m.digests[i] => report.corrupt |= 1 << i,
            Some(_) => survivors.push(i),
        }
    }
    if survivors.len() < DATA {
        return Err(Error::TooFewVerifiedShards(report));
    }
    let losses = report.missing | report.corrupt;
    let mut recovered: [Option<Vec<u8>>; TOTAL] = std::array::from_fn(|_| None);
    if losses != 0 {
        let basis: &[usize; DATA] = survivors[..DATA].try_into().unwrap();
        let inverse = inverse_basis(basis);
        for dst in 0..TOTAL {
            if losses & (1 << dst) != 0 {
                let mut out = vec![0; width];
                for (col, &src) in basis.iter().enumerate() {
                    let coef =
                        (0..DATA).fold(0, |acc, j| acc ^ multiply(GEN[dst][j], inverse[j][col]));
                    k.add(&mut out, shards[src].as_deref().unwrap(), coef);
                }
                if hash(&out) != m.digests[dst] {
                    return Err(Error::ReconstructionMismatch(dst));
                }
                recovered[dst] = Some(out);
            }
        }
    }
    let mut payload = Vec::with_capacity(m.len);
    for i in 0..DATA {
        let b = recovered[i]
            .as_ref()
            .or(shards[i].as_ref())
            .expect("ten verified data extents");
        let n = width.min(m.len - payload.len());
        payload.extend_from_slice(&b[..n]);
    }
    if hash(&payload) != m.payload {
        return Err(Error::PayloadMismatch);
    }
    for (slot, repair) in shards.iter_mut().zip(recovered) {
        if repair.is_some() {
            *slot = repair;
        }
    }
    Ok((payload, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn data(n: usize) -> Vec<u8> {
        let mut q = 0x735843afd1982be1u64;
        (0..n)
            .map(|_| {
                q ^= q << 13;
                q ^= q >> 7;
                q ^= q << 17;
                q as u8
            })
            .collect()
    }

    #[test]
    fn all_located_loss_patterns() {
        let blob = data(713);
        let (m, original) = encode(&blob);
        let mut masks = 0;
        for mask in 0u16..1 << TOTAL {
            if mask.count_ones() > PARITY as u32 {
                continue;
            }
            masks += 1;
            for mode in 0..3 {
                let mut shards = original.clone();
                let mut expected = Report::default();
                for (i, slot) in shards.iter_mut().enumerate() {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    if mode == 0 || mode == 2 && i % 2 == 0 {
                        *slot = None;
                        expected.missing |= 1 << i;
                    } else {
                        let bytes = slot.as_mut().unwrap();
                        let pos = (i * 31 + mode) % bytes.len();
                        bytes[pos] ^= 0x80;
                        expected.corrupt |= 1 << i;
                    }
                }
                let (rebuilt, report) = read(&m, &mut shards).unwrap();
                assert_eq!(report, expected);
                assert_eq!(rebuilt, blob);
                assert_eq!(shards, original);
            }
        }
        assert_eq!(masks, 1471);
        println!("all {masks} subsets of 0..=4 losses passed missing, corrupt and mixed modes");
    }

    #[test]
    fn insufficient_and_invalid_evidence_are_transactional() {
        let blob = data(1024);
        let (m, original) = encode(&blob);
        let mut shards = original.clone();
        shards[0] = None;
        shards[2] = None;
        shards[7] = Some(vec![]);
        shards[8].as_mut().unwrap()[0] ^= 1;
        shards[13] = None;
        let before = shards.clone();
        assert_eq!(
            read(&m, &mut shards),
            Err(Error::TooFewVerifiedShards(Report {
                missing: 1 | 4 | (1 << 13),
                corrupt: (1 << 7) | (1 << 8)
            }))
        );
        assert_eq!(shards, before);
        let mut damaged = original.clone();
        damaged[3] = None;
        damaged[12] = None;
        let saved = damaged.clone();
        let mut wrong = m.clone();
        wrong.digests[12] = hash(b"incorrect parity extent");
        assert_eq!(
            read(&wrong, &mut damaged),
            Err(Error::ReconstructionMismatch(12))
        );
        assert_eq!(damaged, saved);
        let mut wrong = m.clone();
        wrong.payload = hash(b"different pack");
        assert_eq!(read(&wrong, &mut damaged), Err(Error::PayloadMismatch));
        assert_eq!(damaged, saved);
        let mut bytes = m.encode();
        assert_eq!(Manifest::open(&bytes, m.id()), Ok(m.clone()));
        bytes[81] ^= 1;
        assert_eq!(Manifest::open(&bytes, m.id()), Err(Error::ManifestMismatch));
        assert_eq!(
            Manifest::open(&bytes[..17], m.id()),
            Err(Error::InvalidManifest)
        );
    }

    #[test]
    fn polynomial_oracle_and_vector_tails() {
        // Independent carryless polynomial product followed by long division.
        fn oracle(a: u8, b: u8) -> u8 {
            let mut p = 0u16;
            for n in 0..8 {
                if (b >> n) & 1 != 0 {
                    p ^= (a as u16) << n;
                }
            }
            for n in (8..=14).rev() {
                if p & (1 << n) != 0 {
                    p ^= 0x11du16 << (n - 8);
                }
            }
            p as u8
        }
        let src = (0..=255).collect::<Vec<u8>>();
        for coeff in 0..=255 {
            let mut out = vec![0x97; 256];
            Kernel::native().add(&mut out, &src, coeff);
            for (i, &v) in out.iter().enumerate() {
                assert_eq!(v, 0x97 ^ oracle(coeff, i as u8));
            }
        }
        for n in [0, 1, 9, 10, 11, 299, 310, 319, 320, 321, 333, 641, 9999] {
            let blob = data(n);
            let (m, mut a) = encode(&blob);
            let (sm, b) = encode_with(&blob, Kernel { avx2: false });
            assert_eq!(m, sm);
            assert_eq!(a, b);
            for i in [0, 4, 10, 13] {
                a[i] = None;
            }
            assert_eq!(read(&m, &mut a).unwrap().0, blob);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn matched_native_portable_timings() {
        use std::{hint::black_box, time::Instant};
        let blob = data((1 << 20) + 11);
        let native = Kernel::native();
        let portable = Kernel { avx2: false };
        let (m, baseline) = encode_with(&blob, portable);
        let mut times: [Vec<(u128, u128)>; 2] = [vec![], vec![]];
        for _ in 0..5 {
            for case in [0, 1, 1, 0] {
                let k = if case == 0 { portable } else { native };
                let t = Instant::now();
                let (m2, mut shards) = encode_with(black_box(&blob), k);
                let enc = t.elapsed().as_nanos();
                assert_eq!(m2, m);
                assert_eq!(shards, baseline);
                for i in [0, 4, 7, 12] {
                    shards[i] = None;
                }
                let t = Instant::now();
                let (out, _) = read_with(&m, &mut shards, k).unwrap();
                let dec = t.elapsed().as_nanos();
                assert_eq!(out, blob);
                assert_eq!(shards, baseline);
                times[case].push((enc, dec));
            }
        }
        for (label, pairs) in ["portable", "runtime-selected"].into_iter().zip(&times) {
            let mut e = pairs.iter().map(|p| p.0).collect::<Vec<_>>();
            let mut d = pairs.iter().map(|p| p.1).collect::<Vec<_>>();
            e.sort_unstable();
            d.sort_unstable();
            println!("{label} AVX2-supported={} 1 MiB+11 complete SHA checked ABBA median encode={} us four-loss read+repair={} us",native.avx2,(e[4]+e[5])/2000,(d[4]+d[5])/2000);
        }
    }
}
