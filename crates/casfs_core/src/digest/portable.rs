// SPDX-License-Identifier: Apache-2.0
//! SHA-256 constants and compression rounds standard FIPS 180-4 SHA-256
//! pulseguard-ipc-model 0.1.0, src/digest.rs (Apache-2.0), tree
//! 950939a9ed5427c237ca20a216b268edadba1d9b, source SHA-256
//! f2962cbfd3ec877e139bbd2158c51f7735480df001d8380bd1136f762100bd83.
//! CASFS adds bounded streaming, padding and binary output. This explicit
//! build option does not use OpenSSL providers.
use crate::ObjectId;
use std::io;

pub(crate) const BACKEND_NAME: &str = "portable-sha256";

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITIAL: [u32; 8] = [
    0x6a09e667u32,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
];

fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, b) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = *h;
    for i in 0..64 {
        let s = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let t = x
            .wrapping_add(s)
            .wrapping_add(choice)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s2 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        x = g;
        g = f;
        f = e;
        e = d.wrapping_add(t);
        d = c;
        c = b;
        b = a;
        a = t.wrapping_add(s2.wrapping_add(majority));
    }
    for (old, add) in h.iter_mut().zip([a, b, c, d, e, f, g, x]) {
        *old = old.wrapping_add(add)
    }
}

pub(super) struct Digest {
    state: [u32; 8],
    tail: [u8; 64],
    used: usize,
    bytes: u64,
}

impl Digest {
    fn empty() -> Self {
        Self {
            state: INITIAL,
            tail: [0; 64],
            used: 0,
            bytes: 0,
        }
    }

    pub(super) fn update(&mut self, mut input: &[u8]) -> io::Result<()> {
        let next = super::checked_length(self.bytes, input.len())?;
        self.bytes = next;
        if self.used != 0 {
            let n = (64 - self.used).min(input.len());
            self.tail[self.used..self.used + n].copy_from_slice(&input[..n]);
            self.used += n;
            if self.used < 64 {
                return Ok(());
            }
            compress(&mut self.state, &self.tail);
            self.used = 0;
            input = &input[n..];
        }
        let mut blocks = input.chunks_exact(64);
        for block in &mut blocks {
            compress(
                &mut self.state,
                block.try_into().expect("exact 64-byte chunk"),
            );
        }
        let rest = blocks.remainder();
        self.tail[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
        Ok(())
    }

    fn finalize(mut self) -> ObjectId {
        self.tail[self.used] = 0x80;
        self.tail[self.used + 1..].fill(0);
        if self.used >= 56 {
            compress(&mut self.state, &self.tail);
            self.tail = [0; 64];
        }
        self.tail[56..].copy_from_slice(&(self.bytes * 8).to_be_bytes());
        compress(&mut self.state, &self.tail);
        let mut result = [0; 32];
        for (word, out) in self.state.into_iter().zip(result.chunks_exact_mut(4)) {
            out.copy_from_slice(&word.to_be_bytes());
        }
        ObjectId(result)
    }

    pub(super) fn new() -> io::Result<Self> {
        Ok(Self::empty())
    }

    pub(super) fn finish(self) -> io::Result<ObjectId> {
        Ok(self.finalize())
    }
}

pub(crate) fn hash_bytes(input: &[u8]) -> io::Result<ObjectId> {
    let mut digest = Digest::empty();
    digest.update(input)?;
    Ok(digest.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::MAX_MESSAGE_BYTES;

    #[test]
    fn rejection_preserves_partial_block_and_compression_state() -> io::Result<()> {
        let mut digest = Digest::new()?;
        // The test injects only the accumulated length. A real prefix supplies
        // a noninitial chaining state and the correct tail alignment.
        digest.update(&[0x4d; 126])?;
        digest.bytes = MAX_MESSAGE_BYTES - 1;
        digest.update(b"x")?;
        assert_eq!(digest.used, 63);
        assert_eq!(digest.bytes, MAX_MESSAGE_BYTES);
        let snapshot = (digest.state, digest.tail, digest.used, digest.bytes);
        assert_eq!(
            digest.update(b"!").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            (digest.state, digest.tail, digest.used, digest.bytes),
            snapshot
        );
        digest.update(&[])?;
        assert_eq!(
            (digest.state, digest.tail, digest.used, digest.bytes),
            snapshot
        );
        // An accepted maximum byte count is safe to convert to bits in finalize.
        digest.finish()?;
        Ok(())
    }
}
