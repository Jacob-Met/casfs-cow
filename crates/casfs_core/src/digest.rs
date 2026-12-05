//! Common verified I/O for the build-selected SHA-256 implementation.
use crate::ObjectId;
use std::io::{self, ErrorKind, Read, Write};

#[cfg(not(feature = "portable-sha256"))]
#[path = "digest/openssl.rs"]
mod backend;
#[cfg(feature = "portable-sha256")]
#[path = "digest/portable.rs"]
mod backend;
use backend::Digest;
pub(crate) use backend::{hash_bytes, BACKEND_NAME};

// SHA-256 appends the message length as a 64-bit bit count.
const MAX_MESSAGE_BYTES: u64 = u64::MAX / 8;

fn checked_length(prior: u64, additional: usize) -> io::Result<u64> {
    let total = u64::try_from(additional)
        .ok()
        .and_then(|n| prior.checked_add(n));
    total.filter(|&n| n <= MAX_MESSAGE_BYTES).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            "object exceeds the SHA-256 bit-length limit",
        )
    })
}

fn transfer_chunk(
    hash: &mut Digest,
    destination: &mut impl Write,
    count: u64,
    bytes: &[u8],
) -> io::Result<u64> {
    let next = checked_length(count, bytes.len())?;
    destination.write_all(bytes)?;
    hash.update(bytes)?;
    Ok(next)
}

/// Hash an explicitly selected sequence of byte slices with the same checked
/// length accounting and backend used for verified streaming I/O.
pub(crate) struct IncrementalHash {
    hash: Digest,
    bytes: u64,
}

impl IncrementalHash {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self { hash: Digest::new()?, bytes: 0 })
    }

    pub(crate) fn update(&mut self, part: &[u8]) -> io::Result<()> {
        self.bytes = transfer_chunk(&mut self.hash, &mut io::sink(), self.bytes, part)?;
        Ok(())
    }

    pub(crate) fn finish(self) -> io::Result<(ObjectId, u64)> {
        Ok((self.hash.finish()?, self.bytes))
    }
}

/// Hash exactly the bytes accepted by the destination, with a fixed transfer buffer.
pub(crate) fn transfer(
    mut source: impl Read,
    mut destination: impl Write,
) -> io::Result<(ObjectId, u64)> {
    let mut hash = Digest::new()?;
    let mut buffer = [0u8; 64 * 1024];
    let mut count = 0u64;
    loop {
        let size = match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => size,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        count = transfer_chunk(&mut hash, &mut destination, count, &buffer[..size])?;
    }
    Ok((hash.finish()?, count))
}

#[cfg(test)]
#[path = "digest/tests.rs"]
mod tests;
