use super::{hash_bytes, Digest};
use crate::ObjectId;
use std::io;

fn partitioned(input: &[u8], split: usize) -> io::Result<ObjectId> {
    let mut hash = Digest::new()?;
    hash.update(&input[..split])?;
    hash.update(&[])?;
    hash.update(&input[split..])?;
    hash.finish()
}

#[test]
fn standard_sha256_vectors() -> io::Result<()> {
    for (bytes, expected) in [
        (
            &b""[..],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            &b"abc"[..],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            &b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        assert_eq!(hash_bytes(bytes)?.to_string(), expected);
        for split in 0..=bytes.len() {
            assert_eq!(partitioned(bytes, split)?.to_string(), expected);
        }
    }
    let mut million = Digest::new()?;
    for _ in 0..1000 {
        million.update(&[b'a'; 1000])?;
    }
    assert_eq!(
        million.finish()?.to_string(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    Ok(())
}

#[test]
fn padding_and_transfer_boundaries_match_independent_digest_sequence() -> io::Result<()> {
    let input: Vec<u8> = (0..65538usize)
        .map(|i| (i.wrapping_mul(79) ^ (i >> 3)) as u8)
        .collect();
    let sizes = (0..=256).chain([511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537, 65538]);
    let mut answers = Vec::new();
    for size in sizes {
        let data = &input[..size];
        let one_shot = hash_bytes(data)?;
        let bounded_splits = (0..=size.min(130)).chain(size.saturating_sub(3)..=size);
        for split in bounded_splits {
            assert_eq!(
                partitioned(data, split)?,
                one_shot,
                "len {size}, split {split}"
            );
        }
        let mut streamed = Digest::new()?;
        for chunk in data.chunks(17) {
            streamed.update(chunk)?;
        }
        assert_eq!(streamed.finish()?, one_shot);
        answers.extend_from_slice(&one_shot.0);
    }
    // Python hashlib.sha256 over the concatenated binary SHA-256 digests
    // of the same prefixes in the order above (not their hexadecimal strings).
    assert_eq!(
        hash_bytes(&answers)?.to_string(),
        "9cb8076df64d9f7e33fe6582fcc00e1f0ce3cc19230f2cec679e6aad77e94d48"
    );
    Ok(())
}

#[test]
fn transfer_preserves_reader_and_writer_errors() {
    use std::io::{Read, Write};
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(5))
        }
    }
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(28))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        super::transfer(Broken, io::sink())
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
    assert_eq!(
        super::transfer(&b"xyz"[..], Broken)
            .unwrap_err()
            .raw_os_error(),
        Some(28)
    );
}

#[test]
fn message_length_rejects_the_first_unrepresentable_byte() -> io::Result<()> {
    use super::{checked_length, MAX_MESSAGE_BYTES};
    assert_eq!(checked_length(0, 0)?, 0);
    assert_eq!(checked_length(MAX_MESSAGE_BYTES - 1, 1)?, MAX_MESSAGE_BYTES);
    assert_eq!(checked_length(MAX_MESSAGE_BYTES, 0)?, MAX_MESSAGE_BYTES);
    for (prior, added) in [
        (MAX_MESSAGE_BYTES, 1usize),
        (MAX_MESSAGE_BYTES + 1, 0),
        (u64::MAX, 1),
    ] {
        assert_eq!(
            checked_length(prior, added).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    Ok(())
}

#[test]
fn rejected_transfer_chunk_preserves_writer_and_hash() -> io::Result<()> {
    let mut digest = Digest::new()?;
    let mut sink = Vec::new();
    super::transfer_chunk(&mut digest, &mut sink, 0, b"prefix")?;
    let err = super::transfer_chunk(&mut digest, &mut sink, super::MAX_MESSAGE_BYTES - 1, b"ab")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(sink, b"prefix");
    assert_eq!(digest.finish()?, hash_bytes(b"prefix")?);
    Ok(())
}
