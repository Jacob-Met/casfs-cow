use super::*;
use crate::manifest::Entry;

fn root_sidecar() -> io::Result<(Manifest, CheckpointSidecar)> {
    let manifest = Manifest::from_entries(0o755, Vec::new())?;
    let sidecar = CheckpointSidecar {
        source: WalIdentity {
            workspace: std::array::from_fn(|i| i as u8),
            epoch: std::array::from_fn(|i| 16 + i as u8),
            base: ObjectId([0x42; 32]),
        },
        last_seq: 0,
        valid_bytes: 84,
        sealed_prefix: ObjectId([0xa5; 32]),
        image_manifest: hash_bytes(&manifest.encode()?)?,
        next_ino: 13,
        rows: vec![CheckpointRow {
            kind: CheckpointKind::Directory, ino: 1, atime_ns: -9, mtime_ns: 0, ctime_ns: 93,
        }],
    };
    Ok((manifest, sidecar))
}

fn reseal(bytes: &mut [u8]) -> io::Result<()> {
    let digest_offset = bytes.len() - DIGEST_BYTES;
    let (body, sum) = bytes.split_at_mut(digest_offset);
    sum.copy_from_slice(&hash_bytes(body)?.0);
    Ok(())
}

#[test]
fn root_only_interoperability_vector_and_metadata_changes() -> io::Result<()> {
    let (manifest, mut sidecar) = root_sidecar()?;
    let bytes = sidecar.encode(&manifest)?;
    // Independent Python struct.pack big-endian fields and hashlib.sha256.
    assert_eq!(bytes.len(), 248);
    assert_eq!(sidecar.image_manifest.to_string(), "305083afbf096324ce9baf9a14c2781efc8901db149e4853d74ddfc07ea17403");
    assert_eq!(ObjectId(field(&bytes, 216)).to_string(), "9233390b767d86eb7a145b55d8bceb22e6d8d5bd9986b51dad2dd27acfd280f0");
    assert_eq!(hash_bytes(&bytes)?.to_string(), "0c3ad18486d9125321f53aafec608dd612ce01392f4772690ddbf88431ef8f89");
    assert_eq!(CheckpointSidecar::decode(&bytes, &manifest)?, sidecar);
    sidecar.rows[0].ctime_ns += 1;
    assert_ne!(bytes, sidecar.encode(&manifest)?);
    sidecar.rows[0].ctime_ns -= 1;
    sidecar.next_ino = u64::MAX;
    assert_ne!(bytes, sidecar.encode(&manifest)?);
    let different_root_mode = Manifest::from_entries(0o700, Vec::new())?;
    assert_eq!(CheckpointSidecar::decode(&bytes, &different_root_mode).unwrap_err().kind(), ErrorKind::InvalidData);
    Ok(())
}

#[test]
fn primary_order_skips_aliases_and_keeps_equal_content_inodes() -> io::Result<()> {
    let (_, mut sidecar) = root_sidecar()?;
    let entry = |path: &[u8], kind| Entry { path: path.to_vec(), kind };
    let regular = EntryKind::Regular { mode: 0o640, id: ObjectId([0x37;32]) };
    let manifest = Manifest::from_entries(0o755, vec![
        entry(b"a", regular.clone()),
        entry(b"b", EntryKind::Alias { primary: 0 }),
        entry(b"c", EntryKind::Symlink { mode: 0o777, target: vec![0xfe] }),
        entry(b"d", EntryKind::Alias { primary: 2 }),
        entry(b"e", regular),
        entry(&[255], EntryKind::Directory { mode: 0o700 }),
    ])?;
    sidecar.image_manifest = hash_bytes(&manifest.encode()?)?;
    for (kind, ino) in [(CheckpointKind::Regular, 12), (CheckpointKind::Symlink, 5),
                         (CheckpointKind::Regular, 7), (CheckpointKind::Directory, 3)] {
        sidecar.rows.push(CheckpointRow { kind, ino, atime_ns: i64::MIN, mtime_ns: i64::MAX, ctime_ns: 0 });
    }
    let good = sidecar.encode(&manifest)?;
    assert_eq!(CheckpointSidecar::decode(&good, &manifest)?, sidecar);
    for (offset, replacement) in [
        (HEADER_BYTES + ROW_BYTES, CheckpointKind::Symlink as u8),
        (HEADER_BYTES + ROW_BYTES + 15, 1), // duplicate root inode
        (HEADER_BYTES + ROW_BYTES + 15, 13), // exhausted next_ino bound
        (HEADER_BYTES + ROW_BYTES + 15, 0),
    ] {
        let mut bad = good.clone();
        bad[offset] = replacement;
        reseal(&mut bad)?;
        assert_eq!(CheckpointSidecar::decode(&bad, &manifest).unwrap_err().kind(), ErrorKind::InvalidData);
    }
    let last = sidecar.rows.pop().unwrap();
    assert_eq!(sidecar.encode(&manifest).unwrap_err().kind(), ErrorKind::InvalidInput);
    sidecar.rows.push(last);
    sidecar.rows.push(CheckpointRow { ino: 11, ..last });
    assert_eq!(sidecar.encode(&manifest).unwrap_err().kind(), ErrorKind::InvalidInput);
    Ok(())
}

#[test]
fn framing_reserved_fields_and_prefix_length_bounds() -> io::Result<()> {
    let (manifest, mut sidecar) = root_sidecar()?;
    let good = sidecar.encode(&manifest)?;
    for (i, replacement) in [(0,0),(9,2),(13,1),(172,1),(171,0),(168,255),
                             (176,7),(179,3),(191,2),(95,85),(87,1),(167,0)] {
        let mut bad = good.clone();
        bad[i] = replacement;
        reseal(&mut bad)?;
        assert_eq!(CheckpointSidecar::decode(&bad, &manifest).unwrap_err().kind(), ErrorKind::InvalidData);
    }
    for mut bad in [good[..100].to_vec(), good[..247].to_vec(), [good.as_slice(), &[0]].concat(), good.clone()] {
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(CheckpointSidecar::decode(&bad, &manifest).unwrap_err().kind(), ErrorKind::InvalidData);
    }
    for (seq, size) in [(1,145), (1,84+60+(1 << 20)), (1 << 24,64 << 30)] {
        sidecar.last_seq = seq;
        sidecar.valid_bytes = size;
        assert!(sidecar.encode(&manifest).is_ok());
    }
    for (seq, size) in [(1,144), (1,85+60+(1 << 20)), (u64::MAX,84), (1 << 24,(64 << 30)+1)] {
        sidecar.last_seq = seq;
        sidecar.valid_bytes = size;
        assert_eq!(sidecar.encode(&manifest).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(encoded_size(MAX_ROWS), Some(5_243_128));
    assert_eq!(encoded_size(MAX_ROWS + 1), None);
    Ok(())
}
