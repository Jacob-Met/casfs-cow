//! External public-codec consumer. Python supplies independent wire fixtures.
use casfs_core::checkpoint::{
    CheckpointKind, CheckpointRow, CheckpointSidecar, HEADER_BYTES, MAX_ROWS, MAX_SIDECAR_BYTES,
    ROW_BYTES,
};
use casfs_core::manifest::Manifest;
use casfs_core::wal::WalIdentity;
use casfs_core::ObjectId;
use std::{env, fs, io};

fn row(kind: CheckpointKind, ino: u64, atime_ns: i64, mtime_ns: i64, ctime_ns: i64) -> CheckpointRow {
    CheckpointRow { kind, ino, atime_ns, mtime_ns, ctime_ns }
}

fn build(manifest: &Manifest, mixed: bool) -> io::Result<CheckpointSidecar> {
    use CheckpointKind::{Directory, Regular, Symlink};
    let mut rows = vec![row(Directory, 1, i64::MIN, 0, i64::MAX)];
    if mixed {
        rows.extend([row(Regular, 90, 7, 3, -2), row(Directory, 11, -9, 1, 4),
                     row(Regular, 4, 7, 3, -2), row(Symlink, 57, 6, 6, 0),
                     row(Symlink, 7, 6, 6, 0)]);
    }
    Ok(CheckpointSidecar {
        source: WalIdentity {
            workspace: [0; 16], epoch: [0; 16],
            base: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".parse()?,
        },
        last_seq: 0, valid_bytes: 84,
        sealed_prefix: "1aba04dac1bfca257bda1e96b51761b056a2dea807d6dd2e6fff59d2e23bbb87".parse()?,
        image_manifest: ObjectId::of(&manifest.encode()?),
        next_ino: if mixed { 200 } else { 2 }, rows,
    })
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(io::Error::other("expected OP SIDECAR MANIFEST"));
    }
    assert_eq!((HEADER_BYTES, ROW_BYTES, MAX_ROWS, MAX_SIDECAR_BYTES), (176,40,131073,5243128));
    let raw = fs::read(&args[1])?;
    let manifest = Manifest::decode(&fs::read(&args[2])?)?;
    let op = args[0].as_str();
    let mut image = match op {
        "construct-empty" => build(&manifest, false)?,
        "construct-mixed" => build(&manifest, true)?,
        _ => CheckpointSidecar::decode(&raw, &manifest)?,
    };
    match op {
        "construct-empty" | "construct-mixed" | "roundtrip" => {}
        "encode-root" => image.rows[0].ino = 2,
        "encode-kind" => image.rows[1].kind = CheckpointKind::Symlink,
        "encode-duplicate" => image.rows[1].ino = 1,
        "encode-next" => image.next_ino = 90,
        "encode-missing" => { image.rows.pop(); }
        "encode-extra" => { image.rows.push(image.rows[0]); }
        "encode-manifest" => image.image_manifest = ObjectId::of(b"wrong manifest"),
        "encode-byte-count" => image.valid_bytes = 83,
        "encode-seq" => image.last_seq = 1 << 25,
        _ => return Err(io::Error::other("unknown fixture operation")),
    }
    let bytes = image.encode(&manifest)?;
    assert!(bytes == raw, "encoded bytes differ from independent fixture");
    assert!(CheckpointSidecar::decode(&bytes, &manifest)? == image, "decoded fields differ");
    println!("OK {} {} {} {}", casfs_core::digest_backend_name(), ObjectId::of(&bytes), bytes.len(), image.rows.len());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ERR {:?}", error.kind());
        std::process::exit(1);
    }
}
