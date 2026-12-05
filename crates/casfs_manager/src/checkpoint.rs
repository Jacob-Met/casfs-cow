//! Inspect a detached checkpoint using only the two named input files.
use casfs_core::{
    checkpoint::{CheckpointKind, CheckpointRow, CheckpointSidecar, MAX_SIDECAR_BYTES},
    manifest::Manifest,
    ObjectId,
};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata, OpenOptions},
    io::{self, ErrorKind, Read},
    os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}, io::AsRawFd},
    path::Path,
};

const MAX_MANIFEST_BYTES: usize = 64 << 20;
const MAX_OUTPUT_ROWS: usize = 64;

struct Options {
    rows: usize,
    expected: Option<ObjectId>,
}

impl Options {
    fn parse(args: &[OsString]) -> io::Result<Self> {
        let mut rows = None;
        let mut expected = None;
        let pairs = args.chunks_exact(2);
        if !pairs.remainder().is_empty() {
            return Err(super::invalid("checkpoint option requires a value"));
        }
        for pair in pairs {
            match pair[0].to_str() {
                Some("--rows") if rows.is_none() => {
                    let value = pair[1].to_str()
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&n| n <= MAX_OUTPUT_ROWS)
                        .ok_or_else(|| super::invalid("checkpoint rows must be between 0 and 64"))?;
                    rows = Some(value);
                }
                Some("--expected-sidecar") if expected.is_none() => expected = Some(super::id(&pair[1])?),
                _ => return Err(super::invalid("unknown or duplicate checkpoint option")),
            }
        }
        Ok(Self { rows: rows.unwrap_or(0), expected })
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn stamp(m: &Metadata) -> (u64, i64, i64, i64, i64) {
    (m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
}

fn read_regular(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    // Pin the leaf before opening for I/O, so devices and FIFOs are never
    // opened for reading. A leaf symlink is pinned as a symlink and rejected.
    const O_PATH: i32 = 0x20_0000;
    const O_NOFOLLOW: i32 = 0x2_0000;
    let pin = OpenOptions::new().read(true).custom_flags(O_PATH | O_NOFOLLOW).open(path)?;
    let before = pin.metadata()?;
    if !before.is_file() {
        return Err(super::invalid("checkpoint inputs must be regular files"));
    }
    if before.len() > maximum as u64 {
        return Err(invalid_data("checkpoint input exceeds its size limit"));
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    let length = before.len() as usize;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(io::Error::other)?;
    bytes.resize(length, 0);
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0u8; 1])? != 0 || stamp(&file.metadata()?) != stamp(&before) {
        return Err(invalid_data("checkpoint input changed during reading"));
    }
    Ok(bytes)
}

fn load_manifest(path: &Path) -> io::Result<Manifest> {
    let bytes = read_regular(path, MAX_MANIFEST_BYTES)?;
    let manifest = Manifest::decode(&bytes)?;
    if manifest.encode()? != bytes {
        return Err(invalid_data("checkpoint image is not a canonical V1 manifest"));
    }
    Ok(manifest)
}

fn render_row(row: &CheckpointRow) -> String {
    let kind = match row.kind {
        CheckpointKind::Directory => "directory",
        CheckpointKind::Regular => "regular",
        CheckpointKind::Symlink => "symlink",
    };
    format!(
        r#"{{"kind":"{kind}","ino":"{}","atime_ns":"{}","mtime_ns":"{}","ctime_ns":"{}"}}"#,
        row.ino, row.atime_ns, row.mtime_ns, row.ctime_ns,
    )
}

pub(crate) fn info(sidecar_path: &Path, manifest_path: &Path, args: &[OsString]) -> io::Result<()> {
    let options = Options::parse(args)?;
    let bytes = read_regular(sidecar_path, MAX_SIDECAR_BYTES)?;
    let actual = ObjectId::try_of(&bytes)?;
    if options.expected.is_some_and(|id| id != actual) {
        return Err(invalid_data("full checkpoint sidecar digest differs from expected ID"));
    }
    let manifest = load_manifest(manifest_path)?;
    let sidecar = CheckpointSidecar::decode(&bytes, &manifest)?;
    if sidecar.encode(&manifest)? != bytes {
        return Err(invalid_data("checkpoint sidecar did not round-trip exactly"));
    }

    let rows: Vec<_> = sidecar.rows.iter().take(options.rows).map(render_row).collect();
    super::line(&format!(
        concat!(
            "{{\"schema\":\"casfs.checkpoint.info.v1\",\"sidecar_sha256\":\"{}\",",
            "\"image_manifest\":\"{}\",\"bytes\":{},\"row_count\":{},\"next_ino\":\"{}\",",
            "\"declared_source\":{{\"workspace\":\"{}\",\"epoch\":\"{}\",\"base_generation\":\"{}\",",
            "\"last_seq\":{},\"valid_bytes\":{},\"sealed_prefix\":\"{}\"}},",
            "\"checksum_verified\":true,\"manifest_binding_verified\":true,",
            "\"source_history_verified\":false,\"regular_payloads_verified\":false,",
            "\"expected_id_matched\":{},\"returned_rows\":{},\"rows\":[{}]}}"
        ),
        actual, sidecar.image_manifest, bytes.len(), sidecar.rows.len(), sidecar.next_ino,
        super::hex(OsStr::from_bytes(&sidecar.source.workspace)),
        super::hex(OsStr::from_bytes(&sidecar.source.epoch)), sidecar.source.base,
        sidecar.last_seq, sidecar.valid_bytes, sidecar.sealed_prefix,
        if options.expected.is_some() { "true" } else { "null" }, rows.len(), rows.join(","),
    ))
}
