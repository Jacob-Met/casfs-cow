//! Concrete systemd units. Generation does not enable or start any host service.
use casfs_core::{manifest::Manifest, ObjectId, Store};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
};

fn argument(path: &Path, command: bool) -> String {
    let mut text = String::from("\"");
    for byte in path.as_os_str().as_bytes() {
        match *byte {
            b'%' => text.push_str("%%"),
            b'$' if command => text.push_str("$$"),
            b'\\' => text.push_str("\\\\"),
            b'\"' => text.push_str("\\\""),
            32..=126 => text.push(*byte as char),
            value => text.push_str(&format!("\\x{value:02x}")),
        }
    }
    text.push('"');
    text
}

fn same_existing(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20800)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(super::invalid("unit output must be a regular file"));
    }
    let mut actual = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    if actual != expected {
        return Err(super::invalid(
            "existing unit differs; refusing to overwrite it",
        ));
    }
    Ok(false)
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if fs::symlink_metadata(path).is_ok() {
        return same_existing(path, bytes);
    }
    let directory = super::parent(path);
    let temporary: PathBuf = directory.join(format!(".casfs-unit-{}.partial", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temporary)?;
    let _cleanup = super::Cleanup(Some(temporary.clone()));
    file.write_all(bytes)?;
    file.sync_all()?;
    match fs::hard_link(&temporary, path) {
        Ok(()) => {
            File::open(directory)?.sync_all()?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => same_existing(path, bytes),
        Err(error) => Err(error),
    }
}

pub(crate) fn generate(
    store_path: &Path,
    generation: ObjectId,
    point: &Path,
    upper: &Path,
    output: &Path,
) -> io::Result<bool> {
    let store_path = store_path.canonicalize()?;
    let store = Store::open(super::layout(&store_path)?)?;
    Manifest::load(&store, generation)?;
    super::dir(point)?;
    super::dir(upper)?;
    let point = point.canonicalize()?;
    let upper = upper.canonicalize()?;
    let directory = super::parent(output).canonicalize()?;
    let name = output
        .file_name()
        .ok_or_else(|| super::invalid("service filename required"))?;
    let raw = name.as_bytes();
    if raw.len() <= 8
        || !raw.ends_with(b".service")
        || !raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
    {
        return Err(super::invalid("concrete ASCII .service filename required"));
    }
    let output = directory.join(name);
    for root in [&store_path, &point, &upper] {
        if output.starts_with(root) {
            return Err(super::invalid(
                "unit output must be outside store, mountpoint and upper",
            ));
        }
    }
    let binary = env::current_exe()?.canonicalize()?;
    if binary
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|b| b"\"'\\".contains(b) || *b < 32 || *b == 127)
    {
        return Err(super::invalid(
            "systemd executable path contains unsupported quote, backslash or control bytes",
        ));
    }
    let text = format!(
        "[Unit]\nDescription=CASFS ephemeral workspace\nAfter=local-fs.target\nRequiresMountsFor={} {} {}\nStartLimitIntervalSec=30s\nStartLimitBurst=3\n\n[Service]\nType=exec\nExecStart={} mount {} {} {} {}\nExecStopPost={} reap {} {}\nKillSignal=SIGTERM\nKillMode=control-group\nTimeoutStopSec=15s\nRestart=on-failure\nRestartSec=2s\n\n[Install]\nWantedBy=default.target\n",
        argument(&store_path, false), argument(&point, false), argument(&upper, false),
        argument(&binary, false), argument(&store_path, true), generation,
        argument(&point, true), argument(&upper, true),
        argument(&binary, false), argument(&point, true), argument(&upper, true));
    let changed = publish(&output, text.as_bytes())?;
    super::line(&format!(
        "{{\"schema\":\"casfs.service-unit.v1\",\"generation\":\"{generation}\",\"unit_path_hex\":{},\"executable_hex\":{},\"changed\":{changed}}}",
        super::quoted(&super::hex(output.as_os_str())),
        super::quoted(&super::hex(binary.as_os_str()))))?;
    Ok(true)
}
