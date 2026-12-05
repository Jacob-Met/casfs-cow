//! Read-only root-directory diagnostics for explicitly selected paged roots.
use casfs_core::{
    paged::{DirRef, PageReadLimits, PageReceipt, PagedEntry, PagedKind, PagedTree},
    ObjectId, Store,
};
use std::{ffi::{OsStr, OsString}, io, num::NonZeroUsize, path::Path, time::Instant};

fn decimal(value: &OsStr) -> io::Result<u64> {
    let text = value.to_str().ok_or_else(|| super::invalid("expected decimal integer"))?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(super::invalid("expected decimal integer"));
    }
    text.parse().map_err(|_| super::invalid("decimal integer overflow"))
}

fn name(value: &OsStr) -> io::Result<Vec<u8>> {
    let text = value.to_str().ok_or_else(|| super::invalid("expected hexadecimal name"))?;
    if text.is_empty() || text.len() > 510 || text.len() % 2 != 0 {
        return Err(super::invalid("name must encode 1 through 255 bytes"));
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(super::invalid("expected hexadecimal name")),
    };
    let mut decoded = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        decoded.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    if decoded == b"." || decoded == b".." || decoded.contains(&0) || decoded.contains(&b'/') {
        return Err(super::invalid("name must be one ordinary directory component"));
    }
    Ok(decoded)
}

struct Options {
    limits: PageReadLimits,
    after: Option<Vec<u8>>,
    limit: NonZeroUsize,
}

impl Options {
    fn parse(args: &[OsString], list: bool) -> io::Result<Self> {
        let pairs = args.chunks_exact(2);
        if !pairs.remainder().is_empty() {
            return Err(super::invalid("paged option requires a value"));
        }
        let mut options = Self { limits: PageReadLimits::default(), after: None,
            limit: NonZeroUsize::new(128).unwrap() };
        let mut seen = [false; 4];
        for pair in pairs {
            let index = match pair[0].to_str() {
                Some("--page-max-objects") => 0,
                Some("--page-max-bytes") => 1,
                Some("--after-name") if list => 2,
                Some("--limit") if list => 3,
                _ => return Err(super::invalid("unknown paged option")),
            };
            if seen[index] { return Err(super::invalid("duplicate paged option")); }
            seen[index] = true;
            match index {
                0 => options.limits.max_objects = decimal(&pair[1])?,
                1 => options.limits.max_bytes = decimal(&pair[1])?,
                2 => options.after = Some(name(&pair[1])?),
                _ => {
                    let count = decimal(&pair[1])?;
                    if !(1..=128).contains(&count) {
                        return Err(super::invalid("paged list limit must be 1 through 128"));
                    }
                    options.limit = NonZeroUsize::new(count as usize).unwrap();
                }
            }
        }
        Ok(options)
    }
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn optional_name(value: Option<&[u8]>) -> String {
    value.map(|bytes| super::quoted(&hex(bytes))).unwrap_or_else(|| "null".into())
}
fn directory(value: &DirRef) -> String {
    format!("{{\"level\":{},\"top_page\":\"{}\",\"direct_entries\":{},\"direct_subdirs\":{}}}",
        value.level(), value.top(), value.direct_entries(), value.direct_subdirs())
}
fn receipt(value: PageReceipt) -> String {
    format!("{{\"objects\":{},\"encoded_bytes\":{}}}", value.objects, value.encoded_bytes)
}
fn entry(value: &PagedEntry) -> String {
    let detail = match &value.kind {
        PagedKind::File { object, len } => format!(
            "\"kind\":\"file\",\"object\":\"{object}\",\"declared_bytes\":{len}"),
        PagedKind::Directory(dir) => format!(
            "\"kind\":\"directory\",\"directory\":{}", directory(dir)),
        PagedKind::Symlink { object, len } => format!(
            "\"kind\":\"symlink\",\"object\":\"{object}\",\"declared_bytes\":{len}"),
    };
    format!("{{\"name_hex\":\"{}\",\"mode\":{},{detail}}}", hex(&value.name), value.mode)
}

pub(crate) fn execute(command: &str, path: &Path, generation: ObjectId, args: &[OsString]) -> io::Result<()> {
    let (requested, tail) = if command == "paged-lookup" {
        let (value, tail) = args.split_first().ok_or_else(|| super::invalid("paged lookup requires NAME_HEX"))?;
        (Some(name(value)?), tail)
    } else { (None, args) };
    let options = Options::parse(tail, command == "paged-list")?;
    let store = Store::open(super::layout(path)?)?;
    let started = Instant::now();
    let tree = PagedTree::open_local(&store, generation, options.limits)?;
    let opened = tree.open_receipt();
    let (schema, operation, detail) = match command {
        "paged-info" => ("casfs.paged.info.v1", None, String::new()),
        "paged-lookup" => {
            let name = requested.as_ref().unwrap();
            let result = tree.lookup(tree.root(), name)?;
            let found = result.value.is_some();
            let value = result.value.as_ref().map(entry).unwrap_or_else(|| "null".into());
            ("casfs.paged.lookup.v1", Some(result.receipt), format!(
                ",\"requested_name_hex\":\"{}\",\"found\":{found},\"entry\":{value}", hex(name)))
        }
        "paged-list" => {
            let result = tree.read_dir_after(tree.root(), options.after.as_deref(), options.limit)?;
            let batch = result.value;
            if batch.entries.len() > options.limit.get() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "paged list exceeded requested bound"));
            }
            let entries = batch.entries.iter().map(entry).collect::<Vec<_>>().join(",");
            ("casfs.paged.list.v1", Some(result.receipt), format!(
                ",\"after_name_hex\":{},\"next_after_name_hex\":{},\"limit\":{},\"entries\":[{entries}],\"eof\":{}",
                optional_name(options.after.as_deref()), optional_name(batch.last_name.as_deref()),
                options.limit.get(), batch.eof))
        }
        _ => return Err(super::invalid("unknown paged command")),
    };
    let mut total = opened;
    let operation_json = if let Some(value) = operation {
        total.objects = total.objects.checked_add(value.objects)
            .ok_or_else(|| super::invalid("page receipt object overflow"))?;
        total.encoded_bytes = total.encoded_bytes.checked_add(value.encoded_bytes)
            .ok_or_else(|| super::invalid("page receipt byte overflow"))?;
        format!(",\"operation_receipt\":{}", receipt(value))
    } else { String::new() };
    super::line(&format!("{{\"schema\":\"{schema}\",\"generation\":\"{generation}\",\"root_mode\":{},\"directory\":{},\"open_receipt\":{},\"total_receipt\":{},\"limits\":{{\"max_objects\":{},\"max_bytes\":{},\"scope\":\"each-operation\"}},\"elapsed_ns\":{},\"local_only\":true,\"complete_tree_verified\":false,\"payloads_checked\":false{operation_json}{detail}}}",
        tree.root_mode(), directory(tree.root()), receipt(opened), receipt(total),
        options.limits.max_objects, options.limits.max_bytes, started.elapsed().as_nanos()))
}

/// An explicit read-only paged mount. Validate all options before opening the
/// store, and retain the store for the complete borrowed foreground session.
pub(crate) fn mount(path: &Path, generation: ObjectId, point: &Path, args: &[OsString]) -> io::Result<()> {
    let started = Instant::now();
    let options = Options::parse(args, false)?;
    let store = Store::open(super::layout(path)?)?;
    let _pin = casfs_cli::gc::LivePin::new(path, &store, casfs_cli::gc::Root::Paged(generation))?;
    let metadata_started = Instant::now();
    let tree = PagedTree::open_local(&store, generation, options.limits)?;
    let metadata_open_ns = metadata_started.elapsed().as_nanos();
    super::mounts::mount_paged(path, tree, generation, point, options.limits, started, metadata_open_ns)
}
