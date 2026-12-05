//! Explicit local WAL inspection and restricted journaled writable sessions.
use casfs_core::{wal::{LockedWal, WalIdentity, WalLimits, WalSummary}, ObjectId, Store};
use std::{ffi::{OsStr, OsString}, fs::File, io::{self, Read}, path::Path, time::Instant};

struct Options {
    limits: WalLimits,
    workspace: Option<[u8; 16]>,
    epoch: Option<[u8; 16]>,
    max_logical_bytes: u64,
}

#[derive(Clone, Copy)]
enum Operation {
    Inspect,
    New,
    Resume,
    Export,
    Check,
}

fn decimal(value: &OsStr) -> io::Result<u64> {
    let s = value.to_str().ok_or_else(|| super::invalid("expected decimal WAL limit"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(super::invalid("expected decimal WAL limit"));
    }
    s.parse().map_err(|_| super::invalid("WAL limit overflow"))
}

fn identity(value: &OsStr) -> io::Result<[u8; 16]> {
    let s = value.to_str().ok_or_else(|| super::invalid("expected 32 hexadecimal identity digits"))?;
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(super::invalid("expected 32 hexadecimal identity digits"));
    }
    let mut out = [0; 16];
    for (at, item) in out.iter_mut().enumerate() {
        *item = u8::from_str_radix(&s[at * 2..at * 2 + 2], 16)
            .map_err(|_| super::invalid("invalid WAL identity"))?;
    }
    Ok(out)
}

impl Options {
    fn parse(args: &[OsString], operation: Operation) -> io::Result<Self> {
        let resume = matches!(operation, Operation::Resume | Operation::Export | Operation::Check);
        let mounting = !matches!(operation, Operation::Inspect);
        let pairs = args.chunks_exact(2);
        if !pairs.remainder().is_empty() {
            return Err(super::invalid("journal option requires a value"));
        }
        let mut out = Self {
            limits: WalLimits::default(), workspace: None, epoch: None,
            max_logical_bytes: 1 << 30,
        };
        let mut seen = [false; 6];
        for pair in pairs {
            let at = match pair[0].to_str() {
                Some("--wal-max-record-bytes") => 0,
                Some("--wal-max-bytes") => 1,
                Some("--wal-max-records") => 2,
                Some("--workspace") if resume => 3,
                Some("--epoch") if resume => 4,
                Some("--export-max-logical-bytes") if matches!(operation, Operation::Export) => 5,
                _ => return Err(super::invalid("unknown journal option")),
            };
            if seen[at] { return Err(super::invalid("duplicate journal option")); }
            seen[at] = true;
            match at {
                0 => out.limits.max_record_bytes = u32::try_from(decimal(&pair[1])?)
                    .map_err(|_| super::invalid("WAL body limit overflow"))?,
                1 => out.limits.max_journal_bytes = decimal(&pair[1])?,
                2 => out.limits.max_records = decimal(&pair[1])?,
                3 => out.workspace = Some(identity(&pair[1])?),
                4 => out.epoch = Some(identity(&pair[1])?),
                _ => out.max_logical_bytes = decimal(&pair[1])?,
            }
        }
        // Validate before touching a store, journal or mountpoint. The opaque
        // core body allows one byte; JED1 needs 59 bytes plus a nonempty write.
        let min_body = if mounting { 60 } else { 1 };
        if !(min_body..=1 << 20).contains(&out.limits.max_record_bytes)
            || !(84..=64u64 << 30).contains(&out.limits.max_journal_bytes)
            || out.limits.max_records > 1 << 24
            || out.max_logical_bytes > 64u64 << 30
        {
            return Err(super::invalid("unsupported WAL limits"));
        }
        if resume && (out.workspace.is_none() || out.epoch.is_none()) {
            return Err(super::invalid("journal operation requires --workspace and --epoch"));
        }
        Ok(out)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn identity_fields(value: WalIdentity) -> String {
    format!("\"workspace\":\"{}\",\"epoch\":\"{}\",\"base_generation\":\"{}\"",
        hex(&value.workspace), hex(&value.epoch), value.base)
}

pub(crate) fn inspect(path: &Path, args: &[OsString]) -> io::Result<()> {
    let options = Options::parse(args, Operation::Inspect)?;
    let s = LockedWal::inspect(path, options.limits)?;
    super::line(&format!(
        "{{\"schema\":\"casfs.wal.info.v1\",{},\"last_seq\":{},\"valid_bytes\":{},\"tail_bytes\":{},\"framing_complete\":{},\"transaction_semantics_checked\":false,\"limits\":{{\"max_record_bytes\":{},\"max_journal_bytes\":{},\"max_records\":{},\"record_bytes_scope\":\"opaque-body\"}}}}",
        identity_fields(s.identity), s.last_seq, s.valid_bytes, s.tail_bytes,
        s.tail_bytes == 0, options.limits.max_record_bytes,
        options.limits.max_journal_bytes, options.limits.max_records,
    ))
}

pub(crate) fn mount(path: &Path, base: ObjectId, point: &Path, upper: &Path,
                    journal: &Path, args: &[OsString], resume: bool) -> io::Result<()> {
    let started = Instant::now();
    let options = Options::parse(args, if resume { Operation::Resume } else { Operation::New })?;
    let (workspace, epoch) = if resume {
        (options.workspace.unwrap(), options.epoch.unwrap())
    } else {
        let mut bytes = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        (bytes[..16].try_into().unwrap(), bytes[16..].try_into().unwrap())
    };
    let store = Store::open(super::layout(path)?)?;
    let _pin = casfs_cli::gc::LivePin::new(path, &store, casfs_cli::gc::Root::Manifest(base))?;
    super::mounts::mount_journaled(path, store, point, upper, journal,
        WalIdentity { workspace, epoch, base }, options.limits, resume, started)
}

/// Export a fixed sealed prefix without taking ownership for new appends. A
/// detached V1 generation is useful independently of the retained WAL, but it
/// cannot carry the journal's live inode timestamps or sparse allocation.
pub(crate) fn export(path: &Path, base: ObjectId, upper: &Path, journal: &Path,
                     args: &[OsString]) -> io::Result<()> {
    let started = Instant::now();
    // Require both expected identities and validate every option before store
    // layout, private staging or any journal read is attempted.
    let options = Options::parse(args, Operation::Export)?;
    let identity = WalIdentity {
        workspace: options.workspace.unwrap(),
        epoch: options.epoch.unwrap(),
        base,
    };
    let store = Store::open(super::layout(path)?)?;
    let (manifest, summary) = super::mounts::export_journal(
        path, store.clone(), upper, journal, identity, options.limits, options.max_logical_bytes,
    )?;
    let entries = manifest.entries().len();
    // Storing or verifying may leave complete unreachable objects on failure.
    // No reference name is opened, repaired or published by this command.
    let generation = manifest.store(&store)?;
    let (objects, bytes) = super::references::verify_generation(&store, generation)?;
    super::line(&format!(
        "{{\"schema\":\"casfs.journal.export.v1\",{},\"generation\":\"{generation}\",\"last_seq\":{},\"valid_bytes\":{},\"tail_bytes\":{},\"entries\":{entries},\"verified_objects\":{objects},\"verified_bytes\":{bytes},\"journal_mutated\":false,\"references_published\":false,\"metadata_scope\":\"v1-content-mode-aliases\",\"limits\":{{\"max_logical_bytes\":{}}},\"elapsed_ns\":{}}}",
        identity_fields(summary.identity), summary.last_seq,
        summary.valid_bytes, summary.tail_bytes, options.max_logical_bytes,
        started.elapsed().as_nanos(),
    ))
}

/// Check typed operations in private scratch without exporting objects or
/// taking ownership for appends. Counts describe this reconstructed prefix;
/// untouched regular contents have not been verified against their digests.
pub(crate) fn check(path: &Path, base: ObjectId, upper: &Path, journal: &Path,
                    args: &[OsString]) -> io::Result<()> {
    let started = Instant::now();
    let options = Options::parse(args, Operation::Check)?;
    let identity = WalIdentity {
        workspace: options.workspace.unwrap(),
        epoch: options.epoch.unwrap(),
        base,
    };
    let store = Store::open(super::layout(path)?)?;
    let (counts, summary) = super::mounts::check_journal(
        path, store, upper, journal, identity, options.limits,
    )?;
    super::line(&format!(
        concat!(
            "{{\"schema\":\"casfs.journal.check.v1\",{},",
            "\"last_seq\":{},\"valid_bytes\":{},\"tail_bytes\":{},",
            "\"typed_replay_checked\":true,\"untouched_regular_payloads_verified\":false,",
            "\"journal_mutated\":false,\"objects_published\":false,\"references_published\":false,",
            "\"counts\":{{\"entries\":{},\"directory_entries\":{},\"regular_entries\":{},",
            "\"symlink_entries\":{},\"inodes\":{},\"regular_inodes\":{},\"symlink_inodes\":{},",
            "\"alias_entries\":{},\"logical_regular_bytes\":{}}},",
            "\"limits\":{{\"max_record_bytes\":{},\"max_journal_bytes\":{},\"max_records\":{}}},",
            "\"elapsed_ns\":{}}}"
        ),
        identity_fields(summary.identity), summary.last_seq, summary.valid_bytes, summary.tail_bytes,
        counts.entries, counts.directory_entries, counts.regular_entries, counts.symlink_entries,
        counts.inodes, counts.regular_inodes, counts.symlink_inodes, counts.alias_entries,
        counts.logical_regular_bytes, options.limits.max_record_bytes,
        options.limits.max_journal_bytes, options.limits.max_records, started.elapsed().as_nanos(),
    ))
}

pub(crate) fn event(event: &str, s: WalSummary, repaired: u64, fenced: bool,
                    mount_id: u64, source: &str, elapsed_ns: u128) -> String {
    format!(
        "{{\"schema\":\"casfs.journal.mount.v1\",\"event\":{}, {},\"pid\":{},\"mount_id\":{mount_id},\"source\":{},\"last_seq\":{},\"valid_bytes\":{},\"repaired_tail_bytes\":{repaired},\"fenced\":{fenced},\"durability_scope\":\"daemon-acknowledged-operations\",\"elapsed_ns\":{elapsed_ns}}}",
        super::quoted(event), identity_fields(s.identity), std::process::id(),
        super::quoted(source), s.last_seq, s.valid_bytes,
    )
}
