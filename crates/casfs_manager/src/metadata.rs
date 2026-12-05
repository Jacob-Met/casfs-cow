//! Explicit eager metadata budgets and measured startup work.
use casfs_core::{
    manifest::{Manifest, MetadataReadLimits},
    ObjectId, Store,
};
use std::{ffi::{OsStr, OsString}, io, time::Instant};

#[derive(Default)]
pub(crate) struct BudgetOptions {
    object: Option<u64>,
    history: Option<u64>,
}

impl BudgetOptions {
    /// Return false only for an option owned by another parser.
    pub(crate) fn consume(&mut self, flag: &OsStr, value: &OsStr) -> io::Result<bool> {
        let defaults = MetadataReadLimits::default();
        let (slot, ceiling) = match flag.to_str() {
            Some("--metadata-object-bytes") => (&mut self.object, defaults.max_object_bytes),
            Some("--metadata-history-bytes") => (&mut self.history, defaults.max_history_bytes),
            _ => return Ok(false),
        };
        if slot.is_some() {
            return Err(super::invalid("duplicate metadata byte budget"));
        }
        let text = value.to_str().ok_or_else(|| super::invalid("metadata budget must be decimal bytes"))?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(super::invalid("metadata budget must be decimal bytes"));
        }
        let bytes: u64 = text.parse().map_err(|_| super::invalid("metadata byte budget overflow"))?;
        if bytes > ceiling {
            return Err(super::invalid("metadata budget exceeds the format ceiling"));
        }
        *slot = Some(bytes);
        Ok(true)
    }

    pub(crate) fn limits(&self) -> MetadataReadLimits {
        let defaults = MetadataReadLimits::default();
        MetadataReadLimits {
            max_object_bytes: self.object.unwrap_or(defaults.max_object_bytes),
            max_history_bytes: self.history.unwrap_or(defaults.max_history_bytes),
        }
    }

    pub(crate) fn parse(args: &[OsString]) -> io::Result<MetadataReadLimits> {
        let pairs = args.chunks_exact(2);
        if !pairs.remainder().is_empty() {
            return Err(super::invalid("metadata budget requires a byte count"));
        }
        let mut options = Self::default();
        for pair in pairs {
            if !options.consume(&pair[0], &pair[1])? {
                return Err(super::invalid("unknown metadata option"));
            }
        }
        Ok(options.limits())
    }
}

/// Encoded bytes are unique generation object bytes authenticated by one load;
/// they are not process memory, total syscalls, or allocated filesystem bytes.
pub(crate) struct Receipt {
    objects: usize,
    encoded_bytes: u64,
    entries: usize,
    elapsed_ns: u128,
    limits: MetadataReadLimits,
}

impl Receipt {
    pub(crate) fn json(&self) -> String {
        format!("{{\"objects\":{},\"encoded_bytes\":{},\"entries\":{},\"elapsed_ns\":{},\"max_object_bytes\":{},\"max_history_bytes\":{},\"eager\":true,\"regular_payloads_requested\":false}}",
            self.objects, self.encoded_bytes, self.entries, self.elapsed_ns,
            self.limits.max_object_bytes, self.limits.max_history_bytes)
    }

    pub(crate) fn startup(&self, generation: ObjectId, elapsed_ns: u128,
        mount_preflight_ns: u128, overlay_construct_ns: u128, fuse_control_ready_ns: u128) -> String {
        format!("{{\"schema\":\"casfs.mount.startup.v1\",\"phase\":\"ready\",\"generation\":\"{generation}\",\"daemon_pid\":{},\"elapsed_ns\":{elapsed_ns},\"mount_preflight_ns\":{mount_preflight_ns},\"overlay_construct_ns\":{overlay_construct_ns},\"fuse_control_ready_ns\":{fuse_control_ready_ns},\"metadata\":{}}}",
            std::process::id(), self.json())
    }
}

pub(crate) fn load(store: &Store, generation: ObjectId, limits: MetadataReadLimits) -> io::Result<(Manifest, Receipt)> {
    let started = Instant::now();
    let loaded = Manifest::load_bounded(store, generation, limits)?;
    let elapsed_ns = started.elapsed().as_nanos();
    let receipt = Receipt {
        objects: loaded.generations.len(),
        encoded_bytes: loaded.encoded_bytes,
        entries: loaded.manifest.entries().len(),
        elapsed_ns,
        limits,
    };
    Ok((loaded.manifest, receipt))
}

pub(crate) fn inspect(store: &Store, generation: ObjectId, args: &[OsString]) -> io::Result<()> {
    let (_, receipt) = load(store, generation, BudgetOptions::parse(args)?)?;
    super::line(&format!("{{\"schema\":\"casfs.metadata.v1\",\"generation\":\"{generation}\",\"metadata\":{}}}", receipt.json()))
}
