//! Local immutable-origin hydration with explicit metadata-only seeding.
use casfs_core::{manifest::{Manifest, MetadataReadLimits}, ObjectId, Store};
use std::{
    ffi::{CString, OsString},
    fs::{self, File},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);
extern "C" {
    fn renameat2(old_fd: i32, old: *const i8, new_fd: i32, new: *const i8, flags: u32) -> i32;
}

#[derive(Debug, Default)]
pub(crate) struct MountOptions<'a> {
    pub origin: Option<&'a Path>,
    pub coordination: Option<&'a Path>,
    pub cache_directory: Option<&'a Path>,
    pub cache_bytes: Option<u64>,
    pub metadata_limits: MetadataReadLimits,
    pub quota: casfs_fuse::MountQuotaLimits,
    pub read_ahead: Option<casfs_core::pack::fastcdc::ReadAheadBudgetLimits>,
}

pub(crate) fn mount_options(args: &[OsString]) -> io::Result<MountOptions<'_>> {
    parse_mount_options(args, false)
}

pub(crate) fn chunked_mount_options(args: &[OsString]) -> io::Result<MountOptions<'_>> {
    if args.iter().step_by(2).any(|flag| !matches!(flag.to_str(),
        Some("--quota-bytes" | "--quota-inodes" | "--origin-store" |
             "--origin-cache-dir" | "--origin-cache-bytes" | "--read-ahead-bytes" |
             "--read-ahead-chunks" | "--read-ahead-workers"))) {
        return Err(super::invalid("chunk-mount accepts quota, read-ahead and bounded-origin options only"));
    }
    parse_mount_options(args, true)
}

fn parse_mount_options(args: &[OsString], chunked: bool) -> io::Result<MountOptions<'_>> {
    let mut options = MountOptions::default();
    let mut ahead = [None; 3];
    let mut budgets = super::metadata::BudgetOptions::default();
    let pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(super::invalid("mount options require a value"));
    }
    for pair in pairs {
        const AHEAD: [&str; 3] = ["--read-ahead-bytes", "--read-ahead-chunks", "--read-ahead-workers"];
        if let Some(index) = AHEAD.iter().position(|&flag| pair[0] == flag) {
            if !chunked { return Err(super::invalid("read-ahead requires chunk-mount")); }
            let text = pair[1].to_str().unwrap_or("");
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(super::invalid("positive decimal read-ahead limit required"));
            }
            let value: usize = text.parse().map_err(|_| super::invalid("read-ahead limit overflow"))?;
            if value == 0 { return Err(super::invalid("read-ahead limits must be positive")); }
            if ahead[index].replace(value).is_some() { return Err(super::invalid("duplicate read-ahead limit")); }
            continue;
        }
        if pair[0] == "--origin-cache-bytes" {
            if options.cache_bytes.is_some() { return Err(super::invalid("duplicate origin cache budget")); }
            let text = pair[1].to_str().ok_or_else(|| super::invalid("decimal origin cache budget required"))?;
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(super::invalid("decimal origin cache budget required"));
            }
            let value = text.parse::<u64>().map_err(|_| super::invalid("origin cache budget overflow"))?;
            if value == 0 { return Err(super::invalid("origin cache budget must be positive")); }
            options.cache_bytes = Some(value);
            continue;
        }
        if pair[0] == "--quota-bytes" || pair[0] == "--quota-inodes" {
            let slot = if pair[0] == "--quota-bytes" { &mut options.quota.bytes }
                else { &mut options.quota.inodes };
            if slot.is_some() { return Err(super::invalid("duplicate mount quota")); }
            let text = pair[1].to_str().ok_or_else(|| super::invalid("decimal mount quota required"))?;
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(super::invalid("decimal mount quota required"));
            }
            *slot = Some(text.parse().map_err(|_| super::invalid("mount quota overflow"))?);
            continue;
        }
        if budgets.consume(&pair[0], &pair[1])? {
            continue;
        }
        if pair[1].is_empty() {
            return Err(super::invalid("mount origin option path must not be empty"));
        }
        let destination = match pair[0].to_str() {
            Some("--origin-store") => &mut options.origin,
            Some("--origin-coordination-dir") => &mut options.coordination,
            Some("--origin-cache-dir") => &mut options.cache_directory,
            _ => return Err(super::invalid("unknown mount origin option")),
        };
        if destination.is_some() {
            return Err(super::invalid("duplicate mount origin option"));
        }
        *destination = Some(Path::new(&pair[1]));
    }
    if options.coordination.is_some() && options.origin.is_none() {
        return Err(super::invalid("--origin-coordination-dir requires --origin-store"));
    }
    if options.cache_directory.is_some() != options.cache_bytes.is_some() {
        return Err(super::invalid("--origin-cache-dir and --origin-cache-bytes must be supplied together"));
    }
    if options.cache_directory.is_some() {
        if options.origin.is_none() { return Err(super::invalid("bounded cache requires --origin-store")); }
        if options.coordination.is_some() {
            return Err(super::invalid("bounded cache already coordinates fills; omit --origin-coordination-dir"));
        }
    }
    options.read_ahead = match ahead {
        [None, None, None] => None,
        [Some(max_bytes), Some(max_chunks), Some(max_workers)] =>
            Some(casfs_core::pack::fastcdc::ReadAheadBudgetLimits { max_bytes, max_chunks, max_workers }),
        _ => return Err(super::invalid("read-ahead bytes, chunks and workers must be supplied together")),
    };
    options.metadata_limits = budgets.limits();
    if chunked && options.origin.is_some() && options.cache_directory.is_none() {
        return Err(super::invalid("typed origin mounts require a bounded cache"));
    }
    if !chunked && options.origin.is_some() && options.quota != casfs_fuse::MountQuotaLimits::default() {
        return Err(super::invalid("mount quotas require a fully local generation"));
    }
    Ok(options)
}

pub(crate) fn open(
    cache: &Path,
    options: &MountOptions<'_>,
    point: &Path,
    upper: &Path,
) -> io::Result<Store> {
    let origin = options.origin;
    let coordination = options.coordination;
    if coordination.is_some() && origin.is_none() {
        return Err(super::invalid("coordination requires a local origin"));
    }
    let local = super::layout(cache)?;
    let Some(origin) = origin else {
        return Store::open(local);
    };
    let origin = origin.canonicalize()?;
    for other in [cache, point, upper] {
        let other = other.canonicalize()?;
        if origin.starts_with(&other) || other.starts_with(&origin) {
            return Err(super::invalid(
                "origin, cache, mountpoint and upper must be disjoint",
            ));
        }
    }
    let source = super::layout(&origin)?;
    if let Some(bounded) = options.cache_directory {
        let canonical = bounded.canonicalize()?;
        for other in [cache, origin.as_path(), point, upper] {
            let other = other.canonicalize()?;
            if canonical.starts_with(&other) || other.starts_with(&canonical) {
                return Err(super::invalid("bounded cache must be disjoint from stores, mountpoint and upper"));
            }
        }
        return Store::open_with_bounded_origin(local, source, bounded,
            options.cache_bytes.ok_or_else(|| super::invalid("bounded cache capacity required"))?);
    }
    if let Some(coordination) = coordination {
        let canonical = coordination.canonicalize()?;
        for other in [local.as_path(), source.as_path(), point, upper] {
            let other = other.canonicalize()?;
            if canonical.starts_with(&other) || other.starts_with(&canonical) {
                return Err(super::invalid(
                    "coordination directory must be disjoint from objects, mountpoint and upper",
                ));
            }
        }
        // Preserve the supplied path for the core's no-follow validation.
        Store::open_with_coordinated_origin(local, source, coordination)
    } else {
        Store::open_with_origin(local, source)
    }
}

/// Verified demand counters: not application reads, page-cache traffic,
/// physical sharing, or speculative CoW donor probes.
pub(crate) fn stats_json(store: &Store) -> String {
    let s = store.fetch_stats();
    let bounded = match store.bounded_cache_stats() {
        Ok(None) => "{\"enabled\":false}".to_owned(),
        Ok(Some(c)) => format!(concat!("{{\"enabled\":true,\"complete\":true,\"max_bytes\":{},",
            "\"charge_unit\":{},\"resident_objects\":{},\"resident_bytes\":{},\"resident_allocated_bytes\":{},",
            "\"pinned_bytes\":{},\"evictable_bytes\":{},\"reserved_bytes\":{},\"metadata_in_capacity\":false}}"),
            c.max_bytes, c.charge_unit, c.resident_objects, c.resident_bytes, c.resident_allocated_bytes,
            c.pinned_bytes, c.evictable_bytes, c.reserved_bytes),
        Err(error) => format!("{{\"enabled\":true,\"complete\":false,\"error\":{}}}", super::quoted(&error.to_string())),
    };
    format!("{{\"enabled\":{},\"transport\":\"local-object\",\"cache_hits\":{},\"cache_misses\":{},\"origin_gets\":{},\"fetched_bytes\":{},\"joined_waiters\":{},\"coordination_enabled\":{},\"coordination_waits\":{},\"coordination_reuses\":{},\"range_fetch\":false,\"bounded_cache\":{bounded}}}",
        store.origin_enabled(), s.cache_hits, s.cache_misses, s.origin_gets, s.fetched_bytes, s.joined_waiters,
        store.coordination_enabled(), s.coordination_waits, s.coordination_reuses)
}

pub(crate) fn event(store: &Store, generation: ObjectId, phase: &str, elapsed_ns: u128) -> String {
    format!("{{\"schema\":\"casfs.hydration.lifecycle.v1\",\"phase\":{},\"generation\":\"{generation}\",\"daemon_pid\":{},\"elapsed_ns\":{elapsed_ns},\"hydration\":{}}}",
        super::quoted(phase), std::process::id(), stats_json(store))
}

struct Stage(Option<PathBuf>);
impl Drop for Stage {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            // This is our exclusive, unpublished stage under a trusted parent.
            let _ = fs::remove_dir_all(path);
        }
    }
}
fn publish(stage: &Path, destination: &Path) -> io::Result<()> {
    let old = CString::new(stage.as_os_str().as_bytes()).map_err(|_| super::invalid("NUL path"))?;
    let new =
        CString::new(destination.as_os_str().as_bytes()).map_err(|_| super::invalid("NUL path"))?;
    // SAFETY: both absolute C strings live through the call. AT_FDCWD and
    // RENAME_NOREPLACE prevent replacing even an existing empty directory.
    if unsafe { renameat2(-100, old.as_ptr(), -100, new.as_ptr(), 1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Copy exactly the validated generation chain, without enumerating payloads.
pub(crate) fn seed(origin: &Path, generation: ObjectId, destination: &Path) -> io::Result<String> {
    seed_format(origin, generation, destination, false)
}

pub(crate) fn seed_chunked(origin: &Path, generation: ObjectId, destination: &Path) -> io::Result<String> {
    seed_format(origin, generation, destination, true)
}

fn seed_format(origin: &Path, generation: ObjectId, destination: &Path, chunked: bool) -> io::Result<String> {
    let origin = origin.canonicalize()?;
    let source = Store::open(super::layout(&origin)?)?;
    let _source_lease = source.mutation_lease()?;
    let name = destination
        .file_name()
        .ok_or_else(|| super::invalid("new cache directory required"))?;
    let parent = super::parent(destination).canonicalize()?;
    let destination = parent.join(name);
    if destination.starts_with(&origin) || origin.starts_with(&destination) {
        return Err(super::invalid("origin and new cache must be disjoint"));
    }
    match fs::symlink_metadata(&destination) {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    // Core validates hash, parent relationships, and all generation bounds.
    let objects = if chunked { Vec::new() } else { Manifest::metadata_objects(&source, generation)? };
    let path = loop {
        let serial = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".casfs-cache-seed-{}-{serial}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
    };
    let mut stage = Stage(Some(path.clone()));
    super::init(&path)?;
    let cache = Store::open(super::layout(&path)?)?;
    let _cache_lease = cache.mutation_lease()?;
    if chunked {
        let result = casfs_core::chunked_generation::seed_chunked_metadata(&source, &cache,
            generation, casfs_core::remote::GenerationLimits::default())?;
        let tree = casfs_core::chunked_generation::ChunkedGeneration::load(&cache, generation)?;
        let mut physical = 0u64;
        for entry in fs::read_dir(path.join("objects"))? {
            let stat = entry?.metadata()?;
            physical = physical.checked_add(stat.blocks().checked_mul(512)
                .ok_or_else(|| super::invalid("physical byte overflow"))?)
                .ok_or_else(|| super::invalid("physical byte overflow"))?;
        }
        File::open(&path)?.sync_all()?;
        publish(&path, &destination)?;
        stage.0 = None;
        File::open(&parent)?.sync_all()?;
        return Ok(format!(concat!("{{\"schema\":\"casfs.chunked.cache-seed.v1\",\"generation\":\"{}\",",
            "\"metadata_objects\":{},\"metadata_bytes\":{},\"metadata_object_physical_bytes\":{},",
            "\"retained_objects\":{},\"logical_bytes\":{},\"entries\":{},",
            "\"payload_prefetch\":false,\"payload_data_verified\":false,\"destination_hex\":{}}}"),
            generation, result.recipes + 1, result.metadata_bytes, physical,
            result.retained_objects, result.logical_bytes, tree.entries().len(),
            super::quoted(&super::hex(destination.as_os_str()))));
    }
    let mut copied = 0u64;
    let mut physical = 0u64;
    for object in &objects {
        let file = source.open_verified(*object)?;
        let size = file.metadata()?.len();
        if size > 64 * 1024 * 1024 {
            return Err(super::invalid("metadata object exceeds 64 MiB"));
        }
        copied = copied
            .checked_add(size)
            .ok_or_else(|| super::invalid("metadata byte overflow"))?;
        if copied > 128 * 1024 * 1024 {
            return Err(super::invalid("metadata chain exceeds 128 MiB"));
        }
        if cache.put_reader(file.take(size + 1))? != *object {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "immutable origin changed during seed",
            ));
        }
        let stat = cache.open_verified(*object)?.metadata()?;
        physical = physical
            .checked_add(
                stat.blocks()
                    .checked_mul(512)
                    .ok_or_else(|| super::invalid("physical byte overflow"))?,
            )
            .ok_or_else(|| super::invalid("physical byte overflow"))?;
    }
    let manifest = Manifest::load(&cache, generation)?;
    File::open(&path)?.sync_all()?;
    publish(&path, &destination)?;
    stage.0 = None;
    File::open(&parent)?.sync_all()?;
    Ok(format!("{{\"schema\":\"casfs.cache-seed.v1\",\"generation\":\"{generation}\",\"metadata_objects\":{},\"metadata_bytes\":{copied},\"metadata_object_physical_bytes\":{physical},\"entries\":{},\"payload_prefetch\":false,\"destination_hex\":{}}}",
        objects.len(), manifest.entries().len(), super::quoted(&super::hex(destination.as_os_str()))))
}

#[cfg(test)]
mod read_ahead_options_tests {
    use super::*;

    #[test]
    fn typed_mount_requires_three_distinct_positive_read_ahead_limits() {
        let args = ["--read-ahead-chunks","4","--read-ahead-workers","2","--read-ahead-bytes","262144"]
            .map(OsString::from);
        assert!(mount_options(&args).is_err());
        assert!(chunked_mount_options(&args[..4]).is_err());
        assert!(chunked_mount_options(&[]).unwrap().read_ahead.is_none());
        let limits = chunked_mount_options(&args).unwrap().read_ahead.unwrap();
        assert_eq!((limits.max_bytes,limits.max_chunks,limits.max_workers),(262144,4,2));
        let mut zero = args.clone();
        zero[1] = "0".into();
        assert!(chunked_mount_options(&zero).is_err());
        let mut duplicate = args.to_vec();
        duplicate.extend_from_slice(&args[..2]);
        assert!(chunked_mount_options(&duplicate).is_err());
    }
}
