use casfs_cli::refs::{self, Publish};
use casfs_core::{
    manifest::{EntryKind, Manifest},
    ObjectId, Store,
};
use std::{
    collections::HashSet,
    ffi::OsStr,
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub(crate) fn expected(value: &OsStr) -> io::Result<Option<ObjectId>> {
    if value == "-" {
        Ok(None)
    } else {
        super::id(value).map(Some)
    }
}
pub(crate) fn name(value: &OsStr) -> io::Result<&str> {
    let value = value
        .to_str()
        .ok_or_else(|| super::invalid("ASCII reference name required"))?;
    refs::validate_name(value)?;
    if value == casfs_cli::store_format::COLLECTOR_BARRIER_REF {
        return Err(super::invalid("reference name is reserved for collector compatibility"));
    }
    Ok(value)
}
pub(crate) fn id_json(value: Option<ObjectId>) -> String {
    value
        .map(|id| format!("\"{id}\""))
        .unwrap_or_else(|| "null".into())
}
pub(crate) fn directory(store: &Path, create: bool) -> io::Result<PathBuf> {
    directory_for(store, create, false)
}
pub(crate) fn directory_for(store: &Path, create: bool, chunked: bool) -> io::Result<PathBuf> {
    directory_named(store,create,if chunked { ".chunk-refs" } else { "refs" })
}
pub(crate) fn directory_named(store: &Path, create: bool, name: &'static str) -> io::Result<PathBuf> {
    if !matches!(name,"refs"|".chunk-refs"|".chunk-paged-refs") { return Err(super::invalid("unknown reference namespace")); }
    let path = store.join(name);
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => (),
        Ok(_) => return Err(super::invalid("refs must be a real directory")),
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(path),
        Err(error) => return Err(error),
    }
    if create {
        super::sync(&path)?;
        super::sync(store)?;
    }
    Ok(path)
}
pub(crate) fn read(store: &Path, name: &str) -> io::Result<Option<ObjectId>> {
    match refs::read_ref(&directory(store, false)?, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result,
    }
}
pub(crate) fn inspect(store: &Path, name: &str) -> io::Result<bool> {
    super::layout(store)?;
    let root = read(store, name)?;
    super::line(&format!(
        "{{\"schema\":\"casfs.ref.v1\",\"name\":{},\"root\":{}}}",
        super::quoted(name),
        id_json(root)
    ))?;
    Ok(root.is_some())
}

/// Validate the complete resolved namespace before acknowledging or repairing a
/// generation. Manifest::load verifies its bounded ancestry; regular objects are
/// streamed once per distinct digest, without allocating a materialized tree.
/// The counters describe regular data objects, excluding manifest encodings.
pub(crate) fn verify_generation(store: &Store, root: ObjectId) -> io::Result<(u64, u64)> {
    let manifest = Manifest::load(store, root)?;
    let mut seen = HashSet::new();
    let mut bytes = 0u64;
    for entry in manifest.entries() {
        if let EntryKind::Regular { id, .. } = &entry.kind {
            if seen.insert(*id) {
                bytes = bytes.checked_add(store.verify(*id)?).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "verified byte count overflow")
                })?;
            }
        }
    }
    Ok((seen.len() as u64, bytes))
}

fn recover_state(store: &Path, name: &str) -> io::Result<(refs::Recovery, (u64, u64))> {
    let objects = Store::open(super::layout(store)?)?;
    let directory = directory(store, false)?;
    let mut verified = (0, 0);
    let recovered = match fs::symlink_metadata(&directory) {
        // An unused store has no recovery decision and needs no new directory.
        Err(error) if error.kind() == io::ErrorKind::NotFound => refs::Recovery {
            root: None,
            sequence: 0,
            truncated_bytes: 0,
            repaired: false,
        },
        Err(error) => return Err(error),
        Ok(_) => refs::recover_ref_checked(&directory, name, |root| {
            if let Some(root) = root {
                verified = verify_generation(&objects, root)?;
            }
            Ok(())
        })?,
    };
    Ok((recovered, verified))
}

/// Compare against the sealed head even when a publisher died before replacing
/// its visible reference mirror.
pub(crate) fn current(store: &Path, name: &str) -> io::Result<Option<ObjectId>> {
    Ok(recover_state(store, name)?.0.root)
}

pub(crate) fn recover(store: &Path, name: &str) -> io::Result<bool> {
    let (recovered, verified) = recover_state(store, name)?;
    super::line(&format!(
        "{{\"schema\":\"casfs.recovery.v1\",\"name\":{},\"root\":{},\"sequence\":{},\"truncated_bytes\":{},\"repaired\":{},\"verified_objects\":{},\"verified_bytes\":{}}}",
        super::quoted(name), id_json(recovered.root), recovered.sequence,
        recovered.truncated_bytes, recovered.repaired, verified.0, verified.1
    ))?;
    Ok(recovered.root.is_some())
}
pub(crate) fn publish(
    store: &Path,
    name: &str,
    expected: Option<ObjectId>,
    next: ObjectId,
) -> io::Result<bool> {
    let objects = Store::open(super::layout(store)?)?;
    verify_generation(&objects, next)?;
    let result =
        refs::publish_ref_checked(&directory(store, true)?, name, expected, next, |current| {
            if let Some(current) = current {
                verify_generation(&objects, current)?;
            }
            Ok(())
        })?;
    let (ok, detail) = match result {
        Publish::Published { previous, current } => (
            true,
            format!(
                "\"published\":true,\"previous\":{},\"root\":\"{current}\"",
                id_json(previous)
            ),
        ),
        Publish::Conflict { expected, current } => (
            false,
            format!(
                "\"published\":false,\"expected\":{},\"root\":{}",
                id_json(expected),
                id_json(current)
            ),
        ),
    };
    super::line(&format!(
        "{{\"schema\":\"casfs.ref.v1\",\"name\":{},{detail}}}",
        super::quoted(name)
    ))?;
    Ok(ok)
}
