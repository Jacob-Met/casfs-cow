//! CLI boundary checks and byte-preserving tree inspection.
use casfs_core::{
    manifest::{EntryKind, Manifest},
    ObjectId, Store,
};
use std::{fs, io, path::Path};

pub(crate) fn check_capture_roots(store: &Path, source: &Path) -> io::Result<()> {
    let store = store.canonicalize()?;
    let source = source.canonicalize()?;
    if source.starts_with(&store) || store.starts_with(&source) {
        return Err(super::invalid("snapshot source and store must be disjoint"));
    }
    Ok(())
}

pub(crate) fn check_destination(store: &Path, destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let store = store.canonicalize()?;
    if super::parent(destination)
        .canonicalize()?
        .starts_with(&store)
    {
        return Err(super::invalid(
            "destination must be outside the managed store",
        ));
    }
    Ok(())
}

fn bytes_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn inspect(store: &Store, id: ObjectId) -> io::Result<()> {
    let tree = Manifest::load(store, id)?;
    super::line(&format!(
        "{{\"schema\":\"casfs.tree.header.v1\",\"tree\":\"{id}\",\"root_mode\":{},\"entries\":{},\"path_encoding\":\"hex-unix-bytes\"}}",
        tree.root_mode(), tree.entries().len()
    ))?;
    for (index, entry) in tree.entries().iter().enumerate() {
        let path = bytes_hex(&entry.path);
        let detail = match &entry.kind {
            EntryKind::Directory { mode } => format!("\"kind\":\"directory\",\"mode\":{mode}"),
            EntryKind::Regular { mode, id } => {
                format!("\"kind\":\"regular\",\"mode\":{mode},\"object\":\"{id}\"")
            }
            EntryKind::Symlink { mode, target } => format!(
                "\"kind\":\"symlink\",\"mode\":{mode},\"target_hex\":\"{}\"",
                bytes_hex(target)
            ),
            EntryKind::Alias { primary } => format!("\"kind\":\"alias\",\"primary\":{primary}"),
        };
        super::line(&format!("{{\"schema\":\"casfs.tree.entry.v1\",\"index\":{index},\"path_hex\":\"{path}\",{detail}}}"))?;
    }
    Ok(())
}
