//! Typed chunk-backed directory generations and their separate reference history.
use casfs_cli::refs::{self, Publish};
use casfs_core::{chunked_generation::{self, ChunkedGeneration, Entry, Kind},
    manifest::{EntryKind, Manifest}, pack::fastcdc::{ChunkIndex, ChunkLimits}, ObjectId, Store};
use std::{collections::{HashMap, HashSet}, ffi::OsString, io, path::Path};

pub(crate) fn verify_generation(store: &Store, root: ObjectId) -> io::Result<(u64, u64)> {
    let budget = casfs_cli::gc::Limits::default();
    chunked_generation::retained_objects(store, root, budget.max_objects,
        budget.max_metadata_bytes, ChunkLimits::default())?;
    let tree = ChunkedGeneration::load(store, root)?;
    let mut seen = HashSet::new(); let mut bytes = 0u64;
    for row in tree.entries() {
        if let Kind::Regular { recipe, .. } = row.kind {
            if seen.insert(recipe) {
                let index = ChunkIndex::open(store, recipe, ChunkLimits::default())?;
                index.verify_content(store)?;
                bytes = bytes.checked_add(index.recipe().logical_bytes)
                    .ok_or_else(|| super::invalid("chunked generation byte count overflow"))?;
            }
        }
    }
    Ok((seen.len() as u64, bytes))
}

pub(crate) fn current(path: &Path, name: &str) -> io::Result<Option<ObjectId>> {
    let store = Store::open(super::layout(path)?)?;
    let directory = super::references::directory_for(path, false, true)?;
    if !directory.try_exists()? { return Ok(None); }
    Ok(refs::recover_ref_checked(&directory, name, |root| {
        if let Some(root) = root { verify_generation(&store, root)?; }
        Ok(())
    })?.root)
}

pub(crate) fn publish(path: &Path, store: &Store, name: &str,
    expected: Option<ObjectId>, root: ObjectId) -> io::Result<Publish> {
    // A lazy mount may still depend on evictable origin chunks. Published refs
    // keep the ordinary local-only contract, including after origin removal.
    let local = if store.bounded_origin_enabled() {
        chunked_generation::materialize_chunked_generation(store, root,
            casfs_core::remote::GenerationLimits::default())?;
        Some(Store::open(super::layout(path)?)?)
    } else { None };
    let store = local.as_ref().unwrap_or(store);
    verify_generation(store, root)?;
    let directory = super::references::directory_for(path, true, true)?;
    refs::publish_ref_checked(&directory, name, expected, root, |current| {
        if let Some(current) = current { verify_generation(store, current)?; }
        Ok(())
    })
}

/// Incrementally stage a typed root in another local store. The source lease is
/// owned by the command dispatcher; the target lease spans transfer and ref CAS.
fn copy_generation(source_path: &Path, source: &Store, root: ObjectId, target_path: &Path,
    publication: Option<(&str, Option<ObjectId>)>) -> io::Result<bool> {
    let target = Store::open(super::layout(target_path)?)?;
    let source_path = source_path.canonicalize()?;
    let target_path = target_path.canonicalize()?;
    if source_path.starts_with(&target_path) || target_path.starts_with(&source_path) {
        return Err(super::invalid("chunked copy requires disjoint stores"));
    }
    let _target_lease = target.mutation_lease()?;
    let budget = casfs_cli::gc::Limits::default();
    let retained = chunked_generation::retained_objects(source, root, budget.max_objects,
        budget.max_metadata_bytes, ChunkLimits::default())?;
    let tree = ChunkedGeneration::load(source, root)?;
    let mut recipes = HashSet::new();
    let mut copied = 0u64; let mut copied_bytes = 0u64; let mut reused = 0u64;
    for row in tree.entries() {
        if let Kind::Regular { recipe, .. } = row.kind {
            if !recipes.insert(recipe) { continue; }
            // This checks target hits, canonical boundaries, and the complete
            // content claim before installing each recipe. Interrupted calls
            // leave only independently verified immutable objects for retry.
            let result = target.copy_chunked_from(source, recipe, ChunkLimits::default())?;
            copied = copied.checked_add(u64::from(result.copied_chunks))
                .ok_or_else(|| super::invalid("chunked copy count overflow"))?;
            copied_bytes = copied_bytes.checked_add(result.copied_bytes)
                .ok_or_else(|| super::invalid("chunked copy byte count overflow"))?;
            reused = reused.checked_add(u64::from(result.reused_chunks))
                .ok_or_else(|| super::invalid("chunked copy reuse count overflow"))?;
        }
    }
    // Publishing the generation last never introduces a root with an incomplete
    // local chunk graph. Whole-file content IDs are not installed by this path.
    if tree.store(&target)? != root { return Err(super::invalid("copied generation identity changed")); }
    let (published, current, success) = match publication {
        Some((name, expected)) => match publish(&target_path, &target, name, expected, root)? {
            Publish::Published { current, .. } => ("true", Some(current), true),
            Publish::Conflict { current, .. } => ("false", current, false),
        },
        None => ("null", None, true),
    };
    super::line(&format!(concat!("{{\"schema\":\"casfs.chunked.copy.v1\",\"generation\":\"{}\",",
        "\"backend\":\"local\",\"recipes\":{},\"retained_objects\":{},\"metadata_bytes\":{},",
        "\"copied_chunks\":{},\"copied_chunk_bytes\":{},\"reused_chunk_checks\":{},",
        "\"data_verified\":true,\"whole_object_restored\":false,\"published\":{},\"current\":{}}}"),
        root, recipes.len(), retained.objects.len(), retained.metadata_bytes,
        copied, copied_bytes, reused, published, super::references::id_json(current)))?;
    Ok(success)
}

pub(crate) fn run(command: &str, path: &Path, args: &[OsString]) -> io::Result<bool> {
    let store = Store::open(super::layout(path)?)?;
    match command {
        "chunked-copy" if args.len() == 2 || args.len() == 6 => {
            let publication = if args.len() == 6 {
                if args[2] != "--publish" || args[4] != "--expect" {
                    return Err(super::invalid("chunked copy expects --publish NAME --expect EXPECTED|-"));
                }
                Some((super::references::name(&args[3])?, super::references::expected(&args[5])?))
            } else { None };
            return copy_generation(path, &store, super::id(&args[0])?, Path::new(&args[1]), publication);
        }
        "chunkify" if args.len() == 1 || args.len() == 2 => {
            let root = super::id(&args[0])?;
            let target_path = args.get(1).map(Path::new).unwrap_or(path);
            let target = Store::open(super::layout(target_path)?)?;
            let _target_lease = target.mutation_lease()?;
            let tree = Manifest::load(&store, root)?;
            let mut recipes = HashMap::new(); let mut entries = Vec::new();
            for row in tree.entries() {
                let kind = match &row.kind {
                    EntryKind::Directory { mode } => Kind::Directory { mode:*mode },
                    EntryKind::Symlink { mode, target } => Kind::Symlink { mode:*mode, target },
                    EntryKind::Alias { primary } => Kind::Alias { primary:*primary },
                    EntryKind::Regular { mode, id } => {
                        let recipe = match recipes.get(id) {
                            Some(recipe) => *recipe,
                            None => {
                                let (recipe, metadata) = target.put_chunked(store.open_verified(*id)?, ChunkLimits::default())?;
                                if metadata.content != *id { return Err(super::invalid("chunkified content differs from verified source")); }
                                recipes.insert(*id, recipe); recipe
                            }
                        };
                        Kind::Regular { mode:*mode, recipe }
                    }
                };
                entries.push(Entry { path:&row.path, kind });
            }
            let converted = ChunkedGeneration::from_entries(tree.root_mode(), &entries, tree.xattr_table().clone())?;
            let generation = converted.store(&target)?;
            super::line(&format!("{{\"schema\":\"casfs.chunked.convert.v1\",\"source\":\"{root}\",\"generation\":\"{generation}\",\"unique_regular_contents\":{},\"entries\":{},\"format\":\"CASFSCG1\"}}", recipes.len(), entries.len()))?;
        }
        "chunked-info" if args.len() == 1 || (args.len() == 2 && args[1] == "--verify-data") => {
            let root = super::id(&args[0])?; let budget = casfs_cli::gc::Limits::default();
            let retained = chunked_generation::retained_objects(&store, root, budget.max_objects,
                budget.max_metadata_bytes, ChunkLimits::default())?;
            let tree = ChunkedGeneration::load(&store, root)?;
            let verified = args.len() == 2;
            if verified { verify_generation(&store, root)?; }
            super::line(&format!("{{\"schema\":\"casfs.chunked.info.v1\",\"generation\":\"{root}\",\"entries\":{},\"retained_objects\":{},\"metadata_bytes\":{},\"data_verified\":{verified},\"format\":\"CASFSCG1\"}}", tree.entries().len(), retained.objects.len(), retained.metadata_bytes))?;
        }
        "chunked-checkout" if args.len() == 2 => {
            let root = super::id(&args[0])?; let destination = Path::new(&args[1]);
            if super::parent(destination).canonicalize()?.starts_with(path.canonicalize()?) {
                return Err(super::invalid("chunked checkout must be outside the source store"));
            }
            let tree = ChunkedGeneration::load(&store, root)?;
            tree.restore_new(&store, destination, ChunkLimits::default())?;
            super::line(&format!("{{\"schema\":\"casfs.chunked.checkout.v1\",\"generation\":\"{root}\",\"data_verified\":true,\"entries\":{}}}", tree.entries().len()))?;
        }
        "chunked-publish" if args.len() == 3 => {
            let name = super::references::name(&args[0])?;
            let expected = super::references::expected(&args[1])?; let root = super::id(&args[2])?;
            let (published, current) = match publish(path, &store, name, expected, root)? {
                Publish::Published { current, .. } => (true, Some(current)),
                Publish::Conflict { current, .. } => (false, current),
            };
            super::line(&format!("{{\"schema\":\"casfs.chunked.publish.v1\",\"name\":{},\"published\":{published},\"root\":{}}}", super::quoted(name), super::references::id_json(current)))?;
            return Ok(published);
        }
        "chunked-ref" | "chunked-recover" if args.len() == 1 => {
            let name = super::references::name(&args[0])?;
            let root = if command == "chunked-recover" { current(path, name)? }
                else { match refs::read_ref(&super::references::directory_for(path, false, true)?, name) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None, other => other?,
                }};
            super::line(&format!("{{\"schema\":\"casfs.chunked.ref.v1\",\"name\":{},\"root\":{}}}", super::quoted(name), super::references::id_json(root)))?;
            return Ok(root.is_some());
        }
        _ => return Err(super::invalid("invalid typed chunk generation command or arguments")),
    }
    Ok(true)
}
