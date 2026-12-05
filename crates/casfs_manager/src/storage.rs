//! Manager entry points for verified compaction and generation replication.
use casfs_core::{
    pack::PackLimits,
    remote::{pull_generation, push_generation, pull_chunked_generation, push_chunked_generation,
        pull_chunked_generations, push_chunked_generations, BatchError, BatchTransfer,
        DirectoryObjectStore, GenerationLimits},
    ObjectId, Store,
};
use std::{ffi::OsString, io::{self, Write}, path::Path};

pub(crate) fn compact(path: &Path) -> io::Result<()> {
    let store = Store::open(super::layout(path)?)?;
    // compact_loose takes the exclusive object-directory lease itself.
    let result = store.compact_loose(PackLimits::default())?;
    super::line(&format!(
        "{{\"schema\":\"casfs.compact.v1\",\"packs_created\":{},\"loose_removed\":{},\"logical_bytes\":{}}}",
        result.packs_created, result.loose_removed, result.logical_bytes
    ))
}

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Push,
    Pull,
}

pub(crate) fn transfer(
    direction: Direction,
    path: &Path,
    generation: ObjectId,
    prefix: &Path,
) -> io::Result<()> {
    transfer_format(direction, path, generation, prefix, false)
}

pub(crate) fn transfer_chunked(direction: Direction, path: &Path,
    generation: ObjectId, prefix: &Path) -> io::Result<()> {
    transfer_format(direction, path, generation, prefix, true)
}

fn transfer_endpoints(path: &Path, prefix: &Path) -> io::Result<(Store, DirectoryObjectStore)> {
    let store = Store::open(super::layout(path)?)?;
    super::dir(prefix)?;
    let root = path.canonicalize()?;
    let prefix = prefix.canonicalize()?;
    if prefix.starts_with(&root) || root.starts_with(&prefix) {
        return Err(super::invalid("managed store and object prefix must be disjoint"));
    }
    let backend = DirectoryObjectStore::open(prefix)?;
    Ok((store, backend))
}

fn transfer_format(direction: Direction, path: &Path, generation: ObjectId,
    prefix: &Path, chunked: bool) -> io::Result<()> {
    let (store, backend) = transfer_endpoints(path, prefix)?;
    let limits = GenerationLimits::default();
    // Both directions hold the store mutation lease during the full transfer.
    let (verb, receipt) = match (direction, chunked) {
        (Direction::Push, false) => ("push", push_generation(&store, &backend, generation, limits)?),
        (Direction::Pull, false) => ("pull", pull_generation(&store, &backend, generation, limits)?),
        (Direction::Push, true) => ("push", push_chunked_generation(&store, &backend, generation, limits)?),
        (Direction::Pull, true) => ("pull", pull_chunked_generation(&store, &backend, generation, limits)?),
    };
    let schema = if chunked { "casfs.chunked.transfer.v1" } else { "casfs.transfer.v1" };
    super::line(&format!(
        concat!(
            "{{\"schema\":\"{}\",\"direction\":\"{}\",\"backend\":\"directory\",",
            "\"generation\":\"{}\",\"generations\":{},\"payloads\":{},\"copied_chunks\":{},",
            "\"copied_chunk_bytes\":{},\"reused_chunks\":{}}}"
        ),
        schema, verb, generation, receipt.generations, receipt.payloads, receipt.copied_chunks,
        receipt.copied_chunk_bytes, receipt.reused_chunks
    ))
}

fn run_batch(direction: Direction, args: &[OsString]) -> Result<BatchTransfer, BatchError> {
    let limits = GenerationLimits::default();
    let [store_path, prefix, roots @ ..] = args else {
        return Err(super::invalid("expected STORE OBJECT_DIRECTORY ROOT...").into());
    };
    if roots.is_empty() || roots.len() > limits.closure.max_roots {
        return Err(super::invalid(format!(
            "expected between 1 and {} root operands", limits.closure.max_roots
        )).into());
    }
    // Parse the complete bounded request before opening or writing to either endpoint.
    let roots = roots.iter().map(|value| super::id(value)).collect::<io::Result<Vec<_>>>()?;
    let (store, backend) = transfer_endpoints(Path::new(store_path), Path::new(prefix))?;
    match direction {
        Direction::Push => push_chunked_generations(&store, &backend, &roots, limits),
        Direction::Pull => pull_chunked_generations(&store, &backend, &roots, limits),
    }
}

fn root_array(roots: &[ObjectId]) -> String {
    let quoted = roots.iter().map(|id| format!("\"{id}\"")).collect::<Vec<_>>();
    format!("[{}]", quoted.join(","))
}

/// A failed transfer can have an acknowledged prefix. The active root might
/// already exist at the destination, so only the core's acknowledgements are
/// included. No all-roots atomic publication is implied by this receipt.
pub(crate) fn transfer_roots(direction: Direction, args: &[OsString]) -> io::Result<bool> {
    let verb = match direction { Direction::Push => "push", Direction::Pull => "pull" };
    let header = format!(
        "\"schema\":\"casfs.chunked.transfer-roots.v1\",\"direction\":\"{verb}\",\"backend\":\"directory\""
    );
    match run_batch(direction, args) {
        Ok(result) => {
            let totals = result.counts;
            super::line(&format!(
                concat!("{{{},\"success\":true,\"acknowledged_roots\":{},\"generations\":{},",
                        "\"payloads\":{},\"copied_chunks\":{},\"copied_chunk_bytes\":{},\"reused_chunks\":{},",
                        "\"metadata_bytes\":{},\"logical_bytes\":{}}}"),
                header, root_array(&result.acknowledged_roots), totals.generations, totals.payloads,
                totals.copied_chunks, totals.copied_chunk_bytes, totals.reused_chunks,
                result.metadata_bytes, result.logical_bytes,
            ))?;
            Ok(true)
        }
        Err(failure) => {
            let active = failure.active_root.map(|id| format!("\"{id}\"")).unwrap_or_else(|| "null".into());
            writeln!(io::stderr().lock(),
                "{{{header},\"success\":false,\"acknowledged_roots\":{},\"active_root\":{},\"error\":{}}}",
                root_array(&failure.acknowledged_roots), active, super::error_record(&failure.error)
            )?;
            Ok(false)
        }
    }
}
