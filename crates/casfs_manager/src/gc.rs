use casfs_cli::gc::{self, Limits, Root};
use std::{collections::HashSet, ffi::OsString, io, path::Path};

pub(crate) fn run(path: &Path, args: &[OsString]) -> io::Result<bool> {
    let mut roots = Vec::new();
    let mut apply = false;
    let mut limits = Limits::default();
    let mut seen = HashSet::new();
    let mut offset = 0;
    while offset < args.len() {
        if args[offset] == "--apply" && !apply { apply = true; offset += 1; continue; }
        if args[offset] == "--json" && seen.insert("--json") { offset += 1; continue; }
        let pair = args.get(offset..offset + 2).ok_or_else(|| super::invalid("gc option requires a value"))?;
        match pair[0].to_str() {
            Some("--keep") => roots.push(Root::Manifest(super::id(&pair[1])?)),
            Some("--keep-paged") => roots.push(Root::Paged(super::id(&pair[1])?)),
            Some("--keep-chunks") => roots.push(Root::Chunks(super::id(&pair[1])?)),
            Some("--keep-chunked") => roots.push(Root::ChunkedGeneration(super::id(&pair[1])?)),
            Some("--keep-chunk-paged") => roots.push(Root::TypedPaged(super::id(&pair[1])?)),
            Some(flag @ ("--max-objects" | "--max-metadata-bytes")) => {
                if !seen.insert(flag) { return Err(super::invalid("duplicate gc budget")); }
                let text = pair[1].to_str().ok_or_else(|| super::invalid("decimal gc budget required"))?;
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(super::invalid("decimal gc budget required"));
                }
                let value = text.parse::<u64>().map_err(|_| super::invalid("gc budget overflow"))?;
                if flag == "--max-objects" {
                    limits.max_objects = usize::try_from(value).map_err(|_| super::invalid("gc budget overflow"))?;
                } else { limits.max_metadata_bytes = value; }
            },
            _ => return Err(super::invalid("unknown or duplicate gc option")),
        }
        if roots.len() > 256 { return Err(super::invalid("too many explicit gc roots")); }
        offset += 2;
    }
    super::layout(path)?;
    let r = gc::collect(path, &roots, apply, limits)?;
    super::line(&format!(concat!("{{\"schema\":\"casfs.gc.v1\",\"applied\":{},\"roots\":{},\"live_mounts\":{},",
        "\"retained_objects\":{},\"candidate_objects\":{},\"candidate_bytes\":{},\"candidate_allocated_bytes\":{},",
        "\"deleted_objects\":{},\"deleted_bytes\":{},\"deleted_allocated_bytes\":{},\"unexpected_entries\":{},",
        "\"candidate_packs\":{},\"deleted_packs\":{},\"retained_packs\":{},\"candidate_pack_bytes\":{},",
        "\"deleted_pack_bytes\":{},\"candidate_pack_allocated_bytes\":{},\"deleted_pack_allocated_bytes\":{},",
        "\"uncollected_packed_objects\":{},\"candidate_pack_rewrites\":{},\"rewritten_packs\":{},",
        "\"replacement_pack_bytes\":{},\"replacement_pack_allocated_bytes\":{}}}"),
        r.applied, r.roots, r.live_mounts, r.retained_objects, r.candidate_objects, r.candidate_bytes,
        r.candidate_allocated_bytes, r.deleted_objects, r.deleted_bytes, r.deleted_allocated_bytes, r.unexpected_entries,
        r.candidate_packs, r.deleted_packs, r.retained_packs, r.candidate_pack_bytes, r.deleted_pack_bytes,
        r.candidate_pack_allocated_bytes, r.deleted_pack_allocated_bytes, r.uncollected_packed_objects,
        r.candidate_pack_rewrites, r.rewritten_packs, r.replacement_pack_bytes, r.replacement_pack_allocated_bytes))?;
    Ok(true)
}
