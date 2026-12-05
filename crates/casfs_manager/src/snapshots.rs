//! Snapshot operations reuse sealed reference decisions. Inspection never repairs,
//! creates locks, fetches an origin, or removes objects.
use casfs_cli::refs::{self, Publish};
use casfs_core::{closure, manifest::Manifest, ObjectId, Store};
use std::{collections::HashSet, ffi::OsString, fs, io, os::unix::fs::MetadataExt, path::Path};

pub(crate) fn merge(path: &Path, base: ObjectId, ours: ObjectId, theirs: ObjectId,
    publish: Option<(&str, Option<ObjectId>)>) -> io::Result<bool> {
    let store = Store::open(super::layout(path)?)?;
    let _mutation = store.mutation_lease()?;
    if let Some((name, expected)) = publish {
        let references = super::references::directory(path, true)?;
        let result = casfs_cli::merge::commit(&store, &references, name, expected, base, ours, theirs)?;
        let (published, current) = match result.publication {
            Some(Publish::Published { current, .. }) => (true, Some(current)),
            Some(Publish::Conflict { current, .. }) => (false, current),
            None => (false, super::references::read(path, name)?),
        };
        let conflicts = merge_conflicts(&result.conflicts);
        super::line(&format!(concat!("{{\"schema\":\"casfs.merge.v1\",\"merged\":{},\"generation\":{},",
            "\"published\":{},\"reference\":{},\"expected\":{},\"current\":{},\"conflicts\":[{}]}}"),
            result.generation.is_some(), super::references::id_json(result.generation), published,
            super::quoted(name), super::references::id_json(expected),
            super::references::id_json(current), conflicts))?;
        return Ok(published);
    }
    let base = Manifest::load(&store, base)?;
    let ours = Manifest::load(&store, ours)?;
    let theirs = Manifest::load(&store, theirs)?;
    let result = casfs_cli::merge::three_way(&base, &ours, &theirs)?;
    let generation = if let Some(manifest) = result.manifest {
        let mut seen = HashSet::new();
        for entry in manifest.entries() {
            if let casfs_core::manifest::EntryKind::Regular { id, .. } = entry.kind {
                if seen.insert(id) { store.verify(id)?; }
            }
        }
        Some(manifest.store(&store)?)
    } else { None };
    let conflicts = merge_conflicts(&result.conflicts);
    super::line(&format!("{{\"schema\":\"casfs.merge.v1\",\"merged\":{},\"generation\":{},\"conflicts\":[{conflicts}]}}",
        generation.is_some(), super::references::id_json(generation)))?;
    Ok(generation.is_some())
}

fn merge_conflicts(conflicts: &[casfs_cli::merge::Conflict]) -> String {
    conflicts.iter().map(|conflict| {
        let path: String = conflict.path.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{{\"path_hex\":\"{path}\",\"reason\":{}}}", super::quoted(conflict.reason))
    }).collect::<Vec<_>>().join(",")
}

pub(crate) fn diff(path: &Path, left: ObjectId, right: ObjectId) -> io::Result<bool> {
    let store = Store::open(super::layout(path)?)?;
    let before = Manifest::load(&store, left)?;
    let after = Manifest::load(&store, right)?;
    super::line(&casfs_cli::diff::diff(&before, &after).json(left, right))?;
    Ok(true)
}

pub(crate) fn fork(path: &Path, source: &str, name: &str) -> io::Result<bool> {
    let store = Store::open(super::layout(path)?)?;
    let status = refs::inspect_ref(&super::references::directory(path, false)?, source)?;
    let root = status
        .head
        .ok_or_else(|| super::invalid("source has no sealed head"))?;
    if !status.is_clean()
        || !status.issues.is_empty()
        || status.trailing_bytes != 0
        || status.mirror != Some(root)
        || !status.sealed.contains(&root)
    {
        return Err(super::invalid(
            "source reference needs explicit recovery before fork",
        ));
    }
    super::references::verify_generation(&store, root)?;
    let outcome = refs::publish_ref_checked(
        &super::references::directory(path, true)?,
        name,
        None,
        root,
        |current| {
            if let Some(current) = current {
                super::references::verify_generation(&store, current)?;
            }
            Ok(())
        },
    )?;
    let (forked, actual) = match outcome {
        Publish::Published { current, .. } => (true, Some(current)),
        Publish::Conflict { current, .. } => (false, current),
    };
    super::line(&format!("{{\"schema\":\"casfs.fork.v1\",\"source\":{},\"name\":{},\"source_root\":\"{root}\",\"forked\":{forked},\"root\":{}}}",
        super::quoted(source), super::quoted(name), super::references::id_json(actual)))?;
    Ok(forked)
}

pub(crate) fn rollback(
    path: &Path,
    name: &str,
    expected: ObjectId,
    target: ObjectId,
) -> io::Result<bool> {
    let store = Store::open(super::layout(path)?)?;
    super::references::verify_generation(&store, target)?;
    let directory = super::references::directory(path, false)?;
    let result = match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Publish::Conflict {
            expected: Some(expected),
            current: None,
        },
        Err(error) => return Err(error),
        Ok(_) => refs::rollback_ref_checked(&directory, name, expected, target, |current| {
            if let Some(current) = current {
                super::references::verify_generation(&store, current)?;
            }
            Ok(())
        })?,
    };
    let (rolled_back, previous, actual) = match result {
        Publish::Published { previous, current } => (true, previous, Some(current)),
        Publish::Conflict { current, .. } => (false, None, current),
    };
    super::line(&format!("{{\"schema\":\"casfs.rollback.v1\",\"name\":{},\"expected\":\"{expected}\",\"requested\":\"{target}\",\"rolled_back\":{rolled_back},\"previous\":{},\"root\":{}}}",
        super::quoted(name), super::references::id_json(previous), super::references::id_json(actual)))?;
    Ok(rolled_back)
}

fn ids_json(ids: &[ObjectId]) -> String {
    format!(
        "[{}]",
        ids.iter()
            .map(|id| format!("\"{id}\""))
            .collect::<Vec<_>>()
            .join(",")
    )
}

struct Inventory {
    complete: bool,
    entries: usize,
    canonical: HashSet<ObjectId>,
    unexpected: usize,
    examples: Vec<String>,
    physical: u64,
    unreferenced: Vec<ObjectId>,
    unreferenced_count: usize,
    missing: usize,
}
impl Inventory {
    fn object(&mut self, id: ObjectId, reachable: &HashSet<ObjectId>) {
        if self.canonical.insert(id) && !reachable.contains(&id) {
            self.unreferenced_count += 1;
            if self.unreferenced.len() < 64 { self.unreferenced.push(id); }
        }
    }

    fn unexpected_entry(&mut self, name: &std::ffi::OsStr, is_directory: bool) {
        self.unexpected += 1;
        if is_directory { self.complete = false; }
        if self.examples.len() < 64 { self.examples.push(super::hex(name)); }
    }

    fn account(&mut self, seen: &mut HashSet<(u64, u64)>, m: &fs::Metadata) -> io::Result<()> {
        self.physical = self.physical.checked_add(allocated(seen, m)?)
            .ok_or_else(|| super::invalid("allocation overflow"))?;
        self.entries += 1;
        Ok(())
    }

    fn packs(&mut self, directory: &Path, seen: &mut HashSet<(u64, u64)>, reachable: &HashSet<ObjectId>, room: &mut usize) -> io::Result<()> {
        use casfs_core::pack::{PackReader, PACK_DIRECTORY};
        let mut rows = fs::read_dir(directory)?.take(*room + 1).collect::<io::Result<Vec<_>>>()?;
        if rows.len() > *room { self.complete = false; rows.truncate(*room); }
        *room -= rows.len();
        rows.sort_by_key(|row| row.file_name());
        for row in rows {
            let name = row.file_name();
            let stat = fs::symlink_metadata(row.path())?;
            self.account(seen, &stat)?;
            if name.to_str().and_then(|n| n.parse::<ObjectId>().ok()).is_none() || !stat.is_file() {
                self.unexpected_entry(Path::new(PACK_DIRECTORY).join(name).as_os_str(), stat.is_dir());
                continue;
            }
            match PackReader::open_managed(&row.path(), *room)? {
                Some(pack) => {
                    *room -= pack.ids().len();
                    for id in pack.ids() { self.object(id, reachable); }
                }
                None => self.complete = false,
            }
        }
        Ok(())
    }
}

fn allocated(seen: &mut HashSet<(u64, u64)>, stat: &fs::Metadata) -> io::Result<u64> {
    if !seen.insert((stat.dev(), stat.ino())) {
        return Ok(0);
    }
    stat.blocks()
        .checked_mul(512)
        .ok_or_else(|| super::invalid("allocation overflow"))
}
fn inventory(objects: &Path, reachable: &HashSet<ObjectId>, limit: usize) -> io::Result<Inventory> {
    let mut rows = fs::read_dir(objects)?
        .take(limit + 1)
        .collect::<io::Result<Vec<_>>>()?;
    let mut report = Inventory {
        complete: rows.len() <= limit,
        entries: 0,
        canonical: HashSet::new(),
        unexpected: 0,
        examples: Vec::new(),
        physical: 0,
        unreferenced: Vec::new(),
        unreferenced_count: 0,
        missing: 0,
    };
    rows.truncate(limit);
    rows.sort_by_key(|row| row.file_name());
    let mut room = limit - rows.len();
    let mut seen = HashSet::new();
    report.physical = allocated(&mut seen, &fs::symlink_metadata(objects)?)?;
    for row in rows {
        let stat = fs::symlink_metadata(row.path())?;
        report.account(&mut seen, &stat)?;
        let name = row.file_name();
        let id = name.to_str().and_then(|s| s.parse::<ObjectId>().ok());
        if let Some(id) = id.filter(|_| stat.is_file()) {
            report.object(id, reachable);
        } else if name == casfs_core::pack::PACK_DIRECTORY && stat.is_dir() {
            report.packs(&row.path(), &mut seen, reachable, &mut room)?;
        } else {
            report.unexpected_entry(&name, stat.is_dir());
        }
    }
    report.missing = reachable.difference(&report.canonical).count();
    Ok(report)
}

pub(crate) fn doctor(path: &Path, args: &[OsString]) -> io::Result<bool> {
    let mut requested = Vec::new();
    let mut verify_data = false;
    let mut limits = closure::Limits::default();
    let mut budget_flags = HashSet::new();
    let mut offset = 0;
    while offset < args.len() {
        if args[offset] == "--verify-data" && !verify_data {
            verify_data = true;
            offset += 1;
        } else if args[offset] == "--root" && offset + 1 < args.len() {
            requested.push(super::id(&args[offset + 1])?);
            offset += 2;
        } else if (args[offset] == "--max-roots" || args[offset] == "--max-objects")
            && offset + 1 < args.len()
        {
            if !budget_flags.insert(args[offset].clone()) {
                return Err(super::invalid("duplicate doctor budget"));
            }
            let value = args[offset + 1]
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| super::invalid("positive integer doctor budget required"))?;
            let maximum = if args[offset] == "--max-roots" {
                256
            } else {
                262_144
            };
            if value == 0 || value > maximum {
                return Err(super::invalid("doctor budget exceeds supported range"));
            }
            if args[offset] == "--max-roots" {
                limits.max_roots = value;
            } else {
                limits.max_objects = value;
            }
            offset += 2;
        } else {
            return Err(super::invalid(
                "doctor expects --root, --verify-data, --max-roots or --max-objects",
            ));
        }
    }
    let objects = super::layout(path)?;
    let store = Store::open(&objects)?;
    let references = refs::inspect_refs(&super::references::directory(path, false)?)?;
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for root in requested {
        if seen.insert(root) {
            roots.push(root);
        }
    }
    let explicit_root_count = roots.len();
    let mut inferred = Vec::new();
    for reference in &references.refs {
        inferred.extend(reference.sealed.iter().copied());
        inferred.extend(reference.head);
        inferred.extend(reference.mirror);
    }
    inferred.sort();
    for root in inferred {
        if seen.insert(root) {
            roots.push(root);
        }
    }
    let closure = closure::inspect_with_limits(&store, &roots, verify_data, limits)?;
    let reachable: HashSet<_> = closure
        .metadata
        .iter()
        .chain(&closure.payloads)
        .copied()
        .collect();
    let inventory = inventory(&objects, &reachable, limits.max_objects)?;
    let healthy = references.is_clean()
        && closure.complete
        && inventory.complete
        && inventory.unexpected == 0
        && inventory.missing == 0;
    let issues = closure
        .issues
        .iter()
        .map(|issue| {
            format!(
                "{{\"id\":\"{}\",\"role\":{},\"kind\":{},\"message\":{}}}",
                issue.id,
                super::quoted(issue.role),
                super::quoted(issue.kind),
                super::quoted(&issue.message)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let closure_json = format!("{{\"complete\":{},\"data_verified\":{},\"roots\":{},\"requested_root_count\":{},\"explicit_root_count\":{explicit_root_count},\"metadata_objects\":{},\"payload_objects\":{},\"verified_payload_bytes\":{},\"issues\":[{}],\"issues_truncated\":{},\"limits\":{{\"roots\":{},\"objects\":{},\"metadata_bytes\":{},\"payload_bytes\":{},\"history_steps\":{}}}}}",
        closure.complete, closure.data_verified, ids_json(&closure.roots), closure.requested_roots,
        closure.metadata.len(), closure.payloads.len(), closure.verified_payload_bytes,
        issues, closure.issues_truncated, limits.max_roots, limits.max_objects,
        limits.max_metadata_bytes, limits.max_payload_bytes, limits.max_history_steps);
    let classification_complete = references.is_clean() && closure.complete && inventory.complete;
    let unreferenced = if classification_complete {
        inventory.unreferenced_count.to_string()
    } else {
        "null".into()
    };
    let missing = if classification_complete {
        inventory.missing.to_string()
    } else {
        "null".into()
    };
    let inventory_json = format!("{{\"complete\":{},\"entries\":{},\"canonical_objects\":{},\"unique_named_physical_bytes\":{},\"unreferenced_objects\":{unreferenced},\"outside_known_closure_objects\":{},\"outside_known_closure_examples\":{},\"missing_referenced_objects\":{missing},\"unobserved_referenced_objects\":{},\"unexpected_names\":{},\"unexpected_examples_hex\":[{}],\"extent_sharing_verified\":false,\"held_unlinked_inodes_included\":false,\"scope\":\"top-level objects and installed packfiles\"}}",
        inventory.complete, inventory.entries, inventory.canonical.len(), inventory.physical,
        inventory.unreferenced_count, ids_json(&inventory.unreferenced), inventory.missing,
        inventory.unexpected, inventory.examples.iter().map(|s| super::quoted(s)).collect::<Vec<_>>().join(","));
    super::line(&format!("{{\"schema\":\"casfs.doctor.v1\",\"read_only\":true,\"healthy\":{healthy},\"safe_to_delete\":false,\"quiescence_required\":true,\"atomic_global_snapshot\":false,\"references\":{},\"closure\":{closure_json},\"inventory\":{inventory_json}}}", references.json()))?;
    Ok(healthy)
}
