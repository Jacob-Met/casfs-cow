//! Read-only, bounded inspection of explicit local generation roots.
//!
//! A successful report covers the supplied ancestry, including regular objects
//! later removed from a child generation. It does not enumerate refs, journals,
//! mount leases, open FDs, or other callers' roots. It cannot authorize deletion.
//! Filesystem access times follow the normal policy of the underlying mount.
use crate::{
    manifest::{resolve_history, EntryKind},
    ObjectId, Store,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, ErrorKind, Write},
    rc::Rc,
};

/// Aggregate budgets for one call, independent of the V1 wire-format limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_roots: usize,
    pub max_objects: usize,
    pub max_metadata_bytes: u64,
    pub max_payload_bytes: u64,
    pub max_history_steps: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_roots: 256,
            max_objects: 262_144,
            max_metadata_bytes: 256 << 20,
            max_payload_bytes: 64 << 30,
            max_history_steps: 4096,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Issue {
    pub id: ObjectId,
    pub role: &'static str,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Debug)]
pub struct Report {
    /// Caller order (including repeats), truncated only at the explicit root budget.
    pub roots: Vec<ObjectId>,
    pub requested_roots: usize,
    /// Known referenced IDs by role, unique and sorted, including missing objects.
    pub metadata: Vec<ObjectId>,
    pub payloads: Vec<ObjectId>,
    pub verified_payload_bytes: u64,
    pub issues: Vec<Issue>,
    pub issues_truncated: bool,
    /// No problem encountered in the requested inspection mode and root scope.
    pub complete: bool,
    /// Deep verification actually completed for every declared payload.
    pub data_verified: bool,
}

#[derive(Debug)]
struct Budget(&'static str);
impl fmt::Display for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Budget {}

fn limit(message: &'static str) -> io::Error {
    io::Error::other(Budget(message))
}

fn issue(id: ObjectId, role: &'static str, error: &io::Error) -> Issue {
    let kind = if error.get_ref().is_some_and(|e| e.is::<Budget>()) {
        "limit"
    } else {
        match error.kind() {
            ErrorKind::NotFound => "missing",
            ErrorKind::InvalidData | ErrorKind::UnexpectedEof => "corrupt",
            _ => "io",
        }
    };
    Issue {
        id,
        role,
        kind,
        message: error.to_string(),
    }
}

impl Report {
    fn record(&mut self, finding: Issue) {
        self.complete = false;
        if self.issues.contains(&finding) {
            return;
        }
        if self.issues.len() == 256 {
            self.issues_truncated = true;
        } else {
            self.issues.push(finding);
        }
    }
}

fn reserve_id(seen: &RefCell<BTreeSet<ObjectId>>, id: ObjectId, maximum: usize) -> io::Result<()> {
    let mut seen = seen.borrow_mut();
    if seen.len() >= maximum && !seen.contains(&id) {
        return Err(limit("unique object budget exhausted"));
    }
    seen.insert(id);
    Ok(())
}

/// Reserve the complete pinned size before reading. Failed reads consume that
/// reservation too, so repeated invalid inputs cannot bypass the I/O budget.
fn read_local(
    store: &Store,
    id: ObjectId,
    remaining: &mut u64,
    maximum: u64,
    output: impl Write,
) -> io::Result<u64> {
    let object = store.local_object(id)?;
    let size = object.len();
    if size > maximum {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid local object type or size",
        ));
    }
    if size > *remaining {
        return Err(limit("aggregate object byte budget exhausted"));
    }
    *remaining -= size;
    object.read(id, output)
}

/// Verify metadata ancestry and hash each known regular payload, without
/// consulting an attached origin. V1 has no independent declared file length:
/// verify transferred length against the pinned local inode and SHA against ID.
pub fn inspect(store: &Store, roots: &[ObjectId]) -> io::Result<Report> {
    inspect_with_limits(store, roots, true, Limits::default())
}

/// Inspect authenticated metadata only. Payload presence and contents are unknown.
pub fn inspect_metadata(store: &Store, roots: &[ObjectId]) -> io::Result<Report> {
    inspect_with_limits(store, roots, false, Limits::default())
}

pub fn inspect_with_limits(
    store: &Store,
    roots: &[ObjectId],
    verify_data: bool,
    limits: Limits,
) -> io::Result<Report> {
    let accepted = &roots[..roots.len().min(limits.max_roots)];
    let mut report = Report {
        roots: accepted.to_vec(),
        requested_roots: roots.len(),
        metadata: Vec::new(),
        payloads: Vec::new(),
        verified_payload_bytes: 0,
        issues: Vec::new(),
        issues_truncated: false,
        complete: true,
        data_verified: false,
    };
    if let Some(&id) = roots.get(accepted.len()) {
        report.record(issue(id, "roots", &limit("root budget exhausted")));
    }
    let all = RefCell::new(BTreeSet::new());
    let mut metadata = BTreeSet::new();
    let mut checked: BTreeMap<ObjectId, Rc<Vec<u8>>> = BTreeMap::new();
    let mut failed = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut payloads = BTreeSet::new();
    let mut metadata_room = limits.max_metadata_bytes;
    let mut steps = limits.max_history_steps;
    let mut rooted = BTreeSet::new();
    for &root in accepted {
        if !rooted.insert(root) {
            continue;
        }
        let result = resolve_history(
            root,
            |id| {
                reserve_id(&all, id, limits.max_objects)?;
                metadata.insert(id);
                if steps == 0 {
                    return Err(limit("history step budget exhausted"));
                }
                steps -= 1;
                if let Some(bytes) = checked.get(&id) {
                    return Ok(Rc::clone(bytes));
                }
                if failed.contains_key(&id) {
                    // The original typed failure is retained; no second object read.
                    return Err(io::Error::other("previously failed metadata object"));
                }
                let mut bytes = Vec::new();
                if let Err(e) = read_local(
                    store,
                    id,
                    &mut metadata_room,
                    crate::manifest::MAX_BYTES as u64,
                    &mut bytes,
                ) {
                    failed.insert(id, issue(id, "metadata", &e));
                    return Err(e);
                }
                let bytes = Rc::new(bytes);
                checked.insert(id, Rc::clone(&bytes));
                Ok(bytes)
            },
            |generation, manifest| {
                if visited.contains(&generation) {
                    return Ok(());
                }
                for entry in manifest.entries() {
                    if let EntryKind::Regular { id, .. } = entry.kind {
                        reserve_id(&all, id, limits.max_objects)?;
                        payloads.insert(id);
                    }
                }
                visited.insert(generation);
                Ok(())
            },
        );
        if let Err((id, e)) = result {
            let finding = failed
                .get(&id)
                .cloned()
                .unwrap_or_else(|| issue(id, "metadata", &e));
            report.record(finding);
        }
    }
    report.metadata = metadata.into_iter().collect();
    report.payloads = payloads.into_iter().collect();
    if verify_data {
        let mut room = limits.max_payload_bytes;
        for index in 0..report.payloads.len() {
            let id = report.payloads[index];
            // An object can legally be metadata in one position and file bytes
            // in another. Its verified bytes need no second physical read.
            let result = match checked.get(&id) {
                Some(bytes) if bytes.len() as u64 <= room => {
                    let len = bytes.len() as u64;
                    room -= len;
                    Ok(len)
                }
                Some(_) => Err(limit("aggregate object byte budget exhausted")),
                None => read_local(store, id, &mut room, u64::MAX, io::sink()),
            };
            match result {
                Ok(bytes) => report.verified_payload_bytes += bytes,
                Err(e) => report.record(issue(id, "payload", &e)),
            }
        }
    }
    report.data_verified = verify_data && report.complete;
    Ok(report)
}
