//! Differential replay of bounded Linux file histories. See REPLAY.md for the trace grammar.
mod snapshot;
mod trace;
mod world;

use casfs_core::{manifest::Manifest, ObjectId, Store};
use snapshot::Snapshot;
use std::{
    collections::BTreeMap, fmt::Write, fs::DirBuilder, io, os::unix::fs::DirBuilderExt, path::Path,
};
pub use trace::{parse_trace, Operation};
use trace::{validate, Action};
use world::{Outcome, World};

struct Step {
    line: usize,
    opcode: String,
    expected_errno: i32,
    native: Outcome,
    candidate: Outcome,
}

#[derive(Default)]
pub struct ReplayReport {
    pub passed: bool,
    pub mismatch: Option<String>,
    steps: Vec<Step>,
    checkpoints: Vec<(usize, ObjectId)>,
}

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => write!(&mut out, "\\u{:04x}", u32::from(c)).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl ReplayReport {
    pub fn to_json(&self) -> String {
        let steps: Vec<_> = self
            .steps
            .iter()
            .map(|s| {
                format!(
            "{{\"line\":{},\"op\":{},\"expected_errno\":{},\"native\":{},\"candidate\":{}}}",
            s.line, quoted(&s.opcode), s.expected_errno, s.native.json(), s.candidate.json()
        )
            })
            .collect();
        let checkpoints: Vec<_> = self
            .checkpoints
            .iter()
            .map(|(line, root)| format!("{{\"line\":{line},\"root\":\"{root}\"}}"))
            .collect();
        format!(
            "{{\"passed\":{},\"mismatch\":{},\"steps\":[{}],\"checkpoints\":[{}]}}",
            self.passed,
            self.mismatch
                .as_deref()
                .map(quoted)
                .unwrap_or_else(|| "null".to_owned()),
            steps.join(","),
            checkpoints.join(",")
        )
    }
}

fn materialize(store: &Store, source: &Path, destination: &Path) -> io::Result<ObjectId> {
    let root = Manifest::capture(store, source)?.store(store)?;
    Manifest::load(store, root)?.restore_new(store, destination)?;
    Ok(root)
}

/// Compare visible trees via native syscalls, including name bytes, data and hard-link
/// equivalence. Only regular files, directories and symlinks are in scope.
pub fn compare_trees(reference: &Path, candidate: &Path) -> io::Result<Option<String>> {
    for root in [reference, candidate] {
        if !std::fs::symlink_metadata(root)?.is_dir() {
            return Err(trace::invalid("real observation directory required"));
        }
    }
    let empty = BTreeMap::new();
    let expected = Snapshot::read(reference, &empty)?;
    Ok(expected.difference(&Snapshot::read(candidate, &empty)?))
}

fn checkpoint(
    store: &Store,
    parent: &Path,
    native: &World,
    candidate: &mut World,
    report: &mut ReplayReport,
    line: usize,
) -> io::Result<Option<String>> {
    let path = parent.join(format!("checkpoint-{:04}", report.checkpoints.len()));
    let id = materialize(store, &candidate.root, &path)?;
    report.checkpoints.push((line, id));
    if let Some(diff) = compare_trees(&native.root, &path)? {
        return Ok(Some(format!("line {line} restored checkpoint: {diff}")));
    }
    if candidate.handles.is_empty() {
        candidate.root = path;
    }
    Ok(None)
}

/// Create a private new parent and retain the resulting trees and snapshots there.
/// The existing parent and CAS must be trusted. Keep the new directory outside the
/// CAS. A mismatch is returned as a failed report. Incomplete setup, inspection,
/// storage, or restoration returns an I/O error. No mounted FUSE backend is used.
pub fn replay(store: &Store, trace: &[Operation], new_parent: &Path) -> io::Result<ReplayReport> {
    validate(trace)?;
    DirBuilder::new().mode(0o700).create(new_parent)?;
    let mut native = World::new(new_parent.join("native"));
    DirBuilder::new().mode(0o700).create(&native.root)?;
    let mut candidate = World::new(new_parent.join("candidate"));
    let initial = materialize(store, &native.root, &candidate.root)?;
    let mut report = ReplayReport::default();
    report.checkpoints.push((0, initial));
    let empty = BTreeMap::new();
    report.mismatch =
        Snapshot::read(&native.root, &empty)?.difference(&Snapshot::read(&candidate.root, &empty)?);
    if report.mismatch.is_some() {
        return Ok(report);
    }

    for (index, op) in trace.iter().enumerate() {
        let a = native.execute(&op.action)?;
        let b = candidate.execute(&op.action)?;
        let matched = a == b && a.errno() == op.errno;
        report.steps.push(Step {
            line: op.line,
            opcode: op.opcode.clone(),
            expected_errno: op.errno,
            native: a,
            candidate: b,
        });
        if !matched {
            report.mismatch = Some(format!(
                "line {} syscall outcome differs from expected or peer outcome",
                op.line
            ));
            return Ok(report);
        }
        let oracle = Snapshot::read(&native.root, &native.handles)?;
        let actual = Snapshot::read(&candidate.root, &candidate.handles)?;
        if let Some(diff) = oracle.difference(&actual) {
            report.mismatch = Some(format!("line {} live state: {diff}", op.line));
            return Ok(report);
        }
        if matches!(op.action, Action::Checkpoint) || index + 1 == trace.len() {
            if let Some(diff) = checkpoint(
                store,
                new_parent,
                &native,
                &mut candidate,
                &mut report,
                op.line,
            )? {
                report.mismatch = Some(diff);
                return Ok(report);
            }
        }
    }
    report.passed = true;
    Ok(report)
}
