//! A merged tree and its named generation become visible under one CAS mutation
//! lease, so collection cannot reclaim the result between merge and publication.
use super::{three_way, Conflict};
use crate::refs::{self, Publish};
use casfs_core::{manifest::{EntryKind, Manifest}, ObjectId, Store};
use std::{collections::HashSet, io, path::Path};

#[derive(Debug)]
pub struct CommitResult {
    pub generation: Option<ObjectId>,
    pub publication: Option<Publish>,
    pub conflicts: Vec<Conflict>,
}

fn verify(store: &Store, manifest: &Manifest) -> io::Result<()> {
    let mut checked = HashSet::new();
    for entry in manifest.entries() {
        if let EntryKind::Regular { id, .. } = entry.kind {
            if checked.insert(id) { store.verify(id)?; }
        }
    }
    Ok(())
}

/// The reference directory must belong to this store and use the ordinary
/// CASFS reference protocol. A stale expected head never replaces the winner.
pub fn commit(store: &Store, references: &Path, name: &str, expected: Option<ObjectId>,
    base: ObjectId, ours: ObjectId, theirs: ObjectId) -> io::Result<CommitResult> {
    refs::validate_name(name)?;
    let _mutation = store.mutation_lease()?;
    let result = three_way(&Manifest::load(store, base)?, &Manifest::load(store, ours)?,
        &Manifest::load(store, theirs)?)?;
    let Some(manifest) = result.manifest else {
        return Ok(CommitResult { generation: None, publication: None, conflicts: result.conflicts });
    };
    verify(store, &manifest)?;
    let generation = manifest.store(store)?;
    let publication = refs::publish_ref_checked(references, name, expected, generation, |current| {
        if let Some(root) = current { verify(store, &Manifest::load(store, root)?)?; }
        Ok(())
    })?;
    Ok(CommitResult { generation: Some(generation), publication: Some(publication), conflicts: Vec::new() })
}
