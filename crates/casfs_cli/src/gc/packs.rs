//! Reclaim indexed packs under the caller's exclusive CAS barrier. Replacements
//! containing every retained member become durable before any old name is removed.
use super::{invalid, same, Directory, Report};
use casfs_core::{pack::{PackLimits, PackReader, PACK_DIRECTORY}, ObjectId};
use std::{collections::HashSet, ffi::OsString, fs::{self, File, Metadata}, io};

struct Candidate {
    name: OsString,
    metadata: Metadata,
    allocated: u64,
    keep: Vec<ObjectId>,
    garbage: usize,
}

pub(super) struct Sweep {
    directory: Option<Directory>,
    candidates: Vec<Candidate>,
}

impl Sweep {
    pub(super) fn prepare(objects: &Directory, retained: &HashSet<ObjectId>, maximum: usize,
        report: &mut Report) -> io::Result<Self> {
        let directory = match Directory::open(&objects.path().join(PACK_DIRECTORY)) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self { directory: None, candidates: Vec::new() });
            },
            Err(error) => return Err(error),
        };
        let mut candidates = Vec::new();
        let mut distinct = HashSet::new();
        // A durable replacement may coexist with its source after interruption.
        // Bound duplicate index work separately from the unique object budget.
        let mut remaining = maximum.checked_mul(2).ok_or_else(|| invalid("packed inventory overflow"))?;
        for (index, entry) in fs::read_dir(directory.path())?.enumerate() {
            if index >= maximum { return Err(invalid("pack file inventory limit")); }
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|name| name.starts_with(".pack-")) {
                report.unexpected_entries += 1;
                continue;
            }
            let text = name.to_str().ok_or_else(|| invalid("noncanonical pack name"))?;
            let _: ObjectId = text.parse().map_err(|_| invalid("noncanonical pack name"))?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata.is_file() || metadata.uid() != unsafe { super::geteuid() }
                || metadata.mode() & 0o222 != 0 || metadata.nlink() != 1 {
                return Err(invalid("pack must be an owned immutable single-link regular file"));
            }
            let reader = PackReader::open_managed(&entry.path(), remaining.min(maximum))?
                .ok_or_else(|| invalid("packed object inventory limit"))?;
            let count = reader.ids().len();
            remaining = remaining.checked_sub(count).ok_or_else(|| invalid("packed object inventory limit"))?;
            for id in reader.ids() {
                distinct.insert(id);
                if distinct.len() > maximum { return Err(invalid("packed unique object limit")); }
            }
            let keep: Vec<_> = reader.ids().filter(|id| retained.contains(id)).collect();
            let live = keep.len();
            if !same(&metadata, &fs::symlink_metadata(entry.path())?) {
                return Err(invalid("pack changed during collection planning"));
            }
            if live > 0 {
                report.retained_packs += 1;
                report.uncollected_packed_objects += count - live;
                if live == count { continue; }
                report.candidate_pack_rewrites += 1;
            }
            let allocated = metadata.blocks().checked_mul(512)
                .ok_or_else(|| invalid("pack allocation overflow"))?;
            report.candidate_pack_bytes = report.candidate_pack_bytes.checked_add(metadata.len())
                .ok_or_else(|| invalid("pack byte count overflow"))?;
            report.candidate_pack_allocated_bytes = report.candidate_pack_allocated_bytes.checked_add(allocated)
                .ok_or_else(|| invalid("pack allocation overflow"))?;
            candidates.push(Candidate { name, metadata, allocated, keep, garbage: count - live });
        }
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        report.candidate_packs = candidates.len();
        Ok(Self { directory: Some(directory), candidates })
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        let Some(directory) = &self.directory else { return Ok(()); };
        for candidate in &self.candidates {
            if !same(&candidate.metadata, &fs::symlink_metadata(directory.path().join(&candidate.name))?) {
                return Err(invalid("pack changed before collection"));
            }
        }
        Ok(())
    }

    pub(super) fn apply(self, report: &mut Report) -> io::Result<()> {
        let Some(directory) = &self.directory else { return Ok(()); };
        // Complete every replacement first. An interrupted operation can leave
        // an extra complete pack; it never removes the only retained payload.
        for candidate in &self.candidates {
            if candidate.keep.is_empty() { continue; }
            let source_path = directory.path().join(&candidate.name);
            if !same(&candidate.metadata, &fs::symlink_metadata(&source_path)?) {
                return Err(invalid("pack changed before replacement"));
            }
            let source = PackReader::open_managed(&source_path, candidate.keep.len() + candidate.garbage)?
                .ok_or_else(|| invalid("pack roster changed before replacement"))?;
            if !same(&candidate.metadata, &fs::symlink_metadata(&source_path)?) {
                return Err(invalid("pack changed while opening replacement source"));
            }
            let mut identity = b"CASFS-GC-PACK-V1\n".to_vec();
            for id in &candidate.keep { identity.extend_from_slice(id.to_string().as_bytes()); }
            let target = directory.path().join(ObjectId::try_of(&identity)?.to_string());
            if target.file_name() == Some(candidate.name.as_os_str()) {
                return Err(invalid("pack replacement aliases its source"));
            }
            let created = match source.copy_subset(candidate.keep.iter().copied(), &target,
                PackLimits { max_objects: 1 << 20, max_object_bytes: 64 << 30, max_pack_bytes: 64 << 30 }) {
                Ok(_) => true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&target)?;
                    if !metadata.is_file() || metadata.uid() != unsafe { super::geteuid() }
                        || metadata.mode() & 0o222 != 0 || metadata.nlink() != 1 {
                        return Err(invalid("invalid retained pack replacement"));
                    }
                    let existing = PackReader::open_managed(&target, candidate.keep.len())?
                        .ok_or_else(|| invalid("replacement index exceeds retained roster"))?;
                    if !existing.ids().eq(candidate.keep.iter().copied()) {
                        return Err(invalid("replacement has a different retained roster"));
                    }
                    for id in &candidate.keep { existing.verify(*id)?; }
                    // Finish durability even when a previous process installed
                    // the immutable name but did not finish syncing its parent.
                    File::open(&target)?.sync_all()?;
                    directory.0.sync_all()?;
                    false
                },
                Err(error) => return Err(error),
            };
            if created {
                let metadata = fs::symlink_metadata(&target)?;
                let allocated = metadata.blocks().checked_mul(512)
                    .ok_or_else(|| invalid("replacement allocation overflow"))?;
                report.replacement_pack_bytes = report.replacement_pack_bytes.checked_add(metadata.len())
                    .ok_or_else(|| invalid("replacement byte count overflow"))?;
                report.replacement_pack_allocated_bytes = report.replacement_pack_allocated_bytes.checked_add(allocated)
                    .ok_or_else(|| invalid("replacement allocation overflow"))?;
            } else {
                report.retained_packs -= 1;
            }
        }
        self.validate()?;
        for candidate in self.candidates {
            let path = directory.path().join(&candidate.name);
            if !same(&candidate.metadata, &fs::symlink_metadata(&path)?) {
                return Err(invalid("pack changed during collection"));
            }
            fs::remove_file(path)?;
            report.deleted_packs += 1;
            report.deleted_pack_bytes += candidate.metadata.len();
            report.deleted_pack_allocated_bytes += candidate.allocated;
            if !candidate.keep.is_empty() {
                report.rewritten_packs += 1;
                report.uncollected_packed_objects -= candidate.garbage;
            }
        }
        directory.0.sync_all()
    }
}

use std::os::unix::fs::MetadataExt;
