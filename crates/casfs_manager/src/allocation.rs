//! Native, bounded allocation observations with explicit coverage and raw extents.
use casfs_core::physical::{self, fiemap, Inventory, Space, Totals};
use std::{ffi::OsString, io, path::{Path, PathBuf}};

fn decimal(value: &OsString) -> io::Result<usize> {
    let value = value.to_str().ok_or_else(|| super::invalid("decimal observation budget required"))?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(super::invalid("decimal observation budget required"));
    }
    value.parse().map_err(|_| super::invalid("observation budget overflow"))
}

fn totals(value: &Totals) -> String {
    format!(concat!("{{\"inodes\":{},\"regular_files\":{},\"logical_bytes\":{},",
        "\"regular_logical_bytes\":{},\"blocks_512\":{},\"regular_blocks_512\":{},",
        "\"allocated_bytes\":{},\"regular_allocated_bytes\":{}}}"),
        value.inodes, value.regular_files, value.logical_bytes,
        value.regular_logical_bytes, value.blocks_512, value.regular_blocks_512,
        value.allocated_bytes(), value.regular_allocated_bytes())
}

fn space(value: Option<Space>) -> String {
    value.map(|value| format!(concat!("{{\"fragment_bytes\":{},\"total_bytes\":{},",
        "\"free_bytes\":{},\"available_bytes\":{}}}"),
        value.fragment_bytes, value.total_bytes, value.free_bytes, value.available_bytes))
        .unwrap_or_else(|| "null".to_owned())
}

fn errno(value: Option<i32>) -> String {
    value.map(|value| value.to_string()).unwrap_or_else(|| "null".to_owned())
}

pub(crate) fn inventory_json(value: &Inventory) -> String {
    let roots = value.roots.iter().map(|root| {
        let devices = root.by_device.iter().map(|(device, row)|
            format!("{{\"device\":{device},\"totals\":{}}}", totals(row)))
            .collect::<Vec<_>>().join(",");
        format!(concat!("{{\"path_hex\":{},\"complete\":{},\"totals\":{},",
            "\"devices\":[{}]}}"), super::quoted(&super::hex(root.path.as_os_str())),
            root.complete, totals(&root.totals), devices)
    }).collect::<Vec<_>>().join(",");
    let filesystems = value.filesystems.values().map(|row|
        format!(concat!("{{\"device\":{},\"totals\":{},\"before\":{},\"after\":{}}}"),
            row.device, totals(&row.totals), space(row.before), space(row.after)))
        .collect::<Vec<_>>().join(",");
    let issues = value.issues.iter().map(|issue|
        format!(concat!("{{\"root\":{},\"path_hex\":{},\"operation\":{},",
            "\"error_kind\":{},\"errno\":{}}}"), issue.root,
            super::quoted(&super::hex(issue.path.as_os_str())), super::quoted(issue.operation),
            super::quoted(&format!("{:?}", issue.kind)), errno(issue.errno)))
        .collect::<Vec<_>>().join(",");
    format!(concat!("{{\"schema\":\"casfs.physical.inventory.v1\",\"complete\":{},",
        "\"coverage\":\"named inode walk and filesystem capacity samples\",",
        "\"hardlink_deduplication\":\"device and inode within each root and across the union\",",
        "\"extent_sharing_verified\":false,\"unlinked_open_inodes_included\":false,",
        "\"filesystem_capacity_includes_unrelated_allocations\":true,",
        "\"entries_examined\":{},\"issue_count\":{},\"issues_truncated\":{},",
        "\"union\":{},\"roots\":[{}],\"filesystems\":[{}],\"issues\":[{}]}}"),
        value.complete, value.entries_examined, value.issue_count,
        value.issue_count > value.issues.len(), totals(&value.union), roots, filesystems, issues)
}

pub(crate) fn inventory(args: &[OsString]) -> io::Result<bool> {
    let mut roots = Vec::<PathBuf>::new();
    let mut limits = physical::Limits::default();
    let mut seen = std::collections::HashSet::new();
    let mut position = 0; let mut paths_only = false;
    while position < args.len() {
        if !paths_only && args[position] == "--" {
            paths_only = true; position += 1; continue;
        }
        let flag = args[position].to_str().unwrap_or("");
        if !paths_only && flag.starts_with("--") {
            if !seen.insert(flag) { return Err(super::invalid("duplicate allocation observation option")); }
            let value = args.get(position + 1).ok_or_else(|| super::invalid("allocation budget needs a value"))?;
            let value = decimal(value)?;
            match flag {
                "--max-entries" => limits.max_entries = value,
                "--max-depth" => limits.max_depth = value,
                "--max-filesystems" => limits.max_filesystems = value,
                "--max-issues" => limits.max_issues = value,
                _ => return Err(super::invalid("unknown allocation observation option")),
            }
            position += 2;
        } else {
            roots.push(PathBuf::from(&args[position]));
            if roots.len() > limits.max_roots { return Err(super::invalid("too many allocation roots")); }
            position += 1;
        }
    }
    let report = physical::inventory(&roots, limits)?;
    super::line(&inventory_json(&report))?;
    Ok(report.complete)
}

fn inode(value: &fiemap::InodeState) -> String {
    format!(concat!("{{\"device\":{},\"inode\":{},\"size_bytes\":{},\"blocks_512\":{},",
        "\"links\":{},\"mode\":{},\"mtime\":[{},{}],\"ctime\":[{},{}]}}"),
        value.device, value.inode, value.size_bytes, value.blocks_512, value.links,
        value.mode, value.mtime.0, value.mtime.1, value.ctime.0, value.ctime.1)
}

fn failure(value: fiemap::Failure) -> String {
    format!("{{\"error_kind\":{},\"errno\":{}}}",
        super::quoted(&format!("{:?}", value.kind)), errno(value.errno))
}

pub(crate) fn extents(path: &Path, args: &[OsString]) -> io::Result<bool> {
    let mut options = fiemap::Options::default();
    let mut position = 0; let mut seen = std::collections::HashSet::new();
    while position < args.len() {
        let flag = args[position].to_str().ok_or_else(|| super::invalid("invalid extent option"))?;
        if !seen.insert(flag) { return Err(super::invalid("duplicate extent observation option")); }
        if flag == "--sync" { options.sync = true; position += 1; continue; }
        let value = args.get(position + 1).ok_or_else(|| super::invalid("extent budget needs a value"))?;
        let value = decimal(value)?;
        match flag {
            "--max-extents" => options.max_extents = value,
            "--max-calls" => options.max_calls = value,
            _ => return Err(super::invalid("unknown extent observation option")),
        }
        position += 2;
    }
    let report = fiemap::observe(path, options)?;
    let (end, error) = match report.end {
        fiemap::End::LastExtent => ("last_extent", "null".to_owned()),
        fiemap::End::EmptyTail => ("empty_tail", "null".to_owned()),
        fiemap::End::EndOfAddressRange => ("end_of_address_range", "null".to_owned()),
        fiemap::End::ExtentLimit => ("extent_limit", "null".to_owned()),
        fiemap::End::CallLimit => ("call_limit", "null".to_owned()),
        fiemap::End::Unsupported(error) => ("unsupported", failure(error)),
        fiemap::End::Io(error) => ("io_error", failure(error)),
        fiemap::End::InvalidResponse => ("invalid_response", "null".to_owned()),
    };
    let (after, after_error) = match &report.after {
        Ok(value) => (inode(value), "null".to_owned()),
        Err(error) => ("null".to_owned(), failure(*error)),
    };
    let stable = report.stable().map(|value| value.to_string()).unwrap_or_else(|| "null".to_owned());
    let extents = report.extents.iter().map(|row|
        format!("{{\"logical\":{},\"physical\":{},\"length\":{},\"flags\":{}}}",
            row.logical, row.physical, row.length, row.flags))
        .collect::<Vec<_>>().join(",");
    super::line(&format!(concat!("{{\"schema\":\"casfs.physical.extents.v1\",\"path_hex\":{},",
        "\"complete\":{},\"metadata_stable\":{},\"exclusive_ownership_inferred\":false,",
        "\"sync_requested\":{},\"request_flags\":{},\"response_flags\":{},",
        "\"end\":{},\"error\":{},\"calls\":{},\"next_logical\":{},",
        "\"before\":{},\"after\":{},\"after_error\":{},\"extents\":[{}]}}"),
        super::quoted(&super::hex(path.as_os_str())), report.complete(), stable,
        options.sync, report.request_flags,
        report.response_flags.map(|v| v.to_string()).unwrap_or_else(|| "null".to_owned()),
        super::quoted(end), error, report.calls, report.next_logical,
        inode(&report.before), after, after_error, extents))?;
    Ok(report.complete())
}
