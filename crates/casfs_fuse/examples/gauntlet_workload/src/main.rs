//! Consume the exact byte format of "git ls-files --stage -z".
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{self, Read},
    process::ExitCode,
};

const POLICY: &str = include_str!("../policy/default.conf");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Regular,
    Executable,
    Symlink,
    Gitlink,
}

#[derive(Debug, Eq, PartialEq)]
struct Entry<'a> {
    path: &'a [u8],
    oid: &'a [u8],
    kind: Kind,
    stage: u8,
}

fn parse(data: &[u8]) -> Result<Vec<Entry<'_>>, &'static str> {
    if data.is_empty() { return Ok(Vec::new()); }
    let records = data.strip_suffix(b"\0").ok_or("missing record terminator")?;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut width = None;
    for record in records.split(|&b| b == 0) {
        let split = record.iter().position(|&b| b == b'\t').ok_or("missing path separator")?;
        let mut fields = record[..split].split(|&b| b == b' ');
        let kind = match fields.next() {
            Some(b"100644") => Kind::Regular,
            Some(b"100755") => Kind::Executable,
            Some(b"120000") => Kind::Symlink,
            Some(b"160000") => Kind::Gitlink,
            _ => return Err("unknown index mode"),
        };
        let oid = fields.next().ok_or("missing object ID")?;
        if !matches!(oid.len(), 40 | 64) || !oid.iter().all(|b| {
            b.is_ascii_digit() || (b'a'..=b'f').contains(b)
        }) { return Err("invalid object ID"); }
        if width.replace(oid.len()).is_some_and(|n| n != oid.len()) {
            return Err("mixed Git hash algorithms");
        }
        let stage = match fields.next() {
            Some([n @ b'0'..=b'3']) => n - b'0',
            _ => return Err("invalid merge stage"),
        };
        if fields.next().is_some() { return Err("unexpected header field"); }
        let path = &record[split + 1..];
        if path.split(|&b| b == b'/').any(|p| p.is_empty() || p == b"." || p == b"..") {
            return Err("invalid relative path");
        }
        if !seen.insert((path, stage)) { return Err("duplicate path and stage"); }
        result.push(Entry { path, oid, kind, stage });
    }
    Ok(result)
}

struct Policy<'a> {
    profile: &'a str,
    max_path_bytes: usize,
    allow_symlinks: bool,
}

impl<'a> Policy<'a> {
    fn parse(text: &'a str) -> Result<Self, &'static str> {
        let mut options = BTreeMap::new();
        for line in text.lines() {
            let (key, value) = line.split_once('=').ok_or("malformed policy line")?;
            if options.insert(key, value).is_some() { return Err("duplicate policy key"); }
        }
        let profile = options.remove("profile").ok_or("missing profile")?;
        if profile.is_empty() || !profile.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid profile");
        }
        let max_path_bytes = options.remove("max_path_bytes").ok_or("missing path limit")?
            .parse().map_err(|_| "invalid path limit")?;
        if max_path_bytes == 0 { return Err("zero path limit"); }
        let allow_symlinks = options.remove("allow_symlinks").ok_or("missing symlink policy")?
            .parse().map_err(|_| "invalid symlink policy")?;
        if !options.is_empty() { return Err("unknown policy key"); }
        Ok(Self { profile, max_path_bytes, allow_symlinks })
    }
}

fn hex(path: &[u8]) -> String {
    let mut out = String::with_capacity(2 * path.len());
    for b in path { write!(out, "{b:02x}").unwrap(); }
    out
}

fn report(entries: &[Entry<'_>], policy: &Policy<'_>) -> (String, bool) {
    let mut files = BTreeSet::new();
    let mut links = 0;
    let mut modules = 0;
    let mut findings = BTreeSet::new();
    for e in entries {
        if e.path.len() > policy.max_path_bytes { findings.insert((e.path, "path-limit")); }
        if e.stage != 0 { findings.insert((e.path, "unmerged")); }
        match e.kind {
            Kind::Regular | Kind::Executable => { files.insert(e.oid); }
            Kind::Gitlink => modules += 1,
            Kind::Symlink => {
                links += 1;
                if !policy.allow_symlinks { findings.insert((e.path, "symlink")); }
            }
        }
    }
    let mut text = format!("profile={} entries={} file_blobs={} symlinks={} gitlinks={} findings={}\n",
        policy.profile, entries.len(), files.len(), links, modules, findings.len());
    let clean = findings.is_empty();
    for (path, reason) in findings {
        writeln!(text, "{reason} {}", hex(path)).unwrap();
    }
    (text, clean)
}

fn main() -> ExitCode {
    let mut input = Vec::new();
    if let Err(e) = io::stdin().read_to_end(&mut input) {
        eprintln!("{e}"); return ExitCode::from(2);
    }
    match Policy::parse(POLICY).and_then(|p| Ok(report(&parse(&input)?, &p))) {
        Ok((output, clean)) => { print!("{output}"); ExitCode::from(u8::from(!clean)) }
        Err(e) => { eprintln!("{e}"); ExitCode::from(2) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(mode: &str, stage: u8, path: &[u8]) -> Vec<u8> {
        let mut data = format!("{mode} {} {stage}\t", "a".repeat(40)).into_bytes();
        data.extend_from_slice(path);
        data.push(0);
        data
    }

    #[test]
    fn byte_names_modes_conflict_stages_and_blob_aliases() {
        let rows = [
            record("100644", 2, b"bad\n\xff"),
            record("100755", 3, b"bad\n\xff"),
            record("120000", 0, b"ref\tx"),
            record("160000", 0, b"sub"),
        ].concat();
        let p = Policy::parse("profile=review\nmax_path_bytes=4\nallow_symlinks=false\n").unwrap();
        let (actual, clean) = report(&parse(&rows).unwrap(), &p);
        assert!(!clean);
        assert_eq!(actual, "profile=review entries=4 file_blobs=1 symlinks=1 gitlinks=1 findings=4\npath-limit 6261640aff\nunmerged 6261640aff\npath-limit 7265660978\nsymlink 7265660978\n");
    }

    #[test]
    fn rejects_truncation_duplicates_and_ambiguous_policy() {
        let row = record("100644", 0, b"config");
        assert!(parse(&row[..row.len()-1]).is_err());
        assert!(parse(&[row.clone(), row].concat()).is_err());
        assert!(parse(&record("100644", 0, b"nested/../file")).is_err());
        assert!(Policy::parse("profile=a\nprofile=b").is_err());
    }

    #[test]
    fn audit_actual_staged_records_when_requested() {
        let Ok(path) = std::env::var("INDEX_POLICY_INPUT") else { return; };
        let raw = std::fs::read(path).unwrap();
        let (text, _) = report(&parse(&raw).unwrap(), &Policy::parse(POLICY).unwrap());
        std::fs::write(std::env::var("INDEX_POLICY_REPORT").unwrap(), text).unwrap();
    }
}
