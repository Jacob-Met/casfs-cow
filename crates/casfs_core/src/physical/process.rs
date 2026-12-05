//! Point-in-time Linux memory observations for explicitly named processes.
//! All procfs reads for one row use the same pinned PID directory. Rows and
//! the two memory sources within a row are sampled sequentially. RSS includes
//! shared pages for every process mapping them; PSS is the kernel's estimate
//! of the corresponding proportional charge.
use crate::pinned;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const MAX_TARGETS: usize = 256;
const MAX_PROC_FILE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub pid: u32,
    /// Optional Linux stat field 22 from a prior observation in the same
    /// procfs/PID namespace and boot. Units are clock ticks since boot.
    /// This caller hint has tick precision; the directory FD provides the
    /// identity guarantee within the current observation.
    pub expected_start_ticks: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Stable,
    /// The pinned task is dead/zombie, or disappeared after its first stat.
    Exited,
    IdentityMismatch,
    /// Includes a PID absent/invisible on the initial lookup. No prior
    /// identity was established in this call.
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct Issue {
    pub operation: &'static str,
    pub kind: io::ErrorKind,
    pub errno: Option<i32>,
    pub detail: String,
}

impl Issue {
    fn new(operation: &'static str, error: io::Error) -> Self {
        Self { operation, kind: error.kind(), errno: error.raw_os_error(), detail: error.to_string() }
    }
}

/// The kernel reports these fields in 1024-byte units. A field absent from a
/// successfully read rollup is None; an explicit zero is Some(0). Hugetlb
/// has separate fields because it is accounted differently from ordinary RSS.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rollup {
    pub rss_bytes: Option<u64>,
    pub pss_bytes: Option<u64>,
    pub private_clean_bytes: Option<u64>,
    pub private_dirty_bytes: Option<u64>,
    pub shared_clean_bytes: Option<u64>,
    pub shared_dirty_bytes: Option<u64>,
    pub private_hugetlb_bytes: Option<u64>,
    pub shared_hugetlb_bytes: Option<u64>,
}

#[derive(Debug)]
pub struct Observation {
    pub pid: u32,
    pub start_ticks_before: Option<u64>,
    pub start_ticks_after: Option<u64>,
    pub state: State,
    pub identity_issue: Option<Issue>,
    pub rollup: Result<Rollup, Issue>,
    /// Lifetime RSS high-water mark from status, independent of rollup RSS.
    pub vmhwm: Result<u64, Issue>,
    /// Monotonic offsets relative to the beginning of this observe() call.
    pub began: Duration,
    pub ended: Duration,
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn number(raw: &[u8]) -> io::Result<u64> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(invalid("malformed procfs unsigned integer"));
    }
    std::str::from_utf8(raw).ok().and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("procfs unsigned integer overflow"))
}

fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(u8::is_ascii_whitespace).filter(|s| !s.is_empty())
}

fn read_at(dir: &Path, name: &'static str) -> Result<Vec<u8>, Issue> {
    let read = || -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        File::open(dir.join(name))?.take(MAX_PROC_FILE_BYTES as u64 + 1).read_to_end(&mut data)?;
        if data.len() > MAX_PROC_FILE_BYTES {
            return Err(invalid("procfs file exceeds observation budget"));
        }
        Ok(data)
    };
    read().map_err(|e| Issue::new(name, e))
}

fn stat(raw: &[u8], pid: u32) -> io::Result<(u64, bool)> {
    let space = raw.iter().position(|&b| b == b' ').ok_or_else(|| invalid("missing stat PID"))?;
    let end = raw.iter().rposition(|&b| b == b')').ok_or_else(|| invalid("missing stat comm"))?;
    if number(&raw[..space])? != u64::from(pid) || raw.get(space + 1) != Some(&b'(')
        || end <= space + 1 || raw.get(end + 1) != Some(&b' ') {
        return Err(invalid("invalid stat PID or comm"));
    }
    // comm is raw bytes and may contain spaces, newlines and ')' characters.
    let mut tail = fields(&raw[end + 2..]);
    let state = tail.next().filter(|s| s.len() == 1).ok_or_else(|| invalid("missing task state"))?;
    // State was field 3; starttime is field 22.
    let ticks = number(tail.nth(18).ok_or_else(|| invalid("missing stat starttime"))?)?;
    Ok((ticks, matches!(state, b"Z" | b"X" | b"x")))
}

fn byte_fields<const N: usize>(raw: &[u8], names: [&[u8]; N]) -> io::Result<[Option<u64>; N]> {
    let mut values = [None; N];
    for line in raw.split(|&b| b == b'\n') {
        let mut parts = fields(line);
        let Some(key) = parts.next() else { continue };
        let Some(i) = names.iter().position(|&name| name == key) else { continue };
        let value = number(parts.next().ok_or_else(|| invalid("missing memory value"))?)?
            .checked_mul(1024).ok_or_else(|| invalid("procfs byte count overflow"))?;
        if parts.next() != Some(b"kB") || parts.next().is_some() || values[i].replace(value).is_some() {
            return Err(invalid("invalid unit or repeated memory field"));
        }
    }
    Ok(values)
}

fn rollup(raw: &[u8]) -> io::Result<Rollup> {
    let [rss_bytes, pss_bytes, private_clean_bytes, private_dirty_bytes, shared_clean_bytes,
         shared_dirty_bytes, private_hugetlb_bytes, shared_hugetlb_bytes] = byte_fields(raw, [
        b"Rss:", b"Pss:", b"Private_Clean:", b"Private_Dirty:", b"Shared_Clean:",
        b"Shared_Dirty:", b"Private_Hugetlb:", b"Shared_Hugetlb:",
    ])?;
    Ok(Rollup { rss_bytes, pss_bytes, private_clean_bytes, private_dirty_bytes, shared_clean_bytes,
        shared_dirty_bytes, private_hugetlb_bytes, shared_hugetlb_bytes })
}

fn sample(target: Target, row: &mut Observation) -> Result<(), Issue> {
    let proc_dir = PathBuf::from(format!("/proc/{}", target.pid));
    let pin = pinned::pin(&proc_dir).map_err(|e| Issue::new("open PID", e))?;
    let dir = pinned::fdpath(&pin);
    let identity = || stat(&read_at(&dir, "stat")?, target.pid).map_err(|e| Issue::new("stat", e));
    let (before, dead_before) = identity()?;
    row.start_ticks_before = Some(before);
    let mismatch = target.expected_start_ticks.is_some_and(|expected| expected != before);
    // Suppress memory reads for an already dead or unexpected task, but still
    // perform the closing identity check.
    let memory = if mismatch || dead_before { None } else {
        let roll = read_at(&dir, "smaps_rollup").and_then(|raw|
            rollup(&raw).map_err(|e| Issue::new("smaps_rollup", e)));
        let peak = read_at(&dir, "status").and_then(|raw| {
            byte_fields(&raw, [b"VmHWM:"]).and_then(|[v]| v.ok_or_else(||
                io::Error::new(io::ErrorKind::Unsupported, "VmHWM absent from status")))
                .map_err(|e| Issue::new("status", e))
        });
        Some((roll, peak))
    };
    let (after, dead_after) = identity().map_err(|e| {
        if matches!(e.errno, Some(2 | 3)) { row.state = State::Exited; }
        e
    })?;
    row.start_ticks_after = Some(after);
    row.state = if mismatch || before != after { State::IdentityMismatch }
        else if dead_before || dead_after { State::Exited } else { State::Stable };
    if row.state == State::Stable {
        if let Some((roll, peak)) = memory { row.rollup = roll; row.vmhwm = peak; }
    }
    Ok(())
}

/// Observe only these positive, unique Linux PIDs, in caller order. Reject
/// invalid batches before touching procfs. File access and identity failures
/// are reported per row. Memory values require a matching live identity at
/// both ends; a single denied or unsupported source leaves the other usable.
pub fn observe(targets: &[Target]) -> io::Result<Vec<Observation>> {
    let start = Instant::now();
    if targets.len() > MAX_TARGETS {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "too many process targets"));
    }
    let mut ids = HashSet::new();
    if targets.iter().any(|t| t.pid == 0 || t.pid > i32::MAX as u32 || !ids.insert(t.pid)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid or repeated process PID"));
    }
    let mut rows = Vec::with_capacity(targets.len());
    for &target in targets {
        let withheld = Issue::new("identity", io::Error::other("no matching live identity at both endpoints"));
        let mut row = Observation { pid: target.pid, start_ticks_before: None, start_ticks_after: None,
            state: State::Unavailable, identity_issue: None, rollup: Err(withheld.clone()), vmhwm: Err(withheld),
            began: start.elapsed(), ended: Duration::ZERO };
        row.identity_issue = sample(target, &mut row).err();
        row.ended = start.elapsed();
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn parses_raw_comm_and_distinguishes_zero_missing_and_invalid_fields() {
        let mut raw = b"123 (p\xff) \n) S ".to_vec();
        for _ in 4..22 { raw.extend_from_slice(b"0 "); }
        raw.extend_from_slice(b"87213 0 0\n");
        assert_eq!(stat(&raw, 123).unwrap(), (87213, false));
        assert!(stat(&raw, 456).is_err());
        let row = rollup(b"Rss: 1024 kB\nPrivate_Dirty: 0 kB\n").unwrap();
        assert_eq!(row.rss_bytes, Some(1 << 20));
        assert_eq!(row.private_dirty_bytes, Some(0));
        assert_eq!(row.pss_bytes, None);
        for bad in [&b"Rss: 4 MB"[..], b"Rss: 1 kB\nRss: 2 kB", b"Private_Clean: 18014398509481984 kB"] {
            assert!(rollup(bad).is_err());
        }
    }

    #[test]
    fn bounded_pid_observations_authenticate_repeats_and_reject_invalid_batches() {
        let one = Target { pid: std::process::id(), expected_start_ticks: None };
        let mut child = Command::new("cat").stdin(std::process::Stdio::piped()).spawn().unwrap();
        let target = Target { pid: child.id(), expected_start_ticks: None };
        let first = observe(&[one, target]).unwrap();
        let matched = Target { expected_start_ticks: first[1].start_ticks_after, ..target };
        let wrong = Target { expected_start_ticks: Some(u64::MAX), ..target };
        let repeat = observe(&[matched]).unwrap();
        let mismatch = observe(&[wrong]).unwrap();
        drop(child.stdin.take());
        child.wait().unwrap();
        let gone = observe(&[matched]).unwrap();

        assert_eq!(first[0].pid, one.pid);
        assert_eq!(first[0].state, State::Stable);
        assert!(first[0].rollup.as_ref().unwrap().rss_bytes.unwrap() > 0);
        assert!(*first[0].vmhwm.as_ref().unwrap() > 0);
        for row in [&first[1], &repeat[0]] {
            assert_eq!(row.state, State::Stable);
            assert!(row.start_ticks_before.is_some());
            assert_eq!(row.start_ticks_after, matched.expected_start_ticks);
            assert!(row.ended >= row.began);
        }
        assert_eq!(mismatch[0].state, State::IdentityMismatch);
        assert!(mismatch[0].rollup.is_err() && mismatch[0].vmhwm.is_err());
        assert_ne!(gone[0].state, State::Stable);
        assert!(gone[0].rollup.is_err() && gone[0].vmhwm.is_err());
        assert!(first[1].began >= first[0].ended);
        assert!(observe(&[]).unwrap().is_empty());
        for targets in [vec![one; MAX_TARGETS + 1], vec![one, one], vec![Target { pid: 0, ..one }]] {
            assert_eq!(observe(&targets).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
