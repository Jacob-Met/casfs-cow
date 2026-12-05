//! Linux procfs endpoint observations for the live, directly owned FUSE daemon.
use super::Fields;
use std::{fs, io, path::PathBuf, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
struct Identity {
    pid: u32,
    start_ticks: u64,
}

fn stat_identity(line: &str) -> io::Result<Identity> {
    // comm may contain ')' or whitespace. Field 3 (state) follows the final ')'.
    let (pid, _) = line.split_once(" (").ok_or_else(|| io::Error::other("invalid stat PID"))?;
    let (_, rest) = line.rsplit_once(") ").ok_or_else(|| io::Error::other("invalid stat comm"))?;
    let ticks = rest.split_ascii_whitespace().nth(19)
        .ok_or_else(|| io::Error::other("missing stat field 22"))?;
    Ok(Identity {
        pid: pid.parse().map_err(io::Error::other)?,
        start_ticks: ticks.parse().map_err(io::Error::other)?,
    })
}

fn unique_line<'a>(text: &'a str, name: &str) -> io::Result<&'a str> {
    let mut matches = text.lines().filter(|s| s.split_once(':').is_some_and(|(key, _)| key == name));
    let line = matches.next().ok_or_else(|| io::Error::other(format!("missing status field {name}")))?;
    if matches.next().is_some() {
        return Err(io::Error::other(format!("duplicate status field {name}")));
    }
    Ok(line)
}

fn kib_bytes(line: &str) -> io::Result<u64> {
    let (_, value) = line.split_once(':').ok_or_else(|| io::Error::other("malformed status field"))?;
    let mut parts = value.split_ascii_whitespace();
    let count: u64 = parts.next().ok_or_else(|| io::Error::other("status value missing"))?
        .parse().map_err(io::Error::other)?;
    if parts.next() != Some("kB") || parts.next().is_some() {
        return Err(io::Error::other("expected Linux procfs kB unit"));
    }
    count.checked_mul(1024).ok_or_else(|| io::Error::other("status byte count overflow"))
}

fn identity_fields(row: &mut Fields, key: &'static str, result: &io::Result<Identity>) {
    match result {
        Ok(id) => {
            let mut fields = Fields::default();
            fields.n("pid", id.pid);
            fields.n("starttime_ticks", id.start_ticks);
            row.obj(key, fields);
        }
        Err(e) => {
            let mut missing = Fields::default();
            missing.s("error", &e.to_string());
            row.obj(key, missing);
        }
    }
}

fn raw_stat(row: &mut Fields, key: &'static str, line: Option<String>) {
    if let Some(text) = line {
        row.s(key, &text);
    } else {
        row.0.insert(key, "null".to_owned());
    }
}

pub(super) struct Observer {
    pid: u32,
    clock: Instant,
    procdir: PathBuf,
    ready_identity: Option<Identity>,
}

impl Observer {
    pub(super) fn new(pid: u32, clock: Instant) -> Self {
        Self { pid, clock, procdir: PathBuf::from(format!("/proc/{pid}")), ready_identity: None }
    }

    fn identity(&self) -> (Option<String>, io::Result<Identity>) {
        match fs::read_to_string(self.procdir.join("stat")) {
            Ok(line) => { let parsed = stat_identity(&line); (Some(line), parsed) }
            Err(error) => (None, Err(error)),
        }
    }

    pub(super) fn at_ready(&mut self) -> Fields {
        let (initial_line, id) = self.identity();
        self.ready_identity = id.as_ref().ok().copied().filter(|observed| observed.pid == self.pid);
        let mut row = self.sample();
        raw_stat(&mut row, "proc_stat_initial", initial_line);
        identity_fields(&mut row, "initial_identity", &id);
        row
    }

    pub(super) fn sample(&self) -> Fields {
        let mut row = Fields::default();
        row.n("expected_pid", self.pid);
        if let Some(id) = self.ready_identity {
            row.n("expected_starttime_ticks", id.start_ticks);
        }
        row.n("started_ns_since_spawn", self.clock.elapsed().as_nanos());
        let (before_line, before) = self.identity();
        let status = fs::read_to_string(self.procdir.join("status"));
        let (after_line, after) = self.identity();
        row.n("ended_ns_since_spawn", self.clock.elapsed().as_nanos());
        raw_stat(&mut row, "proc_stat_before", before_line);
        raw_stat(&mut row, "proc_stat_after", after_line);
        identity_fields(&mut row, "identity_before", &before);
        identity_fields(&mut row, "identity_after", &after);
        let result: io::Result<(u64,u64)> = (|| {
            let text = status?;
            // Keep every relevant raw line, even when one field is missing or duplicated.
            let relevant: Vec<_> = text.lines().filter(|line| line.split_once(':')
                .is_some_and(|(key,_)| matches!(key,"Pid"|"VmRSS"|"VmHWM"))).collect();
            row.s("proc_status_lines", &relevant.join("\n"));
            let pid_line = unique_line(&text, "Pid")?;
            let pid: u32 = pid_line["Pid:".len()..].trim().parse().map_err(io::Error::other)?;
            let expected = self.ready_identity.ok_or_else(|| io::Error::other("ready identity unavailable"))?;
            if before? != expected || after? != expected || pid != expected.pid {
                return Err(io::Error::other("daemon identity changed across status read"));
            }
            Ok((kib_bytes(unique_line(&text, "VmRSS")?)?, kib_bytes(unique_line(&text, "VmHWM")?)?))
        })();
        row.n("complete", result.is_ok());
        match result {
            Ok((rss,hwm)) => {
                row.n("vm_rss_bytes", rss);
                row.n("vm_hwm_bytes", hwm);
            }
            Err(error) => {
                row.0.insert("vm_rss_bytes", "null".to_owned());
                row.0.insert("vm_hwm_bytes", "null".to_owned());
                row.s("error", &error.to_string());
            }
        }
        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_proc_sample_requires_ready_identity() {
        let mut observer = Observer::new(std::process::id(), Instant::now());
        let unavailable = observer.sample();
        assert_eq!(unavailable.0["complete"], "false");
        assert_eq!(unavailable.0["vm_rss_bytes"], "null");
        assert_eq!(unavailable.0["vm_hwm_bytes"], "null");
        let observed = observer.at_ready();
        assert_eq!(observed.0["complete"], "true");
        assert!(observed.0["vm_rss_bytes"].parse::<u64>().is_ok());
        assert!(observed.0["vm_hwm_bytes"].parse::<u64>().is_ok());
        assert!(observed.0["proc_status_lines"].contains("VmHWM:"));
        for key in ["proc_stat_initial", "proc_stat_before", "proc_stat_after"] {
            assert!(observed.0[key].starts_with(&format!("\"{} (", std::process::id())));
            assert!(observed.0[key].ends_with("\\n\""));
        }
    }

    #[test]
    fn identity_and_units_use_kernel_fields() {
        let record = format!("317 (casfs ) launcher) S {} 5678 0 0", vec!["0";18].join(" "));
        assert_eq!(stat_identity(&record).unwrap(), Identity {pid:317,start_ticks:5678});
        assert!(stat_identity("317 (casfs) S").is_err());
        assert_eq!(kib_bytes("VmRSS:\t  37 kB").unwrap(), 37 * 1024);
        assert!(kib_bytes("VmRSS: 37 MB").is_err());
        assert!(kib_bytes("VmHWM: 18446744073709551615 kB").is_err());
        assert!(unique_line("VmRSS: 3 kB\nVmRSS: 4 kB","VmRSS").is_err());
    }
}
