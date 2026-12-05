//! JSON snapshots for an explicit bounded PID list.
use casfs_core::physical::process::{self, Issue, Observation, Rollup, State, Target, MAX_TARGETS};
use std::{collections::HashMap, ffi::OsString, io};

fn decimal(value: &str) -> io::Result<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(super::invalid("expected an unsigned decimal integer"));
    }
    value.parse().map_err(|_| super::invalid("decimal integer overflow"))
}

fn pid(value: &str) -> io::Result<u32> {
    let value = decimal(value)?;
    if value == 0 || value > i32::MAX as u64 {
        return Err(super::invalid("PID is outside the Linux process ID range"));
    }
    Ok(value as u32)
}

fn targets(args: &[OsString]) -> io::Result<Vec<Target>> {
    // Each requested PID may carry at most one two-argument expectation.
    if args.len() > 3 * MAX_TARGETS {
        return Err(super::invalid("too many process-memory operands"));
    }
    let mut pids = Vec::new();
    let mut expected = HashMap::new();
    let mut tokens = args.iter();
    while let Some(arg) = tokens.next() {
        if arg == "--expect" {
            let pair = tokens.next().and_then(|s| s.to_str()).and_then(|s| s.split_once(':'))
                .ok_or_else(|| super::invalid("--expect requires PID:START_TICKS"))?;
            if expected.insert(pid(pair.0)?, decimal(pair.1)?).is_some() {
                return Err(super::invalid("duplicate expected identity for PID"));
            }
        } else {
            let value = pid(arg.to_str().ok_or_else(|| super::invalid("expected decimal PID"))?)?;
            if pids.len() == MAX_TARGETS { return Err(super::invalid("too many PID operands")); }
            pids.push(value);
        }
    }
    let targets = pids.into_iter().map(|pid| Target {
        pid, expected_start_ticks: expected.remove(&pid),
    }).collect();
    if !expected.is_empty() { return Err(super::invalid("--expect PID must also be a requested PID")); }
    // observe() rejects a repeated PID before opening any procfs entry.
    Ok(targets)
}

fn number<T: ToString>(value: Option<T>) -> String {
    value.map(|n| n.to_string()).unwrap_or_else(|| "null".to_owned())
}

fn issue(value: Option<&Issue>) -> String {
    match value {
        None => "null".to_owned(),
        Some(e) => format!("{{\"operation\":{},\"kind\":{},\"errno\":{},\"detail\":{}}}",
            super::quoted(e.operation), super::quoted(&format!("{:?}", e.kind)),
            number(e.errno), super::quoted(&e.detail)),
    }
}

fn row_json(row: &Observation, expected: Option<u64>) -> (String, bool) {
    let empty = Rollup::default();
    let values = row.rollup.as_ref().unwrap_or(&empty);
    let fields = [
        ("rss_bytes", values.rss_bytes),
        ("pss_bytes", values.pss_bytes),
        ("private_clean_bytes", values.private_clean_bytes),
        ("private_dirty_bytes", values.private_dirty_bytes),
        ("shared_clean_bytes", values.shared_clean_bytes),
        ("shared_dirty_bytes", values.shared_dirty_bytes),
        ("private_hugetlb_bytes", values.private_hugetlb_bytes),
        ("shared_hugetlb_bytes", values.shared_hugetlb_bytes),
        ("vmhwm_bytes", row.vmhwm.as_ref().ok().copied()),
    ];
    let complete = row.state == State::Stable && fields.iter().all(|(_, value)| value.is_some());
    let measurements = fields.iter().map(|(name, value)| format!("\"{name}\":{}", number(*value)))
        .collect::<Vec<_>>().join(",");
    let state = match row.state {
        State::Stable => "stable",
        State::Exited => "exited",
        State::IdentityMismatch => "identity_mismatch",
        State::Unavailable => "unavailable",
    };
    let encoded = format!(
        concat!("{{\"pid\":{},\"expected_start_ticks\":{},\"start_ticks_before\":{},\"start_ticks_after\":{},",
                "\"state\":\"{}\",\"complete\":{},\"began_ns\":{},\"ended_ns\":{},",
                "{},\"identity_error\":{},\"rollup_error\":{},\"vmhwm_error\":{}}}"),
        row.pid, number(expected), number(row.start_ticks_before), number(row.start_ticks_after),
        state, complete, row.began.as_nanos(), row.ended.as_nanos(), measurements,
        issue(row.identity_issue.as_ref()), issue(row.rollup.as_ref().err()), issue(row.vmhwm.as_ref().err()),
    );
    (encoded, complete)
}

/// Capture one sequential sample. Each row's monotonic offsets use the same
/// origin within this invocation. Completeness requires all nine numeric
/// memory fields and a stable identity for every named PID.
pub(crate) fn report(targets: &[Target]) -> io::Result<(String, bool)> {
    if targets.is_empty() { return Err(super::invalid("process-memory requires at least one PID")); }
    let observations = process::observe(targets)?;
    let mut complete = true;
    let rows: Vec<_> = observations.iter().zip(targets).map(|(row, target)| {
        let (json, all_fields) = row_json(row, target.expected_start_ticks);
        complete &= all_fields;
        json
    }).collect();
    Ok((format!(
        "{{\"schema\":\"casfs.process-memory.v1\",\"complete\":{complete},\"clock\":\"monotonic_offset_ns\",\"processes\":[{}]}}",
        rows.join(",")
    ), complete))
}

pub(crate) fn run(args: &[OsString]) -> io::Result<bool> {
    let (json, complete) = report(&targets(args)?)?;
    super::line(&json)?;
    Ok(complete)
}
