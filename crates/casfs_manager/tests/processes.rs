use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
struct Temp(PathBuf);
static NEXT: AtomicU64 = AtomicU64::new(0);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "casfs-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casfs"))
        .args(args)
        .output()
        .unwrap()
}
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn put(store: &Path, bytes: &[u8]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .args(["put", path(store), "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out);
    String::from_utf8(out.stdout).unwrap().trim().into()
}
#[test]
fn real_separate_process_roundtrip_and_exclusive_output() {
    let t = Temp::new();
    let s = t.0.join("store");
    assert!(command(&["init", path(&s)]).status.success());
    assert!(command(&["init", path(&s)]).status.success());
    let data: Vec<u8> = (0..180_000u32).flat_map(u32::to_le_bytes).collect();
    let id = put(&s, &data);
    assert_eq!(put(&s, &data), id);
    assert_eq!(command(&["get", path(&s), &id]).stdout, data);
    assert!(command(&["verify", path(&s), &id]).status.success());
    let dst = t.0.join("output");
    fs::write(&dst, b"preserve").unwrap();
    assert!(!command(&["get", path(&s), &id, path(&dst)])
        .status
        .success());
    assert_eq!(fs::read(dst).unwrap(), b"preserve");
    assert_eq!(fs::read_dir(s.join("objects")).unwrap().count(), 1);
    let other = t.0.join("restored");
    assert!(command(&["restore", path(&s), path(&other)])
        .status
        .success());
    assert_eq!(command(&["get", path(&other), &id]).stdout, data);
}

#[test]
fn corrupt_read_leaves_no_output_and_does_not_repair_evidence() {
    let t = Temp::new();
    let s = t.0.join("store");
    assert!(command(&["init", path(&s)]).status.success());
    let id = put(&s, b"intact");
    let object = s.join("objects").join(&id);
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&object, b"broken").unwrap();
    let out = command(&["get", path(&s), &id]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let dest = t.0.join("output");
    assert!(!command(&["get", path(&s), &id, path(&dest)])
        .status
        .success());
    assert!(!dest.exists());
    let out = command(&["fsck", path(&s)]);
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("\"corrupt\""));
    assert_eq!(fs::read(object).unwrap(), b"broken");
}
#[test]
fn expected_set_reports_missing_and_surplus_and_rejects_nested_restore() {
    let t = Temp::new();
    let s = t.0.join("store");
    assert!(command(&["init", path(&s)]).status.success());
    let keep = put(&s, b"keep");
    let surplus = put(&s, b"extra");
    let list = t.0.join("expected");
    fs::write(&list, format!("{keep}\n{}\n", "0".repeat(64))).unwrap();
    let out = command(&["fsck", path(&s), "--expect", path(&list)]);
    assert!(!out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\"missing\"") && text.contains("\"surplus\""));
    fs::write(&list, format!("{keep}\n")).unwrap();
    let dst = t.0.join("recover");
    assert!(
        command(&["restore", path(&s), path(&dst), "--expect", path(&list)])
            .status
            .success()
    );
    assert!(!dst.join("objects").join(surplus).exists());
    assert_eq!(command(&["get", path(&dst), &keep]).stdout, b"keep");
    let nested = s.join("forbidden");
    assert!(!command(&["restore", path(&s), path(&nested)])
        .status
        .success());
    assert!(!nested.exists());
}
#[test]
fn foreign_directory_and_format_links_are_never_adopted() {
    let t = Temp::new();
    let s = t.0.join("foreign");
    fs::create_dir(&s).unwrap();
    fs::write(s.join("important"), b"keep").unwrap();
    assert!(!command(&["init", path(&s)]).status.success());
    assert!(!s.join("objects").exists());
    assert_eq!(fs::read(s.join("important")).unwrap(), b"keep");
    let valid = t.0.join("valid");
    assert!(command(&["init", path(&valid)]).status.success());
    fs::remove_file(valid.join("FORMAT")).unwrap();
    std::os::unix::fs::symlink(s.join("important"), valid.join("FORMAT")).unwrap();
    assert!(!command(&["fsck", path(&valid)]).status.success());
}

#[test]
fn process_memory_retains_live_fields_when_another_requested_pid_is_unavailable() {
    let output = Command::new("sh").arg("-c").arg(
        r#"exe=$0; IFS= read -r row < /proc/$$/stat; set -- ${row##*) }; shift 19
           exec "$exe" process-memory "$$" 2147483647 --expect "$$:$1""#
    ).arg(env!("CARGO_BIN_EXE_casfs")).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"state\":\"stable\""));
    assert!(json.contains("\"pid\":2147483647,\"expected_start_ticks\":null,\"start_ticks_before\":null"));
    assert!(json.contains("\"state\":\"unavailable\",\"complete\":false"));
    assert!(json.contains("\"rss_bytes\":null,\"pss_bytes\":null"));
    assert!(json.contains("\"identity_error\":{\"operation\":\"open PID\",\"kind\":\"NotFound\""));
}

#[test]
fn process_memory_rejects_invalid_targets_before_sampling() {
    let mut over_limit = vec!["process-memory"]; over_limit.extend(vec!["1"; 257]);
    for args in [vec!["process-memory"], vec!["process-memory", "1", "1"],
        vec!["process-memory","0"], vec!["process-memory","1","--expect","2:7"],
        vec!["process-memory","1","--expect","1:3","--expect","1:4"], over_limit] {
        let output = command(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("\"kind\":\"InvalidInput\""));
    }
}
