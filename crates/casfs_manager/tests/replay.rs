use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static N: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "casfs-replay-cli-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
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
#[test]
fn supplied_trace_replays_and_wrong_expected_errno_fails() {
    let t = Temp::new();
    let store = t.0.join("store");
    assert!(Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("init")
        .arg(&store)
        .output()
        .unwrap()
        .status
        .success());
    let trace = t.0.join("trace");
    fs::write(&trace, include_str!("../../../examples/replay/basic.trace")).unwrap();
    let output = t.0.join("replay");
    let run = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("replay")
        .arg(&store)
        .arg(&trace)
        .arg(&output)
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    assert!(String::from_utf8(run.stdout)
        .unwrap()
        .replace(' ', "")
        .contains("\"passed\":true"));
    let negative = t.0.join("negative");
    fs::write(&trace, "errno:2 mkdir 64 0755\n").unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("replay")
        .arg(&store)
        .arg(&trace)
        .arg(&negative)
        .output()
        .unwrap();
    assert!(!run.status.success());
}
#[test]
fn invalid_trace_and_existing_outputs_are_not_mutated() {
    let t = Temp::new();
    let store = t.0.join("store");
    assert!(Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("init")
        .arg(&store)
        .output()
        .unwrap()
        .status
        .success());
    let trace = t.0.join("trace");
    let output = t.0.join("output");
    fs::write(&trace, "ok create 2e2e2f657363617065 0644\n").unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("replay")
        .arg(&store)
        .arg(&trace)
        .arg(&output)
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(!output.exists());
    assert!(!t.0.join("escape").exists());
    fs::write(&trace, "ok checkpoint\n").unwrap();
    fs::create_dir(&output).unwrap();
    fs::write(output.join("important"), b"keep").unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("replay")
        .arg(&store)
        .arg(&trace)
        .arg(&output)
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert_eq!(fs::read(output.join("important")).unwrap(), b"keep");
}
