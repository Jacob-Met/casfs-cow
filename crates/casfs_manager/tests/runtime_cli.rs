use std::{
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
struct PrivateRoot(PathBuf);
impl PrivateRoot {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("casfs-runtime-cli-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn runtime(root: &Path, args: &[&OsStr], data: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("runtime")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(bytes) = data {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().unwrap()
}
fn ok(out: Output) -> Vec<u8> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
#[test]
fn shipped_manager_reopens_syncs_and_reads_the_same_native_store() {
    let tmp = PrivateRoot::new();
    let source = tmp.0.join("source");
    let replica = tmp.0.join("replica");
    let mut payload = Vec::new();
    for i in 0..19000u32 {
        payload.extend(i.wrapping_mul(0x85ebca6b).to_le_bytes());
    }
    let published = ok(runtime(
        &source,
        &["put".as_ref(), "leaf/blob".as_ref(), "-".as_ref()],
        Some(&payload),
    ));
    assert_eq!(published.len(), 65);
    assert_eq!(
        ok(runtime(
            &source,
            &["get".as_ref(), "leaf/blob".as_ref()],
            None
        )),
        payload
    );
    let head = ok(runtime(&source, &["snapshot".as_ref()], None));
    assert_eq!(head, published);
    let _ = ok(runtime(
        &replica,
        &["sync-from".as_ref(), source.as_os_str()],
        None,
    ));
    assert_eq!(ok(runtime(&replica, &["snapshot".as_ref()], None)), head);
    assert_eq!(
        ok(runtime(
            &replica,
            &["get".as_ref(), "leaf/blob".as_ref()],
            None
        )),
        payload
    );
    let same = ok(runtime(
        &replica,
        &["sync-from".as_ref(), source.as_os_str()],
        None,
    ));
    assert!(String::from_utf8(same)
        .unwrap()
        .contains("\"chunk_bytes\":0"));
    ok(runtime(&replica, &["gc".as_ref()], None));
    ok(runtime(&replica, &["verify".as_ref()], None));
    let native_gc = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("gc")
        .arg(replica.join("store"))
        .arg("--apply")
        .arg("--json")
        .output()
        .unwrap();
    ok(native_gc);
    assert_eq!(
        ok(runtime(
            &replica,
            &["get".as_ref(), "leaf/blob".as_ref()],
            None
        )),
        payload
    );
    let legacy = Command::new(env!("CARGO_BIN_EXE_casfs"))
        .arg("fsck")
        .arg(replica.join("store"))
        .output()
        .unwrap();
    ok(legacy);
    let failed = runtime(
        &source,
        &["put".as_ref(), "../outside".as_ref(), "-".as_ref()],
        Some(b"never"),
    );
    assert!(!failed.status.success());
    assert_eq!(ok(runtime(&source, &["snapshot".as_ref()], None)), head);
    assert!(!tmp.0.join("outside").exists());
    let missing = tmp.0.join("source-typo");
    let failed = runtime(&replica, &["sync-from".as_ref(), missing.as_os_str()], None);
    assert!(!failed.status.success());
    assert!(!missing.exists());
    assert_eq!(ok(runtime(&replica, &["snapshot".as_ref()], None)), head);
}
