use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "casfs-mount-boundary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn dir(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casfs"))
        .args(args)
        .output()
        .unwrap()
}
fn ok(args: &[&str]) -> Output {
    let output = run(args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    output
}
#[test]
fn invalid_mount_inputs_fail_before_kernel_mount_and_leave_directories_untouched() {
    let temp = Temp::new();
    let store = temp.0.join("store");
    ok(&["init", text(&store)]);
    let source = temp.dir("source", 0o700);
    fs::write(source.join("file"), b"immutable input").unwrap();
    let output = ok(&["snapshot", text(&store), text(&source)]);
    let tree = String::from_utf8(output.stdout).unwrap();
    let tree = tree.trim();
    let point = temp.dir("point", 0o700);
    let upper = temp.dir("upper", 0o700);
    fs::write(upper.join("keep"), b"unrelated sentinel").unwrap();
    let output = run(&["mount", text(&store), tree, text(&point), text(&upper)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be empty"));
    assert_eq!(fs::read(upper.join("keep")).unwrap(), b"unrelated sentinel");
    assert_eq!(fs::read_dir(&point).unwrap().count(), 0);
    fs::remove_file(upper.join("keep")).unwrap();
    fs::set_permissions(&upper, fs::Permissions::from_mode(0o750)).unwrap();
    let output = run(&["mount", text(&store), tree, text(&point), text(&upper)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("0700"));
    fs::set_permissions(&upper, fs::Permissions::from_mode(0o700)).unwrap();
    let link = temp.0.join("point-link");
    std::os::unix::fs::symlink(&point, &link).unwrap();
    assert_eq!(
        run(&["mount", text(&store), tree, text(&link), text(&upper)])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(fs::read(source.join("file")).unwrap(), b"immutable input");
}
#[test]
fn lifecycle_commands_observe_kernel_mounts_and_reject_plain_directories() {
    let temp = Temp::new();
    let point = temp.dir("unmounted", 0o700);
    let result = run(&["status", text(&point)]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stdout).contains("\"mounted\":false"));
    let result = run(&["unmount", text(&point)]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("no mount at this path"));
    assert!(point.is_dir());
}
