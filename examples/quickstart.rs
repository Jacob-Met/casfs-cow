use casfs_cow::CasFsRuntime;
use std::io;
use tempfile::tempdir;

fn main() -> io::Result<()> {
    let dir = tempdir()?;
    let root = dir.path().join("store");
    let mut runtime = CasFsRuntime::mount(&root)?;
    runtime.write(b"notes/plan", b"draft")?;
    let draft = runtime.snapshot()?;
    runtime.write(b"notes/plan", b"approved")?;
    assert_eq!(draft.read(b"notes/plan")?, b"draft");
    drop(runtime);

    let reopened = CasFsRuntime::open_existing(&root)?;
    let latest = reopened.snapshot()?;
    assert_eq!(latest.read(b"notes/plan")?, b"approved");
    println!("draft  {}", draft.manifest_id);
    println!("latest {}", latest.manifest_id);
    Ok(())
}

#[test]
fn run_example() -> io::Result<()> {
    main()
}
