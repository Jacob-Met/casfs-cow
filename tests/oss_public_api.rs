use casfs_cow::{CasFsRuntime, SyncLimits};
use std::{fs, io, net::Ipv4Addr, path::Path};
use tempfile::tempdir;

fn inspect(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            inspect(&entry?.path())?;
        }
        return Ok(());
    }
    let bytes = fs::read(path)?;
    let content = String::from_utf8_lossy(&bytes);
    for internal in ["/opt/internal-ci", "/var/lib/internal-runner"] {
        assert!(
            !content.contains(internal),
            "{} contains {internal}",
            path.display()
        );
    }
    for token in content.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if let Ok(addr) = token.trim_matches('.').parse::<Ipv4Addr>() {
            assert!(!addr.is_private(), "{} contains {addr}", path.display());
        }
    }
    Ok(())
}

#[test]
fn public_package_metadata_and_paths() -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let license = fs::read_to_string(root.join("LICENSE"))?;
    assert!(license.trim_start().starts_with("Apache License"));
    assert!(license.contains("Version 2.0, January 2004"));
    assert!(license.contains("END OF TERMS AND CONDITIONS"));
    assert_eq!(env!("CARGO_PKG_LICENSE"), "Apache-2.0");
    assert_eq!(env!("CARGO_PKG_README"), "README.md");
    for name in ["Cargo.toml", "README.md", "examples", "src"] {
        inspect(&root.join(name))?;
    }
    Ok(())
}

#[test]
fn snapshot_transfers_across_independent_stores_and_reopens() -> io::Result<()> {
    let dir = tempdir()?;
    let mut source = CasFsRuntime::mount(&dir.path().join("source"))?;
    source.write(b"dir/data", b"first")?;
    let pinned = source.snapshot()?;
    source.write(b"dir/data", b"second")?;

    let replica_path = dir.path().join("replica");
    let mut replica = CasFsRuntime::mount(&replica_path)?;
    replica.sync(
        &pinned,
        SyncLimits {
            max_rounds: 100,
            metadata_bytes: 1 << 20,
            chunk_bytes: 1 << 20,
        },
    )?;
    drop(replica);
    let recovered = CasFsRuntime::open_existing(&replica_path)?;
    recovered.verify_store()?;
    let copy = recovered.snapshot()?;
    assert_eq!(copy.directory_id, pinned.directory_id);
    assert_eq!(copy.read(b"dir/data")?, b"first");
    assert_eq!(source.snapshot()?.read(b"dir/data")?, b"second");
    Ok(())
}
