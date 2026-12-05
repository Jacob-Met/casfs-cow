use casfs_core::physical::fiemap::{observe,observe_file,End,Options};
use std::{fs, io::{self,Seek,SeekFrom,Write},os::unix::fs::{symlink,MetadataExt},path::PathBuf};

struct Fixture(PathBuf);
impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }

#[test]
fn explicit_single_inode_maps_report_budget_and_platform_outcomes() -> io::Result<()> {
    let dir=std::env::temp_dir().join(format!("casfs-fiemap-{}",std::process::id()));
    fs::create_dir(&dir)?;let tmp=Fixture(dir);let path=tmp.0.join("sparse");
    let mut file=fs::File::create(&path)?;
    file.write_all(&[1;4096])?;file.seek(SeekFrom::Start(8<<20))?;file.write_all(&[2;4096])?;file.sync_all()?;
    let baseline=observe(&path,Options::default())?;
    let native=file.metadata()?;
    assert_eq!((baseline.before.device,baseline.before.inode,baseline.before.size_bytes),
        (native.dev(),native.ino(),native.len()));
    assert_eq!(baseline.before.blocks_512,native.blocks());assert_eq!(baseline.stable(),Some(true));
    match baseline.end {
        End::Unsupported(_) => {assert!(baseline.extents.is_empty());assert!(!baseline.complete());}
        _ => {
            assert!(baseline.complete());assert!(!baseline.extents.is_empty());
            let n=baseline.extents.len();
            let exact=observe_file(&file,Options{max_extents:n,..Default::default()})?;
            assert!(exact.complete());assert_eq!(exact.extents,baseline.extents);
            let cut=observe(&path,Options{max_extents:n-1,..Default::default()})?;
            assert_eq!(cut.end,End::ExtentLimit);assert!(!cut.complete());
            assert_eq!(&cut.extents[..],&baseline.extents[..n-1]);
        }
    }
    let cut=observe_file(&file,Options{max_calls:0,..Default::default()})?;
    assert_eq!(cut.end,End::CallLimit);assert!(cut.extents.is_empty());assert!(!cut.complete());
    let link=tmp.0.join("link");symlink(&path,&link)?;
    assert_eq!(observe(&link,Default::default()).unwrap_err().kind(),io::ErrorKind::InvalidInput);
    assert_eq!(observe(&tmp.0,Default::default()).unwrap_err().kind(),io::ErrorKind::InvalidInput);
    Ok(())
}
