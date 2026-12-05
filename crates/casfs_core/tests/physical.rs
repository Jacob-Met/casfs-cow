use casfs_core::physical::{inventory, Limits};
use std::{ffi::OsStr, fs, io, os::unix::{ffi::OsStrExt,fs::{symlink,MetadataExt}}, path::PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new(label: &str) -> Self {
        let p=std::env::temp_dir().join(format!("casfs-inventory-{}-{label}",std::process::id()));
        fs::create_dir(&p).unwrap(); Self(p)
    }
}
impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }

#[test]
fn overlapping_roots_and_raw_hardlinks_agree_with_local_inode_counters() -> io::Result<()> {
    let base=Fixture::new("overlap");
    let root=base.0.join("visible"); let sub=root.join("sub");
    fs::create_dir(&root)?;fs::create_dir(&sub)?;
    let file=sub.join(OsStr::from_bytes(b"file-\xff"));
    fs::File::create(&file)?.set_len(16<<20)?;
    let alias=root.join("hard"); fs::hard_link(&file,&alias)?;
    let outside=base.0.join("outside"); fs::create_dir(&outside)?;
    fs::write(outside.join("not-counted"),vec![3;8192])?;
    let link=root.join("link");symlink(&outside,&link)?;
    let result=inventory(&[root.clone(),sub.clone(),alias.clone(),root.clone()],Limits::default())?;
    assert!(result.complete);assert!(result.issues.is_empty());
    let native=[&root,&sub,&file,&link].map(fs::symlink_metadata);
    let blocks:u128=native.into_iter().map(|m|u128::from(m.unwrap().blocks())).sum();
    assert_eq!(result.union.blocks_512,blocks);
    assert_eq!(result.union.inodes,4);assert_eq!(result.union.regular_files,1);
    assert_eq!(result.union.regular_logical_bytes,16<<20);
    assert_eq!(result.roots[0].totals,result.union);
    assert_eq!(result.roots[1].totals.inodes,2);
    assert_eq!(result.roots[2].totals.inodes,1);
    assert_eq!(result.roots[3].totals,result.union);
    let dev=fs::symlink_metadata(&root)?.dev();
    let device=&result.filesystems[&dev];
    assert_eq!(device.totals,result.union);assert!(device.before.unwrap().total_bytes>0);
    assert!(device.after.unwrap().fragment_bytes>0);
    assert_eq!(result.roots[0].by_device[&dev],result.union);
    // An explicitly requested symlink inode counts; an intermediate link is never followed.
    let partial=inventory(&[link.clone(),link.join("not-counted"),base.0.join("missing")],
        Limits{max_issues:1,..Default::default()})?;
    assert!(!partial.complete);assert_eq!(partial.issue_count,2);assert_eq!(partial.issues.len(),1);
    assert!(partial.roots[0].complete);assert!(!partial.roots[1].complete);
    assert_eq!(partial.issues[0].errno,Some(20));
    Ok(())
}

#[test]
fn exhausted_budgets_are_explicit_and_large_directories_have_no_unsorted_partial_prefix() -> io::Result<()> {
    let base=Fixture::new("budget");
    fs::write(base.0.join("z"),b"x")?;fs::write(base.0.join("a"),b"x")?;
    let run=|limits|inventory(std::slice::from_ref(&base.0),limits);
    let cut=run(Limits{max_entries:2,..Default::default()})?;
    assert!(!cut.complete);assert_eq!(cut.union.inodes,1);assert_eq!(cut.issues[0].operation,"entry_limit");
    let depth=run(Limits{max_depth:0,..Default::default()})?;
    assert!(!depth.roots[0].complete);assert_eq!(depth.issues[0].operation,"depth_limit");
    let devices=run(Limits{max_filesystems:0,..Default::default()})?;
    assert!(!devices.complete);assert!(devices.filesystems.is_empty());
    assert!(run(Limits{max_roots:0,..Default::default()}).is_err());
    Ok(())
}
