use super::*;
use crate::{chunked_generation::Entry, manifest::ManifestXattrs, pack::fastcdc::ChunkLimits,
            remote::DirectoryObjectStore};
use std::{cell::{Cell, RefCell}, fs, path::PathBuf, sync::atomic::Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let n=crate::TEMP.fetch_add(1, Ordering::Relaxed);
        let root=std::env::temp_dir().join(format!("casfs-typed-remote-{}-{n}",std::process::id()));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }
    fn directory(&self, name: &str) -> io::Result<PathBuf> {
        let path=self.0.join(name); fs::create_dir(&path)?; Ok(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

struct Recording {
    backend: DirectoryObjectStore,
    installs: RefCell<Vec<BlobKey>>,
    pause: Cell<Option<BlobKey>>,
}
impl ObjectBackend for Recording {
    fn has_verified(&self, key: BlobKey, sha: ObjectId, bytes: u64) -> io::Result<bool> {
        self.backend.has_verified(key,sha,bytes)
    }
    fn fetch(&self, key: BlobKey, max: usize) -> io::Result<Vec<u8>> {
        if self.pause.get()==Some(key) { return Err(io::Error::from(ErrorKind::Interrupted)); }
        self.backend.fetch(key,max)
    }
    fn install(&self, key: BlobKey, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
        self.backend.install(key,id,bytes)?;
        self.installs.borrow_mut().push(key);
        Ok(())
    }
}

fn directory(recipe: ObjectId) -> io::Result<ChunkedGeneration> {
    ChunkedGeneration::from_entries(0o750, &[
        Entry {path:b"data",kind:Kind::Regular{mode:0o640,recipe}},
        Entry {path:b"link",kind:Kind::Alias{primary:0}},
    ],ManifestXattrs::from([(b"data".to_vec(), [(b"user.raw".to_vec(),vec![0,255])].into())]))
}

#[test]
fn exact_budget_transfer_resumes_from_complete_chunks_and_keeps_typed_keys() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let tmp=Scratch::new()?;
    let source=Store::open(tmp.directory("source")?)?;
    let dest=Store::open(tmp.directory("receiver")?)?;
    let remote=Recording { backend:DirectoryObjectStore::open(tmp.directory("remote")?)?,
        installs:Default::default(),pause:Cell::new(None) };
    let mut payload=vec![0xa5;2*MAX_CHUNK_BYTES];payload.extend_from_slice(b"distinct tail");
    let (rid,recipe)=source.put_chunked(&payload[..],ChunkLimits::default())?;
    let generation=directory(rid)?.store(&source)?;
    source.compact_loose(Default::default())?;
    let mut limits=GenerationLimits::default();
    limits.closure.max_objects=4;
    limits.closure.max_metadata_bytes=source.local_object_len_unverified(generation)?+source.local_object_len_unverified(rid)?;
    limits.closure.max_payload_bytes=payload.len() as u64;
    let root_key=BlobKey::ChunkedGeneration(generation);
    let recipe_key=BlobKey::ChunkRecipe(rid);
    for bounded in [
        GenerationLimits { closure:crate::closure::Limits{max_objects:3,..limits.closure},..limits },
        GenerationLimits { closure:crate::closure::Limits{max_metadata_bytes:limits.closure.max_metadata_bytes-1,..limits.closure},..limits },
        GenerationLimits { closure:crate::closure::Limits{max_payload_bytes:limits.closure.max_payload_bytes-1,..limits.closure},..limits },
    ] {
        assert!(push_chunked_generation(&source,&remote,generation,bounded).is_err());
        assert!(!remote.installs.borrow().contains(&root_key));
    }
    let first=push_chunked_generation(&source,&remote,generation,limits)?;
    assert_eq!((first.generations,first.payloads,first.copied_chunks+first.reused_chunks),(1,1,2));
    assert!(remote.installs.borrow().ends_with(&[recipe_key,root_key]));
    assert_ne!(recipe_key.name(),BlobKey::Recipe(rid).name());
    assert_ne!(root_key.name(),BlobKey::Generation(generation).name());
    remote.installs.borrow_mut().clear();
    let retry=push_chunked_generation(&source,&remote,generation,limits)?;
    assert_eq!((retry.copied_chunk_bytes,retry.reused_chunks),(0,2));
    assert!(remote.installs.borrow().is_empty());
    remote.pause.set(Some(BlobKey::Chunk(recipe.chunks.last().unwrap().id)));
    assert_eq!(pull_chunked_generation(&dest,&remote,generation,limits).unwrap_err().kind(),ErrorKind::Interrupted);
    assert_eq!(dest.get(generation).unwrap_err().kind(),ErrorKind::NotFound);
    assert_eq!(dest.get(rid).unwrap_err().kind(),ErrorKind::NotFound);
    remote.pause.set(None);
    let received=pull_chunked_generation(&dest,&remote,generation,limits)?;
    assert_eq!((received.reused_chunks,received.copied_chunks),(1,1));
    let tree=ChunkedGeneration::load(&dest,generation)?;
    tree.restore_new(&dest,tmp.0.join("restored"),limits.chunks)?;
    let file=tmp.0.join("restored/data");
    assert_eq!(fs::read(&file)?,payload);
    assert_eq!(fs::metadata(file)?.ino(),fs::metadata(tmp.0.join("restored/link"))?.ino());
    assert_eq!(tree.xattrs(b"link").unwrap()[b"user.raw".as_slice()],vec![0,255]);
    assert_eq!(dest.get(recipe.content).unwrap_err().kind(),ErrorKind::NotFound);
    Ok(())
}

#[test]
fn whole_claim_is_verified_before_either_side_installs_root() -> io::Result<()> {
    let tmp=Scratch::new()?;
    let source=Store::open(tmp.directory("source")?)?;
    let dest=Store::open(tmp.directory("receiver")?)?;
    let remote=DirectoryObjectStore::open(tmp.directory("remote")?)?;
    let (valid,recipe)=source.put_chunked(&b"native payload"[..],ChunkLimits::default())?;
    let mut bytes=source.get(valid)?; bytes[24..56].fill(7);
    let rid=source.put(&bytes)?;
    let root=directory(rid)?.store(&source)?;
    let limits=GenerationLimits::default();
    assert_eq!(push_chunked_generation(&source,&remote,root,limits).unwrap_err().kind(),ErrorKind::InvalidData);
    assert_eq!(remote.fetch(BlobKey::ChunkedGeneration(root),1024).unwrap_err().kind(),ErrorKind::NotFound);
    remote.install(BlobKey::ChunkRecipe(rid),rid,&bytes)?;
    remote.install(BlobKey::ChunkedGeneration(root),root,&source.get(root)?)?;
    let chunk=recipe.chunks[0];
    remote.install(BlobKey::Chunk(chunk.id),chunk.id,&source.get(chunk.id)?)?;
    assert_eq!(pull_chunked_generation(&dest,&remote,root,limits).unwrap_err().kind(),ErrorKind::InvalidData);
    assert_eq!(dest.get(root).unwrap_err().kind(),ErrorKind::NotFound);
    assert_eq!(dest.get(rid).unwrap_err().kind(),ErrorKind::NotFound);
    Ok(())
}

#[test]
fn shared_batch_charges_once_and_reports_only_acknowledged_roots() -> io::Result<()> {
    let tmp = Scratch::new()?;
    let source = Store::open(tmp.directory("batch-source")?)?;
    let dest = Store::open(tmp.directory("batch-receiver")?)?;
    let remote = Recording { backend: DirectoryObjectStore::open(tmp.directory("batch-remote")?)?,
        installs: Default::default(), pause: Cell::new(None) };
    let mut data = vec![0xa5; 2 * MAX_CHUNK_BYTES];
    data.extend_from_slice(b"ordinary tail");
    let (recipe, _) = source.put_chunked(&data[..], ChunkLimits::default())?;
    let a = directory(recipe)?.store(&source)?;
    let b = ChunkedGeneration::from_entries(0o750,
        &[Entry { path: b"other", kind: Kind::Regular { mode: 0o440, recipe } }], Default::default())?.store(&source)?;
    let mut limits = GenerationLimits::default();
    limits.closure.max_objects = 5;
    limits.closure.max_history_steps = 2;
    limits.closure.max_metadata_bytes = [a,b,recipe].into_iter()
        .map(|id| source.local_object_len_unverified(id)).collect::<io::Result<Vec<_>>>()?.into_iter().sum();
    limits.closure.max_payload_bytes = data.len() as u64;

    // Model a failed acknowledgement after a successful backend install.
    struct LostAck<'a>(&'a Recording, BlobKey);
    impl ObjectBackend for LostAck<'_> {
        fn has_verified(&self,k:BlobKey,h:ObjectId,n:u64)->io::Result<bool>{self.0.has_verified(k,h,n)}
        fn fetch(&self,k:BlobKey,n:usize)->io::Result<Vec<u8>>{self.0.fetch(k,n)}
        fn install(&self,k:BlobKey,h:ObjectId,data:&[u8])->io::Result<()> {
            self.0.install(k,h,data)?;
            if k==self.1 { return Err(io::Error::from(ErrorKind::TimedOut)); }
            Ok(())
        }
    }
    let batch = [a,a,b];
    let interrupted = push_chunked_generations(&source,&LostAck(&remote,BlobKey::ChunkedGeneration(b)),&batch,limits)
        .unwrap_err();
    assert_eq!(interrupted.acknowledged_roots,[a]);
    assert_eq!(interrupted.active_root,Some(b));
    assert_eq!(interrupted.error.kind(),ErrorKind::TimedOut);
    let installed = remote.installs.borrow();
    assert!(installed.ends_with(&[BlobKey::ChunkedGeneration(a),BlobKey::ChunkedGeneration(b)]));
    assert_eq!(installed.len(),5);
    drop(installed);
    let retry = push_chunked_generations(&source,&remote,&batch,limits).unwrap();
    assert_eq!(retry.acknowledged_roots,[a,b]);
    assert_eq!((retry.counts.generations,retry.counts.payloads,retry.counts.reused_chunks),(2,1,2));
    assert_eq!(retry.counts.copied_chunk_bytes,0);
    assert_eq!(retry.metadata_bytes,limits.closure.max_metadata_bytes);
    assert_eq!(retry.logical_bytes,data.len() as u64);
    let mut short = limits;
    short.closure.max_metadata_bytes -= 1;
    let limited = pull_chunked_generations(&dest,&remote,&batch,short).unwrap_err();
    assert_eq!(limited.acknowledged_roots,[a]);assert_eq!(limited.active_root,Some(b));
    assert!(ChunkedGeneration::load(&dest,a).is_ok());
    assert_eq!(dest.get(b).unwrap_err().kind(),ErrorKind::NotFound);
    let complete = pull_chunked_generations(&dest,&remote,&batch,limits).unwrap();
    assert_eq!(complete,retry);
    let mut bad = limits;
    bad.closure.max_roots = 2;
    assert!(push_chunked_generations(&source,&remote,&batch,bad).unwrap_err().active_root.is_none());
    assert_eq!(pull_chunked_generations(&dest,&remote,&[],limits).unwrap(),BatchTransfer::default());
    Ok(())
}
