//! Native operations on explicitly typed, authenticated directory pages.
use casfs_cli::refs::{self,Publish};
use casfs_core::{typed_paged::{self as typed,Directory,Entry,Kind,TypedPagedTree},
    paged::{PageReadLimits,PageReceipt},pack::fastcdc::ChunkLimits,ObjectId,Store};
use std::{collections::HashSet,ffi::{OsStr,OsString},io,num::NonZeroUsize,path::Path,time::Instant};

const REFS:&str=".chunk-paged-refs";
fn decimal(value:&OsStr)->io::Result<u64> {
    let text=value.to_str().ok_or_else(||super::invalid("decimal limit required"))?;
    if text.is_empty()||!text.bytes().all(|b|b.is_ascii_digit()){return Err(super::invalid("decimal limit required"));}
    text.parse().map_err(|_|super::invalid("decimal limit overflow"))
}
fn size(value:u64)->io::Result<usize>{value.try_into().map_err(|_|super::invalid("limit overflow"))}
fn decode_path(value:&OsStr)->io::Result<Vec<Vec<u8>>> {
    let text=value.to_str().ok_or_else(||super::invalid("hexadecimal relative path required"))?;
    if text.len()>8190||text.len()%2!=0{return Err(super::invalid("relative path exceeds4095 bytes or has odd hex length"));}
    let digit=|b:u8|match b{b'0'..=b'9'=>Ok(b-b'0'),b'a'..=b'f'=>Ok(b-b'a'+10),b'A'..=b'F'=>Ok(b-b'A'+10),_=>Err(super::invalid("invalid hexadecimal path"))};
    let mut raw=Vec::with_capacity(text.len()/2);
    for pair in text.as_bytes().chunks_exact(2){raw.push(digit(pair[0])?*16+digit(pair[1])?);}
    if raw.is_empty(){return Ok(Vec::new());}
    let components:Vec<_>=raw.split(|&b|b==b'/').map(|v|v.to_vec()).collect();
    if components.len()>256||components.iter().any(|v|v.is_empty()||v.len()>255||v==b"."||v==b".."||v.contains(&0)){
        return Err(super::invalid("ordinary relative path components required"));
    }
    Ok(components)
}
struct Options {
    pages:PageReadLimits,graph:typed::Limits,restore:typed::RestoreLimits,mount:casfs_fuse::TypedMountLimits,
    verify:bool,directory:Vec<Vec<u8>>,from:u64,count:NonZeroUsize,
}
impl Options {
    fn parse(args:&[OsString],command:&str)->io::Result<Self>{
        let mut out=Self{pages:Default::default(),graph:Default::default(),restore:Default::default(),mount:Default::default(),verify:false,directory:Vec::new(),from:0,count:NonZeroUsize::new(128).unwrap()};
        let graph=matches!(command,"chunk-page"|"chunk-paged-info"|"chunk-paged-publish"|"chunk-paged-ref"|"chunk-paged-recover");
        let mut seen=HashSet::new();let mut position=0;
        while position<args.len(){
            let flag=args[position].to_str().ok_or_else(||super::invalid("ASCII option required"))?;
            if !seen.insert(flag){return Err(super::invalid("duplicate typed paged option"));}
            if flag=="--verify-data"&&command=="chunk-paged-info"{out.verify=true;position+=1;continue;}
            let value=args.get(position+1).ok_or_else(||super::invalid("typed paged option requires value"))?;
            if flag=="--directory"&&command=="chunk-paged-list"{out.directory=decode_path(value)?;position+=2;continue;}
            let value=decimal(value)?;
            match flag{
                "--page-max-objects" if matches!(command,"chunk-paged-info"|"chunk-paged-lookup"|"chunk-paged-list"|"chunk-paged-mount-ro")=>out.pages.max_objects=value,
                "--page-max-bytes" if matches!(command,"chunk-paged-info"|"chunk-paged-lookup"|"chunk-paged-list"|"chunk-paged-mount-ro")=>out.pages.max_bytes=value,
                "--typed-max-entries" if graph=>out.graph.max_entries=value,
                "--typed-max-objects" if graph=>out.graph.max_objects=size(value)?,
                "--typed-max-metadata-bytes" if graph=>out.graph.max_metadata_bytes=value,
                "--typed-max-steps" if graph=>out.graph.max_steps=value,
                "--restore-max-entries" if command=="chunk-paged-checkout"=>out.restore.max_entries=value,
                "--restore-max-logical-bytes" if command=="chunk-paged-checkout"=>out.restore.max_logical_bytes=value,
                "--restore-max-path-bytes" if command=="chunk-paged-checkout"=>out.restore.max_path_bytes=value,
                "--restore-max-groups" if command=="chunk-paged-checkout"=>out.restore.max_groups=size(value)?,
                "--restore-max-xattr-bytes" if command=="chunk-paged-checkout"=>out.restore.max_xattr_bytes=value,
                "--mount-max-identities" if command=="chunk-paged-mount-ro"=>out.mount.identity_records=size(value)?,
                "--mount-max-nodes" if command=="chunk-paged-mount-ro"=>out.mount.live_nodes=size(value)?,
                "--mount-max-handles" if command=="chunk-paged-mount-ro"=>out.mount.open_handles=size(value)?,
                "--mount-max-recipe-chunks" if command=="chunk-paged-mount-ro"=>out.mount.active_recipe_chunks=value.try_into().map_err(|_|super::invalid("recipe chunk limit overflow"))?,
                "--mount-max-attribute-bytes" if command=="chunk-paged-mount-ro"=>out.mount.attribute_bytes=value,
                "--from" if command=="chunk-paged-list"=>out.from=value,
                "--limit" if command=="chunk-paged-list"&&value>0&&value<=128=>out.count=NonZeroUsize::new(value as usize).unwrap(),
                _=>return Err(super::invalid("unknown or invalid typed paged option")),
            }
            position+=2;
        }
        if command=="chunk-paged-info"&&!out.verify&&seen.iter().any(|s|s.starts_with("--typed-")){
            return Err(super::invalid("graph limits require --verify-data on info"));
        }
        Ok(out)
    }
}
fn hex(value:&[u8])->String{value.iter().map(|b|format!("{b:02x}")).collect()}
fn receipt(r:PageReceipt)->String{format!("{{\"objects\":{},\"encoded_bytes\":{}}}",r.objects,r.encoded_bytes)}
fn add(total:&mut PageReceipt,r:PageReceipt)->io::Result<()>{
    total.objects=total.objects.checked_add(r.objects).ok_or_else(||super::invalid("receipt overflow"))?;
    total.encoded_bytes=total.encoded_bytes.checked_add(r.encoded_bytes).ok_or_else(||super::invalid("receipt overflow"))?;Ok(())
}
fn directory(d:&Directory)->String{format!("{{\"top_page\":\"{}\",\"level\":{},\"direct_entries\":{},\"direct_subdirs\":{}}}",d.top(),d.level(),d.entries(),d.subdirectories())}
fn entry(e:&Entry)->String{
    let body=match &e.kind{
        Kind::Regular(f)=>format!("\"kind\":\"regular\",\"mode\":{},\"recipe\":\"{}\",\"logical_bytes\":{},\"attrs\":{}",f.mode,f.recipe,f.logical_bytes,super::references::id_json(f.attrs)),
        Kind::Linked{group}=>format!("\"kind\":\"linked\",\"group\":\"{group}\""),
        Kind::Directory{mode,attrs,children}=>format!("\"kind\":\"directory\",\"mode\":{mode},\"attrs\":{},\"directory\":{}",super::references::id_json(*attrs),directory(children)),
        Kind::Symlink{target,len}=>format!("\"kind\":\"symlink\",\"target\":\"{target}\",\"target_bytes\":{len}"),
    };
    format!("{{\"name_hex\":\"{}\",{body}}}",hex(&e.name))
}
fn resolve(tree:&TypedPagedTree<'_>,components:&[Vec<u8>],total:&mut PageReceipt)->io::Result<Directory>{
    let mut dir=tree.root().directory.clone();
    for name in components{
        let found=tree.lookup(&dir,name)?;add(total,found.receipt)?;
        dir=match found.value{Some(Entry{kind:Kind::Directory{children,..},..})=>children,
            Some(_)=>return Err(io::Error::from_raw_os_error(20)),None=>return Err(io::ErrorKind::NotFound.into())};
    }
    Ok(dir)
}
fn graph(value:&typed::Verification)->String{
    let r=&value.retained;
    format!(concat!("{{\"retained_objects\":{},\"metadata_bytes\":{},\"unique_leaf_entries\":{},\"logical_entries\":{},\"steps\":{},",
        "\"verified_recipes\":{},\"verified_unique_logical_bytes\":{}}}"),r.objects.len(),r.metadata_bytes,r.entries,r.logical_entries,r.steps,value.verified_recipes,value.verified_logical_bytes)
}
fn recover(path:&Path,store:&Store,name:&str,limits:typed::Limits)->io::Result<refs::Recovery>{
    let refs=super::references::directory_named(path,false,REFS)?;
    if !refs.try_exists()?{return Ok(refs::Recovery{root:None,sequence:0,truncated_bytes:0,repaired:false});}
    refs::recover_ref_checked(&refs,name,|root|{
        if let Some(root)=root{typed::verify_data(store,&[root],limits,ChunkLimits::default())?;}Ok(())
    })
}
fn publish(path:&Path,store:&Store,name:&str,expected:Option<ObjectId>,root:ObjectId,limits:typed::Limits)->io::Result<bool>{
    let current=recover(path,store,name,limits)?.root;
    // A known stale CAS must not upgrade the store's reader capabilities.
    if current!=expected{
        super::line(&format!("{{\"schema\":\"casfs.chunk_paged.publish.v1\",\"published\":false,\"name\":{},\"current\":{}}}",super::quoted(name),super::references::id_json(current)))?;return Ok(false);
    }
    let verified=typed::verify_data(store,&[root],limits,ChunkLimits::default())?;
    casfs_cli::store_format::enable_typed_paged_refs(path)?;
    let refs=super::references::directory_named(path,true,REFS)?;
    let result=refs::publish_ref_checked(&refs,name,expected,root,|head|{
        if let Some(head)=head{typed::verify_data(store,&[head],limits,ChunkLimits::default())?;}Ok(())
    })?;
    let (published,current)=match result{Publish::Published{current,..}=>(true,Some(current)),Publish::Conflict{current,..}=>(false,current)};
    super::line(&format!(concat!("{{\"schema\":\"casfs.chunk_paged.publish.v1\",\"published\":{},\"name\":{},\"current\":{},",
        "\"next_generation\":\"{}\",\"next_verification\":{},\"local_data_verified\":true}}"),published,super::quoted(name),super::references::id_json(current),root,graph(&verified)))?;
    Ok(published)
}

pub(crate) fn run(command:&str,path:&Path,args:&[OsString])->io::Result<bool>{
    let started=Instant::now();
    let operands=match command{"chunk-paged-publish"=>3,"chunk-paged-mount-ro"|"chunk-paged-checkout"|"chunk-paged-lookup"=>2,_=>1};
    if args.len()<operands{return Err(super::invalid("missing typed paged operand"));}
    let options=Options::parse(&args[operands..],command)?;
    let store=Store::open(super::layout(path)?)?;
    if command=="chunk-paged-mount-ro"{
        let root=super::id(&args[0])?;
        let _pin=casfs_cli::gc::LivePin::new(path,&store,casfs_cli::gc::Root::TypedPaged(root))?;
        let opened=Instant::now();let tree=TypedPagedTree::open_local(&store,root,options.pages)?;
        let metadata_ns=opened.elapsed().as_nanos();
        super::mounts::mount_typed_paged(path,tree,root,Path::new(&args[1]),options.pages,options.mount,started,metadata_ns)?;
        return Ok(true);
    }
    let _lease=store.mutation_lease()?;
    match command{
        "chunk-page"=>{
            let source=super::id(&args[0])?;
            let flat=casfs_core::chunked_generation::ChunkedGeneration::load(&store,source)?;
            let root=typed::from_chunked(&store,&flat,options.graph,ChunkLimits::default())?;
            super::line(&format!("{{\"schema\":\"casfs.chunk_paged.convert.v1\",\"source\":\"{source}\",\"generation\":\"{root}\",\"format\":\"CASFSTG1\",\"source_entries\":{},\"complete_tree_verified\":true,\"payloads_checked\":false,\"elapsed_ns\":{}}}",flat.entries().len(),started.elapsed().as_nanos()))?;
        },
        "chunk-paged-publish"=>return publish(path,&store,super::references::name(&args[0])?,super::references::expected(&args[1])?,super::id(&args[2])?,options.graph),
        "chunk-paged-ref"|"chunk-paged-recover"=>{
            let name=super::references::name(&args[0])?;let state=recover(path,&store,name,options.graph)?;
            super::line(&format!("{{\"schema\":\"casfs.chunk_paged.ref.v1\",\"name\":{},\"generation\":{},\"sequence\":{},\"repaired\":{},\"truncated_bytes\":{},\"local_data_verified\":{}}}",super::quoted(name),super::references::id_json(state.root),state.sequence,state.repaired,state.truncated_bytes,state.root.is_some()))?;
            return Ok(state.root.is_some());
        },
        "chunk-paged-checkout"=>{
            let root=super::id(&args[0])?;
            let r=typed::restore_new(&store,root,Path::new(&args[1]),options.restore,ChunkLimits::default())?;
            super::line(&format!(concat!("{{\"schema\":\"casfs.chunk_paged.checkout.v1\",\"generation\":\"{}\",\"entries\":{},\"logical_bytes\":{},",
                "\"written_bytes\":{},\"path_bytes\":{},\"groups\":{},\"xattr_bytes\":{},\"data_verified\":true,\"whole_object_restored\":false,\"elapsed_ns\":{}}}"),
                root,r.entries,r.logical_bytes,r.written_bytes,r.path_bytes,r.groups,r.xattr_bytes,started.elapsed().as_nanos()))?;
        },
        "chunk-paged-info"|"chunk-paged-lookup"|"chunk-paged-list"=>{
            let root=super::id(&args[0])?;let tree=TypedPagedTree::open_local(&store,root,options.pages)?;
            let opened=tree.open_receipt();let mut total=opened;
            let detail=match command{
                "chunk-paged-info"=>{
                    if options.verify{let verified=typed::verify_data(&store,&[root],options.graph,ChunkLimits::default())?;format!(",\"verification\":{}",graph(&verified))}else{String::new()}
                },
                "chunk-paged-lookup"=>{
                    let requested=decode_path(&args[1])?;let (name,parents)=requested.split_last().ok_or_else(||super::invalid("nonempty lookup path required"))?;
                    let dir=resolve(&tree,parents,&mut total)?;let found=tree.lookup_ranked(&dir,name)?;add(&mut total,found.receipt)?;
                    let (rank,value)=found.value.map_or(("null".to_owned(),"null".to_owned()),|(rank,e)|(rank.to_string(),entry(&e)));
                    format!(",\"rank\":{rank},\"found\":{},\"entry\":{value}",value!="null")
                },
                _=>{
                    let dir=resolve(&tree,&options.directory,&mut total)?;let found=tree.read_dir_at(&dir,options.from,options.count)?;add(&mut total,found.receipt)?;
                    let next=options.from.checked_add(found.value.entries.len() as u64).ok_or_else(||super::invalid("directory cursor overflow"))?;
                    let rows=found.value.entries.iter().map(entry).collect::<Vec<_>>().join(",");
                    format!(",\"from\":{},\"next_from\":{next},\"limit\":{},\"eof\":{},\"entries\":[{rows}]",options.from,options.count.get(),found.value.eof)
                },
            };
            super::line(&format!(concat!("{{\"schema\":\"casfs.chunk_paged.diagnostic.v1\",\"command\":{},\"generation\":\"{}\",\"root_mode\":{},\"root_attrs\":{},\"directory\":{},",
                "\"open_receipt\":{},\"routing_receipt\":{},\"page_limits\":{{\"objects\":{},\"bytes\":{},\"scope\":\"per routing operation\"}},",
                "\"complete_tree_verified\":{},\"payloads_checked\":{},\"local_only\":true,\"elapsed_ns\":{}{}}}"),
                super::quoted(command),root,tree.root().mode,super::references::id_json(tree.root().attrs),directory(&tree.root().directory),receipt(opened),receipt(total),
                options.pages.max_objects,options.pages.max_bytes,options.verify,options.verify,started.elapsed().as_nanos(),detail))?;
        },
        _=>return Err(super::invalid("unknown typed paged command")),
    }
    Ok(true)
}
