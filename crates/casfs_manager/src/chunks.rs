//! Explicit recipe identities keep chunked content separate from whole-object IDs.
use casfs_core::{pack::fastcdc::{ChunkIndex, ChunkLimits}, Store};
use std::{collections::HashSet, ffi::OsString, fs::{File, OpenOptions}, io,
    os::unix::fs::OpenOptionsExt, path::Path};

const USAGE: &str = "chunk-put STORE FILE|-; chunk-info STORE RECIPE; chunk-read STORE RECIPE OFFSET LENGTH NEW_FILE; chunk-verify STORE RECIPE";

fn number(value: &std::ffi::OsStr) -> io::Result<u64> {
    let text = value.to_str().ok_or_else(|| super::invalid("decimal chunk range required"))?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(super::invalid("decimal chunk range required"));
    }
    text.parse().map_err(|_| super::invalid("chunk range integer overflow"))
}

pub(crate) fn run(command: &str, path: &Path, args: &[OsString]) -> io::Result<()> {
    let store = Store::open(super::layout(path)?)?;
    let limits = ChunkLimits::default();
    match command {
        "chunk-put" if args.len() == 1 => {
            let (id, recipe) = if args[0] == "-" {
                store.put_chunked(io::stdin().lock(), limits)?
            } else {
                store.put_chunked(File::open(&args[0])?, limits)?
            };
            let unique: HashSet<_> = recipe.chunks.iter().map(|c| c.id).collect();
            super::line(&format!(concat!("{{\"schema\":\"casfs.chunk.put.v1\",\"recipe\":\"{id}\",",
                "\"content\":\"{}\",\"logical_bytes\":{},\"chunks\":{},\"unique_chunks\":{},",
                "\"whole_content_verified\":true,\"whole_object_restored\":false}}"),
                recipe.content, recipe.logical_bytes, recipe.chunks.len(), unique.len(), id=id))
        }
        "chunk-info" | "chunk-verify" if args.len() == 1 => {
            let id = super::id(&args[0])?;
            let index = ChunkIndex::open(&store, id, limits)?;
            let verified = command == "chunk-verify";
            if verified { index.verify_content(&store)?; }
            let recipe = index.recipe();
            let unique: HashSet<_> = recipe.chunks.iter().map(|c| c.id).collect();
            super::line(&format!(concat!("{{\"schema\":\"casfs.chunk.info.v1\",\"recipe\":\"{id}\",",
                "\"content_claim\":\"{}\",\"logical_bytes\":{},\"chunks\":{},\"unique_chunks\":{},",
                "\"recipe_authenticated\":true,\"whole_content_verified\":{verified},",
                "\"canonical_boundaries_verified\":{verified}}}"),
                recipe.content, recipe.logical_bytes, recipe.chunks.len(), unique.len(), id=id, verified=verified))
        }
        "chunk-read" if args.len() == 4 => {
            let id = super::id(&args[0])?;
            let offset = number(&args[1])?;
            let length = number(&args[2])?;
            let destination = Path::new(&args[3]);
            if destination == Path::new("-") { return Err(super::invalid("chunk-read requires a new output file")); }
            let parent = super::parent(destination);
            if parent.canonicalize()?.starts_with(path.canonicalize()?) {
                return Err(super::invalid("chunk output must be outside the source store"));
            }
            let index = ChunkIndex::open(&store, id, limits)?;
            let mut output = OpenOptions::new().write(true).create_new(true).mode(0o600).open(destination)?;
            let mut cleanup = super::Cleanup(Some(destination.to_path_buf()));
            let bytes = index.read_to(&store, offset, length, &mut output)?;
            output.sync_all()?;
            super::sync(parent)?;
            cleanup.0 = None;
            super::line(&format!(concat!("{{\"schema\":\"casfs.chunk.range.v1\",\"recipe\":\"{id}\",",
                "\"offset\":{offset},\"requested_bytes\":{length},\"read_bytes\":{bytes},",
                "\"selected_chunks_verified\":true,\"whole_content_verified\":false,\"output_hex\":{}}}"),
                super::quoted(&super::hex(destination.as_os_str())), id=id, offset=offset, length=length, bytes=bytes))
        }
        _ => Err(super::invalid(USAGE)),
    }
}
