//! Process boundary for the independent Python pack/transfer oracle.
use casfs_core::manifest::Manifest;
use casfs_core::remote::{pull_generation, push_generation, DirectoryObjectStore};
use casfs_core::{ObjectId, Store};
use std::{env, fs, io, path::Path};

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    let store = Store::open(Path::new(&args[2]).join("objects"))?;
    match args[1].as_str() {
        "seed" => {
            for index in 0..10_017_u64 {
                store.put(&index.to_be_bytes())?;
            }
        }
        "compact" => println!("{:?}", store.compact_loose(Default::default())?),
        "verify" => {
            for (index, line) in fs::read_to_string(&args[3])?.lines().enumerate() {
                let id: ObjectId = line.parse()?;
                if store.get(id)? != (index as u64).to_be_bytes() {
                    return Err(io::Error::other(format!("incorrect bytes for {line}")));
                }
            }
        }
        "delta" => {
            let manifest = Manifest::capture(&store, Path::new(&args[3]))?;
            println!("{}", manifest.store_delta(&store, args[4].parse()?)?);
        }
        "push" | "pull" => {
            let backend = DirectoryObjectStore::open(&args[3])?;
            let tip = args[4].parse()?;
            let transfer = if args[1] == "push" {
                push_generation(&store, &backend, tip, Default::default())
            } else {
                pull_generation(&store, &backend, tip, Default::default())
            }?;
            println!("{transfer:?}");
        }
        _ => return Err(io::Error::other("invalid operation")),
    }
    Ok(())
}
