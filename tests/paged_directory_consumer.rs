//! Compile against the public casfs_core rlib, then run paged_directory_contract.py.
use casfs_core::paged::{store_directory, store_root, PageReadLimits, PagedEntry, PagedKind, PagedTree};
use casfs_core::{ObjectId, Store};
use std::env;
use std::io;
use std::num::NonZeroUsize;

fn name(i: usize) -> Vec<u8> {
    let mut name = format!("k{:04x}", (i + 1) / 2).into_bytes();
    name.push(if i % 2 == 0 { 0xff } else { 0xfe });
    name
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect()
}

fn file(name: Vec<u8>, payload: ObjectId) -> PagedEntry {
    PagedEntry { name, mode: 0o640, kind: PagedKind::File { object: payload, len: 65537 } }
}

fn entry_name(entry: PagedEntry, payload: ObjectId) -> String {
    assert_eq!(entry.mode, 0o640);
    match entry.kind {
        PagedKind::File { object, len } => {
            assert_eq!(object, payload);
            assert_eq!(len, 65537);
        }
        _ => panic!("expected a regular file"),
    }
    hex(&entry.name)
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let store = Store::open(&args[0])?;
    let payload = ObjectId::of(b"absent payload");
    match args[1].as_str() {
        "write" => {
            let n = args[2].parse::<usize>().unwrap();
            let root = store_directory(&store, (0..n).map(|i| Ok(file(name(i), payload))))?;
            println!("W {}", store_root(&store, 0o751, &root)?);
            return Ok(());
        }
        "write-names" => {
            let root = store_directory(&store, args[2..].iter().map(|s| Ok(file(unhex(s), payload))))?;
            println!("W {}", store_root(&store, 0o751, &root)?);
            return Ok(());
        }
        _ => (),
    }
    let limits = PageReadLimits {
        max_objects: args[3].parse().unwrap(),
        max_bytes: args[4].parse().unwrap(),
    };
    let tree = PagedTree::open_local(&store, args[2].parse()?, limits)?;
    let root = tree.root();
    let receipt = tree.open_receipt();
    println!("O {} {} {} {} {} {} {}", receipt.objects, receipt.encoded_bytes,
             tree.root_mode(), root.level(), root.top(), root.direct_entries(), root.direct_subdirs());
    match args[1].as_str() {
        "open" => (),
        "lookup" => {
            let result = tree.lookup(root, &unhex(&args[5]))?;
            let found = result.value.map(|entry| entry_name(entry, payload)).unwrap_or("-".into());
            println!("L {} {} {}", result.receipt.objects, result.receipt.encoded_bytes, found);
        }
        "list" | "scan" => {
            let mut cookie = if args[5] == "-" { None } else { Some(unhex(&args[5])) };
            let limit = NonZeroUsize::new(args[6].parse().unwrap()).unwrap();
            for _ in 0..=root.direct_entries() {
                let result = tree.read_dir_after(root, cookie.as_deref(), limit)?;
                let batch = result.value;
                let names: Vec<_> = batch.entries.into_iter().map(|e| entry_name(e, payload)).collect();
                let last = batch.last_name.as_deref().map(hex).unwrap_or("-".into());
                println!("B {} {} {} {} {}", result.receipt.objects, result.receipt.encoded_bytes,
                         batch.eof, last, names.join(","));
                if args[1] == "list" || batch.eof { return Ok(()); }
                assert!(batch.last_name.as_ref() > cookie.as_ref(), "scan cookie did not advance");
                cookie = batch.last_name;
            }
            panic!("scan did not reach EOF");
        }
        _ => panic!("unknown fixture command"),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        println!("E {:?}", error.kind());
        std::process::exit(1);
    }
}
