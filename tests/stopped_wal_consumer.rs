//! Ordinary private-file public API consumer controlled by stopped_wal_contract.py.
use casfs_core::wal::{LockedWal, StoppedWal, WalIdentity, WalLimits};
use casfs_core::ObjectId;
use std::{env, io::{self, Write}, path::Path};

fn boundary(label: &str) -> io::Result<()> {
    println!("WAIT {label}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim_end() != "continue" {
        return Err(io::Error::other("fixture synchronization ended"));
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let mut a: Vec<_> = env::args().skip(1).collect();
    if a.last().map(String::as_str) == Some("--witness-error") {
        a.pop();
    }
    if a.len() == 1 && a[0] == "backend" {
        println!("{}", casfs_core::digest_backend_name());
        return Ok(());
    }
    if a.len() != 6 {
        return Err(io::Error::other("expected OP DIR BODY_BYTES WAL_BYTES RECORDS IDENTITY"));
    }
    let limits = WalLimits {
        max_record_bytes: a[2].parse().unwrap(), max_journal_bytes: a[3].parse().unwrap(),
        max_records: a[4].parse().unwrap(),
    };
    let mut id = WalIdentity {
        workspace: [0x37;16], epoch: [0xa6;16], base: ObjectId::of(b"wal contract base"),
    };
    match a[5].as_str() {
        "normal" => (), "workspace" => id.workspace[0] ^= 1, "epoch" => id.epoch[0] ^= 1,
        "base" => id.base = ObjectId::of(b"different fixture base"),
        _ => return Err(io::Error::other("unknown identity")),
    }
    let dir = Path::new(&a[1]);
    let op = a[0].as_str();
    if op == "inspect" {
        let s = LockedWal::inspect(dir, limits)?;
        println!("I {} {} {}",s.last_seq,s.valid_bytes,s.tail_bytes);
        return Ok(());
    }
    if op == "resume" || op == "append" {
        let mut writer = LockedWal::resume(dir, id, limits, |_,_| Ok(()))?;
        println!("REPAIR {}",writer.repaired_tail_bytes());
        if op == "append" {
            let written = writer.append(b"append after release")?;
            println!("A {} {}",written.seq,written.end_offset);
        }
        return Ok(());
    }
    let hold = StoppedWal::replay_existing(dir, id, limits, |seq, b| {
        println!("V {seq} {} {}", b.len(), ObjectId::of(b));
        if op == "callback-error" && seq == 2 {
            return Err(io::Error::new(io::ErrorKind::Interrupted,"requested callback stop"));
        }
        if (op == "hold" && seq == 1) || (op == "pause-last" && seq == 2) {
            boundary("callback")?;
        }
        Ok(())
    })?;
    let s = hold.summary();
    let (dev,ino) = hold.directory_identity();
    let prefix = hold.sealed_prefix();
    assert_eq!(s.identity,id);
    println!("H {} {} {} {prefix} {dev} {ino}",s.last_seq,s.valid_bytes,s.tail_bytes);
    if op == "hold" || op == "pause-guard" {
        boundary("guard")?;
    }
    let checked = hold.verify_held();
    // Accessor values are the original observation even after a failed recheck.
    assert_eq!(hold.summary(),s);
    assert_eq!(hold.sealed_prefix(),prefix);
    assert_eq!(hold.directory_identity(),(dev,ino));
    checked?;
    println!("VERIFIED");
    drop(hold);
    if op == "hold" {
        boundary("dropped")?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ERR {:?}",error.kind());
        if env::args().last().as_deref() == Some("--witness-error") {
            let _ = boundary("error");
        }
        std::process::exit(1);
    }
}
