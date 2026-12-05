//! Compile against the frozen public casfs_core rlib and drive from wal_frame_contract.py.
use casfs_core::wal::{crc32c, LockedWal, WalIdentity, WalLimits, WalSummary};
use casfs_core::ObjectId;
use std::{env, fs, io::{self, Read, Write}, path::Path};

fn identity(variant: &str) -> WalIdentity {
    let mut workspace = [0x37; 16];
    let mut epoch = [0xa6; 16];
    let mut base = ObjectId::of(b"wal contract base");
    match variant {
        "normal" => (),
        "workspace" => workspace[1] ^= 1,
        "epoch" => epoch[5] ^= 1,
        "base" => base = ObjectId::of(b"another fixture base"),
        _ => panic!("unknown identity"),
    }
    WalIdentity {workspace, epoch, base}
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn show(s: WalSummary) {
    println!("S {} {} {} {} {} {}", s.last_seq, s.valid_bytes, s.tail_bytes,
             hex(&s.identity.workspace), hex(&s.identity.epoch), s.identity.base);
}

fn visit(seq: u64, body: &[u8]) -> io::Result<()> {
    println!("V {seq} {} {}", body.len(), ObjectId::of(body));
    Ok(())
}

fn rejection(op: &str, e: &io::Error) {
    println!("{} {:?} {}",op,e.kind(),e.raw_os_error().unwrap_or(0));
}

fn run() -> io::Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    if a[0] == "crc" {
        let defaults = WalLimits::default();
        assert_eq!((defaults.max_record_bytes, defaults.max_journal_bytes, defaults.max_records),
                   (1 << 20, 256 << 20, 1_048_576));
        for data in [&b""[..], &b"123456789"[..], &[0x80,0,0xff,0x41][..]] {
            println!("C {:08x}",crc32c(data));
        }
        return Ok(());
    }
    let dir=Path::new(&a[1]);
    let limits=WalLimits {max_record_bytes:a[2].parse().unwrap(),max_journal_bytes:a[3].parse().unwrap(),
                          max_records:a[4].parse().unwrap()};
    let expected=identity(&a[5]);
    if a[0]=="inspect" {
        show(LockedWal::inspect(dir,limits)?);
        return Ok(());
    }
    if a[0]=="create" {
        let wal=LockedWal::create_new(dir,expected,limits)?;
        show(wal.summary());
        return Ok(());
    }
    let mut wal=LockedWal::resume(dir,expected,limits,|seq,body| {
        visit(seq,body)?;
        if a[0]=="callback-error" && seq==2 {
            return Err(io::Error::other("fixture stops at second callback"));
        }
        Ok(())
    })?;
    println!("R {}",wal.repaired_tail_bytes());
    match a[0].as_str() {
        "resume" | "callback-error" => (),
        "replay" => {show(wal.replay(visit)?);}
        "hold" => {
            println!("LOCKED");
            io::stdout().flush()?;
            io::stdin().read_to_end(&mut Vec::new())?;
        }
        "append" => {
            for path in &a[6..] {
                let data=fs::read(path)?;
                match wal.append(&data) {
                    Ok(r) => println!("A {} {}",r.seq,r.end_offset),
                    Err(e) => rejection("F",&e),
                }
                println!("P {}",wal.is_poisoned());
                show(wal.summary());
            }
        }
        "storage-full" => {
            // Parent controls only this fresh capped tmpfs. Keep the same live handle across calls.
            let body=vec![0xc8; 131072];
            println!("LOCKED");
            io::stdout().flush()?;
            if io::stdin().read_line(&mut String::new())? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "fixture command unavailable"));
            }
            let attempt=wal.append(&body);
            match attempt {
                Ok(r)=>println!("A {} {}",r.seq,r.end_offset),
                Err(e)=>rejection("F",&e),
            }
            println!("P {}",wal.is_poisoned());
            println!("L {}",fs::metadata(dir.join("wal.log"))?.len());
            // Normal release of filler space lets the second attempt distinguish poisoning from ENOSPC.
            println!("ATTEMPTED");
            io::stdout().flush()?;
            if io::stdin().read_line(&mut String::new())? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "fixture command unavailable"));
            }
            match wal.append(b"second") {
                Ok(r)=>println!("A2 {} {}",r.seq,r.end_offset),
                Err(e)=>rejection("F2",&e),
            }
            match wal.replay(visit) {
                Ok(_) => println!("Q ok"),
                Err(e) => rejection("Q",&e),
            }
            println!("P2 {}",wal.is_poisoned());
            println!("L2 {}",fs::metadata(dir.join("wal.log"))?.len());
        }
        _=>panic!("unknown command"),
    }
    show(wal.summary());
    Ok(())
}

fn main() {
    if let Err(e)=run() {
        rejection("E",&e);
        std::process::exit(1);
    }
}
