use casfs_cow::CasFsRuntime;
use std::{io, time::Instant};
use tempfile::tempdir;

fn main() -> io::Result<()> {
    const FILES: u8 = 16;
    const BYTES: usize = 65_536;
    let dir = tempdir()?;
    let mut runtime = CasFsRuntime::mount(&dir.path().join("store"))?;
    let inputs: Vec<_> = (0..FILES)
        .map(|id| (format!("sample/{id:02}"), vec![id; BYTES]))
        .collect();
    let start = Instant::now();
    for (name, payload) in &inputs {
        runtime.write(name.as_bytes(), payload)?;
    }
    let writes = start.elapsed();
    let snap = runtime.snapshot()?;
    let start = Instant::now();
    for (name, payload) in &inputs {
        assert_eq!(&snap.read(name.as_bytes())?, payload);
    }
    let reads = start.elapsed();
    let mib = f64::from(FILES) * BYTES as f64 / 1_048_576.0;
    println!(
        "files={FILES} bytes={} manifest={}",
        usize::from(FILES) * BYTES,
        snap.manifest_id
    );
    println!(
        "write {:.2} MiB/s; snapshot read and compare {:.2} MiB/s",
        mib / writes.as_secs_f64(),
        mib / reads.as_secs_f64()
    );
    Ok(())
}

#[test]
fn run_example() -> io::Result<()> {
    main()
}
