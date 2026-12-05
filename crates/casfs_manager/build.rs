use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=CASFS_BUILD_REVISION");
    let revision = env::var("CASFS_BUILD_REVISION").unwrap_or_else(|_| "unknown".into());
    assert!(
        revision == "unknown"
            || (revision.len() == 40
                && revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "CASFS_BUILD_REVISION must be a lowercase full Git commit ID"
    );
    let target = env::var("TARGET").expect("Cargo target");
    assert!(target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)));
    println!("cargo:rustc-env=CASFS_BUILD_REVISION={revision}");
    println!("cargo:rustc-env=CASFS_BUILD_TARGET={target}");
}
