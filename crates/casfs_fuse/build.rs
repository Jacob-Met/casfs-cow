use std::{env, path::PathBuf, process::Command};

fn run(command: &mut Command) {
    let result = command.status().expect("failed to start native build tool");
    assert!(result.success(), "native command failed: {command:?}");
}

fn main() {
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = output.join("adapter.o");
    let archive = output.join("libcasfs_adapter.a");
    run(
        Command::new(env::var_os("CC").unwrap_or_else(|| "cc".into()))
            .args([
                "-std=gnu11",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-D_FILE_OFFSET_BITS=64",
                "-DFUSE_USE_VERSION=31",
                "-Ivendor",
                "-c",
                "src/adapter.c",
                "-o",
            ])
            .arg(&object),
    );
    run(
        Command::new(env::var_os("AR").unwrap_or_else(|| "ar".into()))
            .arg("crs")
            .arg(&archive)
            .arg(&object),
    );
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=casfs_adapter");
    println!("cargo:rustc-link-lib=dl");
    println!("cargo:rustc-link-lib=pthread");
    println!("cargo:rerun-if-changed=src/adapter.c");
    println!("cargo:rerun-if-changed=vendor");
}
