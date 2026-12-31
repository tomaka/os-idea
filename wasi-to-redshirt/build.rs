// Copyright 2026  Pierre Krieger

//! Compiles the `wasi-filesystem` crate for Wasm, so that it can be embedded in this crate.

use std::{env, fs, path::PathBuf, process};

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_else(|| unreachable!()));
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| unreachable!()));
    let project_root = manifest_dir.join("..");

    // The crate and everything in the repository that it depends on.
    println!("cargo::rerun-if-changed=build.rs");
    for path in [
        "interface-bindings",
        "interface-parser",
        "interfaces/persistent-storage.cddl",
        "interfaces/personal-data-access.cddl",
        "kernel-bindings",
        "program-mailbox",
        "wasi-filesystem",
    ] {
        println!("cargo::rerun-if-changed=../{path}");
    }

    let target_dir = out_dir.join("target");
    let status = process::Command::new(env::var_os("CARGO").unwrap_or_else(|| unreachable!()))
        .current_dir(&project_root)
        // These are meant for the crate being built, and not necessarily valid for Wasm.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        // The crate doesn't use WASI. This target is used because building the programs already
        // requires it to be installed.
        .args(["rustc", "--package", "wasi-filesystem", "--lib"])
        .args(["--crate-type", "cdylib", "--target", "wasm32-wasip1"])
        .arg("--target-dir")
        // A different directory is necessary, as Cargo has locked the main one.
        .arg(&target_dir)
        .arg("--release")
        .args(["--config", "profile.release.codegen-units=1"])
        .args(["--config", "profile.release.lto=true"])
        .args(["--config", "profile.release.opt-level='s'"])
        .args(["--config", "profile.release.panic='abort'"])
        .args(["--config", "profile.release.strip=true"])
        // The standard library, which normally links to the C library, isn't used, but the compiler
        // still needs functions such as `memcmp`.
        .args(["--", "-Clink-arg=-lc", "-Clink-arg=-zstack-size=65536"])
        .status()
        .unwrap_or_else(|err| panic!("failed to run Cargo: {err}"));
    if !status.success() {
        panic!(
            "failed to compile `wasi-filesystem`; the `wasm32-wasip1` target must be installed with \
             `rustup target add wasm32-wasip1`"
        );
    }

    fs::copy(
        target_dir
            .join("wasm32-wasip1")
            .join("release")
            .join("wasi_filesystem.wasm"),
        out_dir.join("wasi_filesystem.wasm"),
    )
    .unwrap_or_else(|err| panic!("failed to copy the compiled `wasi-filesystem`: {err}"));
}
