// Copyright 2026  Pierre Krieger

//! Compiles the C code of the game, and the shaders.
//!
//! The C code is compiled with Clang, as it is the only common C compiler that targets Wasm. It
//! must be installed on the machine that builds the program. The one provided by Apple doesn't
//! support Wasm, and the one of Homebrew (`brew install llvm`) is used instead. The `CLANG`
//! environment variable can contain the name or path of another executable to use.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_else(|| unreachable!()));
    let source_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| unreachable!()));

    // If Git LFS isn't installed, the file only contains a reference to the actual file.
    println!("cargo::rerun-if-changed=freedoom1.wad");
    if !fs::read(source_dir.join("freedoom1.wad"))
        .unwrap_or_else(|err| panic!("failed to read freedoom1.wad: {err}"))
        .starts_with(b"IWAD")
    {
        panic!("freedoom1.wad is invalid, run `git lfs pull` in order to download it");
    }

    println!("cargo::rerun-if-changed=src/shaders.wgsl");
    let shaders = {
        let source = fs::read_to_string(source_dir.join("src").join("shaders.wgsl"))
            .unwrap_or_else(|err| panic!("failed to read the shaders: {err}"));
        let module = naga::front::wgsl::parse_str(&source)
            .unwrap_or_else(|err| panic!("{}", err.emit_to_string(&source)));
        let info = naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::empty(),
        )
        .validate(&module)
        .unwrap_or_else(|err| panic!("{}", err.emit_to_string(&source)));
        naga::back::spv::write_vec(
            &module,
            &info,
            &naga::back::spv::Options {
                // By default, the Y axis is inverted compared to Vulkan.
                flags: naga::back::spv::WriterFlags::empty(),
                ..Default::default()
            },
            None,
        )
        .unwrap_or_else(|err| panic!("failed to compile the shaders: {err}"))
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>()
    };
    fs::write(out_dir.join("shaders.spv"), shaders)
        .unwrap_or_else(|err| panic!("failed to write the shaders: {err}"));

    println!("cargo::rerun-if-changed=include");
    println!("cargo::rerun-if-changed=linuxdoom-1.10");
    println!("cargo::rerun-if-changed=src/stdio.c");
    let mut c_files = fs::read_dir(source_dir.join("linuxdoom-1.10"))
        .unwrap_or_else(|err| panic!("failed to read the list of C files: {err}"))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("failed to read the list of C files: {err}"))
                .path()
        })
        .filter(|path| path.extension().is_some_and(|extension| extension == "c"))
        .collect::<Vec<_>>();
    c_files.push(source_dir.join("src").join("stdio.c"));
    // Makes the build deterministic.
    c_files.sort();

    println!("cargo::rerun-if-env-changed=CLANG");
    let clang = env::var_os("CLANG").unwrap_or_else(|| {
        // The last two are the locations of Homebrew, which doesn't put them in the `PATH`.
        [
            "clang",
            "/opt/homebrew/opt/llvm/bin/clang",
            "/usr/local/opt/llvm/bin/clang",
        ]
        .into_iter()
        .find(|clang| {
            Command::new(clang)
                .arg("--print-targets")
                .output()
                .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("wasm32"))
        })
        .unwrap_or_else(|| {
            panic!(
                "Clang with support for Wasm is necessary in order to compile C code. Install it, \
                 for example with `apt install clang` or `brew install llvm`, or set the `CLANG` \
                 environment variable to its path."
            )
        })
        .into()
    });
    // Clang writes one object file per C file in the current directory.
    let status = Command::new(&clang)
        .current_dir(&out_dir)
        .args(["--target=wasm32-wasip1", "-c", "-Os", "-std=gnu89"])
        // The code relies on integer overflows, and on accessing the same memory through different
        // types.
        .args(["-fwrapv", "-fno-strict-aliasing"])
        // The code dates from 1997, and the warnings are too numerous to be useful.
        .args(["-w", "-Werror=implicit-function-declaration"])
        // Only use the headers of the compiler itself and the ones of the `include` directory.
        .arg("-nostdlibinc")
        .arg("-I")
        .arg(source_dir.join("include"))
        // Enables the parts of the code that aren't specific to MS-DOS.
        .arg("-DNORMALUNIX")
        .args(&c_files)
        .status()
        .unwrap_or_else(|err| panic!("failed to run {}: {err}", Path::new(&clang).display()));
    if !status.success() {
        panic!("failed to compile the C code");
    }
    // The linker only prints a warning if a function is called with the wrong parameters, and makes
    // the call trap.
    println!("cargo::rustc-link-arg-bins=--fatal-warnings");
    for c_file in c_files {
        let Some(name) = c_file.file_stem() else {
            unreachable!()
        };
        println!(
            "cargo::rustc-link-arg-bins={}",
            out_dir.join(name).with_extension("o").display()
        );
    }
}
