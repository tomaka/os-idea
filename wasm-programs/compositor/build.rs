// Copyright 2026  Pierre Krieger

//! Compiles the shaders.

use std::{env, fs, path::PathBuf};

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_else(|| unreachable!()));
    let source_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| unreachable!()));

    println!("cargo::rerun-if-changed=src/shaders.wgsl");
    let source = fs::read_to_string(source_dir.join("src").join("shaders.wgsl"))
        .unwrap_or_else(|err| panic!("failed to read the shaders: {err}"));
    let module = naga::front::wgsl::parse_str(&source)
        .unwrap_or_else(|err| panic!("{}", err.emit_to_string(&source)));
    let info = naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::IMMEDIATES,
    )
    .validate(&module)
    .unwrap_or_else(|err| panic!("{}", err.emit_to_string(&source)));
    let shaders = naga::back::spv::write_vec(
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
    .collect::<Vec<_>>();
    fs::write(out_dir.join("shaders.spv"), shaders)
        .unwrap_or_else(|err| panic!("failed to write the shaders: {err}"));
}
