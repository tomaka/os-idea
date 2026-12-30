// Copyright 2026  Pierre Krieger

//! Compiles the shaders, and draws the characters that the compositor can display.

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

    // The characters are drawn in advance, so that the compositor doesn't have to contain the font
    // and the code that reads it.
    let font_path = source_dir
        .join("..")
        .join("blitz-browser")
        .join("fonts")
        .join("LiberationSans-Regular.ttf");
    println!("cargo::rerun-if-changed={}", font_path.display());
    let font = fs::read(&font_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", font_path.display()));
    let font = fontdue::Font::from_bytes(font, fontdue::FontSettings::default())
        .unwrap_or_else(|err| panic!("failed to parse the font: {err}"));
    // One byte per pixel, for all the characters one after the other.
    let mut pixels = Vec::new();
    // Rust expression of type `[Glyph; 95]`. See the `text` module.
    let mut glyphs = String::from("[");
    for character in ' '..='~' {
        let (metrics, bitmap) = font.rasterize(character, 15.0);
        glyphs.push_str(&format!(
            "Glyph {{ offset: {}, stride: {}, position: [{}.0, {}.0], size: [{}.0, {}.0], \
             advance: {:?} }},",
            pixels.len(),
            metrics.width,
            metrics.xmin,
            -metrics.ymin - i32::try_from(metrics.height).unwrap_or_else(|_| unreachable!()),
            metrics.width,
            metrics.height,
            // Characters are always aligned with the pixels of the screen.
            metrics.advance_width.round(),
        ));
        pixels.extend_from_slice(&bitmap);
    }
    glyphs.push(']');
    fs::write(out_dir.join("glyphs.bin"), pixels)
        .unwrap_or_else(|err| panic!("failed to write the characters: {err}"));
    fs::write(out_dir.join("glyphs.rs"), glyphs)
        .unwrap_or_else(|err| panic!("failed to write the characters: {err}"));
}
