// Copyright 2026  Pierre Krieger

//! Position of the characters of a text.
//!
//! The characters are drawn by the build script, with a single size. Only the printable ASCII
//! characters are available.
// TODO: support all the characters

use alloc::vec::Vec;

/// Pixels of all the characters. Each byte indicates how much of a pixel is covered.
pub static PIXELS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/glyphs.bin"));

/// Character to draw at a specific position. Returned by [`layout`].
pub struct PositionedGlyph {
    /// Position in pixels of the top left corner, then size.
    pub rectangle: [f32; 4],
    /// Position within [`PIXELS`] of the top left corner of the character.
    pub offset: u32,
    /// Number of pixels per row.
    pub stride: u32,
}

/// Returns the characters to draw in order to show a text. Spaces aren't in the list.
///
/// `position` is the start of the line that the characters are on. If the text is wider than
/// `max_width`, only its start is returned.
pub fn layout(text: &str, [mut x, y]: [f32; 2], max_width: f32) -> Vec<PositionedGlyph> {
    struct Glyph {
        /// See [`PositionedGlyph::offset`].
        offset: u32,
        /// See [`PositionedGlyph::stride`].
        stride: u32,
        /// Position of the top left corner relative to the start of the character on the line.
        position: [f32; 2],
        size: [f32; 2],
        /// Distance until the start of the next character.
        advance: f32,
    }

    // Characters from the space to `~`.
    static GLYPHS: [Glyph; 95] = include!(concat!(env!("OUT_DIR"), "/glyphs.rs"));

    let end = x + max_width;
    let mut positioned = Vec::new();
    for character in text.bytes() {
        let glyph = GLYPHS
            .get(usize::from(character.wrapping_sub(b' ')))
            .unwrap_or(&GLYPHS[usize::from(b'?' - b' ')]);
        if x + glyph.advance > end {
            break;
        }
        if glyph.stride != 0 {
            positioned.push(PositionedGlyph {
                rectangle: [
                    x + glyph.position[0],
                    y + glyph.position[1],
                    glyph.size[0],
                    glyph.size[1],
                ],
                offset: glyph.offset,
                stride: glyph.stride,
            });
        }
        x += glyph.advance;
    }
    positioned
}
