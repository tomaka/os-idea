// Copyright 2026  Pierre Krieger

//! Conversions between numbers that the standard library has no trait for.

/// Rounds a number down. If the result is out of range, returns the closest value.
#[allow(clippy::cast_possible_truncation)]
pub fn floor_to_i32(value: f32) -> i32 {
    value.floor() as i32
}

/// Rounds a number down. If the result is out of range, returns the closest value.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn floor_to_u32(value: f32) -> u32 {
    value.floor() as u32
}

/// Converts to the closest number that can be represented.
#[allow(clippy::cast_precision_loss)]
pub fn u32_to_f32(value: u32) -> f32 {
    value as f32
}
