// Copyright 2026  Pierre Krieger

//! Conversions between numbers that the standard library has no trait for.

/// Rounds a number down. If the result is out of range, returns the closest value.
#[allow(clippy::cast_possible_truncation)]
pub fn floor_to_i32(value: f32) -> i32 {
    value.floor() as i32
}

/// Converts to the closest number that can be represented.
#[allow(clippy::cast_possible_truncation)]
pub fn f64_to_f32(value: f64) -> f32 {
    value as f32
}

/// Converts to the closest number that can be represented.
#[allow(clippy::cast_precision_loss)]
pub fn u32_to_f32(value: u32) -> f32 {
    value as f32
}
