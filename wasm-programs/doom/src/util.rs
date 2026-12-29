// Copyright 2026  Pierre Krieger

//! Conversions between numbers that the standard library has no trait for.

use core::ffi::c_int;

/// Removes the fractional part of a number. If it is out of range, returns the closest value.
#[allow(clippy::cast_possible_truncation)]
pub fn truncate_to_int(value: f32) -> c_int {
    value as c_int
}
