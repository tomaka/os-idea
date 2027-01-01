// Copyright 2027  Pierre Krieger

//! Conversions between integer types.

use ash::vk;

/// Converts the `result` field of an error of the interface to a `VkResult`.
///
/// The interface guarantees that the value fits in 32 bits.
pub fn vk_result(result: i64) -> vk::Result {
    vk::Result::from_raw(i32::try_from(result).unwrap_or(vk::Result::ERROR_UNKNOWN.as_raw()))
}

/// Converts a `usize` to a `u64`.
#[inline]
pub fn u64_from_usize(value: usize) -> u64 {
    // Rust doesn't support platforms whose pointers are larger than 64 bits.
    u64::try_from(value).unwrap_or_else(|_| unreachable!())
}

/// Converts a `u32` to a `usize`.
#[inline]
pub fn usize_from_u32(value: u32) -> usize {
    // Redshirt doesn't support platforms whose pointers are smaller than 32 bits.
    usize::try_from(value).unwrap_or_else(|_| unreachable!())
}

/// Converts a `u64` to a `u32`, saturating at `u32::MAX`.
#[inline]
pub fn u32_saturating(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Converts a `u64` to a `usize`. Returns `None` if the value doesn't fit in the memory of the
/// program.
#[inline]
pub fn usize_from_u64(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

/// Converts the value of a Vulkan enumeration to the interface. Negative values, which no
/// enumeration known by the interface has, become 0.
#[inline]
pub fn u64_from_enum(value: i32) -> u64 {
    u64::try_from(value).unwrap_or(0)
}
