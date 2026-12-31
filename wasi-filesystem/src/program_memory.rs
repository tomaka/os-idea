// Copyright 2026  Pierre Krieger

//! Access to the memory of the program.
//!
//! All the functions of this module make the program trap if the addresses are out of range, and
//! panic on targets other than Wasm.

use alloc::{vec, vec::Vec};

/// Functions defined by `wasi-to-redshirt`.
#[cfg(target_family = "wasm")]
mod ffi {
    #[link(wasm_import_module = "program")]
    unsafe extern "C" {
        /// Copies the `len` bytes found at `address` in the memory of the program to `ptr`.
        pub(super) fn read_memory(address: u32, ptr: *mut u8, len: usize);

        /// Copies the `len` bytes found at `ptr` to `address` in the memory of the program.
        pub(super) fn write_memory(address: u32, ptr: *const u8, len: usize);
    }
}

/// Fills `buffer` with what is found at `address` in the memory of the program.
///
/// # Panic
///
/// Panics on targets other than Wasm.
pub fn read(address: u32, buffer: &mut [u8]) {
    #[cfg(target_family = "wasm")]
    {
        // SAFETY: the pointer and length designate a valid buffer.
        unsafe { ffi::read_memory(address, buffer.as_mut_ptr(), buffer.len()) }
    }

    #[cfg(not(target_family = "wasm"))]
    {
        let _ = (address, buffer);
        panic!("accessing the memory of the program is only supported on Wasm")
    }
}

/// Writes `data` at `address` in the memory of the program.
///
/// # Panic
///
/// Panics on targets other than Wasm.
pub fn write(address: u32, data: &[u8]) {
    #[cfg(target_family = "wasm")]
    {
        // SAFETY: the pointer and length designate a valid buffer.
        unsafe { ffi::write_memory(address, data.as_ptr(), data.len()) }
    }

    #[cfg(not(target_family = "wasm"))]
    {
        let _ = (address, data);
        panic!("accessing the memory of the program is only supported on Wasm")
    }
}

/// List of buffers found in the memory of the program, as passed to the WASI functions that read or
/// write files.
pub struct Buffers {
    /// Address and length of each buffer. The sum of the lengths is always equal to
    /// [`Buffers::len`].
    list: Vec<(u32, usize)>,
    len: usize,
}

impl Buffers {
    /// Reads the list of buffers. `address` is the address of an array of `count` elements, each
    /// consisting in an address and a length.
    ///
    /// The buffers beyond the first `max_len` bytes are ignored.
    ///
    /// # Panic
    ///
    /// Panics on targets other than Wasm.
    pub fn from_program(address: u32, count: u32, max_len: usize) -> Self {
        let mut buffers = Buffers {
            list: Vec::new(),
            len: 0,
        };
        for index in 0..count {
            if buffers.len == max_len {
                break;
            }
            let mut entry = [0; 8];
            read(address.wrapping_add(index.wrapping_mul(8)), &mut entry);
            let [a0, a1, a2, a3, l0, l1, l2, l3] = entry;
            let len = usize::try_from(u32::from_le_bytes([l0, l1, l2, l3]))
                .unwrap_or(usize::MAX)
                .min(max_len - buffers.len);
            buffers
                .list
                .push((u32::from_le_bytes([a0, a1, a2, a3]), len));
            buffers.len += len;
        }
        buffers
    }

    /// Total size of the buffers in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns the content of all the buffers one after the other.
    ///
    /// # Panic
    ///
    /// Panics on targets other than Wasm.
    pub fn gather(&self) -> Vec<u8> {
        let mut data = vec![0; self.len];
        let mut remaining = &mut data[..];
        for (address, len) in &self.list {
            let (buffer, rest) = remaining.split_at_mut(*len);
            read(*address, buffer);
            remaining = rest;
        }
        data
    }

    /// Writes `data` to the buffers.
    ///
    /// # Panic
    ///
    /// Panics on targets other than Wasm, or if `data` is larger than [`Buffers::len`].
    pub fn scatter(&self, mut data: &[u8]) {
        assert!(data.len() <= self.len);
        for (address, len) in &self.list {
            let (buffer, rest) = data.split_at((*len).min(data.len()));
            write(*address, buffer);
            data = rest;
        }
    }
}
