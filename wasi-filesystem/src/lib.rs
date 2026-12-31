// Copyright 2026  Pierre Krieger

//! Virtual filesystem that `wasi-to-redshirt` adds to the programs that open files.
//!
//! The build script of `wasi-to-redshirt` compiles this crate for Wasm as a `cdylib`, and
//! `wasi-to-redshirt` then copies the content of the resulting module into the program that it
//! rewrites. This crate can also be compiled for other targets, but doesn't export anything there.
//!
//! See the documentation of `wasi-to-redshirt` for the content of the filesystem.
//!
//! # Memory
//!
//! The functions of this crate have their own memory, and can't directly access the one of the
//! program. The addresses that the program passes to the WASI functions are represented as `u32`s
//! rather than pointers, and are accessed with [`program_memory`].
//!
//! # Exports
//!
//! `initialize` must be called once before anything else.
//!
//! Each other exported function has the name and the signature of a function of WASI preview 1. The
//! ones whose name ends with `_unstable` are the functions of WASI preview 0 that behave
//! differently from the ones of WASI preview 1. Additionally, `poll_descriptor` returns the error to
//! report when a program waits for a file descriptor to be ready.
//!
//! This crate only supports programs that have a single thread.

#![no_std]
// Everything is only used by the exported functions.
#![cfg_attr(not(target_family = "wasm"), allow(dead_code))]

extern crate alloc;

mod filesystem;
mod personal_data;
mod program_memory;
mod temporary;
mod vaults;

#[cfg(target_family = "wasm")]
mod exports;

/// Error code of WASI preview 1. The error codes of WASI preview 0 are the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Errno(u16);

impl Errno {
    /// Permission denied.
    pub const ACCES: Errno = Errno(2);
    /// The file descriptor isn't open, or isn't open for this kind of operation.
    pub const BADF: Errno = Errno(8);
    pub const BUSY: Errno = Errno(10);
    pub const EXIST: Errno = Errno(20);
    /// File too large.
    pub const FBIG: Errno = Errno(22);
    /// Path that isn't UTF-8.
    pub const ILSEQ: Errno = Errno(25);
    pub const INVAL: Errno = Errno(28);
    pub const IO: Errno = Errno(29);
    pub const ISDIR: Errno = Errno(31);
    pub const NAMETOOLONG: Errno = Errno(37);
    pub const NOENT: Errno = Errno(44);
    /// No space left.
    pub const NOSPC: Errno = Errno(51);
    pub const NOTDIR: Errno = Errno(54);
    pub const NOTEMPTY: Errno = Errno(55);
    pub const NOTSUP: Errno = Errno(58);
    /// Read-only filesystem.
    pub const ROFS: Errno = Errno(69);
    /// Renaming from one filesystem to another.
    pub const XDEV: Errno = Errno(75);
    /// The path is outside of the directory that it is relative to.
    pub const NOTCAPABLE: Errno = Errno(76);
}
