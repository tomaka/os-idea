// Copyright 2026  Pierre Krieger

//! Port of the source code of Doom, which was released by id Software in 1997.
//!
//! The original code is in the `linuxdoom-1.10` directory, and is compiled from C by `build.rs`.
//! The game data is the one of [Freedoom](https://freedoom.github.io/), as the data of the original
//! game isn't free.
//!
//! The game draws an image of 320x200 pixels with the CPU. The `video` module then draws it with
//! the GPU by using the `vulkan` interface. This module contains the other functions that the C
//! code needs.
//!
//! There is no sound and no input. The game consequently plays the demos found in the game data in
//! a loop.

mod video;

interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");

use core::{
    ffi::{CStr, c_char, c_int},
    sync::atomic::{AtomicUsize, Ordering},
};
use std::sync::Mutex;

/// Content of the only file that the game can open.
static GAME_DATA: &[u8] = include_bytes!("../freedoom1.wad");

/// Name of the file that contains [`GAME_DATA`]. The game deduces from the name that the data has
/// the same four episodes as "The Ultimate Doom".
const GAME_DATA_FILE_NAME: &CStr = c"./doomu.wad";

/// Value that represents [`GAME_DATA_FILE_NAME`] once opened.
const GAME_DATA_HANDLE: c_int = 3;

/// Offset within [`GAME_DATA`] of the next byte to read. The file is only opened once.
static GAME_DATA_POSITION: AtomicUsize = AtomicUsize::new(0);

/// Text printed by the game since the latest end of line.
static CURRENT_LINE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[link(wasm_import_module = "interface")]
unsafe extern "C" {
    /// Waits for a message, writes it to the `len` bytes starting at `ptr`, and returns its
    /// length. If the message is larger than `len`, nothing is written, and the same message is
    /// returned by the next call. See the documentation of the `program-mailbox` crate for the
    /// format of messages.
    fn wait_for_message(ptr: *mut u8, len: usize) -> usize;
}

unsafe extern "C" {
    /// Number of command-line arguments, including the name of the program.
    static mut myargc: c_int;
    /// Command-line arguments.
    static mut myargv: *mut *const c_char;

    /// Runs the game. Never returns.
    fn D_DoomMain();
}

fn main() {
    let mut arguments = [c"doom".as_ptr()];
    // SAFETY: nothing else is running, and the arguments stay valid until the end of the program.
    unsafe {
        myargc = 1;
        myargv = arguments.as_mut_ptr();
        D_DoomMain();
    }
}

/// Waits for the response to the only request that hasn't been answered yet.
fn next_response() -> Vec<u8> {
    let mut buffer = vec![0u8; 2048];
    loop {
        // SAFETY: the pointer and length designate a valid buffer.
        let len = unsafe { wait_for_message(buffer.as_mut_ptr(), buffer.len()) };
        if len > buffer.len() {
            buffer.resize(len, 0);
            continue;
        }
        let Ok(program_mailbox::Delivery {
            kind: program_mailbox::DeliveryKind::Response { .. },
            message,
            ..
        }) = program_mailbox::decode(&buffer[..len])
        else {
            // This program doesn't handle any interface, and `init` never terminates.
            unreachable!()
        };
        return message.to_vec();
    }
}

/// Prints the message, and stops the program.
fn fatal_error(message: &str) -> ! {
    test::emit_hello_request_with_id(0, &test::HelloRequest(&format!("doom: {message}")));
    next_response();
    std::process::exit(1)
}

/// Prints some text, which doesn't necessarily end with an end of line.
///
/// # Safety
///
/// `text` must point to `len` bytes that are valid for reads.
#[unsafe(no_mangle)]
unsafe extern "C" fn redshirt_print(text: *const u8, len: usize) {
    // SAFETY: guaranteed by the caller.
    let text = unsafe { core::slice::from_raw_parts(text, len) };
    let Ok(mut current_line) = CURRENT_LINE.lock() else {
        // The program has a single thread, which never panics while holding the lock.
        unreachable!()
    };
    for byte in text {
        if *byte != b'\n' {
            current_line.push(*byte);
            continue;
        }
        let line = String::from_utf8_lossy(&current_line);
        if !line.trim().is_empty() {
            test::emit_hello_request_with_id(
                0,
                &test::HelloRequest(&format!("doom: {}", line.trim())),
            );
            next_response();
        }
        current_line.clear();
    }
}

/// Returns the number of nanoseconds since an arbitrary moment.
#[unsafe(no_mangle)]
extern "C" fn redshirt_now() -> u64 {
    timer::emit_monotonic_now_request_with_id(0, &timer::MonotonicNowRequest { tag: () });
    match timer::MonotonicNowResponse::decode(&next_response()) {
        Ok(response) => response.nanoseconds,
        // `init` always sends valid responses.
        Err(_) => unreachable!(),
    }
}

/// Waits for the given number of nanoseconds.
#[unsafe(no_mangle)]
extern "C" fn redshirt_sleep(nanoseconds: u64) {
    timer::emit_wake_up_in_request_with_id(
        0,
        &timer::WakeUpInRequest {
            tag: (),
            nanoseconds,
        },
    );
    next_response();
}

/// Returns the value of an environment variable. The game uses them as the directories where it
/// looks for its files.
#[unsafe(no_mangle)]
extern "C" fn redshirt_getenv(_name: *const c_char) -> *const c_char {
    c".".as_ptr()
}

/// Returns 0 if the file exists, or -1 otherwise.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
unsafe extern "C" fn redshirt_access(name: *const c_char) -> c_int {
    // SAFETY: guaranteed by the caller.
    if unsafe { CStr::from_ptr(name) } == GAME_DATA_FILE_NAME {
        0
    } else {
        -1
    }
}

/// Opens a file. Returns -1 if it doesn't exist.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
unsafe extern "C" fn redshirt_open(name: *const c_char) -> c_int {
    // SAFETY: guaranteed by the caller.
    if unsafe { CStr::from_ptr(name) } == GAME_DATA_FILE_NAME {
        GAME_DATA_POSITION.store(0, Ordering::Relaxed);
        GAME_DATA_HANDLE
    } else {
        -1
    }
}

/// Returns the size in bytes of a file, or -1 if it isn't open.
#[unsafe(no_mangle)]
extern "C" fn redshirt_file_size(handle: c_int) -> c_int {
    if handle == GAME_DATA_HANDLE {
        c_int::try_from(GAME_DATA.len()).unwrap_or_else(|_| unreachable!())
    } else {
        -1
    }
}

/// Changes the position in a file. Returns the new position, or -1 if it is invalid.
#[unsafe(no_mangle)]
extern "C" fn redshirt_seek(handle: c_int, offset: c_int) -> c_int {
    match usize::try_from(offset) {
        Ok(position) if handle == GAME_DATA_HANDLE && position <= GAME_DATA.len() => {
            GAME_DATA_POSITION.store(position, Ordering::Relaxed);
            offset
        }
        _ => -1,
    }
}

/// Reads up to `len` bytes from a file. Returns the number of bytes read, or -1 if the file isn't
/// open.
///
/// # Safety
///
/// `out` must point to `len` bytes that are valid for writes.
#[unsafe(no_mangle)]
unsafe extern "C" fn redshirt_read(handle: c_int, out: *mut u8, len: usize) -> c_int {
    if handle != GAME_DATA_HANDLE {
        return -1;
    }
    let position = GAME_DATA_POSITION.load(Ordering::Relaxed);
    let data = &GAME_DATA[position..];
    let data = &data[..len.min(data.len())];
    // SAFETY: `out` is valid according to the caller, and `GAME_DATA` is never written.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    GAME_DATA_POSITION.store(position + data.len(), Ordering::Relaxed);
    c_int::try_from(data.len()).unwrap_or_else(|_| unreachable!())
}
