// Copyright 2026  Pierre Krieger

//! Rewrites a Wasm program that uses WASI so that it uses Redshirt interfaces instead.
//!
//! See [`rewrite`].
//!
//! # Supported WASI versions
//!
//! - WASI preview 0, whose functions are imported from the Wasm module named `wasi_unstable`.
//! - WASI preview 1, whose functions are imported from the Wasm module named
//!   `wasi_snapshot_preview1`.
//! - Core Wasm modules that import functions from Wasm modules whose name starts with `wasi:`,
//!   which is how the core modules found within WASI preview 2 and later components import
//!   their functions.
//! - The `wasi-threads` proposal, whose only function is `wasi.thread-spawn`. See below.
//!
//! WASI preview 2 and later are normally distributed as components rather than core Wasm
//! modules. Components aren't supported, as converting a component into a core Wasm module
//! requires implementing the canonical ABI of the component model. [`rewrite`] returns
//! [`Error::Component`] if it is passed a component.
//!
//! # How the rewriting works
//!
//! Every function imported from WASI is removed from the imports of the module and replaced
//! with a function defined within the module and with the same signature. The function
//! indices of the rewritten module are as follows:
//!
//! - The functions imported by the original module that aren't WASI functions, in the same
//!   order as in the original module.
//! - The functions imported in order to use Redshirt interfaces, if any (see below).
//! - The functions defined by the original module, in the same order as in the original
//!   module.
//! - The functions that replace the WASI functions, in the same order as their imports in the
//!   original module.
//! - Helper functions used by the functions that replace the WASI functions, if any.
//!
//! All the references to a function (calls, exports, element segments, names in the `name`
//! custom section, etc.) are updated accordingly.
//!
//! The following WASI functions are implemented without using any Redshirt interface:
//!
//! - `sched_yield` returns success. It does nothing unless the program has threads. See below.
//! - `clock_res_get` and `wasi:clocks/*.resolution` return a resolution of one nanosecond for
//!   the realtime and monotonic clocks. `clock_res_get` returns `ENOTSUP` for the CPU time
//!   clocks and `EINVAL` for unknown clocks.
//! - `args_sizes_get`, `args_get`, `environ_sizes_get`, `environ_get`, and
//!   `wasi:cli/environment.get-arguments|get-environment` return the arguments and environment
//!   variables passed to [`rewrite`], which are embedded in the rewritten module.
//!   `wasi:cli/environment.get-arguments|get-environment` allocate memory by calling the
//!   `cabi_realloc` function exported by the module, as mandated by the canonical ABI of the
//!   component model.
//! - `wasi:cli/environment.initial-cwd` returns `none`.
//! - `wasi:cli/terminal-stdin|stdout|stderr.get-terminal-*` return `none`, meaning that the
//!   standard streams aren't terminals.
//! - `proc_exit`, `proc_raise`, and `wasi:cli/exit.exit|exit-with-code` trap, which ends the
//!   program. The exit code is lost.
//!
//! The following WASI functions are implemented using the `timer` and `realtime-clock`
//! Redshirt interfaces:
//!
//! - `clock_time_get` reads the realtime clock with `realtime-clock` and the monotonic clock
//!   with `timer`. It returns `ENOTSUP` for the CPU time clocks and `EINVAL` for unknown
//!   clocks.
//! - `poll_oneoff` supports clock subscriptions, whose absolute timeouts are converted to
//!   relative timeouts by reading the clock, and waits for the shortest timeout with `timer`.
//!   Subscriptions to file descriptors immediately produce an event. It contains the error `EBADF`
//!   unless the file descriptor is open in the virtual filesystem (see below).
//! - `wasi:clocks/monotonic-clock.now` and `wasi:clocks/wall-clock.now` read the clock with
//!   `timer` and `realtime-clock`.
//!
//! The `realtime-clock` interface reports the TAI time, which is converted to the UTC-based
//! time that WASI expects by subtracting 37 seconds.
//!
//! The following WASI function is implemented using the `random` Redshirt interface:
//!
//! - `random_get` fills the buffer with the bytes returned by `random`, by sending as many
//!   requests as necessary.
//!
//! If the module imports `clock_time_get` or `poll_oneoff`, the rewritten module uses both
//! `timer` and `realtime-clock`. If it only imports `wasi:clocks/monotonic-clock.now` or
//! `wasi:clocks/wall-clock.now`, it only uses `timer` or `realtime-clock`. If it imports
//! `random_get`, it uses `random`. Using an interface means importing the `request` function
//! of the Wasm module `interface-<hex>` corresponding to that interface, and
//! `interface.wait_for_response`, and adding a mutable `i32` global after the globals of the
//! module. Requests and responses are written to a 128 kiB buffer that is allocated by growing
//! the memory of the module by two pages the first time it is needed.
//!
//! # Virtual filesystem
//!
//! If [`FilesystemAccess::LegacyFiles`] is passed to [`rewrite`], and the module imports
//! `fd_prestat_get` or a function whose name starts with `path_`, then all the functions of WASI
//! preview 0 and 1 whose name starts with `fd_` or `path_` are implemented by a virtual filesystem.
//! It contains the files that the `legacy-files` interface provides, except for `/tmp`, which is
//! initially empty, and whose content only exists in the memory of the program. If the interface
//! provides something that is also named `/tmp`, the program can't see it.
//!
//! The handler of `legacy-files` decides which files these are. If it isn't able to provide them yet,
//! for example because it is waiting for the user to log in, the program waits. The error is `EACCES`
//! if the user refuses to give access to the files.
//!
//! There are some differences with the filesystem of a typical operating system:
//!
//! - Only the modification dates are available, and only outside of `/tmp`. They are converted from TAI
//!   to UTC like the realtime clock. All the other dates are 0. Trying to modify the date of the last
//!   access does nothing, and trying to modify any other date in `/tmp` returns `ENOTSUP`.
//! - Creating a link returns `ENOTSUP`.
//! - Moving something between `/tmp` and another directory returns `EXDEV`. Programs normally handle
//!   this by copying the files.
//! - The standard input, output, and error aren't open, and using them returns `EBADF`.
//!
//! The virtual filesystem isn't available if the memory of the program is shared, which is the case of
//! programs that have threads. These functions then return `EBADF`, as if no file was open, and
//! `fd_prestat_get` thus indicates that there isn't any preopened directory. This way, the C and Rust
//! standard libraries report errors instead of ending the program when it tries to use files.
//!
//! The rewritten module imports the `request` and `notification` functions of `legacy-files`, even if
//! the program only uses `/tmp`. The virtual filesystem allocates its own memory by growing the one of
//! the module.
//!
//! # Programs that use Redshirt interfaces themselves
//!
//! The requests sent by the replacement functions have the identifier 0 if the memory of the
//! program isn't shared. If it is shared, multiple threads can send requests at the same time, and
//! each thread uses its own identifier, which is the bitwise negation of a multiple of 65536. In
//! both cases, a replacement function only returns once it has received the response to its request.
//! A program that also sends requests by itself must thus use other identifiers than these.
//!
//! The replacement functions only extract the responses to their own requests, with
//! `interface.wait_for_response`. All the other messages are left for the program.
//!
//! A replacement function traps if the response to its request is a message larger than
//! 131056 bytes, which is more than any message of the `timer`, `realtime-clock`, `random`,
//! and `udp` interfaces. It also traps if its request fails, which happens if the program that
//! handles the interface has terminated.
//!
//! If the signature of one of the functions above isn't the one expected, if the module
//! doesn't have a 32-bit linear memory while the function needs to access memory, or if
//! `cabi_realloc` is required but isn't exported with the expected signature, the body of the
//! replacement function consists in an `unreachable` instruction. The body of the functions
//! replacing all the other WASI functions, including the ones of the virtual filesystem if it isn't
//! used, also currently consists in an `unreachable` instruction.
//!
//! Additionally, if the module exports a function named `_start`, which is what WASI programs
//! export as their entry point, and doesn't export anything named `main`, then the function
//! named `_start` is also exported under the name `main`, which is the entry point of
//! Redshirt programs. This is different if the memory of the module is shared, as explained below.
//!
//! # Threads
//!
//! Programs that have multiple threads, such as the ones built for the `wasm32-wasip1-threads` target
//! of Rust, import a shared memory, which the rewritten module defines instead, as Redshirt doesn't
//! provide any memory.
//!
//! Redshirt starts one thread per CPU core, and each of them calls `main` with its identifier. If
//! the memory is shared, the function named `main` that is added to the module is thus not `_start`
//! itself, but a function that behaves as follows:
//!
//! - If the program doesn't import `wasi.thread-spawn`, or can't use it (see below), the thread whose
//!   identifier is 0 calls the start function of the module, if any, then `_start`, and the other
//!   threads return immediately.
//! - Otherwise, all the threads that Redshirt starts execute the threads of the program. A thread of
//!   the program that must wait lets another one use the CPU core, and can later continue on a
//!   different core. The number of threads is consequently only limited by the memory.
//!
//! In order to make this possible, the rewritten module contains a scheduler, and all the functions
//! that can directly or indirectly wait are modified so that they can save their state in memory and
//! restore it later. This makes these functions larger and slower. The other functions aren't
//! modified. A thread can wait in the following ways:
//!
//! - The `memory.atomic.wait32` and `memory.atomic.wait64` instructions.
//! - Calling `interface.wait_for_message`, `interface.wait_for_response`, or
//!   `interface.wait_for_interface_message`, which includes all the WASI functions that wait for a
//!   response.
//! - Calling `sched_yield`, which only does something if another thread is ready to run or if a
//!   message might have to be received.
//!
// TODO: this limitation makes the other threads of the program unresponsive during long calculations
//! A thread is never interrupted while it is calculating. If there are as many threads calculating
//! as there are CPU cores, the other threads only continue once one of them waits or ends.
//!
//! The first thing that a thread does is to call the start function of the module, if any. The
//! mutable globals are saved and restored together with the state of the thread, and each new thread
//! starts with their initial values. When `_start` returns, the program traps, as this is the only way
//! to also end the other threads.
//!
//! The scheduler uses the `timer` interface, even if the program doesn't use any clock. The requests
//! that it sends always have an identifier superior or equal to 65536. The program must only use
//! identifiers inferior to 65536, as the scheduler could otherwise receive its responses.
//!
//! 20 pages are added at the end of the initial memory of the module. The program must thus not
//! consider that all the memory that initially exists belongs to it, but only the memory before the
//! initial size that the linker has written in the module, which is what the C library of WASI does.
//! Additionally, each thread grows the memory by 19 pages, which are reused after it has ended. A
//! thread whose state takes more than 1 MiB when it waits traps.
//!
//! `wasi.thread-spawn` fails if there isn't enough memory. It always fails if the module doesn't have
//! exactly one memory, if this memory isn't a shared 32-bit memory or has an initial size of more than
//! 65516 pages, if `_start` or `wasi_thread_start` aren't exported with the expected signature, or if
//! the module exports something named `main`.
//!
//! [`rewrite`] returns [`Error::UnsupportedThreadedFunction`] if a function that must be modified
//! uses tail calls, references other than `exnref`, or the legacy exception handling instructions, or if
//! the exceptions of the module contain references.
//!
//! # Exceptions
//!
//! Redshirt supports the standard exception handling instructions (`try_table`, `throw`, and
//! `throw_ref`), but not the legacy ones (`try`, `catch`, `delegate`, etc.) that LLVM generates by
//! default. In order to use `setjmp` and `longjmp` in a C program, pass
//! `-mllvm -wasm-enable-sjlj -mllvm -wasm-use-legacy-eh=false` when compiling, and `-lsetjmp` when
//! linking. For C++ exceptions, pass `-fwasm-exceptions -mllvm -wasm-use-legacy-eh=false`.
//!
//! # Custom sections
//!
//! Custom sections other than `name`, `producers`, and `target_features` are removed, as
//! they might refer to function indices or code offsets that are no longer valid (for
//! example DWARF debug information).

#![no_std]

extern crate alloc;

use alloc::{borrow::ToOwned as _, string::String, vec, vec::Vec};
use core::{convert::Infallible, fmt};
use wasm_encoder::reencode::{self, Reencode};

mod filesystem;

mod random_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
}

mod realtime_clock_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/realtime-clock.cddl");
}

mod threads;
mod timer_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
}

/// Files that a program has access to. See the documentation of the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemAccess {
    /// The functions of WASI that concern files trap.
    None,
    /// If the program opens files, it sees a virtual filesystem, and uses the `legacy-files`
    /// interface.
    LegacyFiles,
}

/// Rewrites the given Wasm module that uses WASI so that it uses Redshirt interfaces instead.
///
/// `args` and `env` are the command line arguments and the environment variables (as name and
/// value) that the program sees. They are embedded in the rewritten module. The first argument
/// is, by convention, the name of the program.
///
/// See the documentation of the crate for details.
pub fn rewrite(
    wasm: &[u8],
    args: &[&str],
    env: &[(&str, &str)],
    filesystem_access: FilesystemAccess,
) -> Result<Vec<u8>, Error> {
    // Each argument or environment variable takes at most 16 bytes of memory in addition to
    // the length of its strings (two pointers and two lengths in the canonical ABI). Making
    // sure that the total fits in a `u32` guarantees that the offsets calculated when
    // generating the replacement functions can't overflow.
    if args.iter().any(|arg| arg.contains('\0'))
        || env
            .iter()
            .any(|(name, value)| name.contains(['\0', '=']) || value.contains('\0'))
        || args
            .iter()
            .map(|arg| arg.len())
            .chain(env.iter().map(|(name, value)| name.len() + value.len()))
            .try_fold(0u32, |total, len| {
                total.checked_add(u32::try_from(len).ok()?.checked_add(16)?)
            })
            .is_none()
    {
        return Err(Error::InvalidArgsOrEnv);
    }

    // Check whether the input is a component before validating it, in order to return a
    // more precise error.
    if let Some(Ok(wasmparser::Payload::Version {
        encoding: wasmparser::Encoding::Component,
        ..
    })) = wasmparser::Parser::new(0).parse_all(wasm).next()
    {
        return Err(Error::Component);
    }

    wasmparser::Validator::new()
        .validate_all(wasm)
        .map_err(Error::InvalidWasm)?;

    // Gather the information required to perform the rewriting.
    let mut wasi_imports = Vec::new();
    // For each function imported by the original module, whether it is a WASI function.
    let mut function_imports_are_wasi = Vec::new();
    let mut num_defined_functions = 0u32;
    let mut start_export = None;
    let mut has_main_export = false;
    // For each type index, the function type if it is a function type.
    let mut func_types = Vec::<Option<wasmparser::FuncType>>::new();
    // For each function index, the index of its type.
    let mut functions_types_indices = Vec::new();
    // Type of all the memories of the module, imported then defined.
    let mut memories = Vec::<wasmparser::MemoryType>::new();
    let mut num_imported_memories = 0u32;
    // Function index of the start function.
    let mut start_function = None;
    // Function index of the export named `wasi_thread_start`.
    let mut thread_start_export = None;
    // Function index of the export named `cabi_realloc`.
    let mut cabi_realloc_export = None;
    // Number of globals of the module, imported or defined.
    let mut num_globals = 0u32;
    // Number of tables of the module, imported or defined.
    let mut num_tables = 0u32;
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload.map_err(Error::InvalidWasm)? {
            wasmparser::Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(Error::InvalidWasm)?;
                    let is_wasi = import.module == "wasi_snapshot_preview1"
                        || import.module == "wasi_unstable"
                        || import.module.starts_with("wasi:")
                        || (import.module == "wasi" && import.name == "thread-spawn");
                    match (import.ty, is_wasi) {
                        (
                            wasmparser::TypeRef::Func(type_index)
                            | wasmparser::TypeRef::FuncExact(type_index),
                            true,
                        ) => {
                            function_imports_are_wasi.push(true);
                            functions_types_indices.push(type_index);
                            // The functions of WASI preview 0 that are implemented have the
                            // same ABI as their equivalent in WASI preview 1, except for the
                            // layout of the structures of `poll_oneoff`.
                            let normalized_module = if import.module == "wasi_unstable" {
                                "wasi_snapshot_preview1"
                            } else {
                                import
                                    .module
                                    .split_once('@')
                                    .map_or(import.module, |(module, _)| module)
                            };
                            wasi_imports.push(WasiImport {
                                module: import.module,
                                normalized_module,
                                name: import.name,
                                type_index,
                            });
                        }
                        (
                            wasmparser::TypeRef::Func(type_index)
                            | wasmparser::TypeRef::FuncExact(type_index),
                            false,
                        ) => {
                            function_imports_are_wasi.push(false);
                            functions_types_indices.push(type_index);
                        }
                        (wasmparser::TypeRef::Memory(ty), false) => {
                            memories.push(ty);
                            num_imported_memories += 1;
                        }
                        (wasmparser::TypeRef::Global(_), false) => {
                            num_globals += 1;
                        }
                        (wasmparser::TypeRef::Table(_), false) => {
                            num_tables += 1;
                        }
                        (_, true) => {
                            return Err(Error::NonFunctionWasiImport {
                                module: import.module.to_owned(),
                                name: import.name.to_owned(),
                            });
                        }
                        (_, false) => {}
                    }
                }
            }
            wasmparser::Payload::TypeSection(section) => {
                for rec_group in section {
                    for sub_type in rec_group.map_err(Error::InvalidWasm)?.into_types() {
                        func_types.push(match sub_type.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(func_type) => Some(func_type),
                            _ => None,
                        });
                    }
                }
            }
            wasmparser::Payload::FunctionSection(section) => {
                num_defined_functions = section.count();
                for type_index in section {
                    functions_types_indices.push(type_index.map_err(Error::InvalidWasm)?);
                }
            }
            wasmparser::Payload::GlobalSection(section) => {
                num_globals += section.count();
            }
            wasmparser::Payload::TableSection(section) => {
                num_tables += section.count();
            }
            wasmparser::Payload::MemorySection(section) => {
                for memory in section {
                    memories.push(memory.map_err(Error::InvalidWasm)?);
                }
            }
            wasmparser::Payload::StartSection { func, .. } => start_function = Some(func),
            wasmparser::Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(Error::InvalidWasm)?;
                    match (export.name, export.kind) {
                        ("_start", wasmparser::ExternalKind::Func) => {
                            start_export = Some(export.index);
                        }
                        ("wasi_thread_start", wasmparser::ExternalKind::Func) => {
                            thread_start_export = Some(export.index);
                        }
                        ("main", _) => has_main_export = true,
                        ("cabi_realloc", wasmparser::ExternalKind::Func) => {
                            cabi_realloc_export = Some(export.index);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // Determine which Redshirt interfaces the replacement functions use. The patterns below
    // must match the ones used when generating the replacement functions. All these functions
    // need a 32-bit linear memory, as messages are written to and read from it.
    let has_memory32 = memories.first().is_some_and(|memory| !memory.memory64);
    let has_shared_memory32 = memories
        .first()
        .is_some_and(|memory| !memory.memory64 && memory.shared);
    let mut uses_timer = false;
    let mut uses_realtime_clock = false;
    let mut uses_random = false;
    for import in wasi_imports.iter().filter(|_| has_memory32) {
        // The module has been validated, so all the type indices are in range, and the types
        // of functions are function types.
        let func_type = usize::try_from(import.type_index)
            .ok()
            .and_then(|type_index| func_types.get(type_index))
            .and_then(Option::as_ref)
            .unwrap_or_else(|| unreachable!());
        match (
            import.normalized_module,
            import.name,
            func_type.params(),
            func_type.results(),
        ) {
            (
                "wasi_snapshot_preview1",
                "clock_time_get",
                [
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I64,
                    wasmparser::ValType::I32,
                ],
                [wasmparser::ValType::I32],
            )
            | (
                "wasi_snapshot_preview1",
                "poll_oneoff",
                [
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                ],
                [wasmparser::ValType::I32],
            ) => {
                uses_timer = true;
                uses_realtime_clock = true;
            }
            ("wasi:clocks/monotonic-clock", "now", [], [wasmparser::ValType::I64]) => {
                uses_timer = true;
            }
            ("wasi:clocks/wall-clock", "now", [wasmparser::ValType::I32], []) => {
                uses_realtime_clock = true;
            }
            (
                "wasi_snapshot_preview1",
                "random_get",
                [wasmparser::ValType::I32, wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
            ) => {
                uses_random = true;
            }
            _ => {}
        }
    }
    let uses_interfaces = uses_timer || uses_realtime_clock || uses_random;

    // Exports that are functions with the expected signature.
    let [checked_start_export, thread_start_export] = [
        (start_export, &[][..]),
        (
            thread_start_export,
            &[wasmparser::ValType::I32, wasmparser::ValType::I32][..],
        ),
    ]
    .map(|(export, expected_params)| {
        export.filter(|function_index| {
            // The module has been validated, so all the indices are in range.
            let func_type = usize::try_from(*function_index)
                .ok()
                .and_then(|function_index| functions_types_indices.get(function_index))
                .and_then(|type_index| usize::try_from(*type_index).ok())
                .and_then(|type_index| func_types.get(type_index))
                .and_then(Option::as_ref)
                .unwrap_or_else(|| unreachable!());
            func_type.params() == expected_params && func_type.results().is_empty()
        })
    });

    // If `Some`, a `main` function that calls this function on the main thread must be generated,
    // either here or by the scheduler.
    let multithreaded_start =
        checked_start_export.filter(|_| has_shared_memory32 && !has_main_export);
    // If `true`, the module must be passed to `threads::add_scheduler` after having been rewritten.
    let use_scheduler = matches!(memories[..], [memory] if memory.initial <= 65536 - 20)
        && multithreaded_start.is_some()
        && thread_start_export.is_some()
        && wasi_imports
            .iter()
            .any(|import| import.normalized_module == "wasi" && import.name == "thread-spawn");
    // Memory that the module imports and that must be defined by the rewritten module instead. The
    // indices of the memories only stay the same if there isn't any other imported memory.
    let memory_to_define = memories
        .first()
        .copied()
        .filter(|memory| memory.shared && num_imported_memories == 1);

    // Programs that don't have any function that accepts a path can't open any file. In particular,
    // almost all programs import `fd_write` in order to write to the standard output.
    // TODO: support programs whose memory is shared. All the threads must then use the same virtual
    // filesystem, whose globals must thus be in memory, and only one thread at a time must use it
    let filesystem = if has_memory32
        && !has_shared_memory32
        && filesystem_access == FilesystemAccess::LegacyFiles
        && wasi_imports.iter().any(|import| {
            import.normalized_module == "wasi_snapshot_preview1"
                && (import.name.starts_with("path_") || import.name == "fd_prestat_get")
        }) {
        Some(filesystem::Filesystem::new())
    } else {
        None
    };

    // The validator guarantees that the number of functions and types is way below
    // `u32::MAX`, so none of the additions below can overflow.
    let num_kept_imports = u32::try_from(
        function_imports_are_wasi
            .iter()
            .filter(|is_wasi| !**is_wasi)
            .count(),
    )
    .unwrap_or_else(|_| unreachable!());
    let mut function_indices = Vec::with_capacity(
        function_imports_are_wasi.len()
            + usize::try_from(num_defined_functions).unwrap_or_else(|_| unreachable!()),
    );
    // The imports added to the rewritten module are placed after the kept imports.
    let wait_for_response_import = num_kept_imports;
    let timer_request_import = wait_for_response_import + u32::from(uses_interfaces);
    let realtime_clock_request_import = timer_request_import + u32::from(uses_timer);
    let random_request_import = realtime_clock_request_import + u32::from(uses_realtime_clock);
    // The functions provided by `threads::add_scheduler`.
    let spawn_import = random_request_import + u32::from(uses_random);
    let yield_import = spawn_import + 1;
    let thread_scratch_import = spawn_import + 2;
    // The virtual filesystem and the scheduler are never used at the same time.
    let filesystem_first_import = spawn_import;
    let num_added_imports = spawn_import
        + if use_scheduler { 3 } else { 0 }
        + filesystem
            .as_ref()
            .map_or(0, |filesystem| filesystem.num_added_imports())
        - num_kept_imports;
    let mut next_kept_import = 0;
    let mut next_replacement = num_kept_imports + num_added_imports + num_defined_functions;
    for is_wasi in function_imports_are_wasi {
        if is_wasi {
            function_indices.push(next_replacement);
            next_replacement += 1;
        } else {
            function_indices.push(next_kept_import);
            next_kept_import += 1;
        }
    }
    function_indices.extend(
        (0..num_defined_functions).map(|index| num_kept_imports + num_added_imports + index),
    );

    // Helper functions, placed after the replacement functions. They are only added if
    // `uses_interfaces` is `true`. `monotonic_now_function` and `wake_up_in_function` are
    // only added if `uses_timer` is `true`, and `realtime_now_function` only if
    // `uses_realtime_clock` is `true`.
    let scratch_function = next_replacement;
    let wait_response_function = scratch_function + 1;
    let read_uint_function = scratch_function + 2;
    let monotonic_now_function = scratch_function + 3;
    let wake_up_in_function = scratch_function + 4;
    let realtime_now_function = scratch_function + 3 + 2 * u32::from(uses_timer);
    // The functions of the virtual filesystem are added after the helper functions.
    let filesystem_first_function = if uses_interfaces {
        realtime_now_function + u32::from(uses_realtime_clock)
    } else {
        next_replacement
    };

    // Only added if `multithreaded_start` is `Some` and `use_scheduler` is `false`, in which case the
    // virtual filesystem isn't used.
    let main_function = filesystem_first_function;

    // Types added to the rewritten module, placed after the existing ones.
    let num_types = u32::try_from(func_types.len()).unwrap_or_else(|_| unreachable!());
    let request_type = num_types;
    let wait_for_response_type = num_types + 1;
    let void_to_i32_type = num_types + 2;
    let i32_to_i64_type = num_types + 3;
    let void_to_i64_type = num_types + 4;
    let i64_to_void_type = num_types + 5;
    // Only added if `main_function` is.
    let main_type = num_types + if uses_interfaces { 6 } else { 0 };
    // Only added if `use_scheduler` is `true`.
    let spawn_type = main_type;
    let yield_type = main_type + 1;
    // The virtual filesystem is never used if one of the types above is added.
    let filesystem_first_type = main_type;

    // Index of the global that holds the address of the scratch buffer, added after the
    // existing globals if `uses_interfaces` is `true`.
    let scratch_global = num_globals;
    // Parameter to pass to `write_request_id`.
    let request_id_global = has_shared_memory32.then_some(scratch_global);
    // Size of the CBOR encoding of the identifiers of the requests.
    let request_id_len = if has_shared_memory32 { 5 } else { 1 };
    let filesystem_first_global = num_globals + u32::from(uses_interfaces);

    // Generate the body of each replacement function.
    // The module has been validated, so all the function and type indices are in range, and
    // the types of functions are function types.
    let cabi_realloc = cabi_realloc_export
        .filter(|function_index| {
            let func_type = usize::try_from(*function_index)
                .ok()
                .and_then(|function_index| functions_types_indices.get(function_index))
                .and_then(|type_index| usize::try_from(*type_index).ok())
                .and_then(|type_index| func_types.get(type_index))
                .and_then(Option::as_ref)
                .unwrap_or_else(|| unreachable!());
            matches!(
                (func_type.params(), func_type.results()),
                (
                    [
                        wasmparser::ValType::I32,
                        wasmparser::ValType::I32,
                        wasmparser::ValType::I32,
                        wasmparser::ValType::I32
                    ],
                    [wasmparser::ValType::I32]
                )
            )
        })
        .map(|function_index| {
            usize::try_from(function_index)
                .ok()
                .and_then(|function_index| function_indices.get(function_index))
                .copied()
                .unwrap_or_else(|| unreachable!())
        });
    // Arguments and environment variables as WASI preview 1 expects them: NUL-terminated, and
    // environment variables in the format `NAME=value`.
    let p1_args = args
        .iter()
        .map(|arg| {
            let mut string = Vec::with_capacity(arg.len() + 1);
            string.extend_from_slice(arg.as_bytes());
            string.push(0);
            string
        })
        .collect::<Vec<_>>();
    let p1_env = env
        .iter()
        .map(|(name, value)| {
            let mut string = Vec::with_capacity(name.len() + value.len() + 2);
            string.extend_from_slice(name.as_bytes());
            string.push(b'=');
            string.extend_from_slice(value.as_bytes());
            string.push(0);
            string
        })
        .collect::<Vec<_>>();
    // Arguments and environment variables as elements of `list<string>` and
    // `list<tuple<string, string>>` in WASI preview 2.
    let p2_args = args
        .iter()
        .map(|arg| vec![arg.as_bytes()])
        .collect::<Vec<_>>();
    let p2_env = env
        .iter()
        .map(|(name, value)| vec![name.as_bytes(), value.as_bytes()])
        .collect::<Vec<_>>();

    let mut replacement_functions = Vec::with_capacity(wasi_imports.len());
    for import in &wasi_imports {
        let func_type = usize::try_from(import.type_index)
            .ok()
            .and_then(|type_index| func_types.get(type_index))
            .and_then(Option::as_ref)
            .unwrap_or_else(|| unreachable!());

        let module = import.normalized_module;

        // Locals used by the functions beyond their parameters.
        let mut function = wasm_encoder::Function::new_with_locals_types(
            match (module, import.name) {
                ("wasi:cli/environment", _) => {
                    &[wasm_encoder::ValType::I32, wasm_encoder::ValType::I32][..]
                }
                ("wasi:clocks/wall-clock", "now") => &[wasm_encoder::ValType::I64][..],
                // See the implementation of `random_get` below.
                ("wasi_snapshot_preview1", "random_get") => &[
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                ][..],
                // See the implementation of `poll_oneoff` below.
                ("wasi_snapshot_preview1", "poll_oneoff") => &[
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::I64,
                ][..],
                _ => &[][..],
            }
            .iter()
            .copied(),
        );
        let mut instructions = function.instructions();

        // Each WASI function is matched here, in order to make it possible to give it a real
        // implementation. A real implementation can use the parameters of the function as
        // locals `0..n`, where `n` is the number of parameters, must leave the results of the
        // function on the stack, and doesn't need to add the final `end` instruction.
        match (
            module,
            import.name,
            func_type.params(),
            func_type.results(),
            has_memory32,
            cabi_realloc,
        ) {
            ("wasi_snapshot_preview1", "sched_yield", [], [wasmparser::ValType::I32], _, _) => {
                if use_scheduler {
                    instructions.call(yield_import);
                } else {
                    // Success.
                    instructions.i32_const(0);
                }
            }
            (
                "wasi_snapshot_preview1",
                "clock_res_get",
                [wasmparser::ValType::I32, wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                // Clocks 0 and 1 are the realtime and monotonic clocks, for which a resolution
                // of one nanosecond is written and success is returned. Clocks 2 and 3 are the
                // process and thread CPU time clocks, for which `ENOTSUP` (58) is returned.
                // `EINVAL` (28) is returned for the other clocks.
                instructions
                    .local_get(0)
                    .i32_const(2)
                    .i32_lt_u()
                    .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I32))
                    .local_get(1)
                    .i64_const(1)
                    .i64_store(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    })
                    .i32_const(0)
                    .else_()
                    .local_get(0)
                    .i32_const(4)
                    .i32_lt_u()
                    .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I32))
                    .i32_const(58)
                    .else_()
                    .i32_const(28)
                    .end()
                    .end();
            }
            (
                "wasi_snapshot_preview1",
                name @ ("args_sizes_get" | "environ_sizes_get"),
                [wasmparser::ValType::I32, wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                let strings = if name == "args_sizes_get" {
                    &p1_args
                } else {
                    &p1_env
                };
                // The sizes have been checked to fit in a `u32` above.
                let count = u32::try_from(strings.len()).unwrap_or_else(|_| unreachable!());
                let size = u32::try_from(strings.iter().map(Vec::len).sum::<usize>())
                    .unwrap_or_else(|_| unreachable!());
                instructions
                    .local_get(0)
                    .i32_const(count.cast_signed())
                    .i32_store(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    })
                    .local_get(1)
                    .i32_const(size.cast_signed())
                    .i32_store(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    })
                    .i32_const(0);
            }
            (
                "wasi_snapshot_preview1",
                name @ ("args_get" | "environ_get"),
                [wasmparser::ValType::I32, wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                // The first parameter points to the array of pointers to the strings, and the
                // second parameter points to the buffer where to write the strings.
                let strings = if name == "args_get" {
                    &p1_args
                } else {
                    &p1_env
                };
                let mut string_offset = 0u32;
                let mut pointer_offset = 0u64;
                for string in strings {
                    instructions
                        .local_get(0)
                        .local_get(1)
                        .i32_const(string_offset.cast_signed())
                        .i32_add()
                        .i32_store(wasm_encoder::MemArg {
                            offset: pointer_offset,
                            align: 0,
                            target: wasm_encoder::MemArgTarget::Memory(0),
                            ordering: None,
                        });
                    write_bytes(&mut instructions, 1, u64::from(string_offset), string);
                    // The sizes have been checked to fit in a `u32` above.
                    string_offset += u32::try_from(string.len()).unwrap_or_else(|_| unreachable!());
                    pointer_offset += 4;
                }
                instructions.i32_const(0);
            }
            ("wasi:clocks/monotonic-clock", "resolution", [], [wasmparser::ValType::I64], _, _) => {
                // One nanosecond.
                instructions.i64_const(1);
            }
            ("wasi:clocks/wall-clock", "resolution", [wasmparser::ValType::I32], [], true, _) => {
                // Writes a `datetime` of one nanosecond, which consists in `seconds: u64` at
                // offset 0 and `nanoseconds: u32` at offset 8.
                instructions
                    .local_get(0)
                    .i64_const(0)
                    .i64_store(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    })
                    .local_get(0)
                    .i32_const(1)
                    .i32_store(wasm_encoder::MemArg {
                        offset: 8,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    });
            }
            (
                "wasi:cli/environment",
                name @ ("get-arguments" | "get-environment"),
                [wasmparser::ValType::I32],
                [],
                true,
                Some(cabi_realloc),
            ) => {
                // The parameter points to where to write the pointer to and the length of the
                // list. Each element of the list consists in one string (for the arguments)
                // or two strings (for the environment variables), and each string is a
                // pointer and a length. The list and each string are allocated separately
                // with `cabi_realloc`, whose parameters are the original pointer, the
                // original size, the alignment, and the new size. Local 1 holds the pointer
                // to the list, and local 2 the pointer to the string being written.
                let (elements, element_size) = if name == "get-arguments" {
                    (&p2_args, 8u32)
                } else {
                    (&p2_env, 16u32)
                };
                // The sizes have been checked to fit in a `u32` above.
                let count = u32::try_from(elements.len()).unwrap_or_else(|_| unreachable!());
                instructions
                    .i32_const(0)
                    .i32_const(0)
                    .i32_const(4)
                    .i32_const((count * element_size).cast_signed())
                    .call(cabi_realloc)
                    .local_set(1);
                let mut list_offset = 0u64;
                for string in elements.iter().flatten() {
                    let len = u32::try_from(string.len()).unwrap_or_else(|_| unreachable!());
                    instructions
                        .i32_const(0)
                        .i32_const(0)
                        .i32_const(1)
                        .i32_const(len.cast_signed())
                        .call(cabi_realloc)
                        .local_set(2);
                    write_bytes(&mut instructions, 2, 0, string);
                    instructions
                        .local_get(1)
                        .local_get(2)
                        .i32_store(wasm_encoder::MemArg {
                            offset: list_offset,
                            align: 0,
                            target: wasm_encoder::MemArgTarget::Memory(0),
                            ordering: None,
                        })
                        .local_get(1)
                        .i32_const(len.cast_signed())
                        .i32_store(wasm_encoder::MemArg {
                            offset: list_offset + 4,
                            align: 0,
                            target: wasm_encoder::MemArgTarget::Memory(0),
                            ordering: None,
                        });
                    list_offset += 8;
                }
                instructions
                    .local_get(0)
                    .local_get(1)
                    .i32_store(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    })
                    .local_get(0)
                    .i32_const(count.cast_signed())
                    .i32_store(wasm_encoder::MemArg {
                        offset: 4,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    });
            }
            ("wasi:cli/environment", "initial-cwd", [wasmparser::ValType::I32], [], true, _)
            | (
                "wasi:cli/terminal-stdin",
                "get-terminal-stdin",
                [wasmparser::ValType::I32],
                [],
                true,
                _,
            )
            | (
                "wasi:cli/terminal-stdout",
                "get-terminal-stdout",
                [wasmparser::ValType::I32],
                [],
                true,
                _,
            )
            | (
                "wasi:cli/terminal-stderr",
                "get-terminal-stderr",
                [wasmparser::ValType::I32],
                [],
                true,
                _,
            ) => {
                // The parameter points to where to write the returned `option`. Writes the
                // discriminant of `none`.
                instructions
                    .local_get(0)
                    .i32_const(0)
                    .i32_store8(wasm_encoder::MemArg {
                        offset: 0,
                        align: 0,
                        target: wasm_encoder::MemArgTarget::Memory(0),
                        ordering: None,
                    });
            }
            ("wasi_snapshot_preview1", "proc_exit" | "proc_raise", ..)
            | ("wasi:cli/exit", "exit" | "exit-with-code", ..) => {
                // Trapping ends the program.
                // TODO: report the exit code?
                instructions.unreachable();
            }
            (
                "wasi_snapshot_preview1",
                "clock_time_get",
                [
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I64,
                    wasmparser::ValType::I32,
                ],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                // Clocks 0 and 1 are the realtime and monotonic clocks, whose value is written
                // and for which success is returned. The precision is ignored. Clocks 2 and 3
                // are the process and thread CPU time clocks, for which `ENOTSUP` (58) is
                // returned. `EINVAL` (28) is returned for the other clocks.
                instructions
                    .local_get(0)
                    .i32_const(2)
                    .i32_lt_u()
                    .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I32))
                    .local_get(2)
                    .local_get(0)
                    .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I64))
                    .call(monotonic_now_function)
                    .else_()
                    .call(realtime_now_function)
                    .end()
                    .i64_store(mem_arg(0))
                    .i32_const(0)
                    .else_()
                    .local_get(0)
                    .i32_const(4)
                    .i32_lt_u()
                    .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I32))
                    .i32_const(58)
                    .else_()
                    .i32_const(28)
                    .end()
                    .end();
            }
            (
                "wasi_snapshot_preview1",
                "poll_oneoff",
                [
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                    wasmparser::ValType::I32,
                ],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                // The parameters are a pointer to the subscriptions (local 0), a pointer to
                // where to write the events (local 1), the number of subscriptions (local 2),
                // and a pointer to where to write the number of events (local 3).
                //
                // The locals are: index of the current subscription (local 4), pointer to the
                // current subscription (local 5), number of events written (local 6), tag of
                // the current subscription (local 7), clock of the current subscription
                // (local 8), pointer to the event being written (local 9), whether locals 15
                // and 16 have been read (locals 10 and 11), the shortest timeout (local 12),
                // timeout of the current subscription (local 13), current time of the clock of
                // the current subscription (local 14), and current time of the realtime and
                // monotonic clocks (locals 15 and 16).
                //
                // A first pass over the subscriptions calculates the shortest timeout, and
                // writes an event for each subscription that is ready immediately: file
                // descriptors, which are always ready or invalid, and invalid clocks. If no event has
                // been written, the function waits for the shortest timeout. A second pass
                // then writes an event for each clock subscription whose timeout has elapsed.
                // Clock subscriptions with a relative timeout are thus all considered as
                // starting at the same moment.
                //
                // The subscriptions of WASI preview 0 have an additional 8 bytes field before
                // the clock.
                let (subscription_size, clock_offset, timeout_offset, flags_offset) =
                    if import.module == "wasi_unstable" {
                        (56, 24, 32, 48)
                    } else {
                        (48, 16, 24, 40)
                    };

                // `EINVAL` (28) is returned if there is no subscription.
                instructions
                    .local_get(2)
                    .i32_eqz()
                    .if_(wasm_encoder::BlockType::Empty)
                    .i32_const(28)
                    .return_()
                    .end()
                    .i64_const(-1)
                    .local_set(12);

                // First pass.
                instructions
                    .i32_const(0)
                    .local_set(4)
                    .block(wasm_encoder::BlockType::Empty)
                    .loop_(wasm_encoder::BlockType::Empty)
                    .local_get(4)
                    .local_get(2)
                    .i32_ge_u()
                    .br_if(1)
                    .local_get(0)
                    .local_get(4)
                    .i32_const(subscription_size)
                    .i32_mul()
                    .i32_add()
                    .local_set(5)
                    .local_get(5)
                    .i32_load8_u(mem_arg(8))
                    .local_set(7)
                    .local_get(7)
                    .i32_eqz()
                    .if_(wasm_encoder::BlockType::Empty)
                    .local_get(5)
                    .i32_load(mem_arg(clock_offset))
                    .local_set(8)
                    .local_get(8)
                    .i32_const(2)
                    .i32_ge_u()
                    .if_(wasm_encoder::BlockType::Empty);
                write_poll_event(&mut instructions, PollEventError::InvalidClock);
                instructions.else_();
                write_poll_relative_timeout(
                    &mut instructions,
                    timeout_offset,
                    flags_offset,
                    monotonic_now_function,
                    realtime_now_function,
                );
                instructions
                    .local_get(13)
                    .local_get(12)
                    .local_get(13)
                    .local_get(12)
                    .i64_lt_u()
                    .select()
                    .local_set(12)
                    .end()
                    .else_()
                    // Unknown subscription types make the function return `EINVAL` (28).
                    .local_get(7)
                    .i32_const(3)
                    .i32_ge_u()
                    .if_(wasm_encoder::BlockType::Empty)
                    .i32_const(28)
                    .return_()
                    .end();
                // Without a virtual filesystem, no file descriptor is open, and `EBADF` (8) is
                // reported.
                write_poll_event(
                    &mut instructions,
                    match &filesystem {
                        Some(filesystem) => PollEventError::Descriptor {
                            prepare_function: filesystem_first_function
                                + filesystem.prepare_function(),
                            poll_function: filesystem_first_function + filesystem.poll_function(),
                        },
                        None => PollEventError::Constant(8),
                    },
                );
                instructions
                    .end()
                    .local_get(4)
                    .i32_const(1)
                    .i32_add()
                    .local_set(4)
                    .br(0)
                    .end()
                    .end();

                // Wait for the shortest timeout, or, if an event has already been written,
                // only report the clocks whose timeout is 0.
                instructions
                    .local_get(6)
                    .i32_eqz()
                    .if_(wasm_encoder::BlockType::Empty)
                    .local_get(12)
                    .call(wake_up_in_function)
                    .else_()
                    .i64_const(0)
                    .local_set(12)
                    .end();

                // Second pass.
                instructions
                    .i32_const(0)
                    .local_set(4)
                    .block(wasm_encoder::BlockType::Empty)
                    .loop_(wasm_encoder::BlockType::Empty)
                    .local_get(4)
                    .local_get(2)
                    .i32_ge_u()
                    .br_if(1)
                    .local_get(0)
                    .local_get(4)
                    .i32_const(subscription_size)
                    .i32_mul()
                    .i32_add()
                    .local_set(5)
                    .local_get(5)
                    .i32_load8_u(mem_arg(8))
                    .local_set(7)
                    .local_get(7)
                    .i32_eqz()
                    .if_(wasm_encoder::BlockType::Empty)
                    .local_get(5)
                    .i32_load(mem_arg(clock_offset))
                    .local_set(8)
                    .local_get(8)
                    .i32_const(2)
                    .i32_lt_u()
                    .if_(wasm_encoder::BlockType::Empty);
                write_poll_relative_timeout(
                    &mut instructions,
                    timeout_offset,
                    flags_offset,
                    monotonic_now_function,
                    realtime_now_function,
                );
                instructions
                    .local_get(13)
                    .local_get(12)
                    .i64_le_u()
                    .if_(wasm_encoder::BlockType::Empty);
                write_poll_event(&mut instructions, PollEventError::Constant(0));
                instructions
                    .end()
                    .end()
                    .end()
                    .local_get(4)
                    .i32_const(1)
                    .i32_add()
                    .local_set(4)
                    .br(0)
                    .end()
                    .end();

                // Write the number of events and return success.
                instructions
                    .local_get(3)
                    .local_get(6)
                    .i32_store(mem_arg(0))
                    .i32_const(0);
            }
            ("wasi:clocks/monotonic-clock", "now", [], [wasmparser::ValType::I64], true, _) => {
                instructions.call(monotonic_now_function);
            }
            ("wasi:clocks/wall-clock", "now", [wasmparser::ValType::I32], [], true, _) => {
                // Writes a `datetime`, which consists in `seconds: u64` at offset 0 and
                // `nanoseconds: u32` at offset 8. Local 1 holds the time in nanoseconds.
                instructions
                    .call(realtime_now_function)
                    .local_set(1)
                    .local_get(0)
                    .local_get(1)
                    .i64_const(1_000_000_000)
                    .i64_div_u()
                    .i64_store(mem_arg(0))
                    .local_get(0)
                    .local_get(1)
                    .i64_const(1_000_000_000)
                    .i64_rem_u()
                    .i32_wrap_i64()
                    .i32_store(mem_arg(8));
            }
            (
                "wasi_snapshot_preview1",
                "random_get",
                [wasmparser::ValType::I32, wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
                true,
                _,
            ) => {
                // The parameters are a pointer to the buffer to fill (local 0) and its length
                // (local 1), which are both updated as the buffer gets filled. The locals are:
                // the address of the scratch buffer then of the response (local 2), the number
                // of bytes asked for in the current request (local 3), and the number of bytes
                // copied from the current response (local 4).
                //
                // At most 32768 bytes are copied from each response, so that the response fits
                // in the scratch buffer. At least 256 bytes are asked for, as the length of
                // the bytes in the response is then always encoded as two bytes, which makes
                // the response trivial to decode. The request ends with the number of bytes,
                // which is 65535 in `request` and is thus encoded in the last two bytes, in
                // big endian.
                let mut request = Vec::new();
                random_interface::random::GenerateRequest {
                    tag: (),
                    length: 65535,
                }
                .encode_into(|bytes| request.extend_from_slice(bytes));
                let Some(request_prefix) = request.get(..request.len() - 2) else {
                    unreachable!()
                };
                let request_prefix_len =
                    u64::try_from(request_prefix.len()).unwrap_or_else(|_| unreachable!());
                let mut response = Vec::new();
                random_interface::random::GenerateResponse {
                    tag: (),
                    data: &[0; 256],
                }
                .encode_into(|bytes| response.extend_from_slice(bytes));
                let Some(response_prefix) = response.get(..response.len() - 256 - 2) else {
                    unreachable!()
                };
                let response_prefix_len =
                    u64::try_from(response_prefix.len()).unwrap_or_else(|_| unreachable!());

                instructions
                    .block(wasm_encoder::BlockType::Empty)
                    .loop_(wasm_encoder::BlockType::Empty)
                    .local_get(1)
                    .i32_eqz()
                    .br_if(1)
                    .local_get(1)
                    .i32_const(32768)
                    .local_get(1)
                    .i32_const(32768)
                    .i32_lt_u()
                    .select()
                    .local_tee(4)
                    .i32_const(256)
                    .local_get(4)
                    .i32_const(256)
                    .i32_gt_u()
                    .select()
                    .local_set(3)
                    .call(scratch_function)
                    .local_set(2);
                write_bytes(&mut instructions, 2, 0, request_prefix);
                instructions
                    .local_get(2)
                    .local_get(3)
                    .i32_const(8)
                    .i32_shr_u()
                    .i32_store8(mem_arg(request_prefix_len))
                    .local_get(2)
                    .local_get(3)
                    .i32_store8(mem_arg(request_prefix_len + 1));
                write_request_id(&mut instructions, request_id_global);
                instructions
                    .local_get(2)
                    .i32_const(i32::try_from(request.len()).unwrap_or_else(|_| unreachable!()))
                    .call(random_request_import)
                    .call(wait_response_function)
                    .local_set(2);
                check_bytes(&mut instructions, 2, response_prefix);
                instructions
                    .local_get(2)
                    .i32_load8_u(mem_arg(response_prefix_len))
                    .i32_const(8)
                    .i32_shl()
                    .local_get(2)
                    .i32_load8_u(mem_arg(response_prefix_len + 1))
                    .i32_or()
                    .local_get(3)
                    .i32_ne()
                    .if_(wasm_encoder::BlockType::Empty)
                    .unreachable()
                    .end()
                    .local_get(0)
                    .local_get(2)
                    .i32_const(
                        i32::try_from(response_prefix.len() + 2).unwrap_or_else(|_| unreachable!()),
                    )
                    .i32_add()
                    .local_get(4)
                    .memory_copy(0, 0)
                    .local_get(0)
                    .local_get(4)
                    .i32_add()
                    .local_set(0)
                    .local_get(1)
                    .local_get(4)
                    .i32_sub()
                    .local_set(1)
                    .br(0)
                    .end()
                    .end()
                    // Success.
                    .i32_const(0);
            }
            (
                "wasi",
                "thread-spawn",
                [wasmparser::ValType::I32],
                [wasmparser::ValType::I32],
                _,
                _,
            ) => {
                // The parameter is an opaque value to pass to `wasi_thread_start`. Returns the
                // identifier of the new thread, between 1 and 0x1fffffff, or a negative value on
                // failure.
                if use_scheduler {
                    instructions.local_get(0).call(spawn_import);
                } else {
                    instructions.i32_const(-1);
                }
            }
            _ => {
                if let Some(filesystem) = &filesystem
                    && module == "wasi_snapshot_preview1"
                    && let Some(function) = filesystem.wasi_function(
                        import.name,
                        import.module == "wasi_unstable",
                        func_type,
                    )
                {
                    instructions.call(filesystem_first_function + filesystem.prepare_function());
                    for (parameter, _) in (0..).zip(func_type.params()) {
                        instructions.local_get(parameter);
                    }
                    instructions.call(filesystem_first_function + function);
                } else if has_shared_memory32
                    && module == "wasi_snapshot_preview1"
                    && (import.name.starts_with("fd_") || import.name.starts_with("path_"))
                    && func_type.results() == [wasmparser::ValType::I32]
                {
                    // TODO: give programs with threads access to files. Until then, they behave as
                    // if no file was open. In particular, `fd_prestat_get` indicates that there
                    // isn't any preopened directory.
                    // `EBADF`.
                    instructions.i32_const(8);
                } else {
                    // TODO: implement using the appropriate Redshirt interfaces
                    instructions.unreachable();
                }
            }
        }

        instructions.end();
        replacement_functions.push(function);
    }

    // Generate the functions, types, and imports that the replacement functions use in order
    // to send requests on Redshirt interfaces.
    //
    // Requests are sent with the identifier written by `write_request_id`. Each thread only ever has
    // one of these requests in progress.
    //
    // Requests are written to and responses read from a 128 kiB scratch buffer, allocated at the
    // end of the linear memory the first time it is needed. Each thread has its own, as each thread
    // has its own globals. If the scheduler is used, it provides the buffer instead. Requests are
    // written at the start of the buffer, and messages are received at offset 16.
    let mut added_types = Vec::new();
    let mut added_globals = Vec::new();
    let mut added_imports = Vec::new();
    let mut helper_functions = Vec::new();
    if uses_interfaces {
        added_globals.push((
            wasm_encoder::GlobalType {
                val_type: wasm_encoder::ValType::I32,
                mutable: true,
                shared: false,
            },
            wasm_encoder::ConstExpr::i32_const(-1),
        ));
        added_types.extend([
            // `request`.
            wasm_encoder::FuncType::new(
                [
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                ],
                [],
            ),
            // `wait_for_response`.
            wasm_encoder::FuncType::new(
                [
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                ],
                [wasm_encoder::ValType::I32],
            ),
            wasm_encoder::FuncType::new([], [wasm_encoder::ValType::I32]),
            wasm_encoder::FuncType::new([wasm_encoder::ValType::I32], [wasm_encoder::ValType::I64]),
            wasm_encoder::FuncType::new([], [wasm_encoder::ValType::I64]),
            wasm_encoder::FuncType::new([wasm_encoder::ValType::I64], []),
        ]);

        added_imports.push((
            String::from("interface"),
            "wait_for_response",
            wait_for_response_type,
        ));
        if uses_timer {
            added_imports.push((
                interface_module_name(&timer_interface::timer::HASH),
                "request",
                request_type,
            ));
        }
        if uses_realtime_clock {
            added_imports.push((
                interface_module_name(&realtime_clock_interface::realtime_clock::HASH),
                "request",
                request_type,
            ));
        }
        if uses_random {
            added_imports.push((
                interface_module_name(&random_interface::random::HASH),
                "request",
                request_type,
            ));
        }

        // Returns the address of the scratch buffer, allocating it if necessary. The global
        // holds `-1` if the buffer hasn't been allocated yet, which can't be the address of
        // a page.
        // FIXME: the program's memory allocator must cope with the memory being grown by
        // someone else, which isn't great; find a mechanism that doesn't modify the layout of
        // the memory of the program
        let mut function = wasm_encoder::Function::new([]);
        let mut instructions = function.instructions();
        if use_scheduler {
            instructions
                .call(thread_scratch_import)
                .global_set(scratch_global);
        } else {
            instructions
                .global_get(scratch_global)
                .i32_const(-1)
                .i32_eq()
                .if_(wasm_encoder::BlockType::Empty)
                .i32_const(2)
                .memory_grow(0)
                .global_set(scratch_global)
                .global_get(scratch_global)
                .i32_const(-1)
                .i32_eq()
                .if_(wasm_encoder::BlockType::Empty)
                .unreachable()
                .end()
                .global_get(scratch_global)
                .i32_const(16)
                .i32_shl()
                .global_set(scratch_global)
                .end();
        }
        instructions.global_get(scratch_global).end();
        helper_functions.push((void_to_i32_type, function));

        // Waits for the response to the request sent by the current thread, and returns the
        // address of the response in the scratch buffer. Local 0 holds the address of the
        // scratch buffer, local 1 the length of the received message, and local 2 the
        // additional information of the head of the response.
        //
        // The received message consists in the public key of the sender, always encoded in 34
        // bytes, the kind of message, always encoded in one byte, the identifier of the request,
        // always encoded in `request_id_len` bytes, and the message as a CBOR byte string.
        let mut function = wasm_encoder::Function::new_with_locals_types([
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I32,
        ]);
        let mut instructions = function.instructions();
        instructions.call(scratch_function).local_set(0);
        write_request_id(&mut instructions, request_id_global);
        instructions
            .local_get(0)
            .i32_const(16)
            .i32_add()
            .i32_const(131056)
            .call(wait_for_response_import)
            .local_set(1)
            // Nothing has been written if the message is larger than the buffer.
            .local_get(1)
            .i32_const(131056)
            .i32_gt_u()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end()
            // The kind is either 2 for a response, or 5 if the request has failed, in which case
            // there will never be any response.
            .local_get(0)
            .i32_load8_u(mem_arg(16 + 34))
            .i32_const(2)
            .i32_ne()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end()
            // Skip the head of the byte string. Its argument, if not in the additional
            // information, is 1, 2, or 4 bytes.
            .local_get(0)
            .i32_load8_u(mem_arg(16 + 35 + request_id_len))
            .i32_const(0x1f)
            .i32_and()
            .local_set(2)
            .local_get(0)
            .i32_const(
                i32::try_from(16 + 35 + request_id_len + 1).unwrap_or_else(|_| unreachable!()),
            )
            .i32_add()
            .local_get(2)
            .i32_const(24)
            .i32_ge_u()
            .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I32))
            .i32_const(1)
            .local_get(2)
            .i32_const(24)
            .i32_sub()
            .i32_shl()
            .else_()
            .i32_const(0)
            .end()
            .i32_add()
            .end();
        helper_functions.push((void_to_i32_type, function));

        // Decodes the CBOR `uint` found at the address passed as parameter (local 0). Traps if
        // it isn't a valid `uint`. Local 1 holds the head of the item then its additional
        // information, local 2 the number of bytes of the argument left to read, and local 3
        // the value.
        let mut function = wasm_encoder::Function::new_with_locals_types([
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I64,
        ]);
        function
            .instructions()
            .local_get(0)
            .i32_load8_u(mem_arg(0))
            .local_tee(1)
            .i32_const(5)
            .i32_shr_u()
            .local_get(1)
            .i32_const(0x1f)
            .i32_and()
            .local_tee(1)
            .i32_const(27)
            .i32_gt_u()
            .i32_or()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end()
            .local_get(1)
            .i32_const(24)
            .i32_lt_u()
            .if_(wasm_encoder::BlockType::Empty)
            .local_get(1)
            .i64_extend_i32_u()
            .return_()
            .end()
            .i32_const(1)
            .local_get(1)
            .i32_const(24)
            .i32_sub()
            .i32_shl()
            .local_set(2)
            .loop_(wasm_encoder::BlockType::Empty)
            .local_get(3)
            .i64_const(8)
            .i64_shl()
            .local_get(0)
            .i32_const(1)
            .i32_add()
            .local_tee(0)
            .i64_load8_u(mem_arg(0))
            .i64_or()
            .local_set(3)
            .local_get(2)
            .i32_const(1)
            .i32_sub()
            .local_tee(2)
            .br_if(0)
            .end()
            .local_get(3)
            .end();
        helper_functions.push((i32_to_i64_type, function));

        // Functions that send a request asking for the current time and return the time
        // found in the response.
        for (is_realtime, request_import, request, response) in [
            (
                false,
                timer_request_import,
                {
                    let mut request = Vec::new();
                    timer_interface::timer::MonotonicNowRequest { tag: () }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                    request
                },
                {
                    let mut response = Vec::new();
                    timer_interface::timer::MonotonicNowResponse {
                        tag: (),
                        nanoseconds: 0,
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                    response
                },
            ),
            (
                true,
                realtime_clock_request_import,
                {
                    let mut request = Vec::new();
                    realtime_clock_interface::realtime_clock::RealtimeNowRequest { tag: () }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                    request
                },
                {
                    let mut response = Vec::new();
                    realtime_clock_interface::realtime_clock::RealtimeNowResponse {
                        tag: (),
                        nanoseconds: 0,
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                    response
                },
            ),
        ]
        .into_iter()
        .filter(|(is_realtime, ..)| {
            if *is_realtime {
                uses_realtime_clock
            } else {
                uses_timer
            }
        }) {
            // The response ends with the time, which is 0 in `response` and is thus encoded
            // in the last byte. Local 0 holds the address of the scratch buffer, then the
            // address of the response, and local 1 the time.
            let Some((_, response_prefix)) = response.split_last() else {
                unreachable!()
            };
            let mut function = wasm_encoder::Function::new_with_locals_types([
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I64,
            ]);
            let mut instructions = function.instructions();
            instructions.call(scratch_function).local_set(0);
            write_bytes(&mut instructions, 0, 0, &request);
            write_request_id(&mut instructions, request_id_global);
            instructions
                .local_get(0)
                .i32_const(i32::try_from(request.len()).unwrap_or_else(|_| unreachable!()))
                .call(request_import)
                .call(wait_response_function)
                .local_set(0);
            check_bytes(&mut instructions, 0, response_prefix);
            instructions
                .local_get(0)
                .i32_const(i32::try_from(response_prefix.len()).unwrap_or_else(|_| unreachable!()))
                .i32_add()
                .call(read_uint_function);
            if is_realtime {
                // Convert the TAI time into the UTC time that WASI expects, by subtracting the
                // offset between TAI and UTC, which is 37 seconds. `wasi-filesystem` does the same for
                // the modification dates.
                // TODO: this is only correct as long as no new leap second is announced
                instructions
                    .local_tee(1)
                    .i64_const(37_000_000_000)
                    .i64_sub()
                    .i64_const(0)
                    .local_get(1)
                    .i64_const(37_000_000_000)
                    .i64_ge_u()
                    .select();
            }
            instructions.end();
            helper_functions.push((void_to_i64_type, function));

            // `wake_up_in_function` follows `monotonic_now_function`.
            if is_realtime {
                continue;
            }

            // Sends a request asking to wait for the number of nanoseconds passed as parameter
            // (local 0), and waits for the response. Local 1 holds the address of the scratch
            // buffer, then the address of the response. The request ends with the number of
            // nanoseconds, which is `u64::MAX` in `request` and is thus encoded with its
            // argument in the last 8 bytes, in big endian.
            let mut request = Vec::new();
            timer_interface::timer::WakeUpInRequest {
                tag: (),
                nanoseconds: u64::MAX,
            }
            .encode_into(|bytes| request.extend_from_slice(bytes));
            let Some(request_prefix) = request.get(..request.len() - 8) else {
                unreachable!()
            };
            let mut response = Vec::new();
            timer_interface::timer::WakeUpInResponse { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
            let mut function =
                wasm_encoder::Function::new_with_locals_types([wasm_encoder::ValType::I32]);
            let mut instructions = function.instructions();
            instructions.call(scratch_function).local_set(1);
            write_bytes(&mut instructions, 1, 0, request_prefix);
            for (index, offset) in (0..8u64).zip(request_prefix.len()..) {
                instructions
                    .local_get(1)
                    .local_get(0)
                    .i64_const(i64::try_from(56 - 8 * index).unwrap_or_else(|_| unreachable!()))
                    .i64_shr_u()
                    .i64_store8(mem_arg(
                        u64::try_from(offset).unwrap_or_else(|_| unreachable!()),
                    ));
            }
            write_request_id(&mut instructions, request_id_global);
            instructions
                .local_get(1)
                .i32_const(i32::try_from(request.len()).unwrap_or_else(|_| unreachable!()))
                .call(timer_request_import)
                .call(wait_response_function)
                .local_set(1);
            check_bytes(&mut instructions, 1, &response);
            instructions.end();
            helper_functions.push((i64_to_void_type, function));
        }
    }

    if use_scheduler {
        added_types.extend([
            wasm_encoder::FuncType::new([wasm_encoder::ValType::I32], [wasm_encoder::ValType::I32]),
            wasm_encoder::FuncType::new([], [wasm_encoder::ValType::I32]),
        ]);
        added_imports.extend([
            (String::from("redshirt-threads"), "spawn", spawn_type),
            (String::from("redshirt-threads"), "yield", yield_type),
            (String::from("redshirt-threads"), "scratch", yield_type),
        ]);
    }

    let mut added_table = None;
    if let Some(filesystem) = &filesystem {
        let generated = filesystem.generate(&filesystem::Layout {
            first_type: filesystem_first_type,
            first_import: filesystem_first_import,
            first_function: filesystem_first_function,
            first_global: filesystem_first_global,
            table: num_tables,
        });
        added_types.extend(generated.types);
        added_imports.extend(generated.imports);
        added_globals.extend(generated.globals);
        helper_functions.extend(generated.functions);
        added_table = Some(AddedTable {
            index: num_tables,
            size: generated.table_size,
            elements: generated.elements,
        });
    }

    let mut rewriter = Rewriter {
        wasi_imports,
        replacement_functions,
        added_types,
        added_imports,
        helper_functions,
        added_globals,
        global_section_emitted: false,
        memory_to_define,
        memory_section_emitted: false,
        main_export: if use_scheduler {
            None
        } else if multithreaded_start.is_some() {
            Some(main_function)
        } else {
            start_export.filter(|_| !has_main_export).map(|start| {
                usize::try_from(start)
                    .ok()
                    .and_then(|start| function_indices.get(start))
                    .copied()
                    .unwrap_or_else(|| unreachable!())
            })
        },
        added_table,
        table_section_emitted: false,
        element_section_emitted: false,
        function_indices,
        function_section_emitted: false,
        code_section_emitted: false,
    };

    // Generate the `main` function if the memory is shared and the scheduler doesn't do it. The parameter is the identifier of the
    // thread started by Redshirt.
    if let Some(start) = multithreaded_start.filter(|_| !use_scheduler) {
        rewriter.added_types.push(wasm_encoder::FuncType::new(
            [wasm_encoder::ValType::I32],
            [],
        ));

        let start = rewriter.function_index(start).map_err(Error::Reencode)?;
        let start_function = start_function
            .map(|function| rewriter.function_index(function))
            .transpose()
            .map_err(Error::Reencode)?;

        let mut function = wasm_encoder::Function::new([]);
        let mut instructions = function.instructions();
        instructions
            .local_get(0)
            .i32_eqz()
            .if_(wasm_encoder::BlockType::Empty);
        if let Some(start_function) = start_function {
            instructions.call(start_function);
        }
        instructions.call(start).end().end();
        rewriter.helper_functions.push((main_type, function));
    }

    let mut module = wasm_encoder::Module::new();
    rewriter
        .parse_core_module(&mut module, wasmparser::Parser::new(0), wasm)
        .map_err(Error::Reencode)?;
    let mut output = module.finish();

    if use_scheduler {
        return threads::add_scheduler(&output);
    }

    // The start function is called by `main`.
    if multithreaded_start.is_some() {
        let start_section = wasmparser::Parser::new(0)
            .parse_all(&output)
            .find_map(|payload| match payload {
                Ok(wasmparser::Payload::StartSection { range, .. }) => Some(range),
                _ => None,
            });
        if let Some(range) = start_section {
            // The content of the section is a single `u32`, and is thus preceded with one byte for
            // the identifier of the section and one byte for its size.
            let start = usize::try_from(range.start).unwrap_or_else(|_| unreachable!()) - 2;
            let end = usize::try_from(range.end).unwrap_or_else(|_| unreachable!());
            output.drain(start..end);
        }
    }

    Ok(output)
}

/// Error that can happen during [`rewrite`].
#[derive(Debug)]
pub enum Error {
    /// The input isn't a valid Wasm module.
    InvalidWasm(wasmparser::BinaryReaderError),
    /// The input is a Wasm component rather than a core Wasm module. Components, which is
    /// notably how WASI preview 2 programs are distributed, aren't supported.
    Component,
    /// The module imports something that isn't a function from a WASI module.
    NonFunctionWasiImport {
        /// Wasm module name of the offending import.
        module: String,
        /// Name of the offending import.
        name: String,
    },
    /// An argument or an environment variable contains a NUL character, the name of an
    /// environment variable contains `=`, or the arguments and environment variables are too
    /// large.
    InvalidArgsOrEnv,
    /// The module creates threads, and one of its functions that can wait uses an unsupported feature.
    UnsupportedThreadedFunction,
    /// Failed to re-encode the module.
    Reencode(reencode::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidWasm(err) => write!(f, "invalid Wasm module: {err}"),
            Error::Component => write!(f, "Wasm components aren't supported"),
            Error::NonFunctionWasiImport { module, name } => {
                write!(f, "WASI import isn't a function: {module:?}.{name:?}")
            }
            Error::InvalidArgsOrEnv => write!(f, "invalid arguments or environment variables"),
            Error::UnsupportedThreadedFunction => write!(
                f,
                "a function that can wait uses features that aren't supported in combination with \
                threads"
            ),
            Error::Reencode(err) => write!(f, "failed to re-encode the Wasm module: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::InvalidWasm(err) => Some(err),
            Error::Component
            | Error::NonFunctionWasiImport { .. }
            | Error::InvalidArgsOrEnv
            | Error::UnsupportedThreadedFunction => None,
            Error::Reencode(err) => Some(err),
        }
    }
}

/// Function imported from WASI by the original module.
struct WasiImport<'a> {
    /// Wasm module name of the import, such as `wasi_snapshot_preview1`.
    module: &'a str,
    /// Same as [`WasiImport::module`], but without the version for WASI preview 2 and later,
    /// and with `wasi_unstable` replaced with `wasi_snapshot_preview1`.
    normalized_module: &'a str,
    /// Name of the import, such as `fd_write`.
    name: &'a str,
    /// Index of the type of the function, which is the same in the original and the
    /// rewritten modules.
    type_index: u32,
}

/// See [`Rewriter::added_table`].
struct AddedTable {
    /// Index of the table in the rewritten module.
    index: u32,
    /// Number of elements.
    size: u64,
    /// Offset in the table, and indices of functions in the rewritten module.
    elements: Vec<(wasm_encoder::ConstExpr, Vec<u32>)>,
}

impl AddedTable {
    /// Adds the table to a section.
    fn write_table(&self, tables: &mut wasm_encoder::TableSection) {
        tables.table(wasm_encoder::TableType {
            element_type: wasm_encoder::RefType::FUNCREF,
            table64: false,
            minimum: self.size,
            maximum: Some(self.size),
            shared: false,
        });
    }

    /// Adds the content of the table to a section.
    fn write_elements(&self, elements: &mut wasm_encoder::ElementSection) {
        for (offset, functions) in &self.elements {
            elements.active(
                Some(self.index),
                offset,
                wasm_encoder::Elements::Functions(functions.into()),
            );
        }
    }
}

/// Implementation of [`Reencode`] that performs the rewriting.
struct Rewriter<'a> {
    /// List of all the WASI functions imported by the original module, in the order of the
    /// imports.
    wasi_imports: Vec<WasiImport<'a>>,
    /// Body of the function that replaces each element of [`Rewriter::wasi_imports`].
    replacement_functions: Vec<wasm_encoder::Function>,
    /// Types to add after the types of the original module.
    added_types: Vec<wasm_encoder::FuncType>,
    /// Function imports to add after the imports of the original module, as Wasm module name,
    /// name, and type index.
    added_imports: Vec<(String, &'static str, u32)>,
    /// Functions to add after the replacement functions, as type index and body.
    helper_functions: Vec<(u32, wasm_encoder::Function)>,
    /// Memory that must be removed from the imports of the module and defined instead. It is
    /// necessarily the first memory of the module.
    memory_to_define: Option<wasmparser::MemoryType>,
    /// `true` if the memory section of the rewritten module has been written.
    memory_section_emitted: bool,
    /// Globals to add after the globals of the original module.
    added_globals: Vec<(wasm_encoder::GlobalType, wasm_encoder::ConstExpr)>,
    /// `true` if the global section of the rewritten module has been written.
    global_section_emitted: bool,
    /// Table to add after the tables of the original module.
    added_table: Option<AddedTable>,
    /// `true` if the table section of the rewritten module has been written.
    table_section_emitted: bool,
    /// `true` if the element section of the rewritten module has been written.
    element_section_emitted: bool,
    /// For each function index of the original module, the corresponding function index in
    /// the rewritten module.
    function_indices: Vec<u32>,
    /// If `Some`, a function export named `main` must be added for the function with this
    /// index in the rewritten module.
    main_export: Option<u32>,
    /// `true` if the function section of the rewritten module has been written.
    function_section_emitted: bool,
    /// `true` if the code section of the rewritten module has been written.
    code_section_emitted: bool,
}

impl Reencode for Rewriter<'_> {
    type Error = Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error> {
        // The module has been validated, so all the function indices are in range.
        Ok(usize::try_from(func)
            .ok()
            .and_then(|func| self.function_indices.get(func))
            .copied()
            .unwrap_or_else(|| unreachable!()))
    }

    fn parse_import_section(
        &mut self,
        imports: &mut wasm_encoder::ImportSection,
        section: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        for import in section.into_imports() {
            let import = import?;
            // Non-function WASI imports have been rejected before the rewriting.
            if self
                .wasi_imports
                .iter()
                .any(|wasi| wasi.module == import.module && wasi.name == import.name)
            {
                continue;
            }
            if self.memory_to_define.is_some()
                && matches!(import.ty, wasmparser::TypeRef::Memory(_))
            {
                continue;
            }
            self.parse_import(imports, import)?;
        }
        for (module, name, type_index) in &self.added_imports {
            imports.import(
                module,
                name,
                wasm_encoder::EntityType::Function(*type_index),
            );
        }
        Ok(())
    }

    fn parse_type_section(
        &mut self,
        types: &mut wasm_encoder::TypeSection,
        section: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_type_section(self, types, section)?;
        for func_type in &self.added_types {
            types.ty().func_type(func_type);
        }
        Ok(())
    }

    fn parse_memory_section(
        &mut self,
        memories: &mut wasm_encoder::MemorySection,
        section: wasmparser::MemorySectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        // Imported memories are always before the ones defined by the module.
        if let Some(memory) = self.memory_to_define {
            memories.memory(self.memory_type(memory)?);
        }
        reencode::utils::parse_memory_section(self, memories, section)?;
        self.memory_section_emitted = true;
        Ok(())
    }

    fn parse_global_section(
        &mut self,
        globals: &mut wasm_encoder::GlobalSection,
        section: wasmparser::GlobalSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_global_section(self, globals, section)?;
        for (ty, value) in &self.added_globals {
            globals.global(*ty, value);
        }
        self.global_section_emitted = true;
        Ok(())
    }

    fn parse_table_section(
        &mut self,
        tables: &mut wasm_encoder::TableSection,
        section: wasmparser::TableSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_table_section(self, tables, section)?;
        if let Some(added_table) = &self.added_table {
            added_table.write_table(tables);
        }
        self.table_section_emitted = true;
        Ok(())
    }

    fn parse_element_section(
        &mut self,
        elements: &mut wasm_encoder::ElementSection,
        section: wasmparser::ElementSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_element_section(self, elements, section)?;
        if let Some(added_table) = &self.added_table {
            added_table.write_elements(elements);
        }
        self.element_section_emitted = true;
        Ok(())
    }

    fn parse_function_section(
        &mut self,
        functions: &mut wasm_encoder::FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_function_section(self, functions, section)?;
        for import in &self.wasi_imports {
            functions.function(import.type_index);
        }
        for (type_index, _) in &self.helper_functions {
            functions.function(*type_index);
        }
        self.function_section_emitted = true;
        Ok(())
    }

    fn parse_code_section(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        section: wasmparser::CodeSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_code_section(self, code, section)?;
        for function in &self.replacement_functions {
            code.function(function);
        }
        for (_, function) in &self.helper_functions {
            code.function(function);
        }
        self.code_section_emitted = true;
        Ok(())
    }

    fn parse_export_section(
        &mut self,
        exports: &mut wasm_encoder::ExportSection,
        section: wasmparser::ExportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_export_section(self, exports, section)?;
        if let Some(index) = self.main_export {
            exports.export("main", wasm_encoder::ExportKind::Func, index);
        }
        Ok(())
    }

    fn parse_custom_section(
        &mut self,
        module: &mut wasm_encoder::Module,
        section: wasmparser::CustomSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        match section.name() {
            "name" | "producers" | "target_features" => {
                reencode::utils::parse_custom_section(self, module, section)
            }
            _ => Ok(()),
        }
    }

    fn parse_custom_name_subsection(
        &mut self,
        names: &mut wasm_encoder::NameSection,
        section: wasmparser::Name<'_>,
    ) -> Result<(), reencode::Error> {
        parse_name_subsection(self, names, section)
    }

    fn intersperse_section_hook(
        &mut self,
        module: &mut wasm_encoder::Module,
        _after: Option<wasm_encoder::SectionId>,
        before: Option<wasm_encoder::SectionId>,
    ) -> Result<(), reencode::Error> {
        // If the original module doesn't have any function or code section, they must be
        // added in order to hold the replacement functions. There are no other functions to add if
        // both don't exist.
        if !self.wasi_imports.is_empty()
            && !self.function_section_emitted
            && !matches!(
                before,
                Some(
                    wasm_encoder::SectionId::Type
                        | wasm_encoder::SectionId::Import
                        | wasm_encoder::SectionId::Function
                )
            )
        {
            let mut functions = wasm_encoder::FunctionSection::new();
            for import in &self.wasi_imports {
                functions.function(import.type_index);
            }
            for (type_index, _) in &self.helper_functions {
                functions.function(*type_index);
            }
            module.section(&functions);
            self.function_section_emitted = true;
        }

        if let Some(added_table) = &self.added_table
            && !self.table_section_emitted
            && !matches!(
                before,
                Some(
                    wasm_encoder::SectionId::Type
                        | wasm_encoder::SectionId::Import
                        | wasm_encoder::SectionId::Function
                        | wasm_encoder::SectionId::Table
                )
            )
        {
            let mut tables = wasm_encoder::TableSection::new();
            added_table.write_table(&mut tables);
            module.section(&tables);
            self.table_section_emitted = true;
        }

        if let Some(memory) = self.memory_to_define
            && !self.memory_section_emitted
            && !matches!(
                before,
                Some(
                    wasm_encoder::SectionId::Type
                        | wasm_encoder::SectionId::Import
                        | wasm_encoder::SectionId::Function
                        | wasm_encoder::SectionId::Table
                        | wasm_encoder::SectionId::Memory
                )
            )
        {
            let mut memories = wasm_encoder::MemorySection::new();
            memories.memory(self.memory_type(memory)?);
            module.section(&memories);
            self.memory_section_emitted = true;
        }

        if !self.added_globals.is_empty()
            && !self.global_section_emitted
            && !matches!(
                before,
                Some(
                    wasm_encoder::SectionId::Type
                        | wasm_encoder::SectionId::Import
                        | wasm_encoder::SectionId::Function
                        | wasm_encoder::SectionId::Table
                        | wasm_encoder::SectionId::Memory
                        | wasm_encoder::SectionId::Tag
                        | wasm_encoder::SectionId::Global
                )
            )
        {
            let mut globals = wasm_encoder::GlobalSection::new();
            for (ty, value) in &self.added_globals {
                globals.global(*ty, value);
            }
            module.section(&globals);
            self.global_section_emitted = true;
        }

        if let Some(added_table) = &self.added_table
            && !self.element_section_emitted
            && matches!(
                before,
                None | Some(
                    wasm_encoder::SectionId::DataCount
                        | wasm_encoder::SectionId::Code
                        | wasm_encoder::SectionId::Data
                )
            )
        {
            let mut elements = wasm_encoder::ElementSection::new();
            added_table.write_elements(&mut elements);
            module.section(&elements);
            self.element_section_emitted = true;
        }

        if !self.code_section_emitted
            && matches!(before, None | Some(wasm_encoder::SectionId::Data))
        {
            let mut code = wasm_encoder::CodeSection::new();
            for function in &self.replacement_functions {
                code.function(function);
            }
            for (_, function) in &self.helper_functions {
                code.function(function);
            }
            module.section(&code);
            self.code_section_emitted = true;
        }

        Ok(())
    }
}

/// Equivalent to [`reencode::utils::parse_custom_name_subsection`], but supports rewritings that change
/// the order of the functions, as names must be sorted by function index.
fn parse_name_subsection<T: Reencode>(
    reencoder: &mut T,
    names: &mut wasm_encoder::NameSection,
    section: wasmparser::Name<'_>,
) -> Result<(), reencode::Error<T::Error>> {
    match section {
        wasmparser::Name::Function(map) => {
            let mut functions = Vec::new();
            for naming in map {
                let naming = naming?;
                functions.push((reencoder.function_index(naming.index)?, naming.name));
            }
            functions.sort_unstable();
            let mut map = wasm_encoder::NameMap::new();
            for (index, name) in functions {
                map.append(index, name);
            }
            names.functions(&map);
        }
        section @ (wasmparser::Name::Local(_) | wasmparser::Name::Label(_)) => {
            let is_local = matches!(section, wasmparser::Name::Local(_));
            let (wasmparser::Name::Local(map) | wasmparser::Name::Label(map)) = section else {
                unreachable!()
            };
            let mut functions = Vec::new();
            for naming in map {
                let naming = naming?;
                functions.push((
                    reencoder.function_index(naming.index)?,
                    reencode::utils::name_map(naming.names, Ok)?,
                ));
            }
            functions.sort_unstable_by_key(|(index, _)| *index);
            let mut map = wasm_encoder::IndirectNameMap::new();
            for (index, function_names) in &functions {
                map.append(*index, function_names);
            }
            if is_local {
                names.locals(&map);
            } else {
                names.labels(&map);
            }
        }
        section => reencode::utils::parse_custom_name_subsection(reencoder, names, section)?,
    }
    Ok(())
}

/// Appends to `instructions` instructions that write `bytes` in the linear memory 0, at the
/// address found in the local whose index is `base_local` plus `offset`.
fn write_bytes(
    instructions: &mut wasm_encoder::InstructionSink<'_>,
    base_local: u32,
    offset: u64,
    bytes: &[u8],
) {
    let mut chunks = bytes.chunks_exact(8);
    let mut chunk_offset = offset;
    for chunk in &mut chunks {
        let Ok(chunk) = <[u8; 8]>::try_from(chunk) else {
            unreachable!()
        };
        instructions
            .local_get(base_local)
            .i64_const(i64::from_le_bytes(chunk))
            .i64_store(wasm_encoder::MemArg {
                offset: chunk_offset,
                align: 0,
                target: wasm_encoder::MemArgTarget::Memory(0),
                ordering: None,
            });
        chunk_offset += 8;
    }
    for byte in chunks.remainder() {
        instructions
            .local_get(base_local)
            .i32_const(i32::from(*byte))
            .i32_store8(wasm_encoder::MemArg {
                offset: chunk_offset,
                align: 0,
                target: wasm_encoder::MemArgTarget::Memory(0),
                ordering: None,
            });
        chunk_offset += 1;
    }
}

/// Returns the name of the Wasm module from which to import the functions that send messages on
/// the interface with the given hash.
fn interface_module_name(hash: &[u8; 32]) -> String {
    let mut name = String::from("interface-");
    for byte in hash {
        for nibble in [byte >> 4, byte & 0xf] {
            name.push(char::from_digit(u32::from(nibble), 16).unwrap_or_else(|| unreachable!()));
        }
    }
    name
}

/// Returns the [`wasm_encoder::MemArg`] of an access to the linear memory 0 with the given
/// offset and no alignment hint.
fn mem_arg(offset: u64) -> wasm_encoder::MemArg {
    wasm_encoder::MemArg {
        offset,
        align: 0,
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    }
}

/// Appends to `instructions` instructions that push the identifier of the requests sent by the
/// current thread.
///
/// If the memory is shared, `scratch_global` must be the global that contains the address of the
/// scratch buffer of the thread, which must have been allocated before the instructions are executed.
/// This address is different for each thread. The identifier is its bitwise negation, as this is
/// unlikely to be an identifier that the program itself uses. It is always superior to 65535, and its
/// CBOR encoding thus always has 5 bytes.
///
/// If the memory isn't shared, `scratch_global` must be `None`, and the identifier is always 0.
fn write_request_id(
    instructions: &mut wasm_encoder::InstructionSink<'_>,
    scratch_global: Option<u32>,
) {
    match scratch_global {
        Some(scratch_global) => {
            instructions
                .global_get(scratch_global)
                .i32_const(-1)
                .i32_xor();
        }
        None => {
            instructions.i32_const(0);
        }
    }
}

/// Appends to `instructions` instructions that trap if the linear memory 0, at the address
/// found in the local whose index is `base_local`, doesn't start with `bytes`.
fn check_bytes(
    instructions: &mut wasm_encoder::InstructionSink<'_>,
    base_local: u32,
    bytes: &[u8],
) {
    instructions.i32_const(0);
    for (offset, byte) in (0u64..).zip(bytes) {
        instructions
            .local_get(base_local)
            .i32_load8_u(mem_arg(offset))
            .i32_const(i32::from(*byte))
            .i32_ne()
            .i32_or();
    }
    instructions
        .if_(wasm_encoder::BlockType::Empty)
        .unreachable()
        .end();
}

/// Error code of an event in the implementation of `poll_oneoff`.
enum PollEventError {
    /// Always the same value.
    Constant(i32),
    /// `ENOTSUP` (58) if the clock of the subscription is a CPU time clock, and `EINVAL` (28)
    /// otherwise.
    InvalidClock,
    /// Returned by the virtual filesystem. See [`filesystem::Filesystem::prepare_function`] and
    /// [`filesystem::Filesystem::poll_function`].
    Descriptor {
        prepare_function: u32,
        poll_function: u32,
    },
}

/// Appends to `instructions` instructions that write an event in the implementation of
/// `poll_oneoff`, using the locals described there.
fn write_poll_event(instructions: &mut wasm_encoder::InstructionSink<'_>, error: PollEventError) {
    // An event consists in the user data of the subscription (`u64`) at offset 0, the error
    // code (`u16`) at offset 8, the type of the event (`u8`, the same as the tag of the
    // subscription) at offset 10, and the size and flags of the file descriptor events,
    // which are always 0 here, at offsets 16 and 24. The padding is filled with zeroes.
    instructions
        .local_get(1)
        .local_get(6)
        .i32_const(32)
        .i32_mul()
        .i32_add()
        .local_tee(9)
        .local_get(5)
        .i64_load(mem_arg(0))
        .i64_store(mem_arg(0))
        .local_get(9);
    match error {
        PollEventError::Constant(error) => {
            instructions.i32_const(error);
        }
        PollEventError::Descriptor {
            prepare_function,
            poll_function,
        } => {
            // The file descriptor is at the same offset in all the versions of WASI.
            // TODO: report the number of bytes that can be read
            instructions
                .call(prepare_function)
                .local_get(5)
                .i32_load(mem_arg(16))
                .call(poll_function);
        }
        PollEventError::InvalidClock => {
            instructions
                .i32_const(58)
                .i32_const(28)
                .local_get(8)
                .i32_const(4)
                .i32_lt_u()
                .select();
        }
    }
    instructions
        .local_get(7)
        .i32_const(16)
        .i32_shl()
        .i32_or()
        .i64_extend_i32_u()
        .i64_store(mem_arg(8))
        .local_get(9)
        .i64_const(0)
        .i64_store(mem_arg(16))
        .local_get(9)
        .i64_const(0)
        .i64_store(mem_arg(24))
        .local_get(6)
        .i32_const(1)
        .i32_add()
        .local_set(6);
}

/// Appends to `instructions` instructions that calculate, in the implementation of
/// `poll_oneoff`, the timeout of the current clock subscription relative to now, using the
/// locals described there. Absolute timeouts are converted using the current time of the
/// clock, which is read only once per call to `poll_oneoff`.
fn write_poll_relative_timeout(
    instructions: &mut wasm_encoder::InstructionSink<'_>,
    timeout_offset: u64,
    flags_offset: u64,
    monotonic_now_function: u32,
    realtime_now_function: u32,
) {
    // Bit 0 of the flags indicates an absolute timeout. Clock 1 is the monotonic clock, and
    // clock 0 the realtime clock.
    instructions
        .local_get(5)
        .i64_load(mem_arg(timeout_offset))
        .local_set(13)
        .local_get(5)
        .i32_load16_u(mem_arg(flags_offset))
        .i32_const(1)
        .i32_and()
        .if_(wasm_encoder::BlockType::Empty)
        .local_get(8)
        .if_(wasm_encoder::BlockType::Result(wasm_encoder::ValType::I64))
        .local_get(11)
        .i32_eqz()
        .if_(wasm_encoder::BlockType::Empty)
        .call(monotonic_now_function)
        .local_set(16)
        .i32_const(1)
        .local_set(11)
        .end()
        .local_get(16)
        .else_()
        .local_get(10)
        .i32_eqz()
        .if_(wasm_encoder::BlockType::Empty)
        .call(realtime_now_function)
        .local_set(15)
        .i32_const(1)
        .local_set(10)
        .end()
        .local_get(15)
        .end()
        .local_set(14)
        .local_get(13)
        .local_get(14)
        .i64_sub()
        .i64_const(0)
        .local_get(13)
        .local_get(14)
        .i64_gt_u()
        .select()
        .local_set(13)
        .end();
}

#[cfg(test)]
mod tests;
