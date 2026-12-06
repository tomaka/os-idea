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
//! - The functions defined by the original module, in the same order as in the original
//!   module.
//! - The functions that replace the WASI functions, in the same order as their imports in the
//!   original module.
//!
//! All the references to a function (calls, exports, element segments, names in the `name`
//! custom section, etc.) are updated accordingly.
//!
//! The following WASI functions are implemented without using any Redshirt interface:
//!
//! - `sched_yield` does nothing and returns success.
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
//! If the signature of one of the functions above isn't the one expected, if the module
//! doesn't have a 32-bit linear memory while the function needs to write to memory, or if
//! `cabi_realloc` is required but isn't exported with the expected signature, the body of the
//! replacement function consists in an `unreachable` instruction. The body of the functions
//! replacing all the other WASI functions also currently consists in an `unreachable`
//! instruction.
//!
//! Additionally, if the module exports a function named `_start`, which is what WASI programs
//! export as their entry point, and doesn't export anything named `main`, then the function
//! named `_start` is also exported under the name `main`, which is the entry point of
//! Redshirt programs.
//!
//! Custom sections other than `name`, `producers`, and `target_features` are removed, as
//! they might refer to function indices or code offsets that are no longer valid (for
//! example DWARF debug information).

#![no_std]

extern crate alloc;

use alloc::{borrow::ToOwned as _, string::String, vec, vec::Vec};
use core::{convert::Infallible, fmt};
use wasm_encoder::reencode::{self, Reencode};

/// Rewrites the given Wasm module that uses WASI so that it uses Redshirt interfaces instead.
///
/// `args` and `env` are the command line arguments and the environment variables (as name and
/// value) that the program sees. They are embedded in the rewritten module. The first argument
/// is, by convention, the name of the program.
///
/// See the documentation of the crate for details.
pub fn rewrite(wasm: &[u8], args: &[&str], env: &[(&str, &str)]) -> Result<Vec<u8>, Error> {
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
    // `Some(true)` if the first memory of the module is a 64-bit memory.
    let mut first_memory_is_64 = None;
    // Function index of the export named `cabi_realloc`.
    let mut cabi_realloc_export = None;
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload.map_err(Error::InvalidWasm)? {
            wasmparser::Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(Error::InvalidWasm)?;
                    let is_wasi = import.module == "wasi_snapshot_preview1"
                        || import.module == "wasi_unstable"
                        || import.module.starts_with("wasi:");
                    match (import.ty, is_wasi) {
                        (
                            wasmparser::TypeRef::Func(type_index)
                            | wasmparser::TypeRef::FuncExact(type_index),
                            true,
                        ) => {
                            function_imports_are_wasi.push(true);
                            functions_types_indices.push(type_index);
                            wasi_imports.push(WasiImport {
                                module: import.module,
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
                            first_memory_is_64.get_or_insert(ty.memory64);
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
            wasmparser::Payload::MemorySection(section) => {
                for memory in section {
                    first_memory_is_64.get_or_insert(memory.map_err(Error::InvalidWasm)?.memory64);
                }
            }
            wasmparser::Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(Error::InvalidWasm)?;
                    match (export.name, export.kind) {
                        ("_start", wasmparser::ExternalKind::Func) => {
                            start_export = Some(export.index);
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

    // The validator guarantees that the number of functions is way below `u32::MAX`, so
    // none of the additions below can overflow.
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
    let mut next_kept_import = 0;
    let mut next_replacement = num_kept_imports + num_defined_functions;
    for is_wasi in function_imports_are_wasi {
        if is_wasi {
            function_indices.push(next_replacement);
            next_replacement += 1;
        } else {
            function_indices.push(next_kept_import);
            next_kept_import += 1;
        }
    }
    function_indices.extend((0..num_defined_functions).map(|index| num_kept_imports + index));

    // Generate the body of each replacement function.
    let has_memory32 = first_memory_is_64 == Some(false);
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

        // Name of the WASI module, without the version for WASI preview 2 and later. The
        // functions of WASI preview 0 that are implemented below have the same ABI as their
        // equivalent in WASI preview 1.
        let module = if import.module == "wasi_unstable" {
            "wasi_snapshot_preview1"
        } else {
            import
                .module
                .split_once('@')
                .map_or(import.module, |(module, _)| module)
        };

        // The functions of `wasi:cli/environment` use two locals. The other functions don't
        // use any local beyond their parameters.
        let mut function = wasm_encoder::Function::new_with_locals_types(core::iter::repeat_n(
            wasm_encoder::ValType::I32,
            if module == "wasi:cli/environment" {
                2
            } else {
                0
            },
        ));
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
                // Success.
                instructions.i32_const(0);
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
            ("wasi_snapshot_preview1", "clock_time_get" | "poll_oneoff", ..) => {
                // TODO: implement using the Redshirt timer interface
                instructions.unreachable();
            }
            ("wasi:clocks/monotonic-clock" | "wasi:clocks/wall-clock", ..) => {
                // TODO: implement using the Redshirt timer interface
                instructions.unreachable();
            }
            _ => {
                // TODO: implement using the appropriate Redshirt interfaces
                instructions.unreachable();
            }
        }

        instructions.end();
        replacement_functions.push(function);
    }

    let mut rewriter = Rewriter {
        wasi_imports,
        replacement_functions,
        function_indices,
        main_export: start_export.filter(|_| !has_main_export),
        function_section_emitted: false,
        code_section_emitted: false,
    };

    let mut module = wasm_encoder::Module::new();
    rewriter
        .parse_core_module(&mut module, wasmparser::Parser::new(0), wasm)
        .map_err(Error::Reencode)?;
    Ok(module.finish())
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
            Error::Reencode(err) => write!(f, "failed to re-encode the Wasm module: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::InvalidWasm(err) => Some(err),
            Error::Component | Error::NonFunctionWasiImport { .. } | Error::InvalidArgsOrEnv => {
                None
            }
            Error::Reencode(err) => Some(err),
        }
    }
}

/// Function imported from WASI by the original module.
struct WasiImport<'a> {
    /// Wasm module name of the import, such as `wasi_snapshot_preview1`.
    module: &'a str,
    /// Name of the import, such as `fd_write`.
    name: &'a str,
    /// Index of the type of the function, which is the same in the original and the
    /// rewritten modules.
    type_index: u32,
}

/// Implementation of [`Reencode`] that performs the rewriting.
struct Rewriter<'a> {
    /// List of all the WASI functions imported by the original module, in the order of the
    /// imports.
    wasi_imports: Vec<WasiImport<'a>>,
    /// Body of the function that replaces each element of [`Rewriter::wasi_imports`].
    replacement_functions: Vec<wasm_encoder::Function>,
    /// For each function index of the original module, the corresponding function index in
    /// the rewritten module.
    function_indices: Vec<u32>,
    /// If `Some`, a function export named `main` must be added for the function with this
    /// index in the original module.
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
            self.parse_import(imports, import)?;
        }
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
        self.code_section_emitted = true;
        Ok(())
    }

    fn parse_export_section(
        &mut self,
        exports: &mut wasm_encoder::ExportSection,
        section: wasmparser::ExportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_export_section(self, exports, section)?;
        if let Some(main_export) = self.main_export {
            let index = self.function_index(main_export)?;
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

    fn intersperse_section_hook(
        &mut self,
        module: &mut wasm_encoder::Module,
        _after: Option<wasm_encoder::SectionId>,
        before: Option<wasm_encoder::SectionId>,
    ) -> Result<(), reencode::Error> {
        // If the original module doesn't have any function or code section, they must be
        // added in order to hold the replacement functions.
        if self.wasi_imports.is_empty() {
            return Ok(());
        }

        if !self.function_section_emitted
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
            module.section(&functions);
            self.function_section_emitted = true;
        }

        if !self.code_section_emitted
            && matches!(before, None | Some(wasm_encoder::SectionId::Data))
        {
            let mut code = wasm_encoder::CodeSection::new();
            for function in &self.replacement_functions {
                code.function(function);
            }
            module.section(&code);
            self.code_section_emitted = true;
        }

        Ok(())
    }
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

#[cfg(test)]
mod tests;
