// Copyright 2026  Pierre Krieger

#![cfg(test)]

extern crate std;

use alloc::{borrow::ToOwned as _, string::String, vec, vec::Vec};

#[test]
fn rewrite_fuzz() {
    // Functions that the randomly-generated modules can import. Contains WASI functions of
    // every supported version and non-WASI functions.
    let available_imports = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "clock_time_get" (func (param i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "poll_oneoff" (func (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "proc_exit" (func (param i32)))
            (import "wasi_unstable" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (import "wasi_unstable" "sched_yield" (func (result i32)))
            (import "wasi:clocks/monotonic-clock@0.2.0" "now" (func (result i64)))
            (import "wasi:cli/environment@0.2.0" "get-arguments" (func (param i32)))
            (import "interface" "wait_for_message" (func (param i32 i32) (result i32)))
            (import "env" "foo" (func (param i64) (result i64)))
            (import "env" "memory" (memory 1))
            (import "env" "global" (global i32))
        )"#
    );

    let is_wasi_module = |module: &str| {
        module == "wasi_snapshot_preview1"
            || module == "wasi_unstable"
            || module.starts_with("wasi:")
    };

    let mut rng_state = 0x2545_f491_4f6c_dd1du64;
    let mut num_with_wasi_imports = 0;

    for _ in 0..1000 {
        let random_bytes = (0..4096)
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                rng_state.to_le_bytes()[0]
            })
            .collect::<Vec<u8>>();

        let config = wasm_smith::Config {
            available_imports: Some(available_imports.to_vec()),
            max_imports: 20,
            ..wasm_smith::Config::default()
        };
        let Ok(input_module) =
            wasm_smith::Module::new(config, &mut arbitrary::Unstructured::new(&random_bytes))
        else {
            continue;
        };
        let input = input_module.to_bytes();

        let output = super::rewrite(&input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));
        wasmparser::Validator::new()
            .validate_all(&output)
            .unwrap_or_else(|err| panic!("{err}"));

        // Gather the imports, exports, and number of functions of each module.
        let mut summaries = vec![];
        for module in [&input[..], &output[..]] {
            let mut imports = Vec::<(String, String, bool)>::new();
            let mut exports = Vec::<(String, wasmparser::ExternalKind)>::new();
            let mut num_functions = 0usize;
            for payload in wasmparser::Parser::new(0).parse_all(module) {
                match payload.unwrap_or_else(|err| panic!("{err}")) {
                    wasmparser::Payload::ImportSection(section) => {
                        for import in section.into_imports() {
                            let import = import.unwrap_or_else(|err| panic!("{err}"));
                            let is_function = matches!(import.ty, wasmparser::TypeRef::Func(_));
                            if is_function {
                                num_functions += 1;
                            }
                            imports.push((
                                import.module.to_owned(),
                                import.name.to_owned(),
                                is_function,
                            ));
                        }
                    }
                    wasmparser::Payload::FunctionSection(section) => {
                        num_functions +=
                            usize::try_from(section.count()).unwrap_or_else(|_| panic!());
                    }
                    wasmparser::Payload::ExportSection(section) => {
                        for export in section {
                            let export = export.unwrap_or_else(|err| panic!("{err}"));
                            exports.push((export.name.to_owned(), export.kind));
                        }
                    }
                    _ => {}
                }
            }
            summaries.push((imports, exports, num_functions));
        }
        let [
            (input_imports, input_exports, input_num_functions),
            (output_imports, output_exports, output_num_functions),
        ] = &summaries[..]
        else {
            panic!()
        };

        if input_imports
            .iter()
            .any(|(module, ..)| is_wasi_module(module))
        {
            num_with_wasi_imports += 1;
        }

        // The non-WASI imports are kept in the same order, and the WASI ones are removed.
        assert_eq!(
            input_imports
                .iter()
                .filter(|(module, ..)| !is_wasi_module(module))
                .collect::<Vec<_>>(),
            output_imports.iter().collect::<Vec<_>>()
        );
        // Each WASI import is replaced with a defined function.
        assert_eq!(input_num_functions, output_num_functions);
        // Generated modules never export `_start`, so the exports are unchanged.
        assert_eq!(input_exports, output_exports);
    }

    // Make sure that the test is meaningful.
    assert!(num_with_wasi_imports >= 100, "{num_with_wasi_imports}");
}

#[test]
fn rewrite_example() {
    let input = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (type $fd_write (func (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (type $fd_write)))
            (import "env" "foo" (func $foo))
            (import "wasi_unstable" "sched_yield" (func $sched_yield (result i32)))
            (memory 1)
            (table 2 funcref)
            (elem (i32.const 0) $fd_write $start)
            (func $start
                (call $foo)
                (drop (call $sched_yield))
                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
            )
            (export "_start" (func $start))
            (export "fd_write" (func $fd_write))
        )"#
    );

    let output = super::rewrite(&input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));
    let printed = wasmprinter::print_bytes(&output).unwrap_or_else(|err| panic!("{err}"));

    assert_eq!(
        printed,
        r#"(module
  (type (;0;) (func (param i32 i32 i32 i32) (result i32)))
  (type (;1;) (func))
  (type (;2;) (func (result i32)))
  (import "env" "foo" (func (;0;) (type 1)))
  (table (;0;) 2 funcref)
  (memory (;0;) 1)
  (export "_start" (func 1))
  (export "fd_write" (func $fd_write))
  (export "main" (func 1))
  (elem (;0;) (i32.const 0) func $fd_write 1)
  (func (;1;) (type 1)
    call 0
    call 3
    drop
    i32.const 1
    i32.const 0
    i32.const 1
    i32.const 8
    call $fd_write
    drop
  )
  (func $fd_write (;2;) (type 0) (param i32 i32 i32 i32) (result i32)
    unreachable
  )
  (func (;3;) (type 2) (result i32)
    i32.const 0
  )
)
"#
    );

    // Components aren't supported.
    let component = wat_to_wasm::wat_to_wasm!("(component)");
    assert!(matches!(
        super::rewrite(&component, &[], &[]),
        Err(super::Error::Component)
    ));
}

#[test]
fn execute_fuzz() {
    // Exports the WASI functions that are implemented without any Redshirt interface, so that
    // the test can call them after the rewriting.
    let input = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes_get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
            (import "wasi_unstable" "environ_sizes_get" (func $environ_sizes_get (param i32 i32) (result i32)))
            (import "wasi_unstable" "environ_get" (func $environ_get (param i32 i32) (result i32)))
            (import "wasi_unstable" "sched_yield" (func $sched_yield (result i32)))
            (import "wasi_snapshot_preview1" "clock_res_get" (func $clock_res_get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
            (import "wasi:clocks/monotonic-clock@0.2.0" "resolution" (func $monotonic_resolution (result i64)))
            (import "wasi:clocks/wall-clock@0.2.0" "resolution" (func $wall_resolution (param i32)))
            (import "wasi:cli/environment@0.2.0" "get-arguments" (func $get_arguments (param i32)))
            (import "wasi:cli/environment@0.2.0" "get-environment" (func $get_environment (param i32)))
            (import "wasi:cli/environment@0.2.0" "initial-cwd" (func $initial_cwd (param i32)))
            (import "wasi:cli/terminal-stderr@0.2.0" "get-terminal-stderr" (func $get_terminal_stderr (param i32)))
            (import "wasi:cli/exit@0.2.0" "exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            ;; Bump allocator starting at 32768.
            (global $heap (mut i32) (i32.const 32768))
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (local i32)
                (local.set 4 (i32.and
                    (i32.add (global.get $heap) (i32.sub (local.get 2) (i32.const 1)))
                    (i32.sub (i32.const 0) (local.get 2))))
                (global.set $heap (i32.add (local.get 4) (local.get 3)))
                (local.get 4))
            (export "args_sizes_get" (func $args_sizes_get))
            (export "args_get" (func $args_get))
            (export "environ_sizes_get" (func $environ_sizes_get))
            (export "environ_get" (func $environ_get))
            (export "sched_yield" (func $sched_yield))
            (export "clock_res_get" (func $clock_res_get))
            (export "proc_exit" (func $proc_exit))
            (export "monotonic_resolution" (func $monotonic_resolution))
            (export "wall_resolution" (func $wall_resolution))
            (export "get_arguments" (func $get_arguments))
            (export "get_environment" (func $get_environment))
            (export "initial_cwd" (func $initial_cwd))
            (export "get_terminal_stderr" (func $get_terminal_stderr))
            (export "exit" (func $exit))
        )"#
    );

    // Invalid arguments or environment variables are rejected.
    for (args, env) in [
        (&["a\0b"][..], &[][..]),
        (&[][..], &[("a=b", "c")][..]),
        (&[][..], &[("a\0", "c")][..]),
        (&[][..], &[("a", "c\0")][..]),
    ] {
        assert!(matches!(
            super::rewrite(&input, args, env),
            Err(super::Error::InvalidArgsOrEnv)
        ));
    }

    let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..200 {
        // Generate random arguments and environment variables made of characters of various
        // UTF-8 lengths, in order to test all the ways strings are written in memory.
        let mut random_strings = (0..32)
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                let len = usize::try_from(rng_state % 20).unwrap_or_else(|_| panic!());
                (0..len)
                    .map(|index| {
                        ['a', '=', 'é', '€', '🦀', ' '][usize::try_from(
                            (rng_state >> (index * 3)) % 6,
                        )
                        .unwrap_or_else(|_| panic!())]
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>();
        let num_args = usize::try_from(rng_state % 8).unwrap_or_else(|_| panic!());
        let num_env = usize::try_from((rng_state >> 8) % 8).unwrap_or_else(|_| panic!());
        for string in &mut random_strings[num_args..num_args + num_env] {
            *string = string.replace('=', "");
        }
        let args = random_strings[..num_args]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let env = random_strings[num_args..num_args + num_env]
            .iter()
            .zip(&random_strings[16..16 + num_env])
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect::<Vec<_>>();

        let output = super::rewrite(&input, &args, &env).unwrap_or_else(|err| panic!("{err}"));

        let engine = wasmi::Engine::default();
        let module = wasmi::Module::new(&engine, &output).unwrap_or_else(|err| panic!("{err}"));
        let mut store = wasmi::Store::new(&engine, ());
        let instance = wasmi::Linker::<()>::new(&engine)
            .instantiate_and_start(&mut store, &module)
            .unwrap_or_else(|err| panic!("{err}"));
        let memory = instance
            .get_memory(&store, "memory")
            .unwrap_or_else(|| panic!());

        // WASI preview 1 arguments and environment variables.
        for (sizes_get, get, expected) in [
            (
                "args_sizes_get",
                "args_get",
                args.iter()
                    .map(|arg| std::format!("{arg}\0"))
                    .collect::<Vec<_>>(),
            ),
            (
                "environ_sizes_get",
                "environ_get",
                env.iter()
                    .map(|(name, value)| std::format!("{name}={value}\0"))
                    .collect::<Vec<_>>(),
            ),
        ] {
            let errno = instance
                .get_typed_func::<(i32, i32), i32>(&store, sizes_get)
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, (0, 4))
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(errno, 0);
            let data = memory.data(&store);
            assert_eq!(
                u32::from_le_bytes(data[0..4].try_into().unwrap_or_else(|_| panic!())),
                u32::try_from(expected.len()).unwrap_or_else(|_| panic!())
            );
            assert_eq!(
                u32::from_le_bytes(data[4..8].try_into().unwrap_or_else(|_| panic!())),
                u32::try_from(expected.iter().map(String::len).sum::<usize>())
                    .unwrap_or_else(|_| panic!())
            );

            let errno = instance
                .get_typed_func::<(i32, i32), i32>(&store, get)
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, (1024, 8192))
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(errno, 0);
            let data = memory.data(&store);
            let mut expected_pointer = 8192usize;
            for (index, string) in expected.iter().enumerate() {
                let pointer = u32::from_le_bytes(
                    data[1024 + index * 4..][..4]
                        .try_into()
                        .unwrap_or_else(|_| panic!()),
                );
                assert_eq!(
                    usize::try_from(pointer).unwrap_or_else(|_| panic!()),
                    expected_pointer
                );
                assert_eq!(&data[expected_pointer..][..string.len()], string.as_bytes());
                expected_pointer += string.len();
            }
        }

        // WASI preview 2 arguments and environment variables.
        for (function, expected) in [
            (
                "get_arguments",
                args.iter().map(|arg| vec![*arg]).collect::<Vec<_>>(),
            ),
            (
                "get_environment",
                env.iter()
                    .map(|(name, value)| vec![*name, *value])
                    .collect::<Vec<_>>(),
            ),
        ] {
            instance
                .get_typed_func::<i32, ()>(&store, function)
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, 16)
                .unwrap_or_else(|err| panic!("{err}"));
            let data = memory.data(&store);
            let list = usize::try_from(u32::from_le_bytes(
                data[16..20].try_into().unwrap_or_else(|_| panic!()),
            ))
            .unwrap_or_else(|_| panic!());
            assert_eq!(
                u32::from_le_bytes(data[20..24].try_into().unwrap_or_else(|_| panic!())),
                u32::try_from(expected.len()).unwrap_or_else(|_| panic!())
            );
            for (index, string) in expected.iter().flatten().enumerate() {
                let pointer = usize::try_from(u32::from_le_bytes(
                    data[list + index * 8..][..4]
                        .try_into()
                        .unwrap_or_else(|_| panic!()),
                ))
                .unwrap_or_else(|_| panic!());
                let len = usize::try_from(u32::from_le_bytes(
                    data[list + index * 8 + 4..][..4]
                        .try_into()
                        .unwrap_or_else(|_| panic!()),
                ))
                .unwrap_or_else(|_| panic!());
                assert_eq!(&data[pointer..][..len], string.as_bytes());
            }
        }

        // Clock resolutions.
        for (clock, expected_errno) in [(0, 0), (1, 0), (2, 58), (3, 58), (4, 28)] {
            memory.data_mut(&mut store)[100..108].fill(0xff);
            let errno = instance
                .get_typed_func::<(i32, i32), i32>(&store, "clock_res_get")
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, (clock, 100))
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(errno, expected_errno);
            if expected_errno == 0 {
                assert_eq!(memory.data(&store)[100..108], 1u64.to_le_bytes());
            }
        }
        assert_eq!(
            instance
                .get_typed_func::<(), i64>(&store, "monotonic_resolution")
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, ())
                .unwrap_or_else(|err| panic!("{err}")),
            1
        );
        instance
            .get_typed_func::<i32, ()>(&store, "wall_resolution")
            .unwrap_or_else(|err| panic!("{err}"))
            .call(&mut store, 200)
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(memory.data(&store)[200..208], 0u64.to_le_bytes());
        assert_eq!(memory.data(&store)[208..212], 1u32.to_le_bytes());

        // `option::none` is returned.
        for function in ["initial_cwd", "get_terminal_stderr"] {
            memory.data_mut(&mut store)[300] = 0xff;
            instance
                .get_typed_func::<i32, ()>(&store, function)
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, 300)
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(memory.data(&store)[300], 0);
        }

        assert_eq!(
            instance
                .get_typed_func::<(), i32>(&store, "sched_yield")
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, ())
                .unwrap_or_else(|err| panic!("{err}")),
            0
        );

        // Exiting traps.
        for function in ["proc_exit", "exit"] {
            assert!(
                instance
                    .get_typed_func::<i32, ()>(&store, function)
                    .unwrap_or_else(|err| panic!("{err}"))
                    .call(&mut store, 0)
                    .is_err()
            );
        }
    }
}
