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
            (import "wasi_snapshot_preview1" "random_get" (func (param i32 i32) (result i32)))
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

    // Same, but for modules whose memory is shared.
    let available_imports_threads = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi" "thread-spawn" (func (param i32) (result i32)))
            (import "wasi_snapshot_preview1" "clock_time_get" (func (param i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "poll_oneoff" (func (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "random_get" (func (param i32 i32) (result i32)))
            (import "env" "foo" (func (param i64) (result i64)))
            (import "env" "shared_memory" (memory 1 5 shared))
            (import "env" "global" (global i32))
        )"#
    );

    let is_wasi_module = |module: &str| {
        module == "wasi"
            || module == "wasi_snapshot_preview1"
            || module == "wasi_unstable"
            || module.starts_with("wasi:")
    };

    let mut rng_state = 0x2545_f491_4f6c_dd1du64;
    let mut num_with_wasi_imports = 0;
    let mut num_with_shared_memory = 0;

    for iteration in 0..1000 {
        let random_bytes = (0..4096)
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                rng_state.to_le_bytes()[0]
            })
            .collect::<Vec<u8>>();

        let config = wasm_smith::Config {
            available_imports: Some(if iteration % 2 == 0 {
                available_imports.to_vec()
            } else {
                available_imports_threads.to_vec()
            }),
            max_imports: 20,
            max_memories: 1,
            threads_enabled: true,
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

        if input_imports
            .iter()
            .any(|(_, name, _)| name == "shared_memory")
        {
            num_with_shared_memory += 1;
        }

        // The non-WASI imports are kept in the same order, and the WASI ones are removed, as well
        // as the shared memory, which the output defines instead.
        let kept_imports = input_imports
            .iter()
            .filter(|(module, name, _)| !is_wasi_module(module) && name != "shared_memory")
            .collect::<Vec<_>>();
        assert_eq!(
            kept_imports,
            output_imports[..kept_imports.len()]
                .iter()
                .collect::<Vec<_>>()
        );
        // The imports used to send messages on Redshirt interfaces are added after them.
        let added_imports = output_imports[kept_imports.len()..]
            .iter()
            .map(|(module, name, _)| (module.as_str(), name.as_str()))
            .collect::<Vec<_>>();
        let timer_module = super::interface_module_name(&super::timer_interface::timer::HASH);
        let realtime_clock_module =
            super::interface_module_name(&super::realtime_clock_interface::realtime_clock::HASH);
        let random_module = super::interface_module_name(&super::random_interface::random::HASH);
        let uses_timer = added_imports.contains(&(timer_module.as_str(), "request"));
        let uses_realtime_clock =
            added_imports.contains(&(realtime_clock_module.as_str(), "request"));
        let uses_random = added_imports.contains(&(random_module.as_str(), "request"));
        let mut expected_added_imports = Vec::new();
        if uses_timer || uses_realtime_clock || uses_random {
            expected_added_imports.push(("interface", "wait_for_response"));
        }
        if uses_timer {
            expected_added_imports.push((timer_module.as_str(), "request"));
        }
        if uses_realtime_clock {
            expected_added_imports.push((realtime_clock_module.as_str(), "request"));
        }
        if uses_random {
            expected_added_imports.push((random_module.as_str(), "request"));
        }
        assert_eq!(added_imports, expected_added_imports);
        // Each WASI import is replaced with a defined function, and helper functions are added
        // if Redshirt interfaces are used.
        let num_helpers = if added_imports.is_empty() {
            0
        } else {
            3 + 2 * usize::from(uses_timer) + usize::from(uses_realtime_clock)
        };
        assert_eq!(
            input_num_functions + added_imports.len() + num_helpers,
            *output_num_functions
        );
        // Generated modules never export `_start`, so the exports are unchanged.
        assert_eq!(input_exports, output_exports);
    }

    // Make sure that the test is meaningful.
    assert!(num_with_wasi_imports >= 100, "{num_with_wasi_imports}");
    assert!(num_with_shared_memory >= 100, "{num_with_shared_memory}");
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
  (type $fd_write (;0;) (func (param i32 i32 i32 i32) (result i32)))
  (type (;1;) (func))
  (type (;2;) (func (result i32)))
  (import "env" "foo" (func $foo (;0;) (type 1)))
  (table (;0;) 2 funcref)
  (memory (;0;) 1)
  (export "_start" (func $start))
  (export "fd_write" (func $fd_write))
  (export "main" (func $start))
  (elem (;0;) (i32.const 0) func $fd_write $start)
  (func $start (;1;) (type 1)
    call $foo
    call $sched_yield
    drop
    i32.const 1
    i32.const 0
    i32.const 1
    i32.const 8
    call $fd_write
    drop
  )
  (func $fd_write (;2;) (type $fd_write) (param i32 i32 i32 i32) (result i32)
    unreachable
  )
  (func $sched_yield (;3;) (type 2) (result i32)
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

#[test]
fn execute_clocks_fuzz() {
    use super::{realtime_clock_interface::realtime_clock, timer_interface::timer};

    // Exports the WASI functions that are implemented using the `timer` and `realtime-clock`
    // interfaces, so that the test can call them after the rewriting.
    let input = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi_snapshot_preview1" "clock_time_get" (func $clock_time_get (param i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll_oneoff_p1 (param i32 i32 i32 i32) (result i32)))
            (import "wasi_unstable" "poll_oneoff" (func $poll_oneoff_p0 (param i32 i32 i32 i32) (result i32)))
            (import "wasi:clocks/monotonic-clock@0.2.0" "now" (func $monotonic_now (result i64)))
            (import "wasi:clocks/wall-clock@0.2.0" "now" (func $wall_now (param i32)))
            (memory (export "memory") 1)
            (export "clock_time_get" (func $clock_time_get))
            (export "poll_oneoff_p1" (func $poll_oneoff_p1))
            (export "poll_oneoff_p0" (func $poll_oneoff_p0))
            (export "monotonic_now" (func $monotonic_now))
            (export "wall_now" (func $wall_now))
        )"#
    );

    let output = super::rewrite(&input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));

    /// State of the fake handlers of the interfaces.
    #[derive(Default)]
    struct State {
        /// State of the random number generator.
        rng_state: u64,
        /// Value returned by `monotonic-now`.
        monotonic: u64,
        /// Value returned by `realtime-now`.
        realtime: u64,
        /// Number of `monotonic-now` and `realtime-now` requests received.
        num_now_requests: [usize; 2],
        /// Durations of the `wake-up-in` requests received.
        wake_up_in_requests: Vec<u64>,
        /// Responses waiting to be delivered by `wait_for_response`.
        messages: std::collections::VecDeque<Vec<u8>>,
    }

    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, &output).unwrap_or_else(|err| panic!("{err}"));
    let mut store = wasmi::Store::new(
        &engine,
        State {
            rng_state: 0x6a09_e667_f3bc_c908,
            ..State::default()
        },
    );
    let mut linker = wasmi::Linker::<State>::new(&engine);
    for interface in [timer::HASH, realtime_clock::HASH] {
        linker
            .func_wrap(
                &super::interface_module_name(&interface),
                "request",
                move |mut caller: wasmi::Caller<'_, State>, id: i32, ptr: i32, len: i32| {
                    assert_eq!(id, 0);
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    let mut request =
                        vec![0; usize::try_from(len.cast_unsigned()).unwrap_or_else(|_| panic!())];
                    memory
                        .read(
                            &caller,
                            usize::try_from(ptr.cast_unsigned()).unwrap_or_else(|_| panic!()),
                            &mut request,
                        )
                        .unwrap_or_else(|err| panic!("{err}"));

                    let state = caller.data_mut();
                    let mut response = Vec::new();
                    if interface == timer::HASH {
                        if let Ok(timer::WakeUpInRequest {
                            tag: (),
                            nanoseconds,
                        }) = timer::WakeUpInRequest::decode(&request)
                        {
                            state.wake_up_in_requests.push(nanoseconds);
                            timer::WakeUpInResponse { tag: () }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                        } else {
                            let Ok(timer::MonotonicNowRequest { tag: () }) =
                                timer::MonotonicNowRequest::decode(&request)
                            else {
                                panic!()
                            };
                            state.num_now_requests[0] += 1;
                            timer::MonotonicNowResponse {
                                tag: (),
                                nanoseconds: state.monotonic,
                            }
                            .encode_into(|bytes| response.extend_from_slice(bytes));
                        }
                    } else {
                        let Ok(realtime_clock::RealtimeNowRequest { tag: () }) =
                            realtime_clock::RealtimeNowRequest::decode(&request)
                        else {
                            panic!()
                        };
                        state.num_now_requests[1] += 1;
                        realtime_clock::RealtimeNowResponse {
                            tag: (),
                            nanoseconds: state.realtime,
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    }

                    state.rng_state ^= state.rng_state << 13;
                    state.rng_state ^= state.rng_state >> 7;
                    state.rng_state ^= state.rng_state << 17;
                    let mut message = vec![0x58, 0x20];
                    message.extend_from_slice(&[0xab; 32]);
                    message.extend_from_slice(&[2, 0]);
                    // Use all the possible encodings of the length of the byte string.
                    let len = response.len();
                    match (state.rng_state >> 8) % 4 {
                        0 => message.push(0x40 | u8::try_from(len).unwrap_or_else(|_| panic!())),
                        1 => message.extend_from_slice(&[
                            0x58,
                            u8::try_from(len).unwrap_or_else(|_| panic!()),
                        ]),
                        2 => {
                            message.push(0x59);
                            message.extend_from_slice(
                                &u16::try_from(len)
                                    .unwrap_or_else(|_| panic!())
                                    .to_be_bytes(),
                            );
                        }
                        _ => {
                            message.push(0x5a);
                            message.extend_from_slice(
                                &u32::try_from(len)
                                    .unwrap_or_else(|_| panic!())
                                    .to_be_bytes(),
                            );
                        }
                    }
                    message.extend_from_slice(&response);
                    state.messages.push_back(message);
                },
            )
            .unwrap_or_else(|err| panic!("{err}"));
    }
    linker
        .func_wrap(
            "interface",
            "wait_for_response",
            |mut caller: wasmi::Caller<'_, State>, id: i32, ptr: i32, len: i32| -> i32 {
                assert_eq!(id, 0);
                let memory = caller
                    .get_export("memory")
                    .and_then(wasmi::Extern::into_memory)
                    .unwrap_or_else(|| panic!());
                // A response is always available, as the program only waits after sending a
                // request.
                let message = caller
                    .data_mut()
                    .messages
                    .pop_front()
                    .unwrap_or_else(|| panic!());
                assert!(message.len() <= usize::try_from(len).unwrap_or_else(|_| panic!()));
                memory
                    .write(
                        &mut caller,
                        usize::try_from(ptr.cast_unsigned()).unwrap_or_else(|_| panic!()),
                        &message,
                    )
                    .unwrap_or_else(|err| panic!("{err}"));
                i32::try_from(message.len()).unwrap_or_else(|_| panic!())
            },
        )
        .unwrap_or_else(|err| panic!("{err}"));
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .unwrap_or_else(|err| panic!("{err}"));
    let memory = instance
        .get_memory(&store, "memory")
        .unwrap_or_else(|| panic!());

    let mut rng_state = 0xbb67_ae85_84ca_a73bu64;
    let mut num_waits = 0;
    for _ in 0..2000 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let random = rng_state;

        // Times close to the offset between TAI and UTC, in order to test the saturation.
        let monotonic = random % 100_000_000_000;
        let realtime = random.rotate_left(17) % 100_000_000_000;
        let utc = realtime.saturating_sub(37_000_000_000);
        {
            let state = store.data_mut();
            state.monotonic = monotonic;
            state.realtime = realtime;
            state.num_now_requests = [0, 0];
            state.wake_up_in_requests.clear();
        }

        match random % 4 {
            0 => {
                let clock = i32::try_from((random >> 40) % 6).unwrap_or_else(|_| panic!());
                memory.data_mut(&mut store)[100..108].fill(0xff);
                let errno = instance
                    .get_typed_func::<(i32, i64, i32), i32>(&store, "clock_time_get")
                    .unwrap_or_else(|err| panic!("{err}"))
                    .call(&mut store, (clock, 1000, 100))
                    .unwrap_or_else(|err| panic!("{err}"));
                let (expected_errno, expected_value) = match clock {
                    0 => (0, Some(utc)),
                    1 => (0, Some(monotonic)),
                    2 | 3 => (58, None),
                    _ => (28, None),
                };
                assert_eq!(errno, expected_errno);
                if let Some(expected_value) = expected_value {
                    assert_eq!(memory.data(&store)[100..108], expected_value.to_le_bytes());
                }
            }
            1 => {
                let value = instance
                    .get_typed_func::<(), i64>(&store, "monotonic_now")
                    .unwrap_or_else(|err| panic!("{err}"))
                    .call(&mut store, ())
                    .unwrap_or_else(|err| panic!("{err}"));
                assert_eq!(value.cast_unsigned(), monotonic);
            }
            2 => {
                memory.data_mut(&mut store)[200..212].fill(0xff);
                instance
                    .get_typed_func::<i32, ()>(&store, "wall_now")
                    .unwrap_or_else(|err| panic!("{err}"))
                    .call(&mut store, 200)
                    .unwrap_or_else(|err| panic!("{err}"));
                assert_eq!(
                    memory.data(&store)[200..208],
                    (utc / 1_000_000_000).to_le_bytes()
                );
                assert_eq!(
                    memory.data(&store)[208..212],
                    u32::try_from(utc % 1_000_000_000)
                        .unwrap_or_else(|_| panic!())
                        .to_le_bytes()
                );
            }
            _ => {
                // Generate random subscriptions, as user data, tag, clock, timeout, and
                // whether the timeout is absolute.
                let is_preview0 = (random >> 2) & 1 == 1;
                let num_subscriptions =
                    usize::try_from((random >> 3) % 6).unwrap_or_else(|_| panic!());
                let mut subscriptions = Vec::new();
                let mut subscriptions_rng = random;
                for _ in 0..num_subscriptions {
                    subscriptions_rng ^= subscriptions_rng << 13;
                    subscriptions_rng ^= subscriptions_rng >> 7;
                    subscriptions_rng ^= subscriptions_rng << 17;
                    let tag = match subscriptions_rng % 32 {
                        0 => 3u8,
                        1..=3 => 1,
                        4..=6 => 2,
                        _ => 0,
                    };
                    let clock = match (subscriptions_rng >> 5) % 16 {
                        0 => 2u32,
                        1 => 3,
                        2 => 4,
                        3..=8 => 0,
                        _ => 1,
                    };
                    let is_absolute = (subscriptions_rng >> 9) & 1 == 1;
                    // Small timeouts, in order to frequently have equal timeouts, and
                    // timeouts close to the current time.
                    let timeout = if is_absolute {
                        (if clock == 0 { utc } else { monotonic })
                            .saturating_add((subscriptions_rng >> 10) % 5)
                            .saturating_sub((subscriptions_rng >> 13) % 5)
                    } else {
                        (subscriptions_rng >> 10) % 5
                    };
                    subscriptions.push((subscriptions_rng >> 20, tag, clock, timeout, is_absolute));
                }

                // Write the subscriptions, filling the rest with random data.
                let (subscription_size, clock_offset) =
                    if is_preview0 { (56, 24) } else { (48, 16) };
                for (index, (user_data, tag, clock, timeout, is_absolute)) in
                    subscriptions.iter().enumerate()
                {
                    let subscription = &mut memory.data_mut(&mut store)
                        [1024 + index * subscription_size..][..subscription_size];
                    subscription.fill(0xcd);
                    subscription[0..8].copy_from_slice(&user_data.to_le_bytes());
                    subscription[8] = *tag;
                    subscription[clock_offset..][..4].copy_from_slice(&clock.to_le_bytes());
                    subscription[clock_offset + 8..][..8].copy_from_slice(&timeout.to_le_bytes());
                    subscription[clock_offset + 24..][..2].copy_from_slice(
                        &if *is_absolute { 0xfffdu16 | 1 } else { 0xfffe }.to_le_bytes(),
                    );
                }
                memory.data_mut(&mut store)[4096..8192].fill(0xee);

                let errno = instance
                    .get_typed_func::<(i32, i32, i32, i32), i32>(
                        &store,
                        if is_preview0 {
                            "poll_oneoff_p0"
                        } else {
                            "poll_oneoff_p1"
                        },
                    )
                    .unwrap_or_else(|err| panic!("{err}"))
                    .call(
                        &mut store,
                        (
                            1024,
                            4096,
                            i32::try_from(num_subscriptions).unwrap_or_else(|_| panic!()),
                            8000,
                        ),
                    )
                    .unwrap_or_else(|err| panic!("{err}"));

                // Each clock is read at most once.
                assert!(store.data().num_now_requests.iter().all(|num| *num <= 1));

                if num_subscriptions == 0 || subscriptions.iter().any(|(_, tag, ..)| *tag >= 3) {
                    assert_eq!(errno, 28);
                    continue;
                }
                assert_eq!(errno, 0);

                // Calculate the expected events, as user data, error, and type.
                let mut expected_events = Vec::new();
                for (user_data, tag, clock, ..) in &subscriptions {
                    match (tag, clock) {
                        (0, 0 | 1) => {}
                        (0, 2 | 3) => expected_events.push((*user_data, 58u16, 0u8)),
                        (0, _) => expected_events.push((*user_data, 28, 0)),
                        _ => expected_events.push((*user_data, 8, *tag)),
                    }
                }
                let relative_timeouts = subscriptions
                    .iter()
                    .filter(|(_, tag, clock, ..)| *tag == 0 && *clock < 2)
                    .map(|(user_data, _, clock, timeout, is_absolute)| {
                        let now = match (is_absolute, clock) {
                            (false, _) => 0,
                            (true, 0) => utc,
                            (true, _) => monotonic,
                        };
                        (*user_data, timeout.saturating_sub(now))
                    })
                    .collect::<Vec<_>>();
                let threshold = if expected_events.is_empty() {
                    let shortest = relative_timeouts
                        .iter()
                        .map(|(_, timeout)| *timeout)
                        .min()
                        .unwrap_or_else(|| panic!());
                    assert_eq!(store.data().wake_up_in_requests, [shortest]);
                    num_waits += 1;
                    shortest
                } else {
                    assert!(store.data().wake_up_in_requests.is_empty());
                    0
                };
                expected_events.extend(
                    relative_timeouts
                        .iter()
                        .filter(|(_, timeout)| *timeout <= threshold)
                        .map(|(user_data, _)| (*user_data, 0, 0)),
                );

                let data = memory.data(&store);
                assert_eq!(
                    data[8000..8004],
                    u32::try_from(expected_events.len())
                        .unwrap_or_else(|_| panic!())
                        .to_le_bytes()
                );
                for (index, (user_data, error, event_type)) in expected_events.iter().enumerate() {
                    let event = &data[4096 + index * 32..][..32];
                    assert_eq!(event[0..8], user_data.to_le_bytes());
                    assert_eq!(event[8..10], error.to_le_bytes());
                    assert_eq!(event[10], *event_type);
                    assert!(event[11..32].iter().all(|byte| *byte == 0));
                }
                // Nothing is written after the events.
                assert!(
                    data[4096 + expected_events.len() * 32..8000]
                        .iter()
                        .all(|byte| *byte == 0xee)
                );
            }
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_waits >= 50, "{num_waits}");
}

#[test]
fn execute_random_fuzz() {
    use super::random_interface::random;

    // Export `random_get` so that the test can call it after the rewriting.
    let input = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (memory (export "memory") 4)
            (export "random_get" (func $random_get))
        )"#
    );

    /// State of the fake handler of the interface.
    #[derive(Default)]
    struct State {
        /// State of the random number generator.
        rng_state: u64,
        /// Number of bytes that the current call to `random_get` still has to obtain.
        remaining: usize,
        /// Bytes that the current call to `random_get` is expected to write.
        expected: Vec<u8>,
        /// Responses waiting to be delivered by `wait_for_response`.
        messages: std::collections::VecDeque<Vec<u8>>,
    }

    let mut num_multiple_requests = 0;

    let output = super::rewrite(&input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));

    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, &output).unwrap_or_else(|err| panic!("{err}"));
    let mut store = wasmi::Store::new(
        &engine,
        State {
            rng_state: 0x3c6e_f372_fe94_f82b,
            ..State::default()
        },
    );
    let mut linker = wasmi::Linker::<State>::new(&engine);
    linker
        .func_wrap(
            &super::interface_module_name(&random::HASH),
            "request",
            |mut caller: wasmi::Caller<'_, State>, id: i32, ptr: i32, len: i32| {
                assert_eq!(id, 0);
                let memory = caller
                    .get_export("memory")
                    .and_then(wasmi::Extern::into_memory)
                    .unwrap_or_else(|| panic!());
                let mut request =
                    vec![0; usize::try_from(len.cast_unsigned()).unwrap_or_else(|_| panic!())];
                memory
                    .read(
                        &caller,
                        usize::try_from(ptr.cast_unsigned()).unwrap_or_else(|_| panic!()),
                        &mut request,
                    )
                    .unwrap_or_else(|err| panic!("{err}"));
                let Ok(random::GenerateRequest { tag: (), length }) =
                    random::GenerateRequest::decode(&request)
                else {
                    panic!()
                };
                let length = usize::try_from(length).unwrap_or_else(|_| panic!());

                // Each request asks for as many bytes as possible, and for more than
                // necessary if that isn't many.
                let state = caller.data_mut();
                let used = state.remaining.min(32768);
                assert!(used >= 1);
                assert_eq!(length, used.max(256));
                state.remaining -= used;

                let data = (0..length)
                    .map(|_| {
                        state.rng_state ^= state.rng_state << 13;
                        state.rng_state ^= state.rng_state >> 7;
                        state.rng_state ^= state.rng_state << 17;
                        state.rng_state.to_le_bytes()[0]
                    })
                    .collect::<Vec<u8>>();
                state.expected.extend_from_slice(&data[..used]);
                let mut response = Vec::new();
                random::GenerateResponse {
                    tag: (),
                    data: &data,
                }
                .encode_into(|bytes| response.extend_from_slice(bytes));

                let mut message = vec![0x58, 0x20];
                message.extend_from_slice(&[0xab; 32]);
                message.extend_from_slice(&[2, 0]);
                // Use all the possible encodings of the length of the byte string.
                if (state.rng_state >> 8) & 1 == 0 {
                    message.push(0x59);
                    message.extend_from_slice(
                        &u16::try_from(response.len())
                            .unwrap_or_else(|_| panic!())
                            .to_be_bytes(),
                    );
                } else {
                    message.push(0x5a);
                    message.extend_from_slice(
                        &u32::try_from(response.len())
                            .unwrap_or_else(|_| panic!())
                            .to_be_bytes(),
                    );
                }
                message.extend_from_slice(&response);
                state.messages.push_back(message);
            },
        )
        .unwrap_or_else(|err| panic!("{err}"));
    linker
        .func_wrap(
            "interface",
            "wait_for_response",
            |mut caller: wasmi::Caller<'_, State>, id: i32, ptr: i32, len: i32| -> i32 {
                assert_eq!(id, 0);
                let memory = caller
                    .get_export("memory")
                    .and_then(wasmi::Extern::into_memory)
                    .unwrap_or_else(|| panic!());
                // A response is always available, as the program only waits after sending
                // a request.
                let message = caller
                    .data_mut()
                    .messages
                    .pop_front()
                    .unwrap_or_else(|| panic!());
                assert!(message.len() <= usize::try_from(len).unwrap_or_else(|_| panic!()));
                memory
                    .write(
                        &mut caller,
                        usize::try_from(ptr.cast_unsigned()).unwrap_or_else(|_| panic!()),
                        &message,
                    )
                    .unwrap_or_else(|err| panic!("{err}"));
                i32::try_from(message.len()).unwrap_or_else(|_| panic!())
            },
        )
        .unwrap_or_else(|err| panic!("{err}"));
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .unwrap_or_else(|err| panic!("{err}"));
    let memory = instance
        .get_memory(&store, "memory")
        .unwrap_or_else(|| panic!());

    let mut rng_state = 0xa54f_f53a_5f1d_36f1u64;
    for _ in 0..300 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        // Lengths around the thresholds of the implementation are more likely.
        let len = usize::try_from(match rng_state % 8 {
            0 => 0,
            1 => (rng_state >> 8) % 24,
            2 => 250 + (rng_state >> 8) % 12,
            3 => 32760 + (rng_state >> 8) % 16,
            4 => 65530 + (rng_state >> 8) % 16,
            5 => (rng_state >> 8) % 2000,
            _ => (rng_state >> 8) % 200_000,
        })
        .unwrap_or_else(|_| panic!());
        // The memory of the module is 4 pages before the rewritten module grows it.
        let ptr =
            usize::try_from(rng_state >> 32).unwrap_or_else(|_| panic!()) % (4 * 65536 - len + 1);

        memory.data_mut(&mut store)[..4 * 65536].fill(0xee);
        {
            let state = store.data_mut();
            state.remaining = len;
            state.expected.clear();
        }

        let errno = instance
            .get_typed_func::<(i32, i32), i32>(&store, "random_get")
            .unwrap_or_else(|err| panic!("{err}"))
            .call(
                &mut store,
                (
                    i32::try_from(ptr).unwrap_or_else(|_| panic!()),
                    i32::try_from(len).unwrap_or_else(|_| panic!()),
                ),
            )
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(errno, 0);

        // The buffer, and only the buffer, has been filled with the bytes of the
        // responses.
        let state = store.data();
        assert_eq!(state.remaining, 0);
        assert!(state.messages.is_empty());
        let data = &memory.data(&store)[..4 * 65536];
        assert!(data[..ptr].iter().all(|byte| *byte == 0xee));
        assert_eq!(data[ptr..ptr + len], state.expected[..]);
        assert!(data[ptr + len..].iter().all(|byte| *byte == 0xee));

        if len > 32768 {
            num_multiple_requests += 1;
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_multiple_requests >= 100, "{num_multiple_requests}");
}

/// Converts a module that uses threads into an equivalent one that doesn't, provided that it is only
/// executed by a single core and never waits with an atomic instruction. This is necessary as `wasmi`
/// doesn't support threads.
#[derive(Default)]
struct WithoutAtomics {
    /// For each type index, the number of parameters.
    num_params: Vec<u32>,
    /// Types of the functions whose body hasn't been converted yet.
    functions: std::collections::VecDeque<u32>,
}

impl wasm_encoder::reencode::Reencode for WithoutAtomics {
    type Error = core::convert::Infallible;

    fn memory_type(
        &mut self,
        mut memory_ty: wasmparser::MemoryType,
    ) -> Result<wasm_encoder::MemoryType, wasm_encoder::reencode::Error> {
        memory_ty.shared = false;
        Ok(wasm_encoder::reencode::utils::memory_type(self, memory_ty))
    }

    fn parse_type_section(
        &mut self,
        types: &mut wasm_encoder::TypeSection,
        section: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error> {
        for ty in section.clone().into_iter_err_on_gc_types() {
            self.num_params
                .push(u32::try_from(ty?.params().len()).unwrap_or_else(|_| panic!()));
        }
        wasm_encoder::reencode::utils::parse_type_section(self, types, section)
    }

    fn parse_function_section(
        &mut self,
        functions: &mut wasm_encoder::FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error> {
        for ty in section.clone() {
            self.functions.push_back(ty?);
        }
        wasm_encoder::reencode::utils::parse_function_section(self, functions, section)
    }

    fn parse_function_body(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        func: wasmparser::FunctionBody<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error> {
        let ty = self.functions.pop_front().unwrap_or_else(|| panic!());
        let mut address = self.num_params[usize::try_from(ty).unwrap_or_else(|_| panic!())];
        let mut locals = Vec::new();
        for local in func.get_locals_reader()? {
            let (count, ty) = local?;
            address += count;
            locals.push((count, self.val_type(ty)?));
        }
        // Address, value, and expected value.
        locals.push((3, wasm_encoder::ValType::I32));
        let mut function = wasm_encoder::Function::new(locals);
        for operator in func.get_operators_reader()? {
            let operator = operator?;
            let mut instructions = function.instructions();
            match operator {
                wasmparser::Operator::I32AtomicLoad { memarg } => {
                    instructions.i32_load(super::mem_arg(memarg.offset));
                }
                wasmparser::Operator::I32AtomicRmwAdd { memarg } => {
                    let memarg = super::mem_arg(memarg.offset);
                    instructions
                        .local_set(address + 1)
                        .local_tee(address)
                        .i32_load(memarg)
                        .local_get(address)
                        .local_get(address)
                        .i32_load(memarg)
                        .local_get(address + 1)
                        .i32_add()
                        .i32_store(memarg);
                }
                wasmparser::Operator::I32AtomicRmwXchg { memarg } => {
                    let memarg = super::mem_arg(memarg.offset);
                    instructions
                        .local_set(address + 1)
                        .local_tee(address)
                        .i32_load(memarg)
                        .local_get(address)
                        .local_get(address + 1)
                        .i32_store(memarg);
                }
                wasmparser::Operator::I32AtomicRmwCmpxchg { memarg } => {
                    let memarg = super::mem_arg(memarg.offset);
                    instructions
                        .local_set(address + 1)
                        .local_set(address + 2)
                        .local_tee(address)
                        .i32_load(memarg)
                        .local_get(address)
                        .local_get(address + 1)
                        .local_get(address)
                        .i32_load(memarg)
                        .local_get(address)
                        .i32_load(memarg)
                        .local_get(address + 2)
                        .i32_eq()
                        .select()
                        .i32_store(memarg);
                }
                wasmparser::Operator::MemoryAtomicNotify { .. } => {
                    instructions.drop().drop().i32_const(0);
                }
                wasmparser::Operator::I64AtomicLoad { .. }
                | wasmparser::Operator::I64AtomicLoad32U { .. }
                | wasmparser::Operator::MemoryAtomicWait32 { .. }
                | wasmparser::Operator::MemoryAtomicWait64 { .. } => {
                    instructions.unreachable();
                }
                _ => {
                    function.instruction(&self.instruction(operator)?);
                }
            }
        }
        code.function(&function);
        Ok(())
    }
}

/// Generates random programs that wait in random places, and compares their behavior with and without
/// the scheduler.
#[test]
fn threads_suspend_fuzz() {
    use super::timer_interface::timer;
    use wasm_encoder::reencode::Reencode as _;

    let available_imports = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (import "wasi" "thread-spawn" (func (param i32) (result i32)))
            (import "wasi:clocks/monotonic-clock" "now" (func (result i64)))
            (import "env" "log" (func (param i32 i64 f32 f64) (result i64 i32)))
        )"#
    );
    let exports = wat_to_wasm::wat_to_wasm!(
        r#"(module
            (func (export "_start"))
            (func (export "wasi_thread_start") (param i32 i32))
        )"#
    );

    /// State of the host.
    #[derive(Default)]
    struct State {
        memory: Option<wasmi::Memory>,
        /// Parameters passed to `log`, and `None` for each call to `now`.
        trace: Vec<Option<(i32, i64, u32, u64)>>,
        /// Messages to return from `wait_for_message`.
        messages: std::collections::VecDeque<Vec<u8>>,
    }

    /// Generates the body of a function. The functions that wasm-smith generates contain a lot of code
    /// that is never executed, contrary to these.
    struct Generator<'a> {
        rng_state: &'a mut u64,
        function: wasm_encoder::Function,
        /// Parameters then other local variables of the function.
        locals: Vec<wasm_encoder::ValType>,
        /// Values that the current block has pushed on the operand stack.
        stack: Vec<wasm_encoder::ValType>,
        /// For each label, the types of the values that a branch must provide.
        labels: Vec<Vec<wasm_encoder::ValType>>,
        /// Signature of all the functions, starting with index 3.
        signatures: &'a [[Vec<wasm_encoder::ValType>; 2]],
    }

    impl Generator<'_> {
        /// Returns a random value inferior to `max`.
        fn random(&mut self, max: usize) -> usize {
            *self.rng_state ^= *self.rng_state << 13;
            *self.rng_state ^= *self.rng_state >> 7;
            *self.rng_state ^= *self.rng_state << 17;
            usize::try_from(*self.rng_state >> 32).unwrap_or_else(|_| panic!()) % max
        }

        /// Pushes a random value of the given type.
        fn push(&mut self, ty: wasm_encoder::ValType) {
            let value = u8::try_from(self.random(100)).unwrap_or_else(|_| panic!());
            let locals = (0u32..)
                .zip(&self.locals)
                .filter(|(_, local)| **local == ty)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let local = locals[self.random(locals.len())];
            let is_const = self.random(4) == 0;
            let mut instructions = self.function.instructions();
            match ty {
                _ if !is_const => instructions.local_get(local),
                wasm_encoder::ValType::I32 => instructions.i32_const(value.into()),
                wasm_encoder::ValType::I64 => instructions.i64_const(value.into()),
                wasm_encoder::ValType::F32 => instructions.f32_const(f32::from(value).into()),
                wasm_encoder::ValType::F64 => instructions.f64_const(f64::from(value).into()),
                wasm_encoder::ValType::V128 => instructions.v128_const(value.into()),
                wasm_encoder::ValType::Ref(_) => panic!(),
            };
            self.stack.push(ty);
        }

        /// Pops a value and writes it to a random local variable.
        fn pop(&mut self) {
            let ty = self.stack.pop().unwrap_or_else(|| panic!());
            let locals = (0u32..)
                .zip(&self.locals)
                .filter(|(_, local)| **local == ty)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let local = locals[self.random(locals.len())];
            self.function.instructions().local_set(local);
        }

        /// Pushes a random boolean.
        fn condition(&mut self) {
            self.push(wasm_encoder::ValType::I32);
            self.function.instructions().i32_const(1).i32_and();
            self.stack.pop();
        }

        /// Generates instructions that end with only the given values on the operand stack.
        fn instructions(&mut self, depth: usize, results: &[wasm_encoder::ValType]) {
            for _ in 0..self.random(12) {
                match self.random(16) {
                    0..3 => {
                        let types = [
                            wasm_encoder::ValType::I32,
                            wasm_encoder::ValType::I64,
                            wasm_encoder::ValType::F32,
                            wasm_encoder::ValType::F64,
                            wasm_encoder::ValType::V128,
                        ];
                        let ty = types[self.random(types.len())];
                        self.push(ty);
                    }
                    3 if !self.stack.is_empty() => self.pop(),
                    4 => {
                        self.push(wasm_encoder::ValType::I32);
                        self.push(wasm_encoder::ValType::I32);
                        self.function.instructions().i32_add();
                        self.stack.pop();
                    }
                    5 | 6 => {
                        self.function.instructions().call(1);
                        self.stack.push(wasm_encoder::ValType::I64);
                    }
                    7 => {
                        self.function.instructions().call(1).i32_wrap_i64();
                        self.stack.push(wasm_encoder::ValType::I32);
                    }
                    8 => {
                        // `log`, which reveals the content of the local variables.
                        self.push(wasm_encoder::ValType::I32);
                        self.push(wasm_encoder::ValType::I64);
                        self.push(wasm_encoder::ValType::V128);
                        self.function.instructions().i64x2_extract_lane(0).i64_add();
                        self.stack.pop();
                        self.push(wasm_encoder::ValType::F32);
                        self.push(wasm_encoder::ValType::F64);
                        self.function.instructions().call(2);
                        self.stack.truncate(self.stack.len() - 4);
                        self.stack
                            .extend([wasm_encoder::ValType::I64, wasm_encoder::ValType::I32]);
                    }
                    9 | 10 => {
                        let index = self.random(self.signatures.len());
                        let [params, results] = &self.signatures[index];
                        for ty in params {
                            self.push(*ty);
                        }
                        let index = u32::try_from(index).unwrap_or_else(|_| panic!());
                        if self.random(2) == 0 {
                            self.function.instructions().call(3 + index);
                        } else {
                            // The type of each function has the same index as the function, and the
                            // table contains the functions in order.
                            self.function
                                .instructions()
                                .i32_const(index.cast_signed())
                                .call_indirect(0, 3 + index);
                        }
                        self.stack.truncate(self.stack.len() - params.len());
                        self.stack.extend(results);
                    }
                    kind @ 11..14 if depth < 5 => {
                        // The type of the blocks is the one of a random function.
                        let index = self.random(self.signatures.len());
                        let [params, results] = &self.signatures[index];
                        for ty in params {
                            self.push(*ty);
                        }
                        let ty = wasm_encoder::BlockType::FunctionType(
                            3 + u32::try_from(index).unwrap_or_else(|_| panic!()),
                        );
                        if kind == 13 {
                            self.condition();
                        }
                        let below = self.stack.len() - params.len();
                        let block_stack = self.stack.split_off(below);
                        let below = core::mem::replace(&mut self.stack, block_stack.clone());
                        match kind {
                            11 => {
                                self.function.instructions().block(ty);
                                self.labels.push(results.clone());
                                self.instructions(depth + 1, results);
                            }
                            12 => {
                                self.function.instructions().loop_(ty);
                                self.labels.push(params.clone());
                                self.instructions(depth + 1, params);
                                self.function
                                    .instructions()
                                    .global_get(0)
                                    .i32_const(1)
                                    .i32_sub()
                                    .global_set(0)
                                    .global_get(0)
                                    .i32_const(0)
                                    .i32_gt_s()
                                    .br_if(0);
                                self.instructions(depth + 1, results);
                            }
                            _ => {
                                self.function.instructions().if_(ty);
                                self.labels.push(results.clone());
                                self.instructions(depth + 1, results);
                                self.function.instructions().else_();
                                self.stack = block_stack;
                                self.instructions(depth + 1, results);
                            }
                        }
                        self.function.instructions().end();
                        self.labels.pop();
                        self.stack = below;
                        self.stack.extend(results);
                    }
                    kind @ 14..16 => {
                        // Branching to a loop without decreasing the fuel could loop forever.
                        self.function
                            .instructions()
                            .global_get(0)
                            .i32_const(1)
                            .i32_sub()
                            .global_set(0)
                            .global_get(0)
                            .i32_const(0)
                            .i32_gt_s()
                            .if_(wasm_encoder::BlockType::Empty);
                        self.labels.push(Vec::new());
                        let label = self.random(self.labels.len());
                        let types = self.labels[self.labels.len() - 1 - label].clone();
                        let below = core::mem::take(&mut self.stack);
                        for ty in &types {
                            self.push(*ty);
                        }
                        let label = u32::try_from(label).unwrap_or_else(|_| panic!());
                        if kind == 14 {
                            self.condition();
                            self.function.instructions().br_if(label);
                            while !self.stack.is_empty() {
                                self.pop();
                            }
                        } else {
                            let labels = (0u32..)
                                .zip(self.labels.iter().rev())
                                .filter(|(_, other)| **other == types)
                                .map(|(label, _)| label)
                                .collect::<Vec<_>>();
                            self.condition();
                            self.function.instructions().br_table(labels, label);
                            // Code that can't be reached.
                            self.function.instructions().call(1).drop();
                        }
                        self.function.instructions().end();
                        self.labels.pop();
                        self.stack = below;
                    }
                    _ => {}
                }
            }
            while !self.stack.is_empty() {
                self.pop();
            }
            for ty in results {
                self.push(*ty);
            }
        }
    }

    let mut rng_state = 0x2545_f491_4f6c_dd1du64;
    let mut num_suspends = 0;
    let mut num_completed = 0;
    for iteration in 0..120 {
        let random_bytes = (0..8192)
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                rng_state.to_le_bytes()[0]
            })
            .collect::<Vec<u8>>();
        let config = wasm_smith::Config {
            available_imports: Some(available_imports.to_vec()),
            exports: Some(exports.to_vec()),
            min_imports: 3,
            max_imports: 6,
            max_memories: 0,
            // Memory instructions can't be compared, as the scheduler modifies the memory.
            allowed_instructions: wasm_smith::InstructionKinds::new(&[
                wasm_smith::InstructionKind::Numeric,
                wasm_smith::InstructionKind::Vector,
                wasm_smith::InstructionKind::Parametric,
                wasm_smith::InstructionKind::Variable,
                wasm_smith::InstructionKind::Control,
            ]),
            reference_types_enabled: false,
            gc_enabled: false,
            exceptions_enabled: false,
            tail_call_enabled: false,
            relaxed_simd_enabled: false,
            memory64_enabled: false,
            wide_arithmetic_enabled: false,
            compact_imports_enabled: false,
            max_table_elements: 100,
            min_funcs: 3,
            max_funcs: 8,
            disallow_traps: true,
            ..wasm_smith::Config::default()
        };
        let Ok(mut input_module) =
            wasm_smith::Module::new(config, &mut arbitrary::Unstructured::new(&random_bytes))
        else {
            continue;
        };
        input_module
            .ensure_termination(1000)
            .unwrap_or_else(|err| panic!("{err}"));
        let mut input = input_module.to_bytes();
        if iteration % 2 == 0 {
            let types = [
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I64,
                wasm_encoder::ValType::F32,
                wasm_encoder::ValType::F64,
                wasm_encoder::ValType::V128,
            ];
            // The first two functions are `_start` and `wasi_thread_start`.
            let mut signatures = vec![
                [vec![], vec![]],
                [vec![wasm_encoder::ValType::I32; 2], vec![]],
            ];
            for _ in 0..4 {
                signatures.push([(); 2].map(|()| {
                    rng_state ^= rng_state << 13;
                    rng_state ^= rng_state >> 7;
                    rng_state ^= rng_state << 17;
                    rng_state.to_le_bytes()[1..][..usize::from(rng_state.to_le_bytes()[0] % 4)]
                        .iter()
                        .map(|n| types[usize::from(*n) % types.len()])
                        .collect::<Vec<_>>()
                }));
            }

            let mut type_section = wasm_encoder::TypeSection::new();
            type_section
                .ty()
                .function([wasm_encoder::ValType::I32], [wasm_encoder::ValType::I32]);
            type_section.ty().function([], [wasm_encoder::ValType::I64]);
            type_section.ty().function(
                [
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::F32,
                    wasm_encoder::ValType::F64,
                ],
                [wasm_encoder::ValType::I64, wasm_encoder::ValType::I32],
            );
            let mut imports = wasm_encoder::ImportSection::new();
            for (ty, module, name) in [
                (0, "wasi", "thread-spawn"),
                (1, "wasi:clocks/monotonic-clock", "now"),
                (2, "env", "log"),
            ] {
                imports.import(module, name, wasm_encoder::EntityType::Function(ty));
            }
            let mut functions = wasm_encoder::FunctionSection::new();
            let mut code = wasm_encoder::CodeSection::new();
            for (index, [params, results]) in (3..).zip(&signatures) {
                type_section
                    .ty()
                    .function(params.iter().copied(), results.iter().copied());
                functions.function(index);

                let mut generator = Generator {
                    rng_state: &mut rng_state,
                    function: wasm_encoder::Function::new(types.map(|ty| (2, ty))),
                    locals: params
                        .iter()
                        .copied()
                        .chain(types.iter().flat_map(|ty| [*ty; 2]))
                        .collect::<Vec<_>>(),
                    stack: Vec::new(),
                    labels: vec![results.clone()],
                    signatures: &signatures,
                };
                // Return if there isn't any fuel left, as otherwise the recursion could be infinite.
                generator
                    .function
                    .instructions()
                    .global_get(0)
                    .i32_const(1)
                    .i32_sub()
                    .global_set(0)
                    .global_get(0)
                    .i32_const(0)
                    .i32_le_s()
                    .if_(wasm_encoder::BlockType::Empty);
                for ty in results {
                    generator.push(*ty);
                }
                generator.stack.clear();
                generator.function.instructions().return_().end();
                generator.instructions(0, results);
                generator.function.instructions().end();
                code.function(&generator.function);
            }

            let num_functions = u32::try_from(signatures.len()).unwrap_or_else(|_| panic!());
            let mut module = wasm_encoder::Module::new();
            module
                .section(&type_section)
                .section(&imports)
                .section(&functions)
                .section(
                    wasm_encoder::TableSection::new().table(wasm_encoder::TableType {
                        element_type: wasm_encoder::RefType::FUNCREF,
                        table64: false,
                        minimum: num_functions.into(),
                        maximum: None,
                        shared: false,
                    }),
                )
                .section(wasm_encoder::GlobalSection::new().global(
                    wasm_encoder::GlobalType {
                        val_type: wasm_encoder::ValType::I32,
                        mutable: true,
                        shared: false,
                    },
                    &wasm_encoder::ConstExpr::i32_const(20),
                ))
                .section(
                    wasm_encoder::ExportSection::new()
                        .export("_start", wasm_encoder::ExportKind::Func, 3)
                        .export("wasi_thread_start", wasm_encoder::ExportKind::Func, 4),
                )
                .section(wasm_encoder::ElementSection::new().active(
                    None,
                    &wasm_encoder::ConstExpr::i32_const(0),
                    wasm_encoder::Elements::Functions(
                        (3..3 + num_functions).collect::<Vec<_>>().into(),
                    ),
                ))
                .section(&code);
            input = module.finish();
            wasmparser::Validator::new()
                .validate_all(&input)
                .unwrap_or_else(|err| panic!("{err}"));
        }
        if !input.windows(12).any(|bytes| bytes == b"thread-spawn") {
            // The scheduler isn't added.
            continue;
        }
        // wasm-smith can't be forced to use a shared memory.
        let mut with_memory = wasm_encoder::Module::new();
        {
            /// Adds a shared memory to the module.
            struct AddMemory(bool);
            impl wasm_encoder::reencode::Reencode for AddMemory {
                type Error = core::convert::Infallible;
                fn intersperse_section_hook(
                    &mut self,
                    module: &mut wasm_encoder::Module,
                    _after: Option<wasm_encoder::SectionId>,
                    before: Option<wasm_encoder::SectionId>,
                ) -> Result<(), wasm_encoder::reencode::Error> {
                    // `ensure_termination` guarantees that there is a global section.
                    if before == Some(wasm_encoder::SectionId::Global) && !self.0 {
                        self.0 = true;
                        module.section(wasm_encoder::MemorySection::new().memory(
                            wasm_encoder::MemoryType {
                                minimum: 1,
                                // Not enough for `thread-spawn` to succeed.
                                maximum: Some(10),
                                memory64: false,
                                shared: true,
                                page_size_log2: None,
                            },
                        ));
                    }
                    Ok(())
                }
            }
            AddMemory(false)
                .parse_core_module(&mut with_memory, wasmparser::Parser::new(0), &input)
                .unwrap_or_else(|err| panic!("{err}"));
        }
        let output =
            super::rewrite(&with_memory.finish(), &[], &[]).unwrap_or_else(|err| panic!("{err}"));
        wasmparser::Validator::new()
            .validate_all(&output)
            .unwrap_or_else(|err| panic!("{err}"));
        let mut output_without_atomics = wasm_encoder::Module::new();
        WithoutAtomics::default()
            .parse_core_module(
                &mut output_without_atomics,
                wasmparser::Parser::new(0),
                &output,
            )
            .unwrap_or_else(|err| panic!("{err}"));
        let output = output_without_atomics.finish();
        // `wasmi` can't access a memory that isn't exported, thus the scheduler's memory is found
        // by exporting it.
        let output = {
            /// Exports the memory under the name `test-memory`.
            struct ExportMemory;
            impl wasm_encoder::reencode::Reencode for ExportMemory {
                type Error = core::convert::Infallible;
                fn parse_export_section(
                    &mut self,
                    exports: &mut wasm_encoder::ExportSection,
                    section: wasmparser::ExportSectionReader<'_>,
                ) -> Result<(), wasm_encoder::reencode::Error> {
                    wasm_encoder::reencode::utils::parse_export_section(self, exports, section)?;
                    exports.export("test-memory", wasm_encoder::ExportKind::Memory, 0);
                    Ok(())
                }
            }
            let mut module = wasm_encoder::Module::new();
            ExportMemory
                .parse_core_module(&mut module, wasmparser::Parser::new(0), &output)
                .unwrap_or_else(|err| panic!("{err}"));
            module.finish()
        };

        // Execute the original program, then the rewritten one.
        let mut traces = Vec::new();
        for (wasm, entry_point) in [(&input, "_start"), (&output, "main")] {
            // The rewritten functions use more stack.
            let mut config = wasmi::Config::default();
            config.set_max_recursion_depth(10_000);
            config.set_max_stack_height(1 << 24);
            let engine = wasmi::Engine::new(&config);
            let module = wasmi::Module::new(&engine, wasm).unwrap_or_else(|err| panic!("{err}"));
            let mut store = wasmi::Store::new(&engine, State::default());
            let mut linker = wasmi::Linker::<State>::new(&engine);
            linker
                .func_wrap("wasi", "thread-spawn", |_: i32| -> i32 { -1 })
                .and_then(|linker| {
                    linker.func_wrap(
                        "wasi:clocks/monotonic-clock",
                        "now",
                        |mut caller: wasmi::Caller<'_, State>| -> i64 {
                            let trace = &mut caller.data_mut().trace;
                            trace.push(None);
                            i64::try_from(trace.len()).unwrap_or_else(|_| panic!())
                        },
                    )
                })
                .and_then(|linker| {
                    linker.func_wrap(
                        "env",
                        "log",
                        |mut caller: wasmi::Caller<'_, State>,
                         a: i32,
                         b: i64,
                         c: wasmi::F32,
                         d: wasmi::F64|
                         -> (i64, i32) {
                            let trace = &mut caller.data_mut().trace;
                            trace.push(Some((a, b, c.to_bits(), d.to_bits())));
                            let n = i32::try_from(trace.len()).unwrap_or_else(|_| panic!());
                            (i64::from(n) << 33, n)
                        },
                    )
                })
                .and_then(|linker| {
                    linker.func_wrap(
                        &super::interface_module_name(&timer::HASH),
                        "request",
                        |mut caller: wasmi::Caller<'_, State>, id: i32, ptr: i32, len: i32| {
                            let mut request = vec![0; usize::try_from(len).unwrap()];
                            let state = caller.data();
                            state
                                .memory
                                .unwrap_or_else(|| panic!())
                                .read(&caller, usize::try_from(ptr).unwrap(), &mut request)
                                .unwrap_or_else(|err| panic!("{err}"));
                            let mut message = vec![0x58, 0x20];
                            message.extend_from_slice(&[0xab; 32]);
                            message.extend_from_slice(&[2, 0x1a]);
                            message.extend_from_slice(&id.to_be_bytes());
                            let mut response = Vec::new();
                            let state = caller.data_mut();
                            if timer::MonotonicNowRequest::decode(&request).is_ok() {
                                state.trace.push(None);
                                timer::MonotonicNowResponse {
                                    tag: (),
                                    nanoseconds: u64::try_from(state.trace.len())
                                        .unwrap_or_else(|_| panic!()),
                                }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            } else {
                                assert!(timer::WakeUpInRequest::decode(&request).is_ok());
                                timer::WakeUpInResponse { tag: () }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            message.push(
                                0x40 | u8::try_from(response.len()).unwrap_or_else(|_| panic!()),
                            );
                            message.extend_from_slice(&response);
                            state.messages.push_back(message);
                        },
                    )
                })
                .and_then(|linker| {
                    linker.func_wrap(
                        "interface",
                        "wait_for_message",
                        |mut caller: wasmi::Caller<'_, State>, ptr: i32, len: i32| -> i32 {
                            let state = caller.data_mut();
                            // The program never waits without having sent a request.
                            let message = state.messages.pop_front().unwrap_or_else(|| panic!());
                            let memory = state.memory.unwrap_or_else(|| panic!());
                            assert!(message.len() <= usize::try_from(len).unwrap());
                            memory
                                .write(&mut caller, usize::try_from(ptr).unwrap(), &message)
                                .unwrap_or_else(|err| panic!("{err}"));
                            i32::try_from(message.len()).unwrap_or_else(|_| panic!())
                        },
                    )
                })
                .unwrap_or_else(|err| panic!("{err}"));
            // The start function of the original program can trap.
            let mut has_completed = false;
            if let Ok(instance) = linker.instantiate_and_start(&mut store, &module) {
                store.data_mut().memory = instance.get_memory(&store, "test-memory");
                let entry_point = instance
                    .get_func(&store, entry_point)
                    .unwrap_or_else(|| panic!());
                let params = [wasmi::Val::I32(0)];
                let num_params = entry_point.ty(&store).params().len();
                has_completed = entry_point
                    .call(&mut store, &params[..num_params], &mut [])
                    .is_ok();
            }
            traces.push(core::mem::take(&mut store.data_mut().trace));
            if entry_point == "_start" {
                num_completed += u32::from(has_completed);
            } else {
                // Even when the original program completes, the rewritten program traps.
                assert!(!has_completed);
            }
        }
        num_suspends += traces[0].iter().filter(|entry| entry.is_none()).count();
        assert_eq!(traces[0], traces[1]);
    }

    // Make sure that the test is meaningful.
    assert!(num_suspends >= 5000, "{num_suspends}");
    assert!(num_completed >= 40, "{num_completed}");
}

/// Runs a program whose threads wait for random kinds of messages, with buffers that are sometimes too
/// small, and checks that each message is received exactly once and by a thread that waits for it.
#[test]
fn threads_messages_fuzz() {
    use wasm_encoder::reencode::Reencode as _;

    // Contains four interfaces at address 0, made of a repeated byte. Each of the 4 threads has a
    // buffer of 8192 bytes, starting at 65536.
    let input = wat_to_wasm::wat_to_wasm!(
        r#"(module
          (import "wasi" "thread-spawn" (func $spawn (param i32) (result i32)))
          (import "interface" "wait_for_message"
            (func $wait_for_message (param i32 i32) (result i32)))
          (import "interface" "wait_for_response"
            (func $wait_for_response (param i32 i32 i32) (result i32)))
          (import "interface" "wait_for_interface_message"
            (func $wait_for_interface_message (param i32 i32 i32) (result i32)))
          ;; Returns the kind of messages to wait for, the identifier of the request or address of
          ;; the interface, and the size of the buffer.
          (import "env" "next" (func $next (param i32) (result i32 i32 i32)))
          (import "env" "received" (func $received (param i32 i32 i32)))
          (memory (export "memory") 2 1000 shared)
          (func $run (param $thread i32)
            (local $kind i32) (local $parameter i32) (local $len i32) (local $buffer i32)
            (local.set $buffer (i32.add
              (i32.const 65536) (i32.mul (local.get $thread) (i32.const 8192))))
            (loop $loop
              (call $next (local.get $thread))
              (local.set $len) (local.set $parameter) (local.set $kind)
              (local.get $thread)
              (local.get $buffer)
              (if (result i32) (i32.eqz (local.get $kind))
                (then (call $wait_for_message (local.get $buffer) (local.get $len)))
                (else (if (result i32) (i32.eq (local.get $kind) (i32.const 1))
                  (then (call $wait_for_response
                    (local.get $parameter) (local.get $buffer) (local.get $len)))
                  (else (call $wait_for_interface_message
                    (local.get $parameter) (local.get $buffer) (local.get $len))))))
              (call $received)
              (br $loop)))
          (func (export "wasi_thread_start") (param i32 i32) (call $run (local.get 1)))
          (func (export "_start") (local $n i32)
            (memory.fill (i32.const 0) (i32.const 0xf0) (i32.const 32))
            (memory.fill (i32.const 32) (i32.const 0xf1) (i32.const 32))
            (memory.fill (i32.const 64) (i32.const 0xf2) (i32.const 32))
            (memory.fill (i32.const 96) (i32.const 0xf3) (i32.const 32))
            (loop $next_thread
              (local.set $n (i32.add (local.get $n) (i32.const 1)))
              (drop (call $spawn (local.get $n)))
              (br_if $next_thread (i32.lt_u (local.get $n) (i32.const 3))))
            (call $run (i32.const 0))))"#
    );
    let output = super::rewrite(&input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));
    let mut output_without_atomics = wasm_encoder::Module::new();
    WithoutAtomics::default()
        .parse_core_module(
            &mut output_without_atomics,
            wasmparser::Parser::new(0),
            &output,
        )
        .unwrap_or_else(|err| panic!("{err}"));

    #[derive(Default)]
    struct State {
        rng_state: u64,
        /// Message to deliver at the next call to `wait_for_message`.
        next_message: Option<Vec<u8>>,
        /// Messages that the program has received from the host and that no thread has received yet.
        /// Contains the kind of messages and parameter that match the message.
        messages: Vec<(i32, i32, Vec<u8>)>,
        /// What each thread waits for, in the same format as `next`.
        waiting: [Option<(i32, i32, i32)>; 4],
        /// Sizes of all the messages sent to the program.
        sizes: Vec<i32>,
        /// `true` if a wake-up message has been requested.
        wake_up_requested: bool,
        num_received: usize,
        num_too_small: usize,
    }

    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, output_without_atomics.finish())
        .unwrap_or_else(|err| panic!("{err}"));
    let mut store = wasmi::Store::new(
        &engine,
        State {
            rng_state: 0x6a09_e667_f3bc_c908,
            ..State::default()
        },
    );
    let mut linker = wasmi::Linker::<State>::new(&engine);
    linker
        .func_wrap(
            &super::interface_module_name(&super::timer_interface::timer::HASH),
            "request",
            |mut caller: wasmi::Caller<'_, State>, id: i32, _: i32, _: i32| {
                assert_eq!(id, -2);
                assert!(!caller.data().wake_up_requested);
                caller.data_mut().wake_up_requested = true;
            },
        )
        .and_then(|linker| {
            linker.func_wrap(
                "env",
                "next",
                |mut caller: wasmi::Caller<'_, State>, thread: i32| -> (i32, i32, i32) {
                    let state = caller.data_mut();
                    state.rng_state ^= state.rng_state << 13;
                    state.rng_state ^= state.rng_state >> 7;
                    state.rng_state ^= state.rng_state << 17;
                    let random = state.rng_state.to_le_bytes().map(i32::from);
                    let kind = random[0] % 3;
                    let next = (
                        kind,
                        match kind {
                            0 => 0,
                            // Same values as in `wait_for_message` below.
                            1 => [3, 200, 60000, -1][usize::try_from(random[1] % 4).unwrap()],
                            _ => (random[1] % 4) * 32,
                        },
                        if random[2] % 4 == 0 { random[3] } else { 8192 },
                    );
                    let waiting = &mut state.waiting[usize::try_from(thread).unwrap()];
                    assert!(waiting.is_none());
                    *waiting = Some(next);
                    next
                },
            )
        })
        .and_then(|linker| {
            linker.func_wrap(
                "env",
                "received",
                |mut caller: wasmi::Caller<'_, State>, thread: i32, buffer: i32, len: i32| {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    let mut message = vec![0; usize::try_from(len).unwrap()];
                    memory
                        .read(&caller, usize::try_from(buffer).unwrap(), &mut message)
                        .unwrap_or_else(|err| panic!("{err}"));
                    let state = caller.data_mut();
                    let (kind, parameter, capacity) = state.waiting
                        [usize::try_from(thread).unwrap()]
                    .take()
                    .unwrap_or_else(|| panic!());
                    if len > capacity {
                        // The message might have been received by another thread since then.
                        assert!(state.sizes.contains(&len));
                        state.num_too_small += 1;
                        return;
                    }
                    let index = state
                        .messages
                        .iter()
                        .position(|(_, _, other)| *other == message)
                        .unwrap_or_else(|| panic!());
                    let (message_kind, message_parameter, _) = state.messages.remove(index);
                    assert!(kind == 0 || (kind, parameter) == (message_kind, message_parameter));
                    state.num_received += 1;
                },
            )
        })
        .and_then(|linker| {
            linker.func_wrap(
                "interface",
                "wait_for_message",
                |mut caller: wasmi::Caller<'_, State>,
                 ptr: i32,
                 len: i32|
                 -> Result<i32, wasmi::Error> {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    let state = caller.data_mut();
                    state.rng_state ^= state.rng_state << 13;
                    state.rng_state ^= state.rng_state >> 7;
                    state.rng_state ^= state.rng_state << 17;
                    let random = state.rng_state.to_le_bytes();
                    let wake_up = state.wake_up_requested && random[7].is_multiple_of(2);
                    if !state.wake_up_requested && state.next_message.is_none() {
                        // No thread is ready to run. All the messages that a thread waits for must
                        // consequently have been received.
                        for (kind, parameter, _) in state.waiting.iter().flatten() {
                            assert!(
                                state
                                    .messages
                                    .iter()
                                    .all(|(message_kind, message_parameter, _)| *kind != 0
                                        && (kind, parameter) != (message_kind, message_parameter))
                            );
                        }
                    }
                    if state.num_received >= 20000 {
                        return Err(wasmi::Error::new("end of the test"));
                    }

                    let n = usize::from(random[0] % 4);
                    let id = [3u32, 200, 60000, u32::MAX][n];
                    let mut interface = [0xf0 + random[0] % 4; 32];
                    let message = if let Some(message) = state.next_message.take() {
                        message
                    } else {
                        // The number of messages that have been sent makes each message unique.
                        let mut content = state.sizes.len().to_le_bytes().to_vec();
                        content.resize(
                            if random[1].is_multiple_of(8) {
                                usize::from(random[2]) * 27
                            } else {
                                0
                            }
                            .max(8),
                            random[3],
                        );
                        let mut is_response = false;
                        let kind = match random[4] % 8 {
                            0 => program_mailbox::DeliveryKind::Notification { interface },
                            1 => program_mailbox::DeliveryKind::Request { interface, id },
                            2 => program_mailbox::DeliveryKind::UserConnected,
                            3 => program_mailbox::DeliveryKind::UserTerminated,
                            4 => program_mailbox::DeliveryKind::HandlerTerminated { id },
                            _ => program_mailbox::DeliveryKind::Response { id },
                        };
                        let mut sender = [random[5]; 32];
                        match kind {
                            program_mailbox::DeliveryKind::UserConnected
                            | program_mailbox::DeliveryKind::UserTerminated => {
                                sender[..8].copy_from_slice(&content[..8]);
                                content = core::mem::take(&mut interface).to_vec();
                            }
                            program_mailbox::DeliveryKind::HandlerTerminated { .. } => {
                                sender[..8].copy_from_slice(&content[..8]);
                                content.clear();
                                is_response = true;
                            }
                            program_mailbox::DeliveryKind::Response { .. } => is_response = true,
                            _ => {}
                        }
                        let (kind, sender) = if wake_up {
                            (
                                program_mailbox::DeliveryKind::Response { id: u32::MAX - 1 },
                                [0; 32],
                            )
                        } else {
                            (kind, sender)
                        };
                        let mut message = Vec::new();
                        program_mailbox::Delivery {
                            sender_public_key: &sender,
                            kind,
                            message: &content,
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        if wake_up {
                            state.wake_up_requested = false;
                        } else {
                            state
                                .sizes
                                .push(i32::try_from(message.len()).unwrap_or_else(|_| panic!()));
                            state.messages.push(if is_response {
                                (1, id.cast_signed(), message.clone())
                            } else {
                                (2, i32::try_from(n * 32).unwrap(), message.clone())
                            });
                        }
                        message
                    };

                    let message_len = i32::try_from(message.len()).unwrap_or_else(|_| panic!());
                    if message_len > len {
                        // The same message is returned at the next call.
                        state.next_message = Some(message);
                    } else {
                        memory
                            .write(&mut caller, usize::try_from(ptr).unwrap(), &message)
                            .unwrap_or_else(|err| panic!("{err}"));
                    }
                    Ok(message_len)
                },
            )
        })
        .unwrap_or_else(|err| panic!("{err}"));
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .unwrap_or_else(|err| panic!("{err}"));
    let result = instance
        .get_typed_func::<i32, ()>(&store, "main")
        .and_then(|main| main.call(&mut store, 0));
    let Err(err) = result else { panic!() };
    assert_eq!(alloc::format!("{err}"), "end of the test");
    assert!(store.data().num_too_small >= 100);
}
