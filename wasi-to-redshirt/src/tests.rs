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
        let kept_imports = input_imports
            .iter()
            .filter(|(module, ..)| !is_wasi_module(module))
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
            expected_added_imports.push(("interface", "wait_for_message"));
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
        /// Messages waiting to be delivered by `wait_for_message`.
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

                    // Randomly deliver messages that must be ignored before the response:
                    // notifications, and responses to requests with other identifiers.
                    state.rng_state ^= state.rng_state << 13;
                    state.rng_state ^= state.rng_state >> 7;
                    state.rng_state ^= state.rng_state << 17;
                    for (kind, id) in [(0u8, 0xf6u8), (2, 7), (1, 0)]
                        .into_iter()
                        .filter(|(kind, _)| (state.rng_state >> kind) & 1 == 1)
                        .chain([(2, 0)])
                    {
                        let mut message = vec![0x58, 0x20];
                        message.extend_from_slice(&[0xab; 32]);
                        message.extend_from_slice(&[kind, id]);
                        if let 0 | 1 = kind {
                            // Interface that the message has been sent on.
                            message.extend_from_slice(&[0x58, 0x20]);
                            message.extend_from_slice(&[0xcd; 32]);
                        }
                        // Use all the possible encodings of the length of the byte string.
                        let len = response.len();
                        match (state.rng_state >> 8) % 4 {
                            0 => {
                                message.push(0x40 | u8::try_from(len).unwrap_or_else(|_| panic!()))
                            }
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
                    }
                },
            )
            .unwrap_or_else(|err| panic!("{err}"));
    }
    linker
        .func_wrap(
            "interface",
            "wait_for_message",
            |mut caller: wasmi::Caller<'_, State>, ptr: i32, len: i32| -> i32 {
                let memory = caller
                    .get_export("memory")
                    .and_then(wasmi::Extern::into_memory)
                    .unwrap_or_else(|| panic!());
                // A message is always available, as the program only waits after sending a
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

    // Export `random_get` so that the test can call it after the rewriting. The first module
    // also exports the function that receives the messages that `random_get` isn't waiting
    // for, which forwards them to the test.
    let inputs = [
        (
            true,
            &wat_to_wasm::wat_to_wasm!(
                r#"(module
                    (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
                    (import "env" "foreign_message" (func $foreign_message (param i32 i32)))
                    (memory (export "memory") 4)
                    (export "random_get" (func $random_get))
                    (export "redshirt_wasi_foreign_message" (func $foreign_message))
                )"#
            )[..],
        ),
        (
            false,
            &wat_to_wasm::wat_to_wasm!(
                r#"(module
                    (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
                    (import "env" "foreign_message" (func $foreign_message (param i32 i32)))
                    (memory (export "memory") 4)
                    (export "random_get" (func $random_get))
                    (export "unrelated" (func $foreign_message))
                )"#
            )[..],
        ),
    ];

    /// State of the fake handler of the interface.
    #[derive(Default)]
    struct State {
        /// State of the random number generator.
        rng_state: u64,
        /// Number of bytes that the current call to `random_get` still has to obtain.
        remaining: usize,
        /// Bytes that the current call to `random_get` is expected to write.
        expected: Vec<u8>,
        /// Messages waiting to be delivered by `wait_for_message`.
        messages: std::collections::VecDeque<Vec<u8>>,
        /// Messages that aren't the response to a request, in the order in which they have
        /// been pushed to `messages`.
        foreign_delivered: Vec<Vec<u8>>,
        /// Messages passed to the function exported by the module.
        foreign_received: Vec<Vec<u8>>,
    }

    let mut num_foreign_messages = 0;
    let mut num_multiple_requests = 0;

    for (has_foreign_message_export, input) in inputs {
        let output = super::rewrite(input, &[], &[]).unwrap_or_else(|err| panic!("{err}"));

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

                    // Randomly deliver messages that aren't the response before the response:
                    // notifications, requests, and responses to requests with other identifiers.
                    for (kind, id) in [(0u8, 0xf6u8), (2, 7), (1, 0)]
                        .into_iter()
                        .filter(|(kind, _)| (state.rng_state >> kind) & 1 == 1)
                        .chain([(2, 0)])
                    {
                        let mut message = vec![0x58, 0x20];
                        message.extend_from_slice(&[0xab; 32]);
                        message.extend_from_slice(&[kind, id]);
                        if let 0 | 1 = kind {
                            // Interface that the message has been sent on.
                            message.extend_from_slice(&[0x58, 0x20]);
                            message.extend_from_slice(&[0xcd; 32]);
                        }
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
                        if (kind, id) != (2, 0) {
                            state.foreign_delivered.push(message.clone());
                        }
                        state.messages.push_back(message);
                    }
                },
            )
            .unwrap_or_else(|err| panic!("{err}"));
        linker
            .func_wrap(
                "interface",
                "wait_for_message",
                |mut caller: wasmi::Caller<'_, State>, ptr: i32, len: i32| -> i32 {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    // A message is always available, as the program only waits after sending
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
        linker
            .func_wrap(
                "env",
                "foreign_message",
                |mut caller: wasmi::Caller<'_, State>, ptr: i32, len: i32| {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    let mut message =
                        vec![0; usize::try_from(len.cast_unsigned()).unwrap_or_else(|_| panic!())];
                    memory
                        .read(
                            &caller,
                            usize::try_from(ptr.cast_unsigned()).unwrap_or_else(|_| panic!()),
                            &mut message,
                        )
                        .unwrap_or_else(|err| panic!("{err}"));
                    caller.data_mut().foreign_received.push(message);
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
            let ptr = usize::try_from(rng_state >> 32).unwrap_or_else(|_| panic!())
                % (4 * 65536 - len + 1);

            memory.data_mut(&mut store)[..4 * 65536].fill(0xee);
            {
                let state = store.data_mut();
                state.remaining = len;
                state.expected.clear();
                state.foreign_delivered.clear();
                state.foreign_received.clear();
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

            // The other messages are passed to the exported function, in order.
            if has_foreign_message_export {
                assert_eq!(state.foreign_received, state.foreign_delivered);
                num_foreign_messages += state.foreign_received.len();
            } else {
                assert!(state.foreign_received.is_empty());
            }
            if len > 32768 {
                num_multiple_requests += 1;
            }
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_foreign_messages >= 100, "{num_foreign_messages}");
    assert!(num_multiple_requests >= 100, "{num_multiple_requests}");
}
