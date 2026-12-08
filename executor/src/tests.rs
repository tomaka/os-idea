#![cfg(test)]

use alloc::{collections::VecDeque, vec::Vec};

use crate::test_alloc_mmap::Mmap;
use crate::{
    ExecutorBuilder, InstanceBuilder, InstanceBuilderError, ModuleBuilder,
    RegisterNativeInterfaceError, RunOutcome,
};

/// Instances send requests on an interface implemented natively, and the host answers them in a
/// random order, at random moments, with responses of random sizes. Each instance reports every
/// message it receives back to the host through a notification on a second native interface,
/// which makes it possible to check that each response is delivered exactly once, in order, to
/// the right instance. Also checks that instances waiting for a message don't keep the executor
/// busy, and that the host is notified of each instance using a native interface before any
/// message sent by this instance.
#[test]
fn native_interfaces_random() {
    // The instance sends three requests whose identifiers are 10, 11, and 12, and whose
    // messages are `a`, `bb`, and `ccc`. Then, in a loop, it waits for a message with a buffer
    // that is too small, waits again with a buffer of the right size, and notifies the host of
    // the received message.
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $request (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (memory 1)
          (data (i32.const 0) "abbccc")
          (func (export "main") (local $n i32)
            (call $request (i32.const 10) (i32.const 0) (i32.const 1))
            (call $request (i32.const 11) (i32.const 1) (i32.const 2))
            (call $request (i32.const 12) (i32.const 3) (i32.const 3))
            (loop $next
              (local.set $n (call $wait (i32.const 1024) (i32.const 8)))
              (if (i32.gt_u (local.get $n) (i32.const 8))
                (then (local.set $n (call $wait (i32.const 1024) (local.get $n)))))
              (call $report (i32.const 1024) (local.get $n))
              (br $next))))
        "#
    );

    let Ok(module) = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| ModuleBuilder::new(&wasm, alloc).build())
    else {
        panic!()
    };

    let mut rng_state = 0x2545_f491_4f6c_dd1du64;

    for _ in 0..20 {
        let mut builder = ExecutorBuilder::new();
        assert_eq!(
            builder.register_native_interface([1; 32], [0xaa; 32]),
            Ok(())
        );
        assert_eq!(
            builder.register_native_interface([2; 32], [0xbb; 32]),
            Ok(())
        );
        assert_eq!(
            builder.register_native_interface([1; 32], [0xcc; 32]),
            Err(RegisterNativeInterfaceError::AlreadyRegistered)
        );
        // The same handler can implement multiple interfaces.
        assert_eq!(
            builder.register_native_interface([3; 32], [0xaa; 32]),
            Ok(())
        );
        let executor = builder.build();

        // The public keys of the handlers of native interfaces can't be used by instances.
        assert!(matches!(
            InstanceBuilder::new(
                &module,
                [0xbb; 32],
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write()
            )
            .build(&executor),
            Err(InstanceBuilderError::DuplicatePublicKey)
        ));

        let num_instances = 1 + usize::try_from(rng_state % 16).unwrap_or_else(|_| unreachable!());
        for index in 0..num_instances {
            let public_key = [u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32];
            let Ok(()) = InstanceBuilder::new(
                &module,
                public_key,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            )
            .build(&executor) else {
                panic!()
            };
        }

        // Requests received by the host and not answered yet.
        let mut unanswered = Vec::<([u8; 32], u32)>::new();
        // For each instance, encoded messages that it is expected to report, in order.
        let mut expected_reports =
            hashbrown::HashMap::<[u8; 32], VecDeque<Vec<u8>>, fnv::FnvBuildHasher>::default();
        // Pairs of user and interface reported as connected.
        let mut connected =
            hashbrown::HashSet::<([u8; 32], [u8; 32]), fnv::FnvBuildHasher>::default();
        let mut num_requests = 0usize;
        let mut num_reports = 0usize;

        loop {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;

            let outcome = if !unanswered.is_empty() && rng_state % 4 == 0 {
                None
            } else {
                Some(executor.run())
            };

            match outcome {
                Some(RunOutcome::Ran) => {}
                Some(RunOutcome::NativeUserConnected { interface, user }) => {
                    assert!(interface == [1; 32] || interface == [2; 32]);
                    assert!(connected.insert((user, interface)));
                }
                // The instances never terminate.
                Some(RunOutcome::NativeUserTerminated { .. }) => panic!(),
                Some(RunOutcome::NativeRequest {
                    interface,
                    sender,
                    id,
                    message,
                }) => {
                    assert_eq!(interface, [1; 32]);
                    assert!(connected.contains(&(sender, interface)));
                    let expected: &[u8] = match id {
                        10 => b"a",
                        11 => b"bb",
                        12 => b"ccc",
                        _ => panic!(),
                    };
                    assert_eq!(message, expected);
                    assert!(!unanswered.contains(&(sender, id)));
                    unanswered.push((sender, id));
                    num_requests += 1;
                }
                Some(RunOutcome::NativeNotification {
                    interface,
                    sender,
                    message,
                }) => {
                    assert_eq!(interface, [2; 32]);
                    assert!(connected.contains(&(sender, interface)));
                    let Some(expected) = expected_reports
                        .get_mut(&sender)
                        .and_then(|queue| queue.pop_front())
                    else {
                        panic!()
                    };
                    assert_eq!(message, expected);
                    num_reports += 1;
                }
                Some(RunOutcome::Idle) if unanswered.is_empty() => break,
                Some(RunOutcome::Idle) | None => {
                    let index = usize::try_from((rng_state >> 16) % 1024)
                        .unwrap_or_else(|_| unreachable!())
                        % unanswered.len();
                    let (requester, id) = unanswered.swap_remove(index);

                    let response_len =
                        usize::try_from((rng_state >> 32) % 600).unwrap_or_else(|_| unreachable!());
                    let response = (0..response_len)
                        .map(|n| u8::try_from((n * 7 + response_len) % 256).unwrap_or(0))
                        .collect::<Vec<_>>();

                    // CBOR sequence of the public key of the sender, the kind of message
                    // (response), the identifier of the request, and the response.
                    let mut expected = Vec::new();
                    expected.extend_from_slice(&[0x58, 0x20]);
                    expected.extend_from_slice(&[0xaa; 32]);
                    expected.push(0x02);
                    expected.push(u8::try_from(id).unwrap_or_else(|_| unreachable!()));
                    if let Ok(len @ 0..24) = u8::try_from(response_len) {
                        expected.push(0x40 | len);
                    } else if let Ok(len) = u8::try_from(response_len) {
                        expected.extend_from_slice(&[0x58, len]);
                    } else {
                        let Ok(len) = u16::try_from(response_len) else {
                            panic!()
                        };
                        expected.push(0x59);
                        expected.extend_from_slice(&len.to_be_bytes());
                    }
                    expected.extend_from_slice(&response);
                    expected_reports
                        .entry(requester)
                        .or_default()
                        .push_back(expected);

                    executor.respond_native(&[1; 32], &requester, id, response);
                }
            }
        }

        assert_eq!(connected.len(), num_instances * 2);
        assert_eq!(num_requests, num_instances * 3);
        assert_eq!(num_reports, num_instances * 3);
        assert!(expected_reports.values().all(|queue| queue.is_empty()));
    }
}

/// A handler instance reports to the host, through a notification on a native interface, every
/// message it receives. Users of the handler, whose number and behavior are random, send it a
/// notification then either return from `main` or trap. Some users kill the handler by sending it
/// a large notification. Checks that the handler and the host are notified of each user
/// connecting and terminating, in the right order, and that users sending messages to a handler
/// that has been destroyed don't get stuck.
#[test]
fn interface_users_random() {
    // Waits for messages in a loop and reports them to the host. Traps after reporting a message
    // longer than 100 bytes.
    let handler_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (memory 1)
          (func (export "main") (local $n i32)
            (loop $next
              (local.set $n (call $wait (i32.const 0) (i32.const 1024)))
              (call $report (i32.const 0) (local.get $n))
              (if (i32.gt_u (local.get $n) (i32.const 100)) (then unreachable))
              (br $next))))
        "#
    );
    // Sends `hi` to the handler and to the host, then returns.
    let user_return_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "notification" (func $send (param i32 i32)))
          (import "interface-0303030303030303030303030303030303030303030303030303030303030303"
            "notification" (func $native (param i32 i32)))
          (memory 1)
          (data (i32.const 0) "hi")
          (func (export "main")
            (call $send (i32.const 0) (i32.const 2))
            (call $native (i32.const 0) (i32.const 2))))
        "#
    );
    // Sends `hi` to the handler and to the host, then traps. Also uses the handler's interface
    // through requests, which must not lead to duplicate notifications.
    let user_trap_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "notification" (func $send (param i32 i32)))
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "request" (func $request (param i32 i32 i32)))
          (import "interface-0303030303030303030303030303030303030303030303030303030303030303"
            "notification" (func $native (param i32 i32)))
          (memory 1)
          (data (i32.const 0) "hi")
          (func (export "main")
            (call $send (i32.const 0) (i32.const 2))
            (call $native (i32.const 0) (i32.const 2))
            unreachable))
        "#
    );
    // Sends a 100 bytes notification to the handler, which kills it, then sends `hi` to the
    // host and returns.
    let user_killer_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "notification" (func $send (param i32 i32)))
          (import "interface-0303030303030303030303030303030303030303030303030303030303030303"
            "notification" (func $native (param i32 i32)))
          (memory 1)
          (data (i32.const 0) "hi")
          (func (export "main")
            (call $send (i32.const 0) (i32.const 100))
            (call $native (i32.const 0) (i32.const 2))))
        "#
    );

    let Ok(handler_module) = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| ModuleBuilder::new(&handler_wasm, alloc).build())
    else {
        panic!()
    };
    let user_modules = [
        &user_return_wasm[..],
        &user_trap_wasm[..],
        &user_killer_wasm[..],
    ]
    .map(|wasm| {
        let Ok(module) = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| ModuleBuilder::new(wasm, alloc).build())
        else {
            panic!()
        };
        module
    });

    let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;

    for _ in 0..50 {
        let mut builder = ExecutorBuilder::new();
        assert_eq!(
            builder.register_native_interface([2; 32], [0xaa; 32]),
            Ok(())
        );
        assert_eq!(
            builder.register_native_interface([3; 32], [0xaa; 32]),
            Ok(())
        );
        let executor = builder.build();

        let Ok(()) = InstanceBuilder::new(
            &handler_module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        )
        .build(&executor) else {
            panic!()
        };

        // For each user, index of its module within `user_modules`.
        let mut users = Vec::<([u8; 32], usize)>::new();
        let num_users = 1 + usize::try_from(rng_state % 12).unwrap_or_else(|_| unreachable!());
        for index in 0..num_users {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            let kind = match rng_state % 16 {
                0 => 2,
                n => usize::try_from(n % 2).unwrap_or_else(|_| unreachable!()),
            };
            let public_key = [u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32];
            let mut instance = InstanceBuilder::new(
                &user_modules[kind],
                public_key,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            );
            instance.register_interface_handler([5; 32], [0x80; 32]);
            let Ok(()) = instance.build(&executor) else {
                panic!()
            };
            users.push((public_key, kind));
        }

        // Messages reported by the handler, and native events concerning each user, in order.
        let mut handler_reports = Vec::<Vec<u8>>::new();
        let mut native_events =
            hashbrown::HashMap::<[u8; 32], Vec<u8>, fnv::FnvBuildHasher>::default();
        let mut handler_terminated = false;

        loop {
            match executor.run() {
                RunOutcome::Idle => break,
                RunOutcome::Ran => {}
                RunOutcome::NativeRequest { .. } => panic!(),
                RunOutcome::NativeNotification {
                    interface,
                    sender,
                    message,
                } => {
                    if interface == [2; 32] {
                        assert_eq!(sender, [0x80; 32]);
                        assert!(!handler_terminated);
                        handler_reports.push(message);
                    } else {
                        assert_eq!(interface, [3; 32]);
                        assert_eq!(message, b"hi");
                        native_events.entry(sender).or_default().push(b'n');
                    }
                }
                RunOutcome::NativeUserConnected { interface, user } => {
                    if user == [0x80; 32] {
                        assert_eq!(interface, [2; 32]);
                    } else {
                        assert_eq!(interface, [3; 32]);
                        native_events.entry(user).or_default().push(b'c');
                    }
                }
                RunOutcome::NativeUserTerminated { interface, user } => {
                    if user == [0x80; 32] {
                        assert_eq!(interface, [2; 32]);
                        assert!(!handler_terminated);
                        handler_terminated = true;
                    } else {
                        assert_eq!(interface, [3; 32]);
                        native_events.entry(user).or_default().push(b't');
                    }
                }
            }
        }

        // All the users have terminated, even the ones whose messages were discarded because the
        // handler had been destroyed.
        for (public_key, _) in &users {
            assert_eq!(
                native_events.get(public_key).map(|e| &e[..]),
                Some(&b"cnt"[..])
            );
        }

        // Check the messages reported by the handler. For each user, the handler reports that it
        // connected, then its message, then that it terminated, unless the handler has been
        // killed in the meantime. All the users connect before the handler starts running.
        let mut expected_per_user =
            hashbrown::HashMap::<[u8; 32], VecDeque<Vec<u8>>, fnv::FnvBuildHasher>::default();
        for (public_key, kind) in &users {
            let queue = expected_per_user.entry(*public_key).or_default();
            for message_kind in [3u8, 0, 4] {
                let mut expected = Vec::new();
                expected.extend_from_slice(&[0x58, 0x20]);
                expected.extend_from_slice(public_key);
                expected.push(message_kind);
                expected.push(0xf6);
                match (message_kind, kind) {
                    (0, 2) => {
                        expected.extend_from_slice(&[0x58, 100]);
                        expected.extend_from_slice(b"hi");
                        expected.extend_from_slice(&[0; 98]);
                    }
                    (0, _) => expected.extend_from_slice(b"\x42hi"),
                    _ => {
                        expected.extend_from_slice(&[0x58, 0x20]);
                        expected.extend_from_slice(&[5; 32]);
                    }
                }
                queue.push_back(expected);
            }
        }
        for (index, report) in handler_reports.iter().enumerate() {
            let Some(user) = report.get(2..34) else {
                panic!()
            };
            let Ok(user) = <[u8; 32]>::try_from(user) else {
                panic!()
            };
            let Some(expected) = expected_per_user
                .get_mut(&user)
                .and_then(|queue| queue.pop_front())
            else {
                panic!()
            };
            assert_eq!(*report, expected);
            if index < users.len() {
                assert_eq!(report[34], 3);
            }
        }

        // The handler is killed if and only if it has received a message from a killer.
        let killed = handler_reports.iter().any(|report| report.len() > 100);
        assert_eq!(killed, handler_terminated);
        if !killed {
            assert!(expected_per_user.values().all(|queue| queue.is_empty()));
        }
    }
}
