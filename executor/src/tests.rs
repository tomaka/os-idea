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

/// Users send requests and notifications to a handler whose mailbox has a small random capacity.
/// The host decides at random what each instance does: users send a message, trap, or send
/// requests endlessly, while the handler answers a request or traps. Every message received by an
/// instance is reported to the host. Checks that each request leads to exactly one response or
/// failure of the right kind, that requests that have failed because the handler is overloaded
/// never reach the handler, that the capacity of the mailbox is respected, and that instances
/// that have too many unanswered requests are destroyed.
#[test]
fn mailbox_limits_random() {
    // Both modules ask the host what to do by sending a request on interface 1, and report all
    // the messages they receive on interface 2. The response of the host contains, as
    // little-endian, an action as an `u32` (offset 38 of the message), a request identifier as an
    // `u32` (offset 42), and the public key of a requester (offset 46).

    // Actions: 0 = answer a request, 1 = trap.
    let handler_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $ask (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
          (memory 1)
          (func (export "main") (local $n i32)
            (loop $next
              (call $ask (i32.const 0) (i32.const 0) (i32.const 0))
              (loop $receive
                (local.set $n (call $wait (i32.const 0) (i32.const 16)))
                (local.set $n (call $wait (i32.const 0) (local.get $n)))
                (call $report (i32.const 0) (local.get $n))
                (br_if $receive (i32.ne (i32.load8_u (i32.const 2)) (i32.const 0xaa))))
              (if (i32.load (i32.const 38)) (then unreachable))
              (call $respond (i32.const 46) (i32.load (i32.const 42))
                (i32.const 42) (i32.const 4))
              (br $next))))
        "#
    );
    // Starts by sending a request with the identifier 1. Actions: 0 = send a request to the
    // handler, 1 = send a notification to the handler, 2 = trap, 3 = endlessly send requests on
    // interface 3.
    let user_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $ask (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface-0303030303030303030303030303030303030303030303030303030303030303"
            "request" (func $flood (param i32 i32 i32)))
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "request" (func $request (param i32 i32 i32)))
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "notification" (func $notify (param i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (memory 1)
          (data (i32.const 42) "\01")
          (func (export "main") (local $n i32) (local $action i32)
            (loop $next
              (if (i32.eq (local.get $action) (i32.const 0))
                (then (call $request (i32.load (i32.const 42)) (i32.const 42) (i32.const 4))))
              (if (i32.eq (local.get $action) (i32.const 1))
                (then (call $notify (i32.const 42) (i32.const 4))))
              (if (i32.eq (local.get $action) (i32.const 2)) (then unreachable))
              (if (i32.eq (local.get $action) (i32.const 3))
                (then (loop $endless
                  (call $flood (i32.const 0) (i32.const 0) (i32.const 0))
                  (br $endless))))
              (call $ask (i32.const 0) (i32.const 0) (i32.const 0))
              (loop $receive
                (local.set $n (call $wait (i32.const 0) (i32.const 1024)))
                (call $report (i32.const 0) (local.get $n))
                (br_if $receive (i32.ne (i32.load8_u (i32.const 2)) (i32.const 0xaa))))
              (local.set $action (i32.load (i32.const 38)))
              (br $next))))
        "#
    );

    let [handler_module, user_module] = [&handler_wasm[..], &user_wasm[..]].map(|wasm| {
        let Ok(module) = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| ModuleBuilder::new(wasm, alloc).build())
        else {
            panic!()
        };
        module
    });

    /// Progress of a request sent to the handler, as known by the host.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RequestState {
        /// The user has been told to send the request.
        Sent,
        /// Same as `Sent`, but the handler was already known to have terminated.
        SentAfterTermination,
        /// The handler has reported that it has received the request.
        Received,
        /// The handler has been told to answer the request.
        Answered,
    }

    // Number of times each situation has happened, in order to make sure that they are covered.
    let mut num_responses = 0usize;
    let mut num_overloaded = 0usize;
    let mut num_terminated_after_received = 0usize;
    let mut num_terminated_other = 0usize;
    let mut num_lost_notifications = 0usize;
    let mut num_floods = 0usize;

    let mut rng_state = 0xd1b5_4a32_d192_ed03u64;

    for _ in 0..300 {
        let mut builder = ExecutorBuilder::new();
        for interface in 1..=3 {
            assert_eq!(
                builder.register_native_interface([interface; 32], [0xaa; 32]),
                Ok(())
            );
        }
        let executor = builder.build();

        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let max_incoming_messages =
            usize::try_from(rng_state % 8).unwrap_or_else(|_| unreachable!());
        let max_unanswered_requests =
            usize::try_from(2 + (rng_state >> 8) % 6).unwrap_or_else(|_| unreachable!());
        let num_users =
            usize::try_from(1 + (rng_state >> 16) % 12).unwrap_or_else(|_| unreachable!());
        let handler_can_trap = (rng_state >> 24).is_multiple_of(2);

        let mut handler = InstanceBuilder::new(
            &handler_module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        );
        handler.set_max_incoming_messages(max_incoming_messages);
        // The handler never has more than one unanswered request.
        handler.set_max_unanswered_requests(1);
        let Ok(()) = handler.build(&executor) else {
            panic!()
        };

        let mut requests =
            hashbrown::HashMap::<([u8; 32], u32), RequestState, fnv::FnvBuildHasher>::default();
        for index in 0..num_users {
            let public_key = [u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32];
            let mut user = InstanceBuilder::new(
                &user_module,
                public_key,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            );
            user.register_interface_handler([5; 32], [0x80; 32]);
            user.set_max_unanswered_requests(max_unanswered_requests);
            let Ok(()) = user.build(&executor) else {
                panic!()
            };
            requests.insert((public_key, 1), RequestState::Sent);
        }

        // Instances waiting for the host to tell them what to do.
        let mut asking = Vec::<[u8; 32]>::new();
        // Requests in the state `Received`.
        let mut received = Vec::<([u8; 32], u32)>::new();
        let mut notifications =
            hashbrown::HashSet::<([u8; 32], u32), fnv::FnvBuildHasher>::default();
        // Users that have been told to terminate. For the ones that send requests endlessly,
        // contains the number of requests that they are still expected to send on interface 3
        // before being destroyed.
        let mut terminating =
            hashbrown::HashMap::<[u8; 32], Option<usize>, fnv::FnvBuildHasher>::default();
        let mut terminated = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        let mut handler_told_to_trap = false;
        let mut num_initial_overloaded = 0usize;
        let mut next_id = 2u32;

        loop {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;

            let outcome = if rng_state.is_multiple_of(4) {
                None
            } else {
                Some(executor.run())
            };

            match outcome {
                Some(RunOutcome::Ran | RunOutcome::NativeUserConnected { .. }) => {}
                Some(RunOutcome::NativeRequest {
                    interface, sender, ..
                }) if interface == [1; 32] => asking.push(sender),
                Some(RunOutcome::NativeRequest {
                    interface, sender, ..
                }) => {
                    assert_eq!(interface, [3; 32]);
                    let Some(Some(remaining @ 1..)) = terminating.get_mut(&sender) else {
                        panic!()
                    };
                    *remaining -= 1;
                }
                Some(RunOutcome::NativeUserTerminated { user, .. }) => {
                    if user == [0x80; 32] {
                        assert!(handler_told_to_trap);
                    } else {
                        assert!(matches!(terminating.get(&user), Some(None | Some(0))));
                    }
                    terminated.insert(user);
                }
                Some(RunOutcome::NativeNotification {
                    interface,
                    sender: reporter,
                    message,
                }) => {
                    assert_eq!(interface, [2; 32]);
                    let Some(Ok(sender)) = message.get(2..34).map(<[u8; 32]>::try_from) else {
                        panic!()
                    };
                    // Connections, terminations, and instructions from the host.
                    if matches!(message[34], 3 | 4) || sender == [0xaa; 32] {
                        continue;
                    }
                    let (id, payload) = match message[35..] {
                        [0xf6, ref payload @ ..] => (None, payload),
                        [id @ 0..24, ref payload @ ..] => (Some(u32::from(id)), payload),
                        [0x18, id, ref payload @ ..] => (Some(u32::from(id)), payload),
                        [0x19, high, low, ref payload @ ..] => {
                            (Some(u32::from(u16::from_be_bytes([high, low]))), payload)
                        }
                        _ => panic!(),
                    };
                    // The response or failure might have been delivered before the instruction to
                    // send requests endlessly, in which case it has freed some space.
                    if let 2 | 5 | 6 = message[34]
                        && let Some(Some(remaining)) = terminating.get_mut(&reporter)
                    {
                        *remaining += 1;
                    }
                    match (message[34], id, payload) {
                        (0, None, [0x44, payload @ ..]) => {
                            assert_eq!(reporter, [0x80; 32]);
                            let Ok(payload) = <[u8; 4]>::try_from(payload) else {
                                panic!()
                            };
                            assert!(notifications.remove(&(sender, u32::from_le_bytes(payload))));
                        }
                        (1, Some(id), [0x44, payload @ ..]) => {
                            assert_eq!(reporter, [0x80; 32]);
                            assert_eq!(payload, id.to_le_bytes());
                            assert_eq!(
                                requests.insert((sender, id), RequestState::Received),
                                Some(RequestState::Sent)
                            );
                            received.push((sender, id));
                        }
                        (2, Some(id), [0x44, payload @ ..]) => {
                            assert_eq!(sender, [0x80; 32]);
                            assert_eq!(payload, id.to_le_bytes());
                            assert_eq!(
                                requests.remove(&(reporter, id)),
                                Some(RequestState::Answered)
                            );
                            num_responses += 1;
                        }
                        (5, Some(id), [0x40]) => {
                            assert_eq!(sender, [0x80; 32]);
                            assert!(terminated.contains(&[0x80; 32]));
                            match requests.remove(&(reporter, id)) {
                                Some(RequestState::Received) => num_terminated_after_received += 1,
                                Some(RequestState::Sent | RequestState::SentAfterTermination) => {
                                    num_terminated_other += 1
                                }
                                Some(RequestState::Answered) | None => panic!(),
                            }
                        }
                        (6, Some(id), [0x40]) => {
                            assert_eq!(sender, [0x80; 32]);
                            assert_eq!(requests.remove(&(reporter, id)), Some(RequestState::Sent));
                            num_overloaded += 1;
                            if id == 1 {
                                num_initial_overloaded += 1;
                            }
                        }
                        _ => panic!(),
                    }
                }
                Some(RunOutcome::Idle) | None => {
                    // Once enough messages have been sent, users are left waiting, and the
                    // handler answers all the remaining requests.
                    asking.retain(|key| !terminated.contains(key));
                    let candidates = asking
                        .iter()
                        .copied()
                        .enumerate()
                        .filter(|(_, key)| {
                            if *key == [0x80; 32] {
                                !received.is_empty() || (handler_can_trap && next_id < 60)
                            } else {
                                next_id < 60
                            }
                        })
                        .collect::<Vec<_>>();
                    if candidates.is_empty() {
                        if outcome.is_some() {
                            break;
                        }
                        continue;
                    }
                    let (index, key) = candidates[usize::try_from((rng_state >> 8) % 1024)
                        .unwrap_or_else(|_| unreachable!())
                        % candidates.len()];
                    asking.swap_remove(index);

                    let choice = (rng_state >> 20) % 32;
                    let (action, id, requester) = if key == [0x80; 32] {
                        if received.is_empty() || (handler_can_trap && choice == 0) {
                            handler_told_to_trap = true;
                            (1u32, 0, [0; 32])
                        } else {
                            let index = usize::try_from((rng_state >> 32) % 1024)
                                .unwrap_or_else(|_| unreachable!())
                                % received.len();
                            let (requester, id) = received.swap_remove(index);
                            requests.insert((requester, id), RequestState::Answered);
                            (0, id, requester)
                        }
                    } else {
                        let id = next_id;
                        next_id += 1;
                        let num_unanswered =
                            requests.keys().filter(|(user, _)| *user == key).count();
                        if choice == 0 {
                            terminating.insert(key, None);
                            (2, id, [0; 32])
                        } else if choice == 1 {
                            terminating.insert(key, Some(max_unanswered_requests - num_unanswered));
                            num_floods += 1;
                            (3, id, [0; 32])
                        } else if choice < 10 || num_unanswered + 2 > max_unanswered_requests {
                            notifications.insert((key, id));
                            (1, id, [0; 32])
                        } else {
                            requests.insert(
                                (key, id),
                                if terminated.contains(&[0x80; 32]) {
                                    RequestState::SentAfterTermination
                                } else {
                                    RequestState::Sent
                                },
                            );
                            (0, id, [0; 32])
                        }
                    };

                    let mut response = Vec::new();
                    response.extend_from_slice(&action.to_le_bytes());
                    response.extend_from_slice(&id.to_le_bytes());
                    response.extend_from_slice(&requester);
                    executor.respond_native(&[1; 32], &key, 0, response);
                }
            }
        }

        // All the users send their first request before the handler receives any message.
        assert_eq!(
            num_initial_overloaded,
            num_users.saturating_sub(max_incoming_messages)
        );
        // No request is left without a response or a failure.
        assert!(requests.keys().all(|(user, _)| terminated.contains(user)));
        assert!(terminating.keys().all(|user| terminated.contains(user)));
        if !handler_told_to_trap {
            num_lost_notifications += notifications.len();
        }
    }

    assert_ne!(num_responses, 0);
    assert_ne!(num_overloaded, 0);
    assert_ne!(num_terminated_after_received, 0);
    assert_ne!(num_terminated_other, 0);
    assert_ne!(num_lost_notifications, 0);
    assert_ne!(num_floods, 0);
}
