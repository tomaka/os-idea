#![cfg(test)]

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};

use crate::test_alloc_mmap::Mmap;
use crate::{
    ExecutorBuilder, InstanceBuilder, InstanceBuilderError, ModuleBuilder,
    RegisterExternalProgramError, RegisterNativeInterfaceError, RunOutcome,
    SendExternalMessageError,
};
use program_mailbox::{Delivery, DeliveryKind};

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
            .and_then(|instance| instance.build(&executor)),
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
            .and_then(|instance| instance.build(&executor)) else {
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
                Some(RunOutcome::ExternalMessageReady { .. }) => panic!(),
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
/// that has been destroyed don't get stuck. The interface of the handler is sometimes also
/// implemented natively, which must not change anything.
#[test]
fn interface_users_random() {
    // Waits for messages in a loop and reports them to the host. Traps after reporting a message
    // longer than 134 bytes, which is only the case of a notification of 100 bytes.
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
              (if (i32.gt_u (local.get $n) (i32.const 134)) (then unreachable))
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

    for iteration in 0..50 {
        let mut builder = ExecutorBuilder::new();
        assert_eq!(
            builder.register_native_interface([2; 32], [0xaa; 32]),
            Ok(())
        );
        assert_eq!(
            builder.register_native_interface([3; 32], [0xaa; 32]),
            Ok(())
        );
        if iteration % 2 == 0 {
            assert_eq!(
                builder.register_native_interface([5; 32], [0xbb; 32]),
                Ok(())
            );
        }
        let executor = builder.build();

        let Ok(()) = InstanceBuilder::new(
            &handler_module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        )
        .and_then(|instance| instance.build(&executor)) else {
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
            let Ok(mut instance) = InstanceBuilder::new(
                &user_modules[kind],
                public_key,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            ) else {
                panic!()
            };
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
                RunOutcome::NativeRequest { .. } | RunOutcome::ExternalMessageReady { .. } => {
                    panic!()
                }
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
                        expected.extend_from_slice(&[0x58, 0x20]);
                        expected.extend_from_slice(&[5; 32]);
                        expected.extend_from_slice(&[0x58, 100]);
                        expected.extend_from_slice(b"hi");
                        expected.extend_from_slice(&[0; 98]);
                    }
                    (0, _) => {
                        expected.extend_from_slice(&[0x58, 0x20]);
                        expected.extend_from_slice(&[5; 32]);
                        expected.extend_from_slice(b"\x42hi");
                    }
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
        let killed = handler_reports.iter().any(|report| report.len() > 134);
        assert_eq!(killed, handler_terminated);
        if !killed {
            assert!(expected_per_user.values().all(|queue| queue.is_empty()));
        }
    }
}

/// Users send requests and notifications to a handler. The host decides at random what each
/// instance does: users send a message or trap, while the handler answers a request or traps.
/// The host also terminates instances at random moments, after which they must not run anymore.
/// Every message received by an instance is reported to the host. Checks that each request leads
/// to exactly one response, or to exactly one failure if the handler has terminated.
/// This includes situations where the handler answers a user that is itself suspended sending
/// another message to the handler.
#[test]
fn terminated_handler_random() {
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
    // handler, 1 = send a notification to the handler, 2 = trap.
    let user_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $ask (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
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
    let mut num_terminated_after_received = 0usize;
    let mut num_terminated_other = 0usize;
    let mut num_killed_handlers = 0usize;
    let mut num_killed_users = 0usize;

    let mut rng_state = 0xd1b5_4a32_d192_ed03u64;

    for _ in 0..300 {
        let mut builder = ExecutorBuilder::new();
        for interface in 1..=2 {
            assert_eq!(
                builder.register_native_interface([interface; 32], [0xaa; 32]),
                Ok(())
            );
        }
        let executor = builder.build();

        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let num_users =
            usize::try_from(1 + (rng_state >> 16) % 12).unwrap_or_else(|_| unreachable!());
        let handler_can_trap = (rng_state >> 24).is_multiple_of(2);

        let Ok(handler) = InstanceBuilder::new(
            &handler_module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        ) else {
            panic!()
        };
        let Ok(()) = handler.build(&executor) else {
            panic!()
        };

        let mut requests =
            hashbrown::HashMap::<([u8; 32], u32), RequestState, fnv::FnvBuildHasher>::default();
        for index in 0..num_users {
            let public_key = [u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32];
            let Ok(mut user) = InstanceBuilder::new(
                &user_module,
                public_key,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            ) else {
                panic!()
            };
            user.register_interface_handler([5; 32], [0x80; 32]);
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
        // Users that have been told to trap.
        let mut trapping = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        let mut terminated = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        let mut handler_told_to_trap = false;
        // Instances passed to `terminate_instance`.
        let mut killed = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        let mut next_id = 2u32;

        loop {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;

            if (rng_state >> 40).is_multiple_of(256) {
                let index = usize::try_from((rng_state >> 48) % 64)
                    .unwrap_or_else(|_| unreachable!())
                    % (num_users + 1);
                let key = if index < num_users {
                    Some([u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32])
                } else {
                    handler_can_trap.then_some([0x80; 32])
                };
                if let Some(key) = key {
                    executor.terminate_instance(&key);
                    if !terminated.contains(&key) && killed.insert(key) {
                        if key == [0x80; 32] {
                            num_killed_handlers += 1;
                        } else {
                            num_killed_users += 1;
                        }
                    }
                }
            }

            let outcome = if rng_state.is_multiple_of(4) {
                None
            } else {
                Some(executor.run())
            };

            // Instances don't run anymore after having been terminated.
            if let Some(
                RunOutcome::NativeRequest { sender, .. }
                | RunOutcome::NativeNotification { sender, .. },
            ) = &outcome
            {
                assert!(!killed.contains(sender));
            }

            match outcome {
                Some(RunOutcome::Ran | RunOutcome::NativeUserConnected { .. }) => {}
                Some(RunOutcome::NativeRequest {
                    interface, sender, ..
                }) => {
                    assert_eq!(interface, [1; 32]);
                    asking.push(sender);
                }
                Some(RunOutcome::NativeUserTerminated { user, .. }) => {
                    if user == [0x80; 32] {
                        assert!(handler_told_to_trap || killed.contains(&user));
                    } else {
                        assert!(trapping.contains(&user) || killed.contains(&user));
                    }
                    terminated.insert(user);
                }
                Some(RunOutcome::NativeNotification {
                    interface,
                    sender: reporter,
                    message,
                }) => {
                    assert_eq!(interface, [2; 32]);
                    let Ok(delivery) = program_mailbox::decode(&message) else {
                        panic!()
                    };
                    let sender = *delivery.sender_public_key;
                    // Instructions from the host.
                    if sender == [0xaa; 32] {
                        continue;
                    }
                    let payload = delivery.message;
                    match delivery.kind {
                        DeliveryKind::UserConnected | DeliveryKind::UserTerminated => {}
                        DeliveryKind::Notification { interface } => {
                            assert_eq!(interface, [5; 32]);
                            assert_eq!(reporter, [0x80; 32]);
                            let Ok(payload) = <[u8; 4]>::try_from(payload) else {
                                panic!()
                            };
                            assert!(notifications.remove(&(sender, u32::from_le_bytes(payload))));
                        }
                        DeliveryKind::Request { interface, id } => {
                            assert_eq!(interface, [5; 32]);
                            assert_eq!(reporter, [0x80; 32]);
                            assert_eq!(payload, id.to_le_bytes());
                            assert_eq!(
                                requests.insert((sender, id), RequestState::Received),
                                Some(RequestState::Sent)
                            );
                            received.push((sender, id));
                        }
                        DeliveryKind::Response { id } => {
                            assert_eq!(sender, [0x80; 32]);
                            assert_eq!(payload, id.to_le_bytes());
                            assert_eq!(
                                requests.remove(&(reporter, id)),
                                Some(RequestState::Answered)
                            );
                            num_responses += 1;
                        }
                        DeliveryKind::HandlerTerminated { id } => {
                            assert!(payload.is_empty());
                            assert_eq!(sender, [0x80; 32]);
                            assert!(terminated.contains(&[0x80; 32]));
                            match requests.remove(&(reporter, id)) {
                                Some(RequestState::Received) => num_terminated_after_received += 1,
                                Some(RequestState::Sent | RequestState::SentAfterTermination) => {
                                    num_terminated_other += 1
                                }
                                // The handler has been terminated before answering.
                                Some(RequestState::Answered) if killed.contains(&[0x80; 32]) => {}
                                Some(RequestState::Answered) | None => panic!(),
                            }
                        }
                    }
                }
                Some(RunOutcome::ExternalMessageReady { .. }) => panic!(),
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
                        if choice == 0 {
                            trapping.insert(key);
                            (2, id, [0; 32])
                        } else if choice < 10 {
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

        // No request is left without a response or a failure.
        assert!(requests.keys().all(|(user, _)| terminated.contains(user)));
        assert!(trapping.iter().all(|user| terminated.contains(user)));
        assert!(killed.iter().all(|key| terminated.contains(key)));
        if !handler_told_to_trap && !killed.contains(&[0x80; 32]) {
            assert!(notifications.iter().all(|(user, _)| killed.contains(user)));
        }
    }

    assert_ne!(num_responses, 0);
    assert_ne!(num_terminated_after_received, 0);
    assert_ne!(num_terminated_other, 0);
    assert_ne!(num_killed_handlers, 0);
    assert_ne!(num_killed_users, 0);
}

/// An external program uses an interface handled by an instance, and handles an interface used by
/// other instances. The messages that it sends and the moments when it reads and answers messages
/// are random. Checks that the instances and the external program receive the messages of each
/// other, including after the external program has been unregistered.
#[test]
fn external_program_random() {
    // Answers every request with the first 4 bytes of the request, and ignores everything else.
    // The public key of the sender is at offset 2, the kind at offset 34, and the identifier,
    // always less than 24, at offset 35. The interface is at offset 38, and the content at offset 71.
    let echo_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
          (memory 1)
          (func (export "main")
            (loop $next
              (drop (call $wait (i32.const 0) (i32.const 1024)))
              (if (i32.eq (i32.load8_u (i32.const 34)) (i32.const 1))
                (then (call $respond (i32.const 2) (i32.load8_u (i32.const 35))
                  (i32.const 71) (i32.const 4))))
              (br $next))))
        "#
    );
    // Sends the request `abcd` with the identifier 7, reports the first message received to the
    // host, then returns.
    let user_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "request" (func $request (param i32 i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (memory 1)
          (data (i32.const 0) "abcd")
          (func (export "main")
            (call $request (i32.const 7) (i32.const 0) (i32.const 4))
            (call $report (i32.const 0) (call $wait (i32.const 0) (i32.const 1024)))))
        "#
    );

    let [echo_module, user_module] = [&echo_wasm[..], &user_wasm[..]].map(|wasm| {
        let Ok(module) = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| ModuleBuilder::new(wasm, alloc).build())
        else {
            panic!()
        };
        module
    });

    let mut rng_state = 0xd1b5_4a32_d192_ed03u64;
    let mut num_answered = 0usize;
    let mut num_failed = 0usize;
    let mut num_native = 0usize;

    for _ in 0..200 {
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
            &echo_module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        )
        .and_then(|instance| instance.build(&executor)) else {
            panic!()
        };

        for (public_key, interfaces, expected) in [
            (
                [0x90; 32],
                vec![([6; 32], [0x99; 32])],
                Err(RegisterExternalProgramError::UnknownInterfaceHandler {
                    interface: [6; 32],
                    handler_public_key: [0x99; 32],
                }),
            ),
            (
                [0x90; 32],
                vec![([6; 32], [0x80; 32]), ([6; 32], [0x80; 32])],
                Err(RegisterExternalProgramError::DuplicateInterfaceHandler { interface: [6; 32] }),
            ),
            (
                [0x90; 32],
                vec![([6; 32], [0xaa; 32])],
                // The native implementation of this interface has a different public key.
                Err(RegisterExternalProgramError::UnknownInterfaceHandler {
                    interface: [6; 32],
                    handler_public_key: [0xaa; 32],
                }),
            ),
            (
                [0x80; 32],
                Vec::new(),
                Err(RegisterExternalProgramError::DuplicatePublicKey),
            ),
            (
                [0x90; 32],
                vec![([3; 32], [0xaa; 32]), ([6; 32], [0x80; 32])],
                Ok(()),
            ),
            (
                [0x90; 32],
                Vec::new(),
                Err(RegisterExternalProgramError::DuplicatePublicKey),
            ),
            // The host can use the interfaces of the instances, but can't be their handler.
            ([0xaa; 32], vec![([6; 32], [0x80; 32])], Ok(())),
            (
                [0xaa; 32],
                Vec::new(),
                Err(RegisterExternalProgramError::DuplicatePublicKey),
            ),
            (
                [0x91; 32],
                vec![([6; 32], [0xaa; 32])],
                Err(RegisterExternalProgramError::UnknownInterfaceHandler {
                    interface: [6; 32],
                    handler_public_key: [0xaa; 32],
                }),
            ),
        ] {
            assert_eq!(
                executor.register_external_program(public_key, interfaces),
                expected
            );
        }

        let num_users = 1 + u8::try_from(rng_state % 12).unwrap_or_else(|_| unreachable!());
        for index in 0..num_users {
            let Ok(mut user) = InstanceBuilder::new(
                &user_module,
                [index; 32],
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            ) else {
                panic!()
            };
            user.register_interface_handler([5; 32], [0x90; 32]);
            let Ok(()) = user.build(&executor) else {
                panic!()
            };
        }

        // Requests sent by the external program and not answered yet.
        let mut sent =
            hashbrown::HashMap::<u32, ([u8; 32], [u8; 4]), fnv::FnvBuildHasher>::default();
        let mut next_id = 0u32;
        // Users whose request has been received by the external program and not answered yet.
        let mut received = Vec::<[u8; 32]>::new();
        let mut answered = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        // Events concerning each user received by the external program, in order.
        let mut events =
            hashbrown::HashMap::<[u8; 32], Vec<DeliveryKind>, fnv::FnvBuildHasher>::default();
        let mut reports = hashbrown::HashSet::<[u8; 32], fnv::FnvBuildHasher>::default();
        let mut registered = true;
        // `true` if the host knows that the external program uses the native interface.
        let mut external_connected = false;
        // `true` if a message is potentially available for the external program.
        let mut message_ready = false;

        loop {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;

            match (rng_state >> 8) % 8 {
                0 if registered && next_id < 20 => {
                    let content = (rng_state >> 32).to_le_bytes();
                    let Some(content) = content.first_chunk::<4>() else {
                        unreachable!()
                    };
                    // Interface 3 is implemented natively, and interface 6 by the instance.
                    let interface = if (rng_state >> 16).is_multiple_of(2) {
                        [3; 32]
                    } else {
                        [6; 32]
                    };
                    assert_eq!(
                        executor.send_external_message(
                            None,
                            Delivery {
                                sender_public_key: &[0x90; 32],
                                kind: DeliveryKind::Request {
                                    interface,
                                    id: next_id
                                },
                                message: content,
                            }
                        ),
                        Ok(())
                    );
                    sent.insert(next_id, (interface, *content));
                    next_id += 1;
                }
                1 if !received.is_empty() => {
                    let index = usize::try_from((rng_state >> 16) % 1024)
                        .unwrap_or_else(|_| unreachable!())
                        % received.len();
                    let user = received.swap_remove(index);
                    let response = Delivery {
                        sender_public_key: &[0x90; 32],
                        kind: DeliveryKind::Response { id: 7 },
                        message: b"wxyz",
                    };
                    assert_eq!(
                        executor.send_external_message(Some(&user), response),
                        Ok(())
                    );
                    assert_eq!(
                        executor.send_external_message(Some(&user), response),
                        Err(SendExternalMessageError::NoSuchRequest)
                    );
                    assert_eq!(
                        executor.send_external_message(
                            None,
                            Delivery {
                                kind: DeliveryKind::Notification { interface: [5; 32] },
                                ..response
                            }
                        ),
                        Err(SendExternalMessageError::InterfaceNotUsed)
                    );
                    // The requester must be present for responses, and only for them.
                    assert_eq!(
                        executor.send_external_message(None, response),
                        Err(SendExternalMessageError::InvalidMessage)
                    );
                    assert_eq!(
                        executor.send_external_message(
                            Some(&user),
                            Delivery {
                                kind: DeliveryKind::Notification { interface: [6; 32] },
                                ..response
                            }
                        ),
                        Err(SendExternalMessageError::InvalidMessage)
                    );
                    answered.insert(user);
                }
                2 if registered && (rng_state >> 16).is_multiple_of(32) => {
                    executor.unregister_external_program(&[0x90; 32]);
                    assert_eq!(executor.next_external_message(&[0x90; 32]), None);
                    received.clear();
                    registered = false;
                }
                3 | 4 if registered && message_ready => {
                    let Some(message) = executor.next_external_message(&[0x90; 32]) else {
                        message_ready = false;
                        continue;
                    };
                    let Ok(message) = program_mailbox::decode(&message) else {
                        panic!()
                    };
                    if let DeliveryKind::Response { id } = message.kind {
                        let Some((interface, content)) = sent.remove(&id) else {
                            panic!()
                        };
                        let handler = if interface == [3; 32] {
                            [0xaa; 32]
                        } else {
                            [0x80; 32]
                        };
                        assert_eq!(message.sender_public_key, &handler);
                        assert_eq!(message.message, content);
                    } else {
                        let expected: &[u8] = match message.kind {
                            DeliveryKind::Request { .. } => {
                                received.push(*message.sender_public_key);
                                b"abcd"
                            }
                            _ => &[5; 32],
                        };
                        assert_eq!(message.message, expected);
                        events
                            .entry(*message.sender_public_key)
                            .or_default()
                            .push(message.kind);
                    }
                }
                _ => match executor.run() {
                    RunOutcome::Ran => {}
                    RunOutcome::NativeUserConnected { interface, user } => {
                        if user == [0x90; 32] {
                            assert_eq!(interface, [3; 32]);
                            assert!(!external_connected);
                            external_connected = true;
                        }
                    }
                    RunOutcome::NativeUserTerminated { interface, user } => {
                        if user == [0x90; 32] {
                            assert_eq!(interface, [3; 32]);
                            assert!(external_connected && !registered);
                            external_connected = false;
                        }
                    }
                    RunOutcome::ExternalMessageReady { program } => {
                        assert_eq!(program, [0x90; 32]);
                        assert!(!message_ready);
                        message_ready = true;
                    }
                    RunOutcome::NativeNotification {
                        sender, message, ..
                    } => {
                        let answer = if answered.contains(&sender) {
                            num_answered += 1;
                            Delivery {
                                sender_public_key: &[0x90; 32],
                                kind: DeliveryKind::Response { id: 7 },
                                message: b"wxyz",
                            }
                        } else {
                            assert!(!registered);
                            num_failed += 1;
                            Delivery {
                                sender_public_key: &[0x90; 32],
                                kind: DeliveryKind::HandlerTerminated { id: 7 },
                                message: b"",
                            }
                        };
                        assert_eq!(program_mailbox::decode(&message), Ok(answer));
                        assert!(reports.insert(sender));
                    }
                    // Answer with the content of the request.
                    RunOutcome::NativeRequest {
                        interface,
                        sender,
                        id,
                        message,
                    } => {
                        assert_eq!((interface, sender), ([3; 32], [0x90; 32]));
                        assert!(external_connected);
                        num_native += 1;
                        executor.respond_native(&interface, &sender, id, message);
                    }
                    RunOutcome::Idle => {
                        if !registered || (!message_ready && received.is_empty() && next_id == 20) {
                            break;
                        }
                    }
                },
            }
        }

        assert_eq!(reports.len(), usize::from(num_users));
        assert_eq!(external_connected, registered);
        if registered {
            assert!(sent.is_empty());
            for index in 0..num_users {
                assert_eq!(
                    events.get(&[index; 32]).map(|events| &events[..]),
                    Some(
                        &[
                            DeliveryKind::UserConnected,
                            DeliveryKind::Request {
                                interface: [5; 32],
                                id: 7
                            },
                            DeliveryKind::UserTerminated
                        ][..]
                    )
                );
            }
        }
    }

    assert_ne!(num_answered, 0);
    assert_ne!(num_failed, 0);
    assert_ne!(num_native, 0);
}

/// The host asks an instance to wait for any message, for the response to a specific request, or
/// for the messages of a specific interface, while it sends random messages to this instance from
/// multiple sources. The instance reports the outcome of each wait. Checks that it always receives
/// the oldest message that matches, that messages that don't match or don't fit in the buffer are
/// kept, and that messages that don't match don't wake up the instance.
#[test]
fn filtered_wait_random() {
    // Sends requests 1 to 4 to the external program. Then, in a loop, asks the host what to do by
    // sending request 999, and reports the returned length followed with the message, if it has been
    // written. The response of the host starts 40 bytes after the start of the message, and contains
    // the kind of wait, the length of the buffer, and the identifier or interface to wait for.
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $ask_host (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface-0707070707070707070707070707070707070707070707070707070707070707"
            "request" (func $request (param i32 i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (import "interface" "wait_for_response"
            (func $wait_response (param i32 i32 i32) (result i32)))
          (import "interface" "wait_for_interface_message"
            (func $wait_interface (param i32 i32 i32) (result i32)))
          (memory 1)
          (func (export "main") (local $n i32) (local $kind i32) (local $len i32)
            (call $request (i32.const 1) (i32.const 0) (i32.const 0))
            (call $request (i32.const 2) (i32.const 0) (i32.const 0))
            (call $request (i32.const 3) (i32.const 0) (i32.const 0))
            (call $request (i32.const 4) (i32.const 0) (i32.const 0))
            (loop $next
              (call $ask_host (i32.const 999) (i32.const 0) (i32.const 0))
              (drop (call $wait_response (i32.const 999) (i32.const 1024) (i32.const 1024)))
              (local.set $kind (i32.load (i32.const 1064)))
              (local.set $len (i32.load (i32.const 1068)))
              (if (i32.eq (local.get $kind) (i32.const 0))
                (then (local.set $n (call $wait (i32.const 4096) (local.get $len)))))
              (if (i32.eq (local.get $kind) (i32.const 1))
                (then (local.set $n (call $wait_response
                  (i32.load (i32.const 1072)) (i32.const 4096) (local.get $len)))))
              (if (i32.eq (local.get $kind) (i32.const 2))
                (then (local.set $n (call $wait_interface
                  (i32.const 1072) (i32.const 4096) (local.get $len)))))
              (i32.store (i32.const 4092) (local.get $n))
              (if (i32.gt_u (local.get $n) (local.get $len))
                (then (local.set $n (i32.const 0))))
              (call $report (i32.const 4092) (i32.add (local.get $n) (i32.const 4)))
              (br $next))))
        "#
    );

    let Ok(module) = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| ModuleBuilder::new(&wasm, alloc).build())
    else {
        panic!()
    };

    let mut rng_state = 0x510e_527f_ade6_82d1u64;
    // Number of messages received for each kind of wait, of messages that didn't fit, of messages
    // received before older ones, and of messages that didn't wake up the instance.
    let mut num_received = [0usize; 3];
    let mut num_too_large = 0usize;
    let mut num_reordered = 0usize;
    let mut num_ignored = 0usize;

    for _ in 0..30 {
        let mut builder = ExecutorBuilder::new();
        for interface in [[1; 32], [2; 32]] {
            assert_eq!(
                builder.register_native_interface(interface, [0xaa; 32]),
                Ok(())
            );
        }
        let executor = builder.build();

        assert_eq!(executor.register_external_program([0x70; 32], []), Ok(()));
        let Ok(mut instance) = InstanceBuilder::new(
            &module,
            [0x80; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        ) else {
            panic!()
        };
        instance.register_interface_handler([7; 32], [0x70; 32]);
        let Ok(()) = instance.build(&executor) else {
            panic!()
        };

        // Messages sent to the instance and that it hasn't received yet, as the sender, the kind,
        // and the content.
        let mut undelivered = Vec::<([u8; 32], DeliveryKind, Vec<u8>)>::new();
        // What the instance is currently waiting for, as the kind of wait, the length of the
        // buffer, and the identifier and interface.
        let mut current_wait = None::<(u32, u32, u32, [u8; 32])>;
        // Requests that the external program handling interface 7 hasn't answered yet.
        let mut unanswered = Vec::<u32>::new();
        // External programs that use the interfaces handled by the instance.
        let mut users = [false; 3];

        for _ in 0..400 {
            // Run the instance until it has nothing left to do.
            loop {
                match executor.run() {
                    RunOutcome::Idle => break,
                    RunOutcome::Ran | RunOutcome::NativeUserConnected { .. } => {}
                    RunOutcome::ExternalMessageReady { program } => {
                        assert_eq!(program, [0x70; 32]);
                        while let Some(message) = executor.next_external_message(&program) {
                            if let Ok(Delivery {
                                kind: DeliveryKind::Request { id, .. },
                                ..
                            }) = program_mailbox::decode(&message)
                            {
                                unanswered.push(id);
                            }
                        }
                    }
                    RunOutcome::NativeRequest { sender, id, .. } => {
                        assert_eq!(id, 999);
                        assert!(current_wait.is_none());

                        rng_state ^= rng_state << 13;
                        rng_state ^= rng_state >> 7;
                        rng_state ^= rng_state << 17;
                        let [kind, len, id, interface, use_large_buffer, ..] =
                            rng_state.to_le_bytes();
                        let kind = u32::from(kind % 3);
                        let len = if use_large_buffer % 2 == 0 {
                            1024
                        } else {
                            u32::from(len)
                        };
                        let id = u32::from(id % 8);
                        let interface = [5 + interface % 2; 32];
                        current_wait = Some((kind, len, id, interface));

                        let mut response = Vec::new();
                        response.extend_from_slice(&kind.to_le_bytes());
                        response.extend_from_slice(&len.to_le_bytes());
                        if kind == 1 {
                            response.extend_from_slice(&id.to_le_bytes());
                            response.extend_from_slice(&[0; 28]);
                        } else {
                            response.extend_from_slice(&interface);
                        }
                        executor.respond_native(&[1; 32], &sender, 999, response);
                    }
                    RunOutcome::NativeNotification { message, .. } => {
                        let Some((wait_kind, buffer_len, wait_id, wait_interface)) =
                            current_wait.take()
                        else {
                            panic!()
                        };
                        let Some(index) =
                            undelivered.iter().position(|(_, kind, content)| {
                                match (wait_kind, *kind) {
                                    (0, _) => true,
                                    (
                                        1,
                                        DeliveryKind::Response { id }
                                        | DeliveryKind::HandlerTerminated { id },
                                    ) => id == wait_id,
                                    (
                                        2,
                                        DeliveryKind::Notification { interface }
                                        | DeliveryKind::Request { interface, .. },
                                    ) => interface == wait_interface,
                                    (
                                        2,
                                        DeliveryKind::UserConnected | DeliveryKind::UserTerminated,
                                    ) => *content == wait_interface,
                                    _ => false,
                                }
                            })
                        else {
                            panic!()
                        };

                        let (sender_public_key, kind, content) = &undelivered[index];
                        let mut encoded = Vec::new();
                        Delivery {
                            sender_public_key,
                            kind: *kind,
                            message: content,
                        }
                        .encode_into(|bytes| encoded.extend_from_slice(bytes));
                        let Ok(encoded_len) = u32::try_from(encoded.len()) else {
                            panic!()
                        };
                        assert_eq!(message[..4], encoded_len.to_le_bytes());
                        if encoded_len > buffer_len {
                            assert_eq!(message.len(), 4);
                            num_too_large += 1;
                        } else {
                            assert_eq!(message[4..], encoded);
                            undelivered.remove(index);
                            num_received
                                [usize::try_from(wait_kind).unwrap_or_else(|_| unreachable!())] +=
                                1;
                            num_reordered += usize::from(index != 0);
                        }
                    }
                    RunOutcome::NativeUserTerminated { .. } => panic!(),
                }
            }

            // The instance is now waiting for a message that hasn't been sent.
            let Some((wait_kind, _, wait_id, wait_interface)) = current_wait else {
                panic!()
            };

            // Send random messages to the instance.
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            let [action, user, id, interface, len, byte, ..] = rng_state.to_le_bytes();
            let user_index = usize::from(user % 3);
            let user = [0x20 + user % 3; 32];
            let id = u32::from(id % 8);
            let interface = [5 + interface % 2; 32];
            let content = (0..len).map(|n| n ^ byte).collect::<Vec<_>>();
            let num_undelivered_before = undelivered.len();
            match action % 8 {
                0 if users[user_index] => {
                    executor.unregister_external_program(&user);
                    users[user_index] = false;
                    for interface in [[5; 32], [6; 32]] {
                        undelivered.push((user, DeliveryKind::UserTerminated, interface.to_vec()));
                    }
                }
                0..5 if !users[user_index] => {
                    assert_eq!(
                        executor.register_external_program(
                            user,
                            [([5; 32], [0x80; 32]), ([6; 32], [0x80; 32])]
                        ),
                        Ok(())
                    );
                    users[user_index] = true;
                    for interface in [[5; 32], [6; 32]] {
                        undelivered.push((user, DeliveryKind::UserConnected, interface.to_vec()));
                    }
                }
                0..5 => {
                    let kind = if action & 0x80 == 0 {
                        DeliveryKind::Notification { interface }
                    } else {
                        DeliveryKind::Request { interface, id }
                    };
                    assert_eq!(
                        executor.send_external_message(
                            None,
                            Delivery {
                                sender_public_key: &user,
                                kind,
                                message: &content,
                            }
                        ),
                        Ok(())
                    );
                    undelivered.push((user, kind, content));
                }
                5 if !unanswered.is_empty() => {
                    let id = unanswered.remove(0);
                    let kind = DeliveryKind::HandlerTerminated { id };
                    assert_eq!(
                        executor.send_external_message(
                            Some(&[0x80; 32]),
                            Delivery {
                                sender_public_key: &[0x70; 32],
                                kind,
                                message: &[],
                            }
                        ),
                        Ok(())
                    );
                    undelivered.push(([0x70; 32], kind, Vec::new()));
                }
                _ => {
                    executor.respond_native(&[1; 32], &[0x80; 32], id, content.clone());
                    undelivered.push(([0xaa; 32], DeliveryKind::Response { id }, content));
                }
            }

            // The instance must only be woken up if one of these messages matches.
            let matches = undelivered[num_undelivered_before..]
                .iter()
                .any(|(_, kind, content)| match (wait_kind, *kind) {
                    (0, _) => true,
                    (1, DeliveryKind::Response { id } | DeliveryKind::HandlerTerminated { id }) => {
                        id == wait_id
                    }
                    (
                        2,
                        DeliveryKind::Notification { interface }
                        | DeliveryKind::Request { interface, .. },
                    ) => interface == wait_interface,
                    (2, DeliveryKind::UserConnected | DeliveryKind::UserTerminated) => {
                        *content == wait_interface
                    }
                    _ => false,
                });
            if !matches {
                assert!(matches!(executor.run(), RunOutcome::Idle));
                num_ignored += 1;
            }
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_received.iter().all(|n| *n >= 100), "{num_received:?}");
    assert!(num_too_large >= 100, "{num_too_large}");
    assert!(num_reordered >= 100, "{num_reordered}");
    assert!(num_ignored >= 100, "{num_ignored}");
}

/// Instances with multiple threads run on multiple CPU cores at the same time. The threads of a
/// client send requests to the host and receive the responses of each other, use a mutex and a
/// barrier, then send requests to a handler that has multiple threads as well. The client and the
/// handler are sometimes killed at a random moment. Checks that every message is received exactly
/// once, that the mutex and the barrier work, and that the end of the client is always reported
/// after everything else.
#[test]
fn threads_random() {
    // Memory layout: 0 is the mutex, 4 is a counter protected by the mutex, 8 is the number of
    // threads that have reached the barrier, and 12 is the number of threads, which is found in the
    // last 4 bytes of the responses of the host. 16 is the timeout of all the waits, which is short
    // enough to sometimes elapse at the same time as the thread is notified. Each thread allocates
    // a page for its messages.
    let client_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $request (param i32 i32 i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (import "interface-0505050505050505050505050505050505050505050505050505050505050505"
            "request" (func $handler_request (param i32 i32 i32)))
          (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
          (import "interface" "wait_for_response"
            (func $wait_response (param i32 i32 i32) (result i32)))
          (memory 1 100 shared)
          ;; 20 microseconds.
          (data (i32.const 16) "\20\4e\00\00\00\00\00\00")
          (func (export "main") (param $thread i32)
            (local $buffer i32) (local $n i32) (local $state i32)
            (local.set $buffer (i32.shl (memory.grow (i32.const 1)) (i32.const 16)))

            ;; Send 10 requests.
            (loop $next
              (i32.store (local.get $buffer) (local.get $thread))
              (call $request
                (i32.add (i32.mul (local.get $thread) (i32.const 10)) (local.get $n))
                (local.get $buffer) (i32.const 4))
              (local.set $n (i32.add (local.get $n) (i32.const 1)))
              (br_if $next (i32.lt_u (local.get $n) (i32.const 10))))

            ;; Receive 10 responses, to the requests of any thread.
            (local.set $n (i32.const 0))
            (loop $next
              (local.set $state (call $wait (local.get $buffer) (i32.const 1024)))
              (if (i32.gt_u (local.get $state) (i32.const 1024)) (then unreachable))
              (i32.atomic.store (i32.const 12)
                (i32.load (i32.sub
                  (i32.add (local.get $buffer) (local.get $state)) (i32.const 4))))
              ;; Lock the mutex. The states are unlocked, locked, and locked with waiters.
              (local.set $state
                (i32.atomic.rmw.cmpxchg (i32.const 0) (i32.const 0) (i32.const 1)))
              (block $locked
                (br_if $locked (i32.eqz (local.get $state)))
                (loop $retry
                  (br_if $locked
                    (i32.eqz (i32.atomic.rmw.xchg (i32.const 0) (i32.const 2))))
                  (drop (memory.atomic.wait32 (i32.const 0) (i32.const 2)
                    (i64.load (i32.const 16))))
                  (br $retry)))
              (i32.store (i32.const 4) (i32.add (i32.load (i32.const 4)) (i32.const 1)))
              ;; Unlock the mutex.
              (if (i32.eq (i32.atomic.rmw.xchg (i32.const 0) (i32.const 0)) (i32.const 2))
                (then (drop (memory.atomic.notify (i32.const 0) (i32.const 1)))))
              (local.set $n (i32.add (local.get $n) (i32.const 1)))
              (br_if $next (i32.lt_u (local.get $n) (i32.const 10))))

            ;; Barrier. The last thread to arrive wakes up all the other ones.
            (local.set $n (i32.add
              (i32.atomic.rmw.add (i32.const 8) (i32.const 1)) (i32.const 1)))
            (if (i32.eq (local.get $n) (i32.atomic.load (i32.const 12)))
              (then (drop (memory.atomic.notify (i32.const 8) (i32.const -1))))
              (else
                (loop $retry
                  (local.set $n (i32.atomic.load (i32.const 8)))
                  (if (i32.lt_u (local.get $n) (i32.atomic.load (i32.const 12)))
                    (then
                      (drop (memory.atomic.wait32
                        (i32.const 8) (local.get $n) (i64.load (i32.const 16))))
                      (br $retry))))))

            ;; Each thread sends a request to the handler and waits for its own response.
            (i32.store (local.get $buffer) (local.get $thread))
            (call $handler_request (i32.add (i32.const 65536) (local.get $thread))
              (local.get $buffer) (i32.const 4))
            (i32.store (local.get $buffer) (i32.const -1))
            (drop (call $wait_response (i32.add (i32.const 65536) (local.get $thread))
              (local.get $buffer) (i32.const 1024)))
            ;; Either a response, whose content must be the one of the request, or a failure.
            (if (i32.eq (i32.load8_u offset=34 (local.get $buffer)) (i32.const 2))
              (then (if (i32.ne (i32.load offset=41 (local.get $buffer)) (local.get $thread))
                (then unreachable)))
              (else (if (i32.ne (i32.load8_u offset=34 (local.get $buffer)) (i32.const 5))
                (then unreachable))))

            (call $report (i32.const 4) (i32.const 4))))
        "#
    );
    // Every thread answers requests with their own content.
    let handler_wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface" "wait_for_interface_message"
            (func $wait (param i32 i32 i32) (result i32)))
          (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
          (memory 1 100 shared)
          (data (i32.const 0)
            "\05\05\05\05\05\05\05\05\05\05\05\05\05\05\05\05"
            "\05\05\05\05\05\05\05\05\05\05\05\05\05\05\05\05")
          (func (export "main") (param $thread i32) (local $buffer i32)
            (local.set $buffer (i32.shl (memory.grow (i32.const 1)) (i32.const 16)))
            (loop $next
              (drop (call $wait (i32.const 0) (local.get $buffer) (i32.const 1024)))
              (br_if $next
                (i32.ne (i32.load8_u offset=34 (local.get $buffer)) (i32.const 1)))
              ;; The identifiers are always between 65536 and 65791, encoded in big endian.
              (call $respond
                (i32.add (local.get $buffer) (i32.const 2))
                (i32.add (i32.const 65536) (i32.load8_u offset=39 (local.get $buffer)))
                (i32.add (local.get $buffer) (i32.const 75))
                (i32.const 4))
              (br $next))))
        "#
    );

    let [client_module, handler_module] = [&client_wasm[..], &handler_wasm[..]].map(|wasm| {
        let Ok(module) = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| ModuleBuilder::new(wasm, alloc).build())
        else {
            panic!()
        };
        assert!(module.is_multithreaded());
        module
    });

    let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
    for iteration in 0..300 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        let mut builder = ExecutorBuilder::new();
        for interface in [[1; 32], [2; 32]] {
            assert_eq!(
                builder.register_native_interface(interface, [0xaa; 32]),
                Ok(())
            );
        }
        let clock_origin = std::time::Instant::now();
        builder.set_clock(Box::new(move || clock_origin.elapsed()));
        let executor = builder.build();

        let num_threads = 1 + usize::try_from((rng_state >> 8) % 6).unwrap_or(0);
        for (module, public_key, num_threads) in [
            (&handler_module, [0x11; 32], 1 + iteration % 3),
            (&client_module, [0x22; 32], num_threads),
        ] {
            let Ok(mut instance) = InstanceBuilder::new(
                module,
                public_key,
                Box::new_in([0u64; 1024], Mmap::read_write()),
                Mmap::read_write(),
            ) else {
                panic!()
            };
            for _ in 1..num_threads {
                let Ok(()) = instance.add_thread(Box::new_in([0u64; 1024], Mmap::read_write()))
                else {
                    panic!()
                };
            }
            if public_key == [0x22; 32] {
                instance.register_interface_handler([5; 32], [0x11; 32]);
            }
            let Ok(()) = instance.build(&executor) else {
                panic!()
            };
        }

        // Number of iterations of the loop below after which the client and the handler are killed.
        let kill_client = (rng_state % 4 == 0).then_some((rng_state >> 16) % 300);
        let kill_handler = ((rng_state >> 2) % 4 == 0).then_some((rng_state >> 24) % 300);

        let num_cores = 1 + usize::try_from((rng_state >> 32) % 4).unwrap_or(0);
        let must_stop = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..num_cores {
                scope.spawn(|| {
                    while !must_stop.load(core::sync::atomic::Ordering::Relaxed) {
                        if !executor.run_thread() {
                            std::thread::yield_now();
                        }
                    }
                });
            }

            let mut unanswered = Vec::new();
            let mut requests_seen = hashbrown::HashSet::<u32, fnv::FnvBuildHasher>::default();
            let mut num_reports = 0usize;
            let mut num_connected = 0usize;
            let mut num_terminated = 0usize;
            let mut num_iterations = 0u64;
            let started = std::time::Instant::now();
            while num_terminated < 2 {
                if started.elapsed().as_secs() >= 30 {
                    // Otherwise, the scope would never end.
                    must_stop.store(true, core::sync::atomic::Ordering::Relaxed);
                    panic!("deadlock");
                }
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                if kill_client == Some(num_iterations) {
                    executor.terminate_instance(&[0x22; 32]);
                }
                if kill_handler == Some(num_iterations) {
                    executor.terminate_instance(&[0x11; 32]);
                }
                num_iterations += 1;
                executor.wake_timed_out();

                match executor.next_event() {
                    Some(RunOutcome::NativeUserConnected { user, .. }) => {
                        assert_eq!(user, [0x22; 32]);
                        num_connected += 1;
                    }
                    Some(RunOutcome::NativeUserTerminated { user, .. }) => {
                        assert_eq!(user, [0x22; 32]);
                        num_terminated += 1;
                    }
                    Some(RunOutcome::NativeRequest {
                        interface,
                        sender,
                        id,
                        message,
                    }) => {
                        assert_eq!((interface, sender), ([1; 32], [0x22; 32]));
                        assert_eq!((num_connected, num_terminated), (2, 0));
                        assert_eq!(message, (id / 10).to_le_bytes());
                        assert!(requests_seen.insert(id));
                        unanswered.push(id);
                    }
                    Some(RunOutcome::NativeNotification {
                        interface,
                        sender,
                        message,
                    }) => {
                        assert_eq!((interface, sender), ([2; 32], [0x22; 32]));
                        assert_eq!((num_connected, num_terminated), (2, 0));
                        let count = u32::try_from(num_threads * 10).unwrap_or(0);
                        assert_eq!(message, count.to_le_bytes());
                        num_reports += 1;
                    }
                    Some(_) => panic!(),
                    None => {
                        let index = usize::try_from((rng_state >> 16) % 1024).unwrap_or(0);
                        if index < unanswered.len() * 4 {
                            let id = unanswered.swap_remove(index % unanswered.len());
                            let mut response = vec![0; 100];
                            response.extend_from_slice(
                                &u32::try_from(num_threads).unwrap_or(0).to_le_bytes(),
                            );
                            executor.respond_native(&[1; 32], &[0x22; 32], id, response);
                        } else {
                            std::thread::yield_now();
                        }
                    }
                }
            }
            must_stop.store(true, core::sync::atomic::Ordering::Relaxed);

            // Nothing happens after the end of the client.
            assert!(executor.next_event().is_none());
            if kill_client.is_none() {
                assert_eq!(num_reports, num_threads);
                assert_eq!(requests_seen.len(), num_threads * 10);
                assert!(unanswered.is_empty());
            }
        });
    }
}

#[test]
fn atomic_wait_timeouts_random() {
    // Each thread repeatedly sends the result of its previous instruction to the host, and executes
    // the instruction found in the response, which contains the kind of instruction, the address,
    // the expected value or the number of threads to notify, and the timeout.
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
            "request" (func $request (param i32 i32 i32)))
          (import "interface" "wait_for_response"
            (func $wait_response (param i32 i32 i32) (result i32)))
          (memory 1 100 shared)
          (func (export "main") (param $thread i32) (local $buffer i32) (local $id i32)
            (local.set $buffer (i32.shl (memory.grow (i32.const 1)) (i32.const 16)))
            (local.set $id (i32.add (i32.const 65536) (local.get $thread)))
            (loop $next
              (call $request (local.get $id) (local.get $buffer) (i32.const 4))
              (drop (call $wait_response
                (local.get $id) (local.get $buffer) (i32.const 1024)))
              (i32.store (local.get $buffer)
                (if (result i32) (i32.load offset=41 (local.get $buffer))
                  (then (memory.atomic.wait32
                    (i32.load offset=45 (local.get $buffer))
                    (i32.load offset=49 (local.get $buffer))
                    (i64.load offset=53 (local.get $buffer))))
                  (else (memory.atomic.notify
                    (i32.load offset=45 (local.get $buffer))
                    (i32.load offset=49 (local.get $buffer))))))
              (br $next))))
        "#
    );
    let Ok(module) = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| ModuleBuilder::new(&wasm, alloc).build())
    else {
        panic!()
    };

    struct CountWakeUps(core::sync::atomic::AtomicUsize);
    impl alloc::task::Wake for CountWakeUps {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
    // Number of times that each result of `memory.atomic.wait32` has been seen.
    let mut num_results = [0usize; 3];
    for _ in 0..200 {
        let wake_ups = Arc::new(CountWakeUps(core::sync::atomic::AtomicUsize::new(0)));
        let clock = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let mut builder = ExecutorBuilder::new();
        assert_eq!(
            builder.register_native_interface([1; 32], [0xaa; 32]),
            Ok(())
        );
        builder.set_events_waker(Arc::clone(&wake_ups).into());
        builder.set_clock(Box::new({
            let clock = Arc::clone(&clock);
            move || {
                core::time::Duration::from_nanos(clock.load(core::sync::atomic::Ordering::Relaxed))
            }
        }));
        let executor = builder.build();

        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let num_threads = 1 + u32::try_from((rng_state >> 8) % 6).unwrap_or(0);
        let Ok(mut instance) = InstanceBuilder::new(
            &module,
            [0x22; 32],
            Box::new_in([0u64; 1024], Mmap::read_write()),
            Mmap::read_write(),
        ) else {
            panic!()
        };
        for _ in 1..num_threads {
            let Ok(()) = instance.add_thread(Box::new_in([0u64; 1024], Mmap::read_write())) else {
                panic!()
            };
        }
        let Ok(()) = instance.build(&executor) else {
            panic!()
        };

        // Expected result of the instruction being executed by each thread that isn't waiting.
        let mut expected_results = (0..num_threads)
            .map(|thread| (thread, 0u32))
            .collect::<Vec<_>>();
        // Threads that have sent their result.
        let mut idle = Vec::<u32>::new();
        // Thread, address, and moment when the timeout elapses, in the order of the waits.
        let mut waiting = Vec::<(u32, u32, Option<u64>)>::new();

        for _ in 0..200 {
            loop {
                match executor.run() {
                    RunOutcome::Idle => break,
                    RunOutcome::Ran | RunOutcome::NativeUserConnected { .. } => {}
                    RunOutcome::NativeRequest { id, message, .. } => {
                        let thread = id - 65536;
                        let Some(index) = expected_results
                            .iter()
                            .position(|(expected, _)| *expected == thread)
                        else {
                            panic!()
                        };
                        let (_, result) = expected_results.swap_remove(index);
                        assert_eq!(message, result.to_le_bytes());
                        idle.push(thread);
                    }
                    _ => panic!(),
                }
            }
            assert!(expected_results.is_empty());

            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            let now = clock.load(core::sync::atomic::Ordering::Relaxed);
            let address = u32::try_from((rng_state >> 8) % 2).unwrap_or(0) * 4;

            if idle.is_empty() || rng_state % 4 == 0 {
                // Sometimes stop exactly at the end of a timeout.
                let now = waiting
                    .iter()
                    .filter_map(|(_, _, deadline)| *deadline)
                    .min()
                    .filter(|deadline| rng_state & 0x1_0000 == 0 && *deadline < 1_000_000_000)
                    .unwrap_or(now + (rng_state >> 24) % 50);
                clock.store(now, core::sync::atomic::Ordering::Relaxed);
                for (thread, _, _) in waiting.extract_if(.., |(_, _, deadline)| {
                    deadline.is_some_and(|deadline| deadline <= now)
                }) {
                    expected_results.push((thread, 2));
                    num_results[2] += 1;
                }
                assert_eq!(
                    executor.wake_timed_out(),
                    waiting
                        .iter()
                        .filter_map(|(_, _, deadline)| *deadline)
                        .min()
                        .map(|deadline| core::time::Duration::from_nanos(deadline - now))
                );
                // If all the threads wait forever, nothing can happen anymore.
                if waiting.len() == usize::try_from(num_threads).unwrap_or(0)
                    && waiting.iter().all(|(_, _, deadline)| deadline.is_none())
                {
                    break;
                }
                continue;
            }

            let thread = idle
                .swap_remove(usize::try_from((rng_state >> 40) % 1024).unwrap_or(0) % idle.len());
            let mut response = Vec::new();
            // Whether the executor must report that the next timeout is sooner than before.
            let mut expect_wake_up = false;
            if rng_state & 0x2_0000 == 0 {
                let count = u32::try_from((rng_state >> 24) % 4).unwrap_or(0);
                response.extend_from_slice(&0u32.to_le_bytes());
                response.extend_from_slice(&address.to_le_bytes());
                response.extend_from_slice(&count.to_le_bytes());
                response.extend_from_slice(&0i64.to_le_bytes());
                let mut num_notified = 0;
                while num_notified < count
                    && let Some(index) =
                        waiting.iter().position(|(_, waited, _)| *waited == address)
                {
                    expected_results.push((waiting.remove(index).0, 0));
                    num_results[0] += 1;
                    num_notified += 1;
                }
                expected_results.push((thread, num_notified));
            } else {
                let expected = u32::from((rng_state >> 24) % 8 == 0);
                let timeout = match (rng_state >> 28) % 8 {
                    0 => -1,
                    1 => i64::MIN,
                    2 => i64::MAX,
                    3 => 0,
                    _ => i64::try_from((rng_state >> 32) % 200).unwrap_or(0),
                };
                response.extend_from_slice(&1u32.to_le_bytes());
                response.extend_from_slice(&address.to_le_bytes());
                response.extend_from_slice(&expected.to_le_bytes());
                response.extend_from_slice(&timeout.to_le_bytes());
                // The memory always contains 0.
                if expected != 0 {
                    expected_results.push((thread, 1));
                    num_results[1] += 1;
                } else if timeout == 0 {
                    expected_results.push((thread, 2));
                    num_results[2] += 1;
                } else {
                    let deadline = u64::try_from(timeout).ok().map(|timeout| now + timeout);
                    expect_wake_up = deadline.is_some_and(|deadline| {
                        waiting
                            .iter()
                            .filter_map(|(_, _, other)| *other)
                            .all(|other| deadline < other)
                    });
                    waiting.push((thread, address, deadline));
                }
            }

            let wake_ups_before = wake_ups.0.load(core::sync::atomic::Ordering::Relaxed);
            executor.respond_native(&[1; 32], &[0x22; 32], 65536 + thread, response);
            // The thread receives the response and executes the instruction.
            assert!(executor.run_thread());
            if waiting.last().is_some_and(|(last, _, _)| *last == thread) {
                assert_eq!(
                    wake_ups.0.load(core::sync::atomic::Ordering::Relaxed) - wake_ups_before,
                    usize::from(expect_wake_up)
                );
            }
        }

        // The timeouts of the threads that are still waiting are forgotten.
        executor.terminate_instance(&[0x22; 32]);
        assert_eq!(executor.wake_timed_out(), None);
        while executor.run_thread() {}
        clock.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(executor.wake_timed_out(), None);
        assert!(!executor.run_thread());
    }
    assert!(
        num_results.iter().all(|count| *count > 100),
        "{num_results:?}"
    );
}

/// Runs a program that uses the `wasi-threads` proposal, rewritten by `wasi-to-redshirt`, on multiple
/// CPU cores at the same time. The threads create other threads, use the clock and the random number
/// generator, and report what they have received to the host. Checks that every thread is executed
/// exactly once and with its own globals, that each response goes to the thread that has sent the
/// request, and that the instance ends when the main thread does.
#[test]
fn wasi_threads_random() {
    mod random_interface {
        interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
    }
    mod realtime_clock_interface {
        interface_bindings::interface_bindings_definitions_only!(
            "../interfaces/realtime-clock.cddl"
        );
    }
    mod timer_interface {
        interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
    }

    // Memory layout: 0 is the number of threads that haven't ended, 4 is the number of times that a
    // thread has tried to create another thread, 8 is the number of threads that have reached
    // `$barrier`, 12 is 1 if the threads must call `$barrier`, and 16 is a buffer of the main thread.
    // Each thread has a buffer of 512 bytes starting at 65536.
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "env" "memory" (memory 2 3000 shared))
          (import "wasi" "thread-spawn" (func $spawn (param i32) (result i32)))
          (import "wasi_snapshot_preview1" "random_get"
            (func $random_get (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "clock_time_get"
            (func $clock_time_get (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
          (import "interface-0202020202020202020202020202020202020202020202020202020202020202"
            "notification" (func $report (param i32 i32)))
          (tag $tag (param i32))
          (global $state (mut i32) (i32.const 1234))
          (data $magic "\11\22\33\44")
          (start $init)

          ;; Must be called exactly once per thread, and before anything else.
          (func $init
            (if (i32.ne (global.get $state) (i32.const 1234)) (then unreachable))
            (global.set $state (i32.const 1)))

          ;; Waits until 40 threads have called this function, which is more than the number of cores.
          (func $barrier (param $index i32) (local $n i32)
            ;; Nothing ever notifies this address.
            (if (i32.ne (i32.const 2)
                (memory.atomic.wait32 (i32.const 12) (i32.const 1) (i64.const 1000)))
              (then unreachable))
            (if (i32.ne (i32.const 1)
                (memory.atomic.wait64 (i32.const 8) (i64.const -1) (i64.const -1)))
              (then unreachable))
            (if (i32.eq (i32.atomic.rmw.add (i32.const 8) (i32.const 1)) (i32.const 39)) (then
              (drop (memory.atomic.notify (i32.const 8) (i32.const -1)))
              (return)))
            (loop $wait
              (local.set $n (i32.atomic.load (i32.const 8)))
              (if (i32.eq (local.get $n) (i32.const 40)) (then (return)))
              (if (i32.rem_u (local.get $index) (i32.const 3))
                (then (drop (memory.atomic.wait32 (i32.const 8) (local.get $n)
                  (select (i64.const 1000000) (i64.const -1)
                    (i32.and (local.get $index) (i32.const 1))))))
                (else (if (call $yield) (then unreachable))))
              (br $wait)))

          (func $run (param $tid i32) (param $index i32) (local $buffer i32) (local $n i32)
            (local $exception exnref)
            (if (i32.ne (global.get $state) (i32.const 1)) (then unreachable))
            (global.set $state (i32.const 2))
            (local.set $buffer (i32.add
              (i32.const 65536) (i32.mul (local.get $index) (i32.const 512))))
            (memory.init $magic (local.get $buffer) (i32.const 0) (i32.const 4))
            (i32.store offset=4 (local.get $buffer) (local.get $tid))
            (if (i32.load (i32.const 12)) (then
              ;; Keep a reference to an exception while the thread moves between cores.
              (local.set $exception (block $catch (result exnref)
                (try_table (catch_all_ref $catch) (throw $tag (local.get $index)))
                unreachable))
              (call $barrier (local.get $index))
              (if (i32.ne (local.get $index)
                  (block $catch (result i32)
                    (try_table (catch $tag $catch) (throw_ref (local.get $exception)))
                    unreachable))
                (then unreachable))))
            (if (call $random_get (i32.add (local.get $buffer) (i32.const 8)) (i32.const 300))
              (then unreachable))
            (if (call $clock_time_get (i32.const 1) (i64.const 0)
              (i32.add (local.get $buffer) (i32.const 400))) (then unreachable))
            (if (i64.ne (i64.load offset=400 (local.get $buffer)) (i64.const 123456789))
              (then unreachable))

            ;; Create between 0 and 3 threads, up to a total of 64.
            (if (i32.eqz (i32.load (i32.const 12))) (then (local.set $n (i32.and (i32.load8_u offset=8 (local.get $buffer)) (i32.const 3)))))
            (block $end
              (loop $next
                (br_if $end (i32.eqz (local.get $n)))
                (local.set $n (i32.sub (local.get $n) (i32.const 1)))
                (local.set $index (i32.atomic.rmw.add (i32.const 4) (i32.const 1)))
                (br_if $end (i32.ge_u (local.get $index) (i32.const 64)))
                (drop (i32.atomic.rmw.add (i32.const 0) (i32.const 1)))
                (if (i32.le_s (call $spawn (local.get $index)) (i32.const 0))
                  (then unreachable))
                (br $next)))

            (call $report (local.get $buffer) (i32.const 308))
            (if (i32.ne (global.get $state) (i32.const 2)) (then unreachable))
            (if (i32.eq (i32.atomic.rmw.sub (i32.const 0) (i32.const 1)) (i32.const 1))
              (then (drop (memory.atomic.notify (i32.const 0) (i32.const 1))))))

          (func (export "wasi_thread_start") (param i32 i32)
            (call $run (local.get 0) (local.get 1)))

          (func (export "_start") (local $n i32)
            (if (call $random_get (i32.const 16) (i32.const 1)) (then unreachable))
            (i32.atomic.store (i32.const 0) (i32.const 1))
            (i32.atomic.store (i32.const 4) (i32.const 1))
            (if (i32.load8_u (i32.const 16)) (then
              (i32.store (i32.const 12) (i32.const 1))
              (i32.atomic.store (i32.const 0) (i32.const 40))
              (i32.atomic.store (i32.const 4) (i32.const 40))
              (loop $next
                (local.set $n (i32.add (local.get $n) (i32.const 1)))
                (if (i32.le_s (call $spawn (local.get $n)) (i32.const 0)) (then unreachable))
                (br_if $next (i32.lt_u (local.get $n) (i32.const 39))))))
            (call $run (i32.const 0) (i32.const 0))
            (loop $wait
              (if (local.tee $n (i32.atomic.load (i32.const 0)))
                (then
                  (drop (memory.atomic.wait32
                    (i32.const 0) (local.get $n) (i64.const -1)))
                  (br $wait))))
            (i32.store (i32.const 16) (i32.atomic.load (i32.const 4)))
            (call $report (i32.const 16) (i32.const 4))))
        "#
    );
    let wasm = wasi_to_redshirt::rewrite(&wasm, &[], &[], wasi_to_redshirt::FilesystemAccess::None)
        .unwrap_or_else(|err| panic!("{err:?}"));

    let Ok(module) = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| ModuleBuilder::new(&wasm, alloc).build())
    else {
        panic!()
    };
    assert!(module.is_multithreaded());

    let mut rng_state = 0x6a09_e667_f3bc_c908u64;
    let mut num_threads_executed = 0;
    for _ in 0..1000 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        let interfaces = [
            [2; 32],
            random_interface::random::HASH,
            realtime_clock_interface::realtime_clock::HASH,
            timer_interface::timer::HASH,
        ];
        let mut builder = ExecutorBuilder::new();
        for interface in interfaces {
            assert_eq!(
                builder.register_native_interface(interface, [0xaa; 32]),
                Ok(())
            );
        }
        let executor = builder.build();

        let num_cores = 1 + usize::try_from((rng_state >> 8) % 5).unwrap_or(0);
        let Ok(mut instance) = InstanceBuilder::new(
            &module,
            [0x22; 32],
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        ) else {
            panic!()
        };
        for _ in 1..num_cores {
            let Ok(()) = instance.add_thread(Box::new_in([0u64; 16384], Mmap::read_write())) else {
                panic!()
            };
        }
        let Ok(()) = instance.build(&executor) else {
            panic!()
        };

        let must_stop = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..num_cores {
                scope.spawn(|| {
                    while !must_stop.load(core::sync::atomic::Ordering::Relaxed) {
                        if !executor.run_thread() {
                            std::thread::yield_now();
                        }
                    }
                });
            }

            /// Sets the boolean to `true` when dropped. Otherwise, the scope would never end if the
            /// code below panics.
            struct StopGuard<'a>(&'a core::sync::atomic::AtomicBool);
            impl Drop for StopGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(true, core::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = StopGuard(&must_stop);

            // Requests not answered yet, as interface, identifier, and response.
            let mut unanswered = Vec::<([u8; 32], u32, Vec<u8>)>::new();
            // Random bytes sent to the program and not reported by any thread yet.
            let mut expected_reports =
                hashbrown::HashSet::<Vec<u8>, fnv::FnvBuildHasher>::default();
            let mut thread_ids = hashbrown::HashSet::<u32, fnv::FnvBuildHasher>::default();
            let mut final_report = None;
            let mut num_terminated = 0;
            let started = std::time::Instant::now();
            while num_terminated < interfaces.len() {
                assert!(started.elapsed().as_secs() < 30, "deadlock");
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;

                match executor.next_event() {
                    Some(RunOutcome::NativeUserConnected { .. }) => {}
                    Some(RunOutcome::NativeUserTerminated { .. }) => num_terminated += 1,
                    Some(RunOutcome::NativeRequest {
                        interface,
                        id,
                        message,
                        ..
                    }) => {
                        // Otherwise, a thread could receive the response of another one.
                        assert!(unanswered.iter().all(|(_, other, _)| *other != id));
                        let mut response = Vec::new();
                        if interface == timer_interface::timer::HASH {
                            if timer_interface::timer::MonotonicNowRequest::decode(&message).is_ok()
                            {
                                timer_interface::timer::MonotonicNowResponse {
                                    tag: (),
                                    nanoseconds: 123_456_789,
                                }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            } else {
                                assert!(
                                    timer_interface::timer::WakeUpInRequest::decode(&message)
                                        .is_ok()
                                );
                                timer_interface::timer::WakeUpInResponse { tag: () }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                        } else {
                            assert_eq!(interface, random_interface::random::HASH);
                            let Ok(random_interface::random::GenerateRequest { tag: (), length }) =
                                random_interface::random::GenerateRequest::decode(&message)
                            else {
                                panic!()
                            };
                            let mut data = (0..length)
                                .map(|_| {
                                    rng_state ^= rng_state << 13;
                                    rng_state ^= rng_state >> 7;
                                    rng_state ^= rng_state << 17;
                                    rng_state.to_le_bytes()[0]
                                })
                                .collect::<Vec<u8>>();
                            if length == 300 {
                                assert!(expected_reports.insert(data.clone()));
                            } else {
                                // First request of the main thread.
                                data[0] %= 2;
                            }
                            random_interface::random::GenerateResponse {
                                tag: (),
                                data: &data,
                            }
                            .encode_into(|bytes| response.extend_from_slice(bytes));
                        }
                        unanswered.push((interface, id, response));
                    }
                    Some(RunOutcome::NativeNotification { message, .. }) => {
                        assert!(final_report.is_none());
                        if let Ok(report) = <[u8; 4]>::try_from(&message[..]) {
                            final_report = Some(u32::from_le_bytes(report));
                            continue;
                        }
                        assert_eq!(message.len(), 308);
                        assert_eq!(message[..4], [0x11, 0x22, 0x33, 0x44]);
                        assert!(expected_reports.remove(&message[8..]));
                        assert!(thread_ids.insert(u32::from_le_bytes(
                            message[4..8].try_into().unwrap_or_else(|_| panic!())
                        )));
                    }
                    Some(_) => panic!(),
                    None => {
                        let index = usize::try_from((rng_state >> 16) % 64).unwrap_or(0);
                        if index < unanswered.len() * 8 {
                            let (interface, id, response) =
                                unanswered.swap_remove(index % unanswered.len());
                            executor.respond_native(&interface, &[0x22; 32], id, response);
                        } else {
                            std::thread::yield_now();
                        }
                    }
                }
            }

            // The program can end before a timeout that has become useless.
            assert!(
                unanswered
                    .iter()
                    .all(|(interface, ..)| *interface == timer_interface::timer::HASH)
            );
            assert!(expected_reports.is_empty());
            assert_eq!(
                final_report.map(|num_threads| num_threads.min(64)),
                u32::try_from(thread_ids.len()).ok()
            );
            assert!(thread_ids.iter().all(|id| *id < 0x2000_0000));
            num_threads_executed += thread_ids.len();
        });
    }

    // Make sure that the test is meaningful.
    assert!(num_threads_executed >= 2000, "{num_threads_executed}");
}
