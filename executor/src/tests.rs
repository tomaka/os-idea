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
/// busy.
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

    let Ok(module) = ModuleBuilder::new(&wasm, Mmap::read_write_exec()).build() else {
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
            InstanceBuilder::new(&module, [0xbb; 32], Mmap::read_write(), Mmap::read_write())
                .build(&executor),
            Err(InstanceBuilderError::DuplicatePublicKey)
        ));

        let num_instances = 1 + usize::try_from(rng_state % 16).unwrap_or_else(|_| unreachable!());
        for index in 0..num_instances {
            let public_key = [u8::try_from(index).unwrap_or_else(|_| unreachable!()); 32];
            let Ok(()) =
                InstanceBuilder::new(&module, public_key, Mmap::read_write(), Mmap::read_write())
                    .build(&executor)
            else {
                panic!()
            };
        }

        // Requests received by the host and not answered yet.
        let mut unanswered = Vec::<([u8; 32], u32)>::new();
        // For each instance, encoded messages that it is expected to report, in order.
        let mut expected_reports =
            hashbrown::HashMap::<[u8; 32], VecDeque<Vec<u8>>, fnv::FnvBuildHasher>::default();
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
                Some(RunOutcome::NativeRequest {
                    interface,
                    sender,
                    id,
                    message,
                }) => {
                    assert_eq!(interface, [1; 32]);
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

        assert_eq!(num_requests, num_instances * 3);
        assert_eq!(num_reports, num_instances * 3);
        assert!(expected_reports.values().all(|queue| queue.is_empty()));
    }
}
