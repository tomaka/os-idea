#![cfg(test)]

use crate::{DeliveryKind, Message, RequestId, receive};

/// Receives random messages from a fake executor, and checks that they are decoded properly, no
/// matter whether they fit in the initial buffer.
#[test]
fn receive_random() {
    let mut rng_state = 0x2545_f491_4f6c_dd1du64;
    let mut num_retries = 0usize;

    for _ in 0..10000 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        let [byte0, byte1, byte2, byte3, id @ ..] = rng_state.to_le_bytes();
        let id = u32::from_le_bytes(id);
        let interface = [byte0; 32];
        let message = Message {
            sender_public_key: [byte1; 32],
            kind: match byte2 % 6 {
                0 => DeliveryKind::Notification { interface },
                1 => DeliveryKind::Request { interface, id },
                2 => DeliveryKind::Response { id },
                3 => DeliveryKind::UserConnected,
                4 => DeliveryKind::UserTerminated,
                _ => DeliveryKind::HandlerTerminated { id },
            },
            content: rng_state
                .to_be_bytes()
                .into_iter()
                .cycle()
                // The shift makes lengths of all orders of magnitude likely, including zero.
                .take(usize::from(
                    u16::from_le_bytes([byte2, byte3]) >> (byte0 % 16),
                ))
                .collect::<Vec<_>>(),
        };

        let mut encoded = Vec::new();
        program_mailbox::Delivery {
            sender_public_key: &message.sender_public_key,
            kind: message.kind,
            message: &message.content,
        }
        .encode_into(|bytes| encoded.extend_from_slice(bytes));
        let mut num_calls = 0usize;
        let received = receive(|buffer| {
            num_calls += 1;
            if let Some(destination) = buffer.get_mut(..encoded.len()) {
                destination.copy_from_slice(&encoded);
            }
            encoded.len()
        });
        assert_eq!(received, message);
        assert!(num_calls <= 2);
        num_retries += num_calls - 1;
    }

    // Make sure that the test is meaningful.
    assert!((100..9000).contains(&num_retries), "{num_retries}");
}

/// Allocates and frees identifiers randomly from several threads, and checks that the identifiers
/// that are in use are all different.
#[test]
fn request_ids_random() {
    let in_use = std::sync::Mutex::new(vec![false; 65536]);
    std::thread::scope(|scope| {
        for thread_index in 0..4u64 {
            let in_use = &in_use;
            scope.spawn(move || {
                let mut rng_state = 0x9e37_79b9_7f4a_7c15u64 ^ thread_index;
                let mut ids = Vec::new();
                for _ in 0..200_000 {
                    rng_state ^= rng_state << 13;
                    rng_state ^= rng_state >> 7;
                    rng_state ^= rng_state << 17;
                    // Identifiers are allocated more often than freed, so that they run out in
                    // some parts of the test.
                    if ids.is_empty() || (rng_state % 100 < 55 && ids.len() < 16000) {
                        let id = RequestId::allocate();
                        let index = usize::try_from(id.get()).unwrap();
                        assert_ne!(index, 0);
                        let mut in_use = in_use.lock().unwrap();
                        assert!(!in_use[index], "identifier {index} allocated twice");
                        in_use[index] = true;
                        drop(in_use);
                        ids.push(id);
                    } else {
                        let position = usize::try_from(rng_state >> 32).unwrap() % ids.len();
                        let id = ids.swap_remove(position);
                        let index = usize::try_from(id.get()).unwrap();
                        in_use.lock().unwrap()[index] = false;
                        drop(id);
                    }
                }
                // Other threads can allocate the remaining identifiers once they are dropped.
                let mut in_use = in_use.lock().unwrap();
                for id in ids {
                    in_use[usize::try_from(id.get()).unwrap()] = false;
                }
            });
        }
    });
}
