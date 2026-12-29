#![cfg(test)]

use crate::{DeliveryKind, Message, next_message, redshirt_wasi_foreign_message};
use alloc::collections::VecDeque;

/// Passes random messages to `redshirt_wasi_foreign_message`, interleaved with calls to
/// `next_message`, and checks that the messages are returned unmodified and in order.
#[test]
fn foreign_messages_random() {
    let mut rng_state = 0x2545_f491_4f6c_dd1du64;
    let mut expected = VecDeque::new();

    for _ in 0..10000 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        if (rng_state >> 60) < 8 {
            if let Some(expected) = expected.pop_front() {
                assert_eq!(next_message(), expected);
            }
            continue;
        }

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
        // SAFETY: the pointer and length designate a valid buffer.
        unsafe { redshirt_wasi_foreign_message(encoded.as_ptr(), encoded.len()) };
        // The message must have been copied.
        encoded.fill(0);
        expected.push_back(message);
    }

    for expected in expected {
        assert_eq!(next_message(), expected);
    }
}
