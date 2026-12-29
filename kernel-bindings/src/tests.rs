#![cfg(test)]

use crate::{DeliveryKind, Message, receive};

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
