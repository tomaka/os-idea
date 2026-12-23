#![cfg(test)]

use crate::{Delivery, DeliveryKind, decode};

/// Encodes random messages, and checks that decoding them yields the original message, that
/// truncated or extended encodings are rejected, and that decoding corrupted encodings never
/// panics and never yields the original message.
#[test]
fn encode_decode_random() {
    let mut rng_state = 0x2545_f491_4f6c_dd1du64;

    for _ in 0..5000 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;

        // The shift makes identifiers and lengths of all orders of magnitude likely.
        let id =
            u32::try_from((rng_state >> 32) >> (rng_state % 32)).unwrap_or_else(|_| unreachable!());
        let message_len = usize::try_from((rng_state >> 47) >> ((rng_state >> 5) % 17))
            .unwrap_or_else(|_| unreachable!());
        let message = rng_state
            .to_le_bytes()
            .into_iter()
            .cycle()
            .take(message_len)
            .collect::<Vec<_>>();
        let sender_public_key = [rng_state.to_be_bytes()[3]; 32];
        let interface = [rng_state.to_be_bytes()[4]; 32];
        let (kind, encoded_kind, has_id) = match (rng_state >> 10) % 6 {
            0 => (DeliveryKind::Notification { interface }, 0, false),
            1 => (DeliveryKind::Request { interface, id }, 1, true),
            2 => (DeliveryKind::Response { id }, 2, true),
            3 => (DeliveryKind::UserConnected, 3, false),
            4 => (DeliveryKind::UserTerminated, 4, false),
            _ => (DeliveryKind::HandlerTerminated { id }, 5, true),
        };
        let delivery = Delivery {
            sender_public_key: &sender_public_key,
            kind,
            message: &message,
        };

        let mut encoded = Vec::new();
        delivery.encode_into(|bytes| encoded.extend_from_slice(bytes));
        assert_eq!(encoded.len(), delivery.encoded_len());
        assert_eq!(encoded[..2], [0x58, 0x20]);
        assert_eq!(encoded[2..34], sender_public_key);
        assert_eq!(encoded[34], encoded_kind);
        assert_eq!(encoded[35] == 0xf6, !has_id);
        assert_eq!(decode(&encoded), Ok(delivery));

        let position = usize::try_from(rng_state >> 16).unwrap_or_else(|_| unreachable!());
        assert!(decode(&encoded[..position % encoded.len()]).is_err());
        // Favor the start of the message, where everything other than the message itself is.
        let position = position % encoded.len().min(84);
        encoded[position] ^= 1 << (rng_state % 8);
        assert_ne!(decode(&encoded), Ok(delivery));
        encoded[position] ^= 1 << (rng_state % 8);
        encoded.push(0);
        assert!(decode(&encoded).is_err());
    }
}
