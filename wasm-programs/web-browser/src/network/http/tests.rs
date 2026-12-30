// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::{Decoder, InvalidResponseError, Response};
use alloc::{format, string::String, vec::Vec};

/// Encodes random responses in all the possible ways, decodes them from pieces of random sizes, and
/// checks that the outcome is the same. Then truncates or modifies them, and checks that nothing
/// panics.
#[test]
fn fuzz() {
    // State of the xorshift random number generator.
    let mut rng = 0x1234_5678_9abc_def1_u64;

    for _ in 0..20_000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let random = rng;

        let body_len = usize::try_from((random >> 8) % 300).unwrap();
        let body = (0..body_len)
            .map(|index| u8::try_from((random.rotate_left(u32::try_from(index).unwrap())) % 256))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let close = random % 2 == 0;
        // 0 for a known length, 1 for chunks, 2 for a body that ends with the connection.
        let encoding = (random >> 1) % 3;

        let mut headers = Vec::from([(String::from("X-Test"), format!("{random}"))]);
        if close {
            headers.push((String::from("Connection"), String::from("foo, Close")));
        }
        match encoding {
            0 => headers.push((String::from("content-length"), format!("{body_len}"))),
            1 => headers.push((String::from("Transfer-Encoding"), String::from("chunked"))),
            _ => {}
        }

        let mut encoded = Vec::new();
        if (random >> 3) % 4 == 0 {
            encoded.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: foo\r\n\r\n");
        }
        encoded.extend_from_slice(b"HTTP/1.1 404 Not Found\r\n");
        for (name, value) in &headers {
            encoded.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        encoded.extend_from_slice(b"\r\n");
        if encoding == 1 {
            let chunk_len = usize::try_from((random >> 20) % 100 + 1).unwrap();
            for chunk in body.chunks(chunk_len) {
                encoded.extend_from_slice(format!("{:x};foo=bar\r\n", chunk.len()).as_bytes());
                encoded.extend_from_slice(chunk);
                encoded.extend_from_slice(b"\r\n");
            }
            encoded.extend_from_slice(b"0\r\n");
            if (random >> 5) % 2 == 0 {
                encoded.extend_from_slice(b"X-Trailer: foo\r\n");
            }
            encoded.extend_from_slice(b"\r\n");
        } else {
            encoded.extend_from_slice(&body);
        }

        let piece_len = usize::try_from((random >> 30) % 200 + 1).unwrap();
        let mut decoder = Decoder::new();
        assert!(decoder.is_empty());
        for piece in encoded.chunks(piece_len) {
            assert!(!decoder.is_finished());
            decoder.on_data(piece).unwrap();
            assert!(!decoder.is_empty());
        }
        assert_eq!(decoder.is_finished(), encoding != 2);
        assert_eq!(decoder.can_reuse_connection(), encoding != 2 && !close);
        decoder.on_end().unwrap();
        assert!(decoder.is_finished());
        assert_eq!(
            decoder.into_response(),
            Response {
                status: 404,
                headers,
                body,
            }
        );

        // Truncated response.
        if encoding != 2 {
            let mut decoder = Decoder::new();
            let len = usize::try_from(random >> 32).unwrap() % encoded.len();
            decoder.on_data(&encoded[..len]).unwrap();
            assert!(!decoder.is_finished());
            assert_eq!(decoder.on_end(), Err(InvalidResponseError));
        }

        // Modified response. The outcome doesn't matter.
        let index = usize::try_from(random >> 33).unwrap() % encoded.len();
        encoded[index] = u8::try_from((random >> 12) % 256).unwrap();
        let mut decoder = Decoder::new();
        for piece in encoded.chunks(piece_len) {
            if decoder.on_data(piece).is_err() {
                break;
            }
        }
        let _ = decoder.on_end();
    }
}
