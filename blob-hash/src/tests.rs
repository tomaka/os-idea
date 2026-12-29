#![cfg(test)]

use crate::{Decoder, Encoder, InvalidEncoding, Tree};
use alloc::sync::Arc;
use chacha20::rand_core::{Rng as _, SeedableRng as _};

/// Compares the hash with a direct implementation of its definition, then transfers blobs from
/// random offsets, both correctly and with random alterations.
#[test]
fn fuzz() {
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    for iteration in 0..40u32 {
        // Lengths close to a multiple of the length of a piece are the most interesting.
        let len = match iteration {
            0 => 0,
            _ if rng.next_u32() % 2 == 0 => rng.next_u32() % 1_000_000,
            _ => ((rng.next_u32() % 18) * 65536 + rng.next_u32() % 3).saturating_sub(1),
        };
        let mut blob = vec![0; usize::try_from(len).unwrap()];
        rng.fill_bytes(&mut blob);
        let tree = Arc::new(Tree::new(&blob));

        // The definition is equivalent to repeatedly hashing the nodes two by two, where a node
        // that is alone at the end is left untouched.
        let mut nodes = blob
            .chunks(65536)
            .chain(blob.is_empty().then_some(&[][..]))
            .map(|piece| *blake3::hash(&[&[0], piece].concat()).as_bytes())
            .collect::<Vec<_>>();
        while nodes.len() > 1 {
            nodes = nodes
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => *blake3::hash(&[&[1], &left[..], right].concat()).as_bytes(),
                    _ => pair[0],
                })
                .collect::<Vec<_>>();
        }
        let expected = blake3::hash(&[&[2], &u64::from(len).to_be_bytes()[..], &nodes[0]].concat());
        assert_eq!(tree.hash(), expected.as_bytes());

        let start = match rng.next_u32() % 4 {
            0 => 0,
            1 => rng.next_u64(),
            _ => u64::from(rng.next_u32() % (len + 1)),
        };
        let first_piece =
            usize::try_from(start.min(u64::from(len.saturating_sub(1)))).unwrap() / 65536 * 65536;
        let mut encoded = Vec::new();
        for piece in Encoder::new(tree.clone(), start) {
            encoded.extend_from_slice(&piece.proof);
            encoded.extend_from_slice(&blob[piece.piece]);
        }

        let mut altered = encoded.clone();
        let index = usize::try_from(rng.next_u32()).unwrap() % altered.len();
        let alteration = rng.next_u32() % 5;
        match alteration {
            0 => altered[index] ^= 1 << (rng.next_u32() % 8),
            1 => altered.truncate(index),
            2 => altered.push(0),
            _ => {}
        }

        let mut decoder = Decoder::new(*tree.hash(), start);
        let mut decoded = Vec::new();
        let mut result = Ok(());
        let mut remaining = &altered[..];
        while !remaining.is_empty() && result.is_ok() {
            let max_len = [10, 5_000, 1_000_000][usize::try_from(rng.next_u32() % 3).unwrap()];
            let len = usize::try_from(1 + rng.next_u32() % max_len).unwrap();
            let (mut data, rest) = remaining.split_at(len.min(remaining.len()));
            remaining = rest;
            loop {
                match decoder.decode(&mut data) {
                    Ok(Some(piece)) => {
                        assert_eq!(piece.blob_len, u64::try_from(blob.len()).unwrap());
                        assert_eq!(
                            piece.offset,
                            u64::try_from(first_piece + decoded.len()).unwrap()
                        );
                        decoded.extend_from_slice(&piece.data);
                    }
                    Ok(None) => {
                        assert!(data.is_empty());
                        break;
                    }
                    Err(err) => {
                        assert_eq!(decoder.decode(&mut &[0][..]), Err(InvalidEncoding));
                        result = Err(err);
                        break;
                    }
                }
            }
        }

        // Whatever happens, only the correct data is ever returned.
        assert!(blob[first_piece..].starts_with(&decoded));
        assert_eq!(result.is_err(), matches!(alteration, 0 | 2));
        if alteration >= 2 {
            assert_eq!(decoded, blob[first_piece..]);
        }
    }
}
