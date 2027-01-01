// Copyright 2026  Pierre Krieger

//! Handles the `content-address-fetch` interface for the programs of the menu of `compositor`, with
//! fonts that are embedded in this program, and that Servo uses. Never terminates.
//!
//! The empty payload can be fetched as well, which makes it possible for `compositor` to find the
//! public key of this program.
//!
//! The payloads that this program doesn't have are never returned, as allowed by the interface.

// TODO: this program is temporary, until `p2p-bin` can provide these fonts to the programs of the
// menu

extern crate alloc;

interface_bindings::interface_bindings_definitions_only!(
    "../../interfaces/content-address-fetch.cddl"
);

use alloc::{collections::BTreeMap, vec::Vec};
use kernel_bindings::DeliveryKind;

fn main() {
    // The list of fonts is the same as in `xtask`, which passes their hashes to Servo.
    let payloads = [
        &[][..],
        include_bytes!("../../blitz-browser/fonts/LiberationMono-Regular.ttf"),
        include_bytes!("../../blitz-browser/fonts/LiberationSans-Bold.ttf"),
        include_bytes!("../../blitz-browser/fonts/LiberationSans-Regular.ttf"),
        include_bytes!("../../blitz-browser/fonts/LiberationSerif-Regular.ttf"),
    ]
    .map(|payload| (*blob_hash::Tree::new(payload).hash(), payload));

    // The keys are the public keys of the users and the identifiers of the fetches. The values are
    // the payloads and the number of bytes that have already been returned.
    let mut fetches = BTreeMap::<([u8; 32], u64), (&[u8], usize)>::new();
    let mut next_fetch_id = 0u64;

    loop {
        let message = kernel_bindings::next_message();
        match message.kind {
            DeliveryKind::Request { interface, id } if interface == content_address_fetch::HASH => {
                let mut response = Vec::new();
                if let Ok(request) =
                    content_address_fetch::FetchStartRequest::decode(&message.content)
                {
                    let Some((_, payload)) =
                        payloads.iter().find(|(hash, _)| *hash == request.hash)
                    else {
                        // Never answered, as no other source can provide the payload.
                        continue;
                    };
                    let fetch_id = next_fetch_id;
                    next_fetch_id += 1;
                    fetches.insert((message.sender_public_key, fetch_id), (payload, 0));
                    content_address_fetch::FetchStarted {
                        tag: (),
                        fetch_id,
                        payload_length: u64::try_from(payload.len())
                            .unwrap_or_else(|_| unreachable!()),
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if let Ok(request) =
                    content_address_fetch::FetchNextRequest::decode(&message.content)
                {
                    let key = (message.sender_public_key, request.fetch_id);
                    let Some((payload, returned)) = fetches.get_mut(&key) else {
                        // Ignored, as indicated by the interface.
                        continue;
                    };
                    if *returned == payload.len() {
                        fetches.remove(&key);
                        content_address_fetch::FetchNextResponse::FetchFinished(
                            content_address_fetch::FetchFinished { tag: () },
                        )
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    } else {
                        // The parts are small enough for the messages to stay small.
                        let end = payload.len().min(*returned + 65536);
                        content_address_fetch::FetchNextResponse::FetchData(
                            content_address_fetch::FetchData {
                                tag: (),
                                data: &payload[*returned..end],
                            },
                        )
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                        *returned = end;
                    }
                } else {
                    // Invalid messages are never answered, as the interface doesn't have any error.
                    continue;
                }
                kernel_bindings::respond(&message.sender_public_key, id, &response);
            }
            DeliveryKind::Notification { interface }
                if interface == content_address_fetch::HASH =>
            {
                if let Ok(notification) = content_address_fetch::FetchStop::decode(&message.content)
                {
                    fetches.remove(&(message.sender_public_key, notification.fetch_id));
                }
            }
            DeliveryKind::UserTerminated => {
                fetches.retain(|(user, _), _| *user != message.sender_public_key);
            }
            // No other interface is handled by this program, and it doesn't send any request.
            _ => {}
        }
    }
}
