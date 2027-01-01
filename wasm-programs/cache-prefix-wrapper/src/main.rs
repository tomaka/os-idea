// Copyright 2026  Pierre Krieger

//! Handles the `cache` interface by forwarding the requests to another program that handles the same
//! interface, after having added a prefix in front of the key of each entry. Never terminates.
//!
//! The program must be passed one command-line argument, which is embedded in the Wasm binary when it
//! is built: the prefix.
//!
//! From the point of view of the other program, all the entries belong to this program. They
//! consequently only disappear when this program terminates, and not when its user does.

// FIXME: if this program has multiple users, they can access the entries of each other, which the
// `cache` interface forbids

extern crate alloc;

interface_bindings::interface_bindings!("../../interfaces/cache.cddl");

use alloc::vec::Vec;
use kernel_bindings::DeliveryKind;

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [prefix] = &*args else {
        panic!("expected one argument")
    };

    // The requests are forwarded one by one, as they must be processed in order.
    loop {
        let message = kernel_bindings::next_interface_message(&cache::HASH);
        let DeliveryKind::Request { id, .. } = message.kind else {
            // Nothing is stored about the users, and the interface doesn't have any notification.
            continue;
        };

        let mut response = Vec::new();
        if let Ok(request) = cache::GetRequest::decode(&message.content) {
            cache::emit_get_request_with_id(
                0,
                &cache::GetRequest {
                    tag: (),
                    machine_public_key: request.machine_public_key,
                    key: &[prefix.as_bytes(), request.key].concat(),
                },
            );
            let forwarded = kernel_bindings::next_response(0);
            cache::GetResponse {
                tag: (),
                // If the other program has terminated or misbehaves, the cache is simply empty.
                value: forwarded
                    .as_deref()
                    .ok()
                    .and_then(|response| cache::GetResponse::decode(response).ok())
                    .and_then(|response| response.value),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = cache::SetRequest::decode(&message.content) {
            cache::emit_set_request_with_id(
                0,
                &cache::SetRequest {
                    tag: (),
                    machine_public_key: request.machine_public_key,
                    key: &[prefix.as_bytes(), request.key].concat(),
                    value: request.value,
                    expiration: request.expiration,
                },
            );
            // Nothing is guaranteed to be stored, and failures can thus be ignored.
            let _ = kernel_bindings::next_response(0);
            cache::SetResponse { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            // Invalid messages are never answered, as the interface doesn't have any error.
            continue;
        }
        kernel_bindings::respond(&message.sender_public_key, id, &response);
    }
}
