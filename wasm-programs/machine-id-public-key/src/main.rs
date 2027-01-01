// Copyright 2026  Pierre Krieger

//! Handles the `machine-id` interface on top of another program that handles the same interface, but
//! only gives access to the public key of the machine. Never terminates.
//!
//! Many programs need the public key of the machine in order to indicate to other interfaces which
//! machine to use. The programs that use this one can do so, but can't act on behalf of the machine:
//! the requests that involve the private key are refused.

extern crate alloc;

interface_bindings::interface_bindings!("../../interfaces/machine-id.cddl");

use alloc::vec::Vec;
use kernel_bindings::DeliveryKind;

fn main() {
    machine_id::emit_public_key_request_with_id(0, &machine_id::PublicKeyRequest { tag: () });
    let Ok(Ok(machine_id::PublicKeyResponse {
        tag: (),
        public_key,
    })) = kernel_bindings::next_response(0)
        .as_deref()
        .map(machine_id::PublicKeyResponse::decode)
    else {
        panic!("no valid response from the handler of `machine-id`")
    };

    loop {
        let message = kernel_bindings::next_interface_message(&machine_id::HASH);
        let DeliveryKind::Request { id, .. } = message.kind else {
            // Nothing is stored about the users, and the interface doesn't have any notification.
            continue;
        };

        let mut response = Vec::new();
        if machine_id::PublicKeyRequest::decode(&message.content).is_ok() {
            machine_id::PublicKeyResponse {
                tag: (),
                public_key,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if machine_id::SignRequest::decode(&message.content).is_ok()
            || machine_id::DiffieHellmanRequest::decode(&message.content).is_ok()
        {
            machine_id::AccessRefusedResponse { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            // Invalid messages are never answered, as the interface doesn't have any corresponding
            // error.
            continue;
        }
        kernel_bindings::respond(&message.sender_public_key, id, &response);
    }
}
