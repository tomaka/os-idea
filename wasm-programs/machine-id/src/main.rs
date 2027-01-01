// Copyright 2026  Pierre Krieger

//! Handles the `machine-id` interface, using a private key that never leaves this program. Never
//! terminates.
//!
//! The program must be passed one command-line argument, which is embedded in the Wasm binary when it
//! is built: the Ed25519 private key of the machine, in hexadecimal. The Wasm binary must
//! consequently be kept secret.

// TODO: generate the private key the first time that the machine starts, and store it on the disk, so
// that the same binary can be used on multiple machines

extern crate alloc;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/machine-id.cddl");

use alloc::vec::Vec;
use kernel_bindings::DeliveryKind;

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [private_key] = &*args else {
        panic!("expected one argument")
    };
    let Some(private_key) = Some(private_key)
        .filter(|private_key| private_key.is_ascii())
        .and_then(|private_key| {
            (0..private_key.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(private_key.get(index..index + 2)?, 16).ok())
                .collect::<Option<Vec<_>>>()
        })
        .and_then(|private_key| <[u8; 32]>::try_from(private_key).ok())
    else {
        // The argument isn't printed, as it is secret.
        panic!("invalid private key")
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&private_key);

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
                public_key: signing_key.verifying_key().to_bytes(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = machine_id::SignRequest::decode(&message.content) {
            machine_id::SignatureResponse {
                tag: (),
                signature: ed25519_dalek::Signer::sign(&signing_key, request.message).to_bytes(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = machine_id::DiffieHellmanRequest::decode(&message.content) {
            let shared_secret =
                x25519_dalek::x25519(signing_key.to_scalar_bytes(), request.public_key);
            if shared_secret == [0; 32] {
                machine_id::DiffieHellmanResponse::InvalidPublicKeyResponse(
                    machine_id::InvalidPublicKeyResponse { tag: () },
                )
            } else {
                machine_id::DiffieHellmanResponse::SharedSecretResponse(
                    machine_id::SharedSecretResponse {
                        tag: (),
                        shared_secret,
                    },
                )
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            // Invalid messages are never answered, as the interface doesn't have any error.
            continue;
        }
        kernel_bindings::respond(&message.sender_public_key, id, &response);
    }
}
