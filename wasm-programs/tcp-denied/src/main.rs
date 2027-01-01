// Copyright 2026  Pierre Krieger

//! Handles the `tcp` interface by denying all communication. Never terminates.
//!
//! This makes it possible to start a program that requires the `tcp` interface without giving it
//! access to the network.
//!
//! The programs that use this one, called the clients, can never open any connection: every attempt
//! is answered as if the machine wasn't connected to any network. They can't listen on any port either.

extern crate alloc;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/tcp.cddl");

use alloc::vec::Vec;
use kernel_bindings::DeliveryKind;

fn main() {
    loop {
        let message = kernel_bindings::next_message();
        match message.kind {
            DeliveryKind::Request { id, .. } => {
                let mut response = Vec::new();
                if tcp::ConnectRequest::decode(&message.content).is_ok() {
                    tcp::ConnectResponse::ConnectFailure(tcp::ConnectFailure {
                        tag: (),
                        reason: tcp::ConnectFailureReason::Unreachable(tcp::Unreachable {
                            tag: (),
                        }),
                    })
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if tcp::ListenRequest::decode(&message.content).is_ok() {
                    tcp::ListenResponse::ListenFailure(tcp::ListenFailure {
                        tag: (),
                        reason: tcp::ListenFailureReason::OtherFailure(tcp::OtherFailure {
                            tag: (),
                        }),
                    })
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if tcp::AcceptRequest::decode(&message.content).is_ok() {
                    tcp::AcceptResponse::NotListening(tcp::NotListening { tag: () })
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if tcp::ReceiveRequest::decode(&message.content).is_ok()
                    || tcp::SendRequest::decode(&message.content).is_ok()
                {
                    // Clients never have any connection.
                    tcp::ConnectionLost { tag: () }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else {
                    // Invalid messages are never answered, as the interface doesn't have any error.
                    continue;
                }
                kernel_bindings::respond(&message.sender_public_key, id, &response);
            }
            // Clients never have any connection and never listen. There is thus nothing to finish, to
            // close, or to stop.
            DeliveryKind::Notification { .. } => {}
            DeliveryKind::UserConnected | DeliveryKind::UserTerminated => {}
            // This program never sends any request.
            DeliveryKind::Response { .. } | DeliveryKind::HandlerTerminated { .. } => {
                unreachable!()
            }
        }
    }
}
