// Copyright 2026  Pierre Krieger

//! Handles the `udp` interface by denying all communication. Never terminates.
//!
//! This makes it possible to start a program that requires the `udp` interface without giving it
//! access to the network.
//!
//! The programs that use this one, called the clients, can never bind any port: a request for a
//! specific port is answered as if this port was already in use, and a request for any port as if
//! no port was available. As a consequence, clients never receive any datagram, and the ones that
//! they send are dropped.

extern crate alloc;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/udp.cddl");

use alloc::vec::Vec;
use kernel_bindings::DeliveryKind;

fn main() {
    loop {
        let message = kernel_bindings::next_message();
        match message.kind {
            DeliveryKind::Request { id, .. } => {
                let mut response = Vec::new();
                if udp::BindRequest::decode(&message.content).is_ok() {
                    udp::BindResponse {
                        tag: (),
                        success: false,
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if udp::BindAnyRequest::decode(&message.content).is_ok() {
                    udp::BindAnyResponse::NoPortAvailable(udp::NoPortAvailable { tag: () })
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if udp::NextIncomingOnPortRequest::decode(&message.content).is_ok() {
                    udp::NextIncomingOnPortResponse::PortNotBound(udp::PortNotBound { tag: () })
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if udp::JoinIpv6MulticastRequest::decode(&message.content).is_ok() {
                    udp::JoinIpv6MulticastResponse {
                        tag: (),
                        success: false,
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else {
                    // A `next-incoming-request` waits for a datagram, which never comes. Invalid
                    // messages are never answered, as the interface doesn't have any error.
                    continue;
                }
                kernel_bindings::respond(&message.sender_public_key, id, &response);
            }
            // Clients never own any port. There is thus nothing to unbind, and the datagrams that
            // they send must be dropped.
            DeliveryKind::Notification { .. } => {}
            DeliveryKind::UserConnected | DeliveryKind::UserTerminated => {}
            // This program never sends any request.
            DeliveryKind::Response { .. } | DeliveryKind::HandlerTerminated { .. } => {
                unreachable!()
            }
        }
    }
}
