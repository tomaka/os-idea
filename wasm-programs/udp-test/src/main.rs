// Copyright 2026  Pierre Krieger

//! Binds a UDP port, sends a datagram to itself over IPv6 and over IPv4, waits for both, and
//! reports the outcome through the `test` interface.

interface_bindings::interface_bindings!("../../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");

fn main() {
    let machine_id_public::PublicKeyResponse {
        tag: (),
        public_key: machine_public_key,
    } = machine_id_public::emit_public_key_request(&machine_id_public::PublicKeyRequest {
        tag: (),
    });
    let udp::BindAnyResponse::BoundAny(udp::BoundAny {
        tag: (),
        local_port,
    }) = udp::emit_bind_any_request(&udp::BindAnyRequest {
        tag: (),
        machine_public_key,
    })
    else {
        test::emit_hello_request(&test::HelloRequest("udp-test: no port available"));
        return;
    };

    udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
        tag: (),
        local_port,
        remote_address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        remote_network: 0,
        remote_port: local_port,
        payload: b"hello over IPv6",
    });
    udp::emit_udp_ipv4_message(&udp::UdpIpv4Message {
        tag: (),
        local_port,
        remote_address: [127, 0, 0, 1],
        remote_port: local_port,
        payload: b"hello over IPv4",
    });

    for _ in 0..2 {
        let message =
            match udp::emit_next_incoming_on_port_request(&udp::NextIncomingOnPortRequest {
                tag: (),
                local_port,
            }) {
                udp::NextIncomingOnPortResponse::UdpIpv6Message(message) => format!(
                    "udp-test: received {:?} from IPv6 port {}",
                    core::str::from_utf8(message.payload),
                    message.remote_port
                ),
                udp::NextIncomingOnPortResponse::UdpIpv4Message(message) => format!(
                    "udp-test: received {:?} from IPv4 {:?} port {}",
                    core::str::from_utf8(message.payload),
                    message.remote_address,
                    message.remote_port
                ),
                udp::NextIncomingOnPortResponse::PortNotBound(_) => {
                    String::from("udp-test: port not bound")
                }
            };
        test::emit_hello_request(&test::HelloRequest(&message));
    }
}
