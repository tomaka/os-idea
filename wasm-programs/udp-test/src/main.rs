// Copyright 2026  Pierre Krieger

//! Binds a UDP port, sends a datagram to itself over IPv6 and over IPv4, waits for both, and
//! reports the outcome through the `test` interface.

#![no_std]
#![no_main]

extern crate alloc;

#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");

#[unsafe(no_mangle)]
pub extern "C" fn main() {
    let udp::BindAnyResponse::BoundAny(udp::BoundAny { tag: (), local_port }) =
        udp::emit_bind_any_request(&udp::BindAnyRequest { tag: () })
    else {
        test::emit_hello_request(&test::HelloRequest("udp-test: no port available"));
        return;
    };

    udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
        tag: (),
        local_port,
        remote_address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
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
        let message = match udp::emit_next_incoming_on_port_request(
            &udp::NextIncomingOnPortRequest { tag: (), local_port },
        ) {
            udp::NextIncomingOnPortResponse::UdpIpv6Message(message) => alloc::format!(
                "udp-test: received {:?} from IPv6 port {}",
                core::str::from_utf8(message.payload),
                message.remote_port
            ),
            udp::NextIncomingOnPortResponse::UdpIpv4Message(message) => alloc::format!(
                "udp-test: received {:?} from IPv4 {:?} port {}",
                core::str::from_utf8(message.payload),
                message.remote_address,
                message.remote_port
            ),
            udp::NextIncomingOnPortResponse::PortNotBound(_) => {
                alloc::string::String::from("udp-test: port not bound")
            }
        };
        test::emit_hello_request(&test::HelloRequest(&message));
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
