#![cfg(test)]

use crate::{BootstrapNode, Config, build_p2p_server_starter, p2p_server};
use alloc::{format, vec, vec::Vec};
use core::{net::IpAddr, num::NonZero};
use program_mailbox::{Delivery, DeliveryKind};

/// Runs programs generated with random configurations, and checks the request that they send and
/// how they react to each possible outcome.
#[test]
fn fuzz() {
    #[derive(Default)]
    struct State {
        /// Identifier and content of each request sent by the program, in order.
        requests: Vec<(u32, Vec<u8>)>,
        /// Response to the request, or `None` if the handler of the interface has terminated.
        response: Option<Vec<u8>>,
        /// `true` if the response has been received by the program.
        delivered: bool,
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;

    for iteration in 0..500 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let mut private_key = [0; 32];
        for (index, byte) in private_key.iter_mut().enumerate() {
            *byte = rng.to_le_bytes()[index % 8].wrapping_mul(u8::try_from(index).unwrap());
        }
        let [port0, port1, num, ..] = rng.to_be_bytes();
        let config = Config {
            private_key,
            udp_listening_port: NonZero::new(u16::from_le_bytes([port0, port1]))
                .unwrap_or(NonZero::<u16>::MAX),
            // From time to time, the request takes more than one page of memory.
            bootstrap_nodes: (0..if iteration % 50 < 5 {
                3000
            } else {
                usize::from(num % 5)
            })
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let [pick, port0, port1, ip @ ..] = rng.to_be_bytes();
                    BootstrapNode {
                        public_key: [pick; 32],
                        ip: if pick % 2 == 0 {
                            IpAddr::from([ip[0], ip[1], ip[2], ip[3]])
                        } else {
                            IpAddr::from([ip[4]; 16])
                        },
                        udp_port: NonZero::new(u16::from_le_bytes([port0, port1]))
                            .unwrap_or(NonZero::<u16>::MIN),
                    }
                })
                .collect::<Vec<_>>(),
        };

        let mut response = Vec::new();
        match iteration % 5 {
            0 => p2p_server::NodeStarted { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes)),
            1 => p2p_server::UdpPortOccupied { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes)),
            2 => p2p_server::PrivateKeyAlreadyUsed { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes)),
            // Doesn't fit in the buffer of the program.
            3 => response = vec![0x81; 1000],
            _ => {}
        }

        let engine = wasmi::Engine::default();
        let module = wasmi::Module::new(&engine, build_p2p_server_starter(&config)).unwrap();
        let mut store = wasmi::Store::new(
            &engine,
            State {
                response: (iteration % 5 != 4).then_some(response),
                ..State::default()
            },
        );
        let mut linker = wasmi::Linker::<State>::new(&engine);
        linker
            .func_wrap(
                &format!("interface-{}", blake3::Hash::from_bytes(p2p_server::HASH)),
                "request",
                |mut caller: wasmi::Caller<'_, State>, id: u32, ptr: u32, len: u32| {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap();
                    let mut request = vec![0; usize::try_from(len).unwrap()];
                    memory
                        .read(&caller, usize::try_from(ptr).unwrap(), &mut request)
                        .unwrap();
                    caller.data_mut().requests.push((id, request));
                },
            )
            .unwrap();
        linker
            .func_wrap(
                "interface",
                "wait_for_message",
                |mut caller: wasmi::Caller<'_, State>,
                 ptr: u32,
                 len: u32|
                 -> Result<u32, wasmi::Error> {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap();
                    let state = caller.data_mut();
                    // Once the node is running, the program waits forever. Interrupt it.
                    if state.delivered {
                        return Err(wasmi::Error::i32_exit(0));
                    }
                    state.delivered = true;
                    let &[(id, _)] = &*state.requests else {
                        panic!()
                    };
                    let mut message = Vec::new();
                    Delivery {
                        sender_public_key: &[0xee; 32],
                        kind: match state.response {
                            Some(_) => DeliveryKind::Response { id },
                            None => DeliveryKind::HandlerTerminated { id },
                        },
                        message: state.response.as_deref().unwrap_or(&[]),
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    // The buffer must always be entirely within the memory.
                    let buffer_end = usize::try_from(ptr).unwrap() + usize::try_from(len).unwrap();
                    assert!(buffer_end <= memory.data(&caller).len());
                    let message_len = u32::try_from(message.len()).unwrap();
                    if message_len <= len {
                        memory
                            .write(&mut caller, usize::try_from(ptr).unwrap(), &message)
                            .unwrap();
                    }
                    Ok(message_len)
                },
            )
            .unwrap();
        let err = linker
            .instantiate_and_start(&mut store, &module)
            .and_then(|instance| instance.get_typed_func::<(), ()>(&store, "main"))
            .unwrap()
            .call(&mut store, ())
            .unwrap_err();

        // The program traps unless the node has been started.
        if iteration % 5 == 0 {
            assert_eq!(err.i32_exit_status(), Some(0), "{err}");
        } else {
            assert_eq!(
                err.as_trap_code(),
                Some(wasmi::TrapCode::UnreachableCodeReached),
                "{err}"
            );
        }
        let state = store.data();
        assert!(state.delivered);
        let request = p2p_server::StartNodeRequest::decode(&state.requests[0].1).unwrap();
        assert_eq!(request.private_key, config.private_key);
        assert_eq!(
            request.udp_listening_port,
            u64::from(config.udp_listening_port.get())
        );
        let nodes = request
            .bootstrap_nodes
            .into_iter()
            .map(|node| BootstrapNode {
                public_key: node.public_key,
                ip: match node.address {
                    p2p_server::BootstrapNodeAddress::Ipv4Address(p2p_server::Ipv4Address(ip)) => {
                        IpAddr::from(ip)
                    }
                    p2p_server::BootstrapNodeAddress::Ipv6Address(p2p_server::Ipv6Address(ip)) => {
                        IpAddr::from(ip)
                    }
                },
                udp_port: NonZero::new(u16::try_from(node.port).unwrap()).unwrap(),
            })
            .collect::<Vec<_>>();
        assert_eq!(nodes, config.bootstrap_nodes);
    }
}
