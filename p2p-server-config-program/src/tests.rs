#![cfg(test)]

use crate::{BootstrapNode, Config, build_p2p_server_config, p2p_server_config};
use alloc::{collections::VecDeque, vec, vec::Vec};
use core::{net::IpAddr, num::NonZero};
use program_mailbox::{Delivery, DeliveryKind};

/// Sends random valid and invalid messages to programs generated with random configurations, and
/// checks the responses.
#[test]
fn fuzz() {
    #[derive(Default)]
    struct State {
        /// Messages waiting to be delivered by `wait_for_message`. The program is interrupted when
        /// it waits for a message and there is none left.
        messages: VecDeque<Vec<u8>>,
        /// Recipient, identifier, and content of each response sent by the program, in order.
        responses: Vec<([u8; 32], u32, Vec<u8>)>,
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    // Number of requests of each of the three types, of invalid requests, of other messages, and of messages
    // that don't fit in one page.
    let mut num_messages = [0; 6];

    for iteration in 0..200 {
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
            // From time to time, the responses take more than one page of memory.
            bootstrap_nodes: (0..if iteration % 50 == 0 {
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

        let mut state = State::default();
        let mut expected = Vec::new();
        for _ in 0..num {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let picks = rng.to_be_bytes();

            let sender_public_key = [picks[0]; 32];
            // All the possible lengths of encoding must be reached.
            let id = u32::from_be_bytes([picks[1], picks[2], picks[3], picks[4]])
                >> [0, 8, 16, 24, 28][usize::from(picks[5] % 5)];
            let interface = p2p_server_config::HASH;

            let mut message = Vec::new();
            let mut kind = DeliveryKind::Request { interface, id };
            match picks[6] % 8 {
                0 | 1 => {
                    p2p_server_config::PrivateKeyRequest { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                    expected.push((sender_public_key, id, 0));
                    num_messages[0] += 1;
                }
                2 | 3 => {
                    p2p_server_config::UdpListeningPortRequest { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                    expected.push((sender_public_key, id, 1));
                    num_messages[1] += 1;
                }
                4 | 5 => {
                    p2p_server_config::BootstrapNodesRequest { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                    expected.push((sender_public_key, id, 2));
                    num_messages[2] += 1;
                }
                6 => {
                    message = match picks[7] % 5 {
                        // The tags of the responses, and one that doesn't exist.
                        0 => vec![0x81, [1, 3, 6][usize::from(picks[5] % 3)]],
                        1 => vec![0x82, 0x00],
                        // Seen from the end, these look like a valid request.
                        2 => [vec![0; usize::from(picks[5] % 6)], vec![0x42, 0x81, 0x00]].concat(),
                        3 => Vec::new(),
                        _ => {
                            num_messages[5] += 1;
                            vec![0x81; 1000 * usize::from(picks[5])]
                        }
                    };
                    num_messages[3] += 1;
                }
                _ => {
                    // The content is the same as the one of a valid request.
                    p2p_server_config::PrivateKeyRequest { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                    kind = [
                        DeliveryKind::Notification { interface },
                        DeliveryKind::Response { id },
                        DeliveryKind::UserConnected,
                        DeliveryKind::UserTerminated,
                        DeliveryKind::HandlerTerminated { id },
                    ][usize::from(picks[7] % 5)];
                    num_messages[4] += 1;
                }
            }
            let mut delivery = Vec::new();
            Delivery {
                sender_public_key: &sender_public_key,
                kind,
                message: &message,
            }
            .encode_into(|bytes| delivery.extend_from_slice(bytes));
            state.messages.push_back(delivery);
        }

        let engine = wasmi::Engine::default();
        let module = wasmi::Module::new(&engine, build_p2p_server_config(&config)).unwrap();
        let mut store = wasmi::Store::new(&engine, state);
        let mut linker = wasmi::Linker::<State>::new(&engine);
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
                    let Some(message) = caller.data_mut().messages.pop_front() else {
                        return Err(wasmi::Error::i32_exit(0));
                    };
                    let message_len = u32::try_from(message.len()).unwrap();
                    // The buffer must always be entirely within the memory.
                    let buffer_end = usize::try_from(ptr).unwrap() + usize::try_from(len).unwrap();
                    assert!(buffer_end <= memory.data(&caller).len());
                    if message_len > len {
                        caller.data_mut().messages.push_front(message);
                    } else {
                        memory
                            .write(&mut caller, usize::try_from(ptr).unwrap(), &message)
                            .unwrap();
                    }
                    Ok(message_len)
                },
            )
            .unwrap();
        linker
            .func_wrap(
                "interface",
                "respond",
                |mut caller: wasmi::Caller<'_, State>,
                 requester: u32,
                 id: u32,
                 ptr: u32,
                 len: u32| {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap();
                    let mut public_key = [0; 32];
                    memory
                        .read(
                            &caller,
                            usize::try_from(requester).unwrap(),
                            &mut public_key,
                        )
                        .unwrap();
                    let mut response = vec![0; usize::try_from(len).unwrap()];
                    memory
                        .read(&caller, usize::try_from(ptr).unwrap(), &mut response)
                        .unwrap();
                    caller.data_mut().responses.push((public_key, id, response));
                },
            )
            .unwrap();
        let err = linker
            .instantiate_and_start(&mut store, &module)
            .and_then(|instance| instance.get_typed_func::<(), ()>(&store, "main"))
            .unwrap()
            .call(&mut store, ())
            .unwrap_err();
        assert_eq!(err.i32_exit_status(), Some(0), "{err}");

        let responses = &store.data().responses;
        assert_eq!(responses.len(), expected.len());
        for ((requester, id, response), (expected_requester, expected_id, request)) in
            responses.iter().zip(&expected)
        {
            assert_eq!((requester, id), (expected_requester, expected_id));
            match request {
                0 => {
                    let response = p2p_server_config::PrivateKeyResponse::decode(response).unwrap();
                    assert_eq!(response.private_key, config.private_key);
                }
                1 => {
                    let response =
                        p2p_server_config::UdpListeningPortResponse::decode(response).unwrap();
                    assert_eq!(response.port, u64::from(config.udp_listening_port.get()));
                }
                _ => {
                    let response =
                        p2p_server_config::BootstrapNodesResponse::decode(response).unwrap();
                    let nodes = response
                        .nodes
                        .into_iter()
                        .map(|node| BootstrapNode {
                            public_key: node.public_key,
                            ip: match node.address {
                                p2p_server_config::BootstrapNodeAddress::Ipv4Address(
                                    p2p_server_config::Ipv4Address(ip),
                                ) => IpAddr::from(ip),
                                p2p_server_config::BootstrapNodeAddress::Ipv6Address(
                                    p2p_server_config::Ipv6Address(ip),
                                ) => IpAddr::from(ip),
                            },
                            udp_port: NonZero::new(u16::try_from(node.port).unwrap()).unwrap(),
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(nodes, config.bootstrap_nodes);
                }
            }
        }
    }

    assert!(num_messages.iter().all(|n| *n > 100), "{num_messages:?}");
}
