#![cfg(test)]

use crate::{BuildInit2Error, build_init2, executor, init_startup};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec::Vec,
};
use program_mailbox::{Delivery, DeliveryKind};

/// Generates random documents, runs the resulting programs with a fake implementation of the
/// `init-startup` interface, and checks which programs have been started.
#[test]
fn fuzz() {
    #[derive(Default)]
    struct State {
        /// `true` if the public key of the system has been requested.
        public_key_requested: bool,
        /// `true` if the request that sets the programs fetch handler must fail.
        fail_fetch_handler: bool,
        /// Program set as the programs fetch handler, and number of programs started before that.
        fetch_handler: Option<([u8; 32], usize)>,
        /// Programs that have been asked to be started, in order.
        started: Vec<executor::StartRequest>,
        /// Index in `started` of the request that must fail, if any.
        failure: Option<usize>,
        /// Response indicating the reason of the failure, or `None` if the failure is due to the
        /// termination of the handler.
        failure_response: Option<executor::StartResponse>,
        /// Messages waiting to be delivered by `wait_for_message`.
        messages: VecDeque<Vec<u8>>,
        /// `true` if the program has called `wait_for_message` while no message was going to be
        /// delivered, and is thus waiting forever.
        waiting_forever: bool,
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    // Number of documents that have been rejected, whose program has trapped, and whose
    // program has started all the other ones, whose programs fetch handler has been refused, and has
    // been accepted.
    let mut num_outcomes = [0; 5];

    for _ in 0..500 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let random = rng;
        let picks = random.to_le_bytes().map(usize::from);

        let system_interfaces = (0xc0u8..0xc4)
            .map(|interface| [interface; 32])
            .collect::<BTreeSet<_>>();
        // Reach multiple pages of memory from time to time.
        let num_programs = if picks[0] == 0 { 250 } else { picks[0] % 10 };
        let mut document = String::new();
        let fetch_handler =
            (picks[4] % 2 == 0 && num_programs != 0).then(|| picks[5] % num_programs);
        // Programs that must be started before the handler is set, including the handler itself.
        let mut fetch_programs = BTreeSet::new();
        if let Some(index) = fetch_handler {
            let after = [picks[2], picks[3], picks[7]]
                .into_iter()
                .take(picks[5] / 16 % 4)
                .map(|pick| pick % num_programs)
                .collect::<Vec<_>>();
            fetch_programs.insert(index);
            fetch_programs.extend(after.iter().copied());
            let after = after
                .iter()
                .map(|index| format!("\"p{:03}\"", 999 - index))
                .collect::<Vec<_>>();
            document.push_str(&format!(
                "[programs-fetch-handler]\nname = \"p{:03}\"\nafter = [{}]\n",
                999 - index,
                after.join(", ")
            ));
        }
        document.push_str("[programs]\n");
        // For each program, the interfaces that it uses, and either the index of the program
        // that handles it or `None` for the system.
        let mut expected = Vec::<BTreeMap<[u8; 32], Option<usize>>>::new();
        let mut unknown_interface = false;
        for index in 0..num_programs {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let picks = rng.to_le_bytes().map(usize::from);

            let mut interfaces = BTreeMap::new();
            for (interface, pick) in (0xc0u8..).zip(&picks[1..]).take(picks[0] % 7) {
                // Only handled by the system up to 0xc3 included.
                let system = if interface < 0xc4 {
                    pick % 2 == 0
                } else {
                    picks[7] < 8
                };
                if system {
                    unknown_interface |= interface >= 0xc4;
                    interfaces.insert([interface; 32], None);
                } else if index != 0 {
                    interfaces.insert([interface; 32], Some(pick % index));
                }
            }

            // The names are in the opposite order as the programs must be started in.
            document.push_str(&format!(
                "[programs.p{:03}]\nhash = \"{}\"\n[programs.p{:03}.interfaces]\n",
                999 - index,
                blake3::hash(&index.to_le_bytes()),
                999 - index,
            ));
            for (interface, handler) in &interfaces {
                let interface = blake3::Hash::from_bytes(*interface);
                match handler {
                    Some(handler) => document.push_str(&format!(
                        "{interface} = {{ type = \"program\", name = \"p{:03}\" }}\n",
                        999 - handler
                    )),
                    None => document.push_str(&format!("{interface} = {{ type = \"system\" }}\n")),
                }
            }
            expected.push(interfaces);
        }

        let wasm = match build_init2(&document, &system_interfaces) {
            Ok(wasm) => wasm,
            Err(BuildInit2Error::UnknownSystemProgram { interface, span }) => {
                assert!(unknown_interface);
                assert!(!system_interfaces.contains(&interface));
                assert_eq!(
                    document[span],
                    *blake3::Hash::from_bytes(interface).to_hex()
                );
                num_outcomes[0] += 1;
                continue;
            }
            Err(err) => panic!("{err}"),
        };
        assert!(!unknown_interface);

        let failure = (picks[1] % 4 == 0 && num_programs != 0).then(|| picks[2] % num_programs);
        let engine = wasmi::Engine::default();
        let module = wasmi::Module::new(&engine, &wasm).unwrap_or_else(|err| panic!("{err}"));
        let mut store = wasmi::Store::new(
            &engine,
            State {
                failure,
                fail_fetch_handler: picks[6] % 8 == 0,
                failure_response: match picks[3] % 5 {
                    0 => Some(executor::StartResponse::InvalidProgram(
                        executor::InvalidProgram { tag: () },
                    )),
                    1 => Some(executor::StartResponse::OutOfMemory(
                        executor::OutOfMemory { tag: () },
                    )),
                    2 => Some(executor::StartResponse::InterfaceNotBound(
                        executor::InterfaceNotBound {
                            tag: (),
                            interface: [0xc0; 32],
                        },
                    )),
                    3 => Some(executor::StartResponse::InvalidInterfaceHandler(
                        executor::InvalidInterfaceHandler {
                            tag: (),
                            interface: [0xc0; 32],
                        },
                    )),
                    _ => None,
                },
                ..State::default()
            },
        );
        let mut linker = wasmi::Linker::<State>::new(&engine);
        linker
            .func_wrap(
                &format!("interface-{}", blake3::Hash::from_bytes(init_startup::HASH)),
                "request",
                |mut caller: wasmi::Caller<'_, State>, id: u32, ptr: u32, len: u32| {
                    let memory = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                        .unwrap_or_else(|| panic!());
                    let mut request = vec![0; usize::try_from(len).unwrap_or_else(|_| panic!())];
                    memory
                        .read(
                            &caller,
                            usize::try_from(ptr).unwrap_or_else(|_| panic!()),
                            &mut request,
                        )
                        .unwrap_or_else(|err| panic!("{err}"));

                    let state = caller.data_mut();
                    if init_startup::GetPublicKeyRequest::decode(&request).is_ok() {
                        assert!(!state.public_key_requested && state.started.is_empty());
                        state.public_key_requested = true;
                        let mut response = Vec::new();
                        init_startup::GetPublicKeyResponse {
                            tag: (),
                            public_key: [0xee; 32],
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                        let mut message = Vec::new();
                        Delivery {
                            sender_public_key: &[0xee; 32],
                            kind: DeliveryKind::Response { id },
                            message: &response,
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        state.messages.push_back(message);
                        return;
                    }

                    if let Ok(init_startup::SetProgramsFetchHandlerRequest { tag: (), program }) =
                        init_startup::SetProgramsFetchHandlerRequest::decode(&request)
                    {
                        assert!(state.fetch_handler.is_none());
                        state.fetch_handler = Some((program, state.started.len()));
                        let mut response = Vec::new();
                        if state.fail_fetch_handler {
                            init_startup::InvalidProgramsFetchHandler { tag: () }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                        } else {
                            init_startup::ProgramsFetchHandlerSet { tag: () }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                        }
                        let mut message = Vec::new();
                        Delivery {
                            sender_public_key: &[0xee; 32],
                            kind: DeliveryKind::Response { id },
                            message: &response,
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        state.messages.push_back(message);
                        return;
                    }

                    let Ok(init_startup::ExecutorRequest {
                        tag: (),
                        message: request,
                    }) = init_startup::ExecutorRequest::decode(&request)
                    else {
                        panic!()
                    };
                    let Ok(request) = executor::StartRequest::decode(request) else {
                        panic!()
                    };
                    // The public key of a program is the hash of its position.
                    let public_key =
                        *blake3::hash(format!("key {}", state.started.len()).as_bytes()).as_bytes();
                    let mut response = Vec::new();
                    let failed = state.failure == Some(state.started.len());
                    if !failed {
                        executor::ProgramStarted {
                            tag: (),
                            program: public_key,
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    } else if let Some(failure_response) = state.failure_response.clone() {
                        failure_response.encode_into(|bytes| response.extend_from_slice(bytes));
                    }
                    let mut message = Vec::new();
                    let (kind, response) = if failed && state.failure_response.is_none() {
                        (DeliveryKind::HandlerTerminated { id }, Vec::new())
                    } else {
                        let mut wrapped = Vec::new();
                        init_startup::ExecutorResponse {
                            tag: (),
                            message: &response,
                        }
                        .encode_into(|bytes| wrapped.extend_from_slice(bytes));
                        (DeliveryKind::Response { id }, wrapped)
                    };
                    Delivery {
                        sender_public_key: &[0xee; 32],
                        kind,
                        message: &response,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    state.messages.push_back(message);
                    state.started.push(request);
                },
            )
            .unwrap_or_else(|err| panic!("{err}"));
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
                        .unwrap_or_else(|| panic!());
                    let Some(message) = caller.data_mut().messages.pop_front() else {
                        // Stop the execution.
                        caller.data_mut().waiting_forever = true;
                        return Err(wasmi::Error::new("waiting forever"));
                    };
                    let message_len = u32::try_from(message.len()).unwrap_or_else(|_| panic!());
                    assert!(message_len <= len);
                    memory
                        .write(
                            &mut caller,
                            usize::try_from(ptr).unwrap_or_else(|_| panic!()),
                            &message,
                        )
                        .unwrap_or_else(|err| panic!("{err}"));
                    Ok(message_len)
                },
            )
            .unwrap_or_else(|err| panic!("{err}"));
        let result = linker
            .instantiate_and_start(&mut store, &module)
            .and_then(|instance| instance.get_typed_func::<(), ()>(&store, "main"))
            .unwrap_or_else(|err| panic!("{err}"))
            .call(&mut store, ());

        let Err(err) = result else {
            panic!("the program must never return")
        };

        let started = &store.data().started;
        if let Some((public_key, num_started)) = store.data().fetch_handler {
            let Some(index) = fetch_handler else { panic!() };
            // Position in `started` of each of the necessary programs.
            let positions = fetch_programs
                .iter()
                .map(|index| {
                    let position = started[..num_started]
                        .iter()
                        .position(|request| blake3::hash(&index.to_le_bytes()) == request.hash)
                        .unwrap_or_else(|| panic!("{document}"));
                    (*index, position)
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                public_key,
                *blake3::hash(format!("key {}", positions[&index]).as_bytes()).as_bytes()
            );
            // Set as soon as all the necessary programs have been started.
            assert_eq!(positions.values().max(), Some(&(num_started - 1)));
            if store.data().fail_fetch_handler {
                assert_eq!(
                    err.as_trap_code(),
                    Some(wasmi::TrapCode::UnreachableCodeReached)
                );
                assert_eq!(started.len(), num_started);
                num_outcomes[3] += 1;
                continue;
            }
            num_outcomes[4] += 1;
        }
        if let Some(failure) = failure {
            assert_eq!(
                err.as_trap_code(),
                Some(wasmi::TrapCode::UnreachableCodeReached)
            );
            assert!(!store.data().waiting_forever);
            // Nothing is started after a failure.
            assert_eq!(started.len(), failure + 1);
            num_outcomes[1] += 1;
            continue;
        }

        assert!(store.data().waiting_forever, "{err}");
        assert_eq!(started.len(), num_programs);
        assert_eq!(
            store.data().fetch_handler.is_some(),
            fetch_handler.is_some()
        );
        for (index, interfaces) in expected.iter().enumerate() {
            let Some(executor::StartRequest {
                interfaces: executor::Interfaces(handlers),
                ..
            }) = started
                .iter()
                .find(|request| blake3::hash(&index.to_le_bytes()) == request.hash)
            else {
                panic!()
            };
            assert_eq!(handlers.len(), interfaces.len());
            for (interface, handler) in interfaces {
                let public_key = match handler {
                    None => [0xee; 32],
                    Some(handler) => {
                        let Some(position) = started.iter().position(|request| {
                            blake3::hash(&handler.to_le_bytes()) == request.hash
                        }) else {
                            panic!()
                        };
                        *blake3::hash(format!("key {position}").as_bytes()).as_bytes()
                    }
                };
                assert_eq!(handlers[interface], public_key);
            }
        }
        num_outcomes[2] += 1;
    }

    assert!(num_outcomes.iter().all(|n| *n > 5), "{num_outcomes:?}");
}
