use alloc::{collections::BTreeMap, vec::Vec};
use core::{fmt, ops::Range};
use startup_programs_document::Handler;

interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");

/// Generates a Wasm program that starts all the programs of the given document, by sending
/// requests on the `executor` interface.
///
/// See the documentation of the `startup_programs_document` crate for the format of the document.
///
/// `system_programs` contains, for each interface implemented by a program built in the system,
/// the public key of that program.
///
/// The generated program starts the programs one by one, each program being started after the ones
/// that handle the interfaces that it uses, then returns. It traps if a request fails.
///
/// # Panic
///
/// Panics if the document is so large that the generated program would need more than 4 GiB of
/// memory.
pub fn build_init2(
    document: &str,
    system_programs: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<Vec<u8>, BuildInit2Error> {
    // Size of the buffer where the responses are written. Much larger than any valid response.
    const RESPONSE_BUFFER_LEN: u16 = 256;

    let document =
        startup_programs_document::parse(document).map_err(BuildInit2Error::InvalidDocument)?;
    let programs = document
        .programs_by_start_order()
        .map_err(BuildInit2Error::InvalidDocument)?;

    // The requests are entirely encoded ahead of time and stored one after the other at the start
    // of the memory, except for the public keys of the programs of the document, which are only
    // known after these programs have been started.
    let mut memory = Vec::new();
    // Location in `memory` of the request that starts each program, in the same order as
    // `programs`.
    let mut requests = Vec::with_capacity(programs.len());
    // For each program, offsets in `memory` where its public key must be written.
    let mut public_key_offsets = BTreeMap::<&str, Vec<usize>>::new();
    for (_, program) in &programs {
        let mut interfaces = BTreeMap::new();
        for (interface, binding) in &program.interfaces {
            let public_key = match binding.handler {
                Handler::Program { .. } => [0; 32],
                Handler::System => *system_programs.get(interface).ok_or_else(|| {
                    BuildInit2Error::UnknownSystemProgram {
                        interface: *interface,
                        span: binding.interface_span.clone(),
                    }
                })?,
            };
            interfaces.insert(*interface, public_key);
        }

        let start = memory.len();
        executor::StartRequest(program.hash, executor::Interfaces(interfaces.clone()))
            .encode_into(|bytes| memory.extend_from_slice(bytes));
        requests.push(start..memory.len());

        for (interface, binding) in &program.interfaces {
            let Handler::Program { name, .. } = &binding.handler else {
                continue;
            };
            // Find where the public key is by encoding the same request with a different value.
            let mut interfaces = interfaces.clone();
            interfaces.insert(*interface, [0xff; 32]);
            let mut other = Vec::new();
            executor::StartRequest(program.hash, executor::Interfaces(interfaces))
                .encode_into(|bytes| other.extend_from_slice(bytes));
            let offset = memory[start..]
                .iter()
                .zip(&other)
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| unreachable!());
            public_key_offsets
                .entry(name)
                .or_default()
                .push(start + offset);
        }
    }

    let num_pages = (u64::try_from(memory.len()).unwrap_or_else(|_| unreachable!())
        + u64::from(RESPONSE_BUFFER_LEN))
    .div_ceil(64 * 1024);
    assert!(
        num_pages <= 65536,
        "too many programs in the document to fit in memory"
    );
    // The check above guarantees that this conversion and the ones below can't fail.
    let response_ptr = u32::try_from(memory.len())
        .unwrap_or_else(|_| unreachable!())
        .cast_signed();

    // Length of a message containing a successful response: the public key of the sender takes 34
    // bytes, the kind of message and the identifier of the request 1 byte each, and the length of
    // the response 2 bytes. See the `program-mailbox` crate.
    let mut success_len = 38i32;
    executor::ProgramStarted {
        tag: (),
        program: [0; 32],
    }
    .encode_into(|bytes| {
        success_len += i32::try_from(bytes.len()).unwrap_or_else(|_| unreachable!());
    });

    let mut types = wasm_encoder::TypeSection::new();
    // Type of `request`.
    types.ty().function([wasm_encoder::ValType::I32; 3], []);
    // Type of `wait_for_message`.
    types.ty().function(
        [wasm_encoder::ValType::I32; 2],
        [wasm_encoder::ValType::I32],
    );
    // Type of `main`.
    types.ty().function([], []);

    // The imported functions have the indices 0 and 1, and `main` has the index 2.
    let mut imports = wasm_encoder::ImportSection::new();
    imports.import(
        &format!(
            "interface-{}",
            blake3::Hash::from_bytes(executor::HASH).to_hex()
        ),
        "request",
        wasm_encoder::EntityType::Function(0),
    );
    imports.import(
        "interface",
        "wait_for_message",
        wasm_encoder::EntityType::Function(1),
    );

    let mut functions = wasm_encoder::FunctionSection::new();
    functions.function(2);

    let mut memories = wasm_encoder::MemorySection::new();
    memories.memory(wasm_encoder::MemoryType {
        minimum: num_pages,
        maximum: Some(num_pages),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });

    let mut exports = wasm_encoder::ExportSection::new();
    exports.export("main", wasm_encoder::ExportKind::Func, 2);
    exports.export("memory", wasm_encoder::ExportKind::Memory, 0);

    // The local 0 contains the length of the last message received.
    let mut main = wasm_encoder::Function::new([(1, wasm_encoder::ValType::I32)]);
    let mut instructions = main.instructions();
    for ((name, _), request) in programs.iter().zip(&requests) {
        let request_ptr = u32::try_from(request.start)
            .unwrap_or_else(|_| unreachable!())
            .cast_signed();
        let request_len = u32::try_from(request.len())
            .unwrap_or_else(|_| unreachable!())
            .cast_signed();
        instructions
            // Send the request, with the identifier 0.
            .i32_const(0)
            .i32_const(request_ptr)
            .i32_const(request_len)
            .call(0)
            // Wait for the response. As this program doesn't handle any interface and only has
            // one request in progress at any given time, the message is always about this request.
            .i32_const(response_ptr)
            .i32_const(i32::from(RESPONSE_BUFFER_LEN))
            .call(1)
            .local_tee(0)
            // Trap if the message doesn't have the length of a successful response. This is the case
            // if the program couldn't be started, or if the message didn't fit in the buffer.
            .i32_const(success_len)
            .i32_ne()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end()
            // Messages start with the public key of the sender, which takes 34 bytes, followed
            // with the kind of message. Trap if it isn't 2, which indicates a response. See the
            // `program-mailbox` crate.
            .i32_const(response_ptr)
            .i32_load8_u(wasm_encoder::MemArg {
                offset: 34,
                align: 0,
                target: wasm_encoder::MemArgTarget::Memory(0),
                ordering: None,
            })
            .i32_const(2)
            .i32_ne()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end();

        // The public key of the program that has been started is the last field of the response,
        // which is itself the last field of the message. It is thus always the last 32 bytes.
        for offset in public_key_offsets.get(name).into_iter().flatten() {
            let offset = u32::try_from(*offset)
                .unwrap_or_else(|_| unreachable!())
                .cast_signed();
            instructions
                .i32_const(offset)
                .i32_const(response_ptr)
                .local_get(0)
                .i32_add()
                .i32_const(32)
                .i32_sub()
                .i32_const(32)
                .memory_copy(0, 0);
        }
    }
    instructions.end();
    let mut code = wasm_encoder::CodeSection::new();
    code.function(&main);

    let mut data = wasm_encoder::DataSection::new();
    data.active(0, &wasm_encoder::ConstExpr::i32_const(0), memory);

    let mut names = wasm_encoder::NameSection::new();
    names.module("init2");

    let mut module = wasm_encoder::Module::new();
    module
        .section(&types)
        .section(&imports)
        .section(&functions)
        .section(&memories)
        .section(&exports)
        .section(&code)
        .section(&data)
        .section(&names);
    Ok(module.finish())
}

/// Error returned by [`build_init2`].
///
/// The implementation of `Display` doesn't mention the location of the error. Use
/// [`startup_programs_document::Diagnostic`] in order to show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildInit2Error {
    /// The document can't be parsed or isn't valid.
    InvalidDocument(startup_programs_document::Error),
    /// The document binds an interface to the system, but no program built in the system
    /// implements this interface.
    UnknownSystemProgram {
        /// Hash of the interface.
        interface: [u8; 32],
        /// Location of the hash of the interface in the document.
        span: Range<usize>,
    },
}

impl BuildInit2Error {
    /// Returns the range of bytes in the document that the error is about.
    pub fn span(&self) -> Range<usize> {
        match self {
            BuildInit2Error::InvalidDocument(err) => err.span.clone(),
            BuildInit2Error::UnknownSystemProgram { span, .. } => span.clone(),
        }
    }
}

impl fmt::Display for BuildInit2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildInit2Error::InvalidDocument(err) => fmt::Display::fmt(err, f),
            BuildInit2Error::UnknownSystemProgram { interface, .. } => write!(
                f,
                "no program built in the system implements the interface {}",
                blake3::Hash::from_bytes(*interface)
            ),
        }
    }
}

impl core::error::Error for BuildInit2Error {}

#[cfg(test)]
mod tests {
    use super::{BuildInit2Error, build_init2, executor};
    use alloc::{collections::BTreeMap, collections::VecDeque, format, string::String, vec::Vec};
    use program_mailbox::{Delivery, DeliveryKind};

    /// Generates random documents, runs the resulting programs with a fake implementation of the
    /// `executor` interface, and checks which programs have been started.
    #[test]
    fn fuzz() {
        #[derive(Default)]
        struct State {
            /// Requests received, in order.
            started: Vec<executor::StartRequest>,
            /// Index in `started` of the request that must fail, if any.
            failure: Option<usize>,
            /// `true` if the failure is a response indicating that the program can't be started,
            /// `false` if it is due to the termination of the handler.
            failure_response: bool,
            /// Messages waiting to be delivered by `wait_for_message`.
            messages: VecDeque<Vec<u8>>,
        }

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        // Number of documents that have been rejected, whose program has trapped, and whose
        // program has succeeded.
        let mut num_outcomes = [0; 3];

        for _ in 0..500 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng;
            let picks = random.to_le_bytes().map(usize::from);

            let system_programs = (0xc0u8..0xc4)
                .map(|interface| ([interface; 32], [interface ^ 0xff; 32]))
                .collect::<BTreeMap<_, _>>();
            // Reach multiple pages of memory from time to time.
            let num_programs = if picks[0] == 0 { 250 } else { picks[0] % 10 };
            let mut document = String::from("[programs]\n");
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
                        None => {
                            document.push_str(&format!("{interface} = {{ type = \"system\" }}\n"))
                        }
                    }
                }
                expected.push(interfaces);
            }

            let wasm = match build_init2(&document, &system_programs) {
                Ok(wasm) => wasm,
                Err(BuildInit2Error::UnknownSystemProgram { interface, span }) => {
                    assert!(unknown_interface);
                    assert!(!system_programs.contains_key(&interface));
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
                    failure_response: picks[3] % 2 == 0,
                    ..State::default()
                },
            );
            let mut linker = wasmi::Linker::<State>::new(&engine);
            linker
                .func_wrap(
                    &format!("interface-{}", blake3::Hash::from_bytes(executor::HASH)),
                    "request",
                    |mut caller: wasmi::Caller<'_, State>, id: u32, ptr: u32, len: u32| {
                        let memory = caller
                            .get_export("memory")
                            .and_then(wasmi::Extern::into_memory)
                            .unwrap_or_else(|| panic!());
                        let mut request =
                            vec![0; usize::try_from(len).unwrap_or_else(|_| panic!())];
                        memory
                            .read(
                                &caller,
                                usize::try_from(ptr).unwrap_or_else(|_| panic!()),
                                &mut request,
                            )
                            .unwrap_or_else(|err| panic!("{err}"));
                        let Ok(request) = executor::StartRequest::decode(&request) else {
                            panic!()
                        };

                        let state = caller.data_mut();
                        // The public key of a program is the hash of its position.
                        let public_key =
                            *blake3::hash(format!("key {}", state.started.len()).as_bytes())
                                .as_bytes();
                        let mut response = Vec::new();
                        let failed = state.failure == Some(state.started.len());
                        if !failed {
                            executor::ProgramStarted {
                                tag: (),
                                program: public_key,
                            }
                            .encode_into(|bytes| response.extend_from_slice(bytes));
                        } else if state.failure_response {
                            executor::StartFailed { tag: () }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                        }
                        let mut message = Vec::new();
                        Delivery {
                            sender_public_key: &[0xee; 32],
                            kind: if failed && !state.failure_response {
                                DeliveryKind::HandlerTerminated { id }
                            } else {
                                DeliveryKind::Response { id }
                            },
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
                    |mut caller: wasmi::Caller<'_, State>, ptr: u32, len: u32| -> u32 {
                        let memory = caller
                            .get_export("memory")
                            .and_then(wasmi::Extern::into_memory)
                            .unwrap_or_else(|| panic!());
                        let message = caller
                            .data_mut()
                            .messages
                            .pop_front()
                            .unwrap_or_else(|| panic!());
                        let message_len = u32::try_from(message.len()).unwrap_or_else(|_| panic!());
                        assert!(message_len <= len);
                        memory
                            .write(
                                &mut caller,
                                usize::try_from(ptr).unwrap_or_else(|_| panic!()),
                                &message,
                            )
                            .unwrap_or_else(|err| panic!("{err}"));
                        message_len
                    },
                )
                .unwrap_or_else(|err| panic!("{err}"));
            let result = linker
                .instantiate_and_start(&mut store, &module)
                .and_then(|instance| instance.get_typed_func::<(), ()>(&store, "main"))
                .unwrap_or_else(|err| panic!("{err}"))
                .call(&mut store, ());

            let started = &store.data().started;
            if let Some(failure) = failure {
                assert!(result.is_err());
                // Nothing is started after a failure.
                assert_eq!(started.len(), failure + 1);
                num_outcomes[1] += 1;
                continue;
            }

            result.unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(started.len(), num_programs);
            for (index, interfaces) in expected.iter().enumerate() {
                let Some(executor::StartRequest(_, executor::Interfaces(handlers))) =
                    started.iter().find(|executor::StartRequest(hash, _)| {
                        blake3::hash(&index.to_le_bytes()) == *hash
                    })
                else {
                    panic!()
                };
                assert_eq!(handlers.len(), interfaces.len());
                for (interface, handler) in interfaces {
                    let public_key = match handler {
                        None => system_programs[interface],
                        Some(handler) => {
                            let Some(position) =
                                started.iter().position(|executor::StartRequest(hash, _)| {
                                    blake3::hash(&handler.to_le_bytes()) == *hash
                                })
                            else {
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
}
