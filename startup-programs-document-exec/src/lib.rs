// Copyright 2026  Pierre Krieger

//! Generates the `init2.wasm` program, which starts the other Wasm programs when the kernel
//! starts.
//!
//! See [`build_init2`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod tests;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    vec::Vec,
};
use core::{fmt, ops::Range};
use startup_programs_document::Handler;

interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/init-startup.cddl");

/// Generates a Wasm program that starts all the programs of the given document, by sending
/// requests on the `init-startup` interface.
///
/// See the documentation of the `startup_programs_document` crate for the format of the document.
///
/// `system_interfaces` contains the interfaces that are implemented by the system, in other words by
/// the program that handles the `init-startup` interface.
///
/// The generated program asks for the public key of the system, as it isn't known ahead of time. It
/// then starts the programs one by one, each program being started after the ones
/// that handle the interfaces that it uses, then waits forever, as the programs that it has started
/// terminate at the same time as itself. It traps if a request fails, which consequently terminates
/// all the programs that it has already started.
///
/// # Panic
///
/// Panics if the document is so large that the generated program would need more than 4 GiB of
/// memory.
pub fn build_init2(
    document: &str,
    system_interfaces: &BTreeSet<[u8; 32]>,
) -> Result<Vec<u8>, BuildInit2Error> {
    // Size of the buffer where the responses are written. Much larger than any valid response.
    const RESPONSE_BUFFER_LEN: u16 = 256;

    let document =
        startup_programs_document::parse(document).map_err(BuildInit2Error::InvalidDocument)?;
    let programs = document
        .programs_by_start_order()
        .map_err(BuildInit2Error::InvalidDocument)?;

    // The requests are entirely encoded ahead of time and stored one after the other at the start
    // of the memory, except for the public keys of the system and of the programs of the document,
    // which are only known after having received the responses.
    let mut memory = Vec::new();
    // Requests to send, in order. Contains the name of the program that the request starts, or
    // `None` for the request that asks for the public key of the system, and the location of the
    // request in `memory`.
    let mut requests = Vec::with_capacity(programs.len() + 1);
    init_startup::GetPublicKeyRequest { tag: () }
        .encode_into(|bytes| memory.extend_from_slice(bytes));
    requests.push((None, 0..memory.len()));
    // For each program, or `None` for the system, offsets in `memory` where its public key must be
    // written.
    let mut public_key_offsets = BTreeMap::<Option<&str>, Vec<usize>>::new();
    for (name, program) in &programs {
        let mut interfaces = BTreeMap::new();
        for (interface, binding) in &program.interfaces {
            if matches!(binding.handler, Handler::System) && !system_interfaces.contains(interface)
            {
                return Err(BuildInit2Error::UnknownSystemProgram {
                    interface: *interface,
                    span: binding.interface_span.clone(),
                });
            }
            interfaces.insert(*interface, [0; 32]);
        }

        let start = memory.len();
        let request = encode_start_request(program.hash, interfaces.clone());
        memory.extend_from_slice(&request);
        requests.push((Some(*name), start..memory.len()));

        for (interface, binding) in &program.interfaces {
            // Find where the public key is by encoding the same request with a different value.
            let mut interfaces = interfaces.clone();
            interfaces.insert(*interface, [0xff; 32]);
            let offset = request
                .iter()
                .zip(&encode_start_request(program.hash, interfaces))
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| unreachable!());
            public_key_offsets
                .entry(match &binding.handler {
                    Handler::Program { name, .. } => Some(name),
                    Handler::System => None,
                })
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

    // Lengths of the messages containing the response to the request that asks for the public key of
    // the system, and a successful response to a request that starts a program. The public key of the
    // sender takes 34 bytes, the kind of message and the identifier of the request 1 byte each, and
    // the length of the response 2 bytes. See the `program-mailbox` crate.
    let mut public_key_response_len = 38i32;
    init_startup::GetPublicKeyResponse {
        tag: (),
        public_key: [0; 32],
    }
    .encode_into(|bytes| {
        public_key_response_len += i32::try_from(bytes.len()).unwrap_or_else(|_| unreachable!());
    });
    let mut program_started = Vec::new();
    executor::ProgramStarted {
        tag: (),
        program: [0; 32],
    }
    .encode_into(|bytes| program_started.extend_from_slice(bytes));
    let mut program_started_len = 38i32;
    init_startup::ExecutorResponse {
        tag: (),
        message: &program_started,
    }
    .encode_into(|bytes| {
        program_started_len += i32::try_from(bytes.len()).unwrap_or_else(|_| unreachable!());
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
            blake3::Hash::from_bytes(init_startup::HASH).to_hex()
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
    for (name, request) in &requests {
        let success_len = if name.is_some() {
            program_started_len
        } else {
            public_key_response_len
        };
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
            // Trap if the message doesn't have the length of a successful response, which includes
            // the case where it didn't fit in the buffer and nothing was written.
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
        if name.is_some() {
            // The message ends with the response of the `executor` interface, which ends with a tag
            // of 1 byte then the public key, which takes 34 bytes. Trap if the tag isn't 0, which
            // indicates that the program has been started. Some of the other responses have the
            // same length.
            instructions
                .i32_const(response_ptr)
                .i32_load8_u(wasm_encoder::MemArg {
                    offset: u64::try_from(success_len - 35).unwrap_or_else(|_| unreachable!()),
                    align: 0,
                    target: wasm_encoder::MemArgTarget::Memory(0),
                    ordering: None,
                })
                .if_(wasm_encoder::BlockType::Empty)
                .unreachable()
                .end();
        }

        // In both cases, the public key is the last field of the response, which is itself the last
        // field of the message. It is thus always the last 32 bytes.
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
    instructions
        // Wait forever. No message is ever received, as this program doesn't handle any interface
        // and no longer has any request in progress.
        .loop_(wasm_encoder::BlockType::Empty)
        .i32_const(response_ptr)
        .i32_const(i32::from(RESPONSE_BUFFER_LEN))
        .call(1)
        .drop()
        .br(0)
        .end()
        .end();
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

/// Encodes the request of the `init-startup` interface that starts the program with the given hash.
fn encode_start_request(hash: [u8; 32], interfaces: BTreeMap<[u8; 32], [u8; 32]>) -> Vec<u8> {
    let mut message = Vec::new();
    executor::StartRequest {
        tag: (),
        hash,
        interfaces: executor::Interfaces(interfaces),
    }
    .encode_into(|bytes| message.extend_from_slice(bytes));
    let mut request = Vec::new();
    init_startup::ExecutorRequest {
        tag: (),
        message: &message,
    }
    .encode_into(|bytes| request.extend_from_slice(bytes));
    request
}

/// Error returned by [`build_init2`].
///
/// The implementation of `Display` doesn't mention the location of the error. Use
/// [`startup_programs_document::Diagnostic`] in order to show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildInit2Error {
    /// The document can't be parsed or isn't valid.
    InvalidDocument(startup_programs_document::Error),
    /// The document binds an interface to the system, but the system doesn't implement this
    /// interface.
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
                "the system doesn't implement the interface {}",
                blake3::Hash::from_bytes(*interface)
            ),
        }
    }
}

impl core::error::Error for BuildInit2Error {}
