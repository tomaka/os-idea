// Copyright 2026  Pierre Krieger

//! Generates a Wasm program that handles the `p2p-server-config` interface, and whose answers are
//! hardcoded in the program.
//!
//! See [`build_p2p_server_config`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod tests;

use alloc::vec::Vec;
use core::{fmt, num::NonZero};

interface_bindings::interface_bindings_definitions_only!("../interfaces/p2p-server-config.cddl");

/// Configuration passed to [`build_p2p_server_config`].
#[derive(Clone)]
pub struct Config {
    /// Ed25519 private key of the peer-to-peer server.
    pub private_key: [u8; 32],
    /// UDP port that the peer-to-peer server must listen on.
    pub udp_listening_port: NonZero<u16>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The private key is left out, so that it doesn't end up in logs.
        f.debug_struct("Config")
            .field("udp_listening_port", &self.udp_listening_port)
            .finish_non_exhaustive()
    }
}

/// Generates a Wasm program that handles the `p2p-server-config` interface by answering with the
/// given configuration.
///
/// The generated program contains the private key, and must thus be kept secret.
///
/// The generated program never terminates by itself, and can answer any number of users. Requests
/// that are invalid are ignored and never answered.
pub fn build_p2p_server_config(config: &Config) -> Vec<u8> {
    // The two responses are entirely encoded ahead of time and stored at the start of the memory.
    // They are followed with the buffer where messages are received, which covers all the rest of
    // the memory.
    let mut memory = Vec::new();
    p2p_server_config::PrivateKeyResponse {
        tag: (),
        private_key: config.private_key,
    }
    .encode_into(|bytes| memory.extend_from_slice(bytes));
    // The responses take less than 100 bytes, and the conversions thus can't fail.
    let private_key_response_len = i32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());
    p2p_server_config::UdpListeningPortResponse {
        tag: (),
        port: u64::from(config.udp_listening_port.get()),
    }
    .encode_into(|bytes| memory.extend_from_slice(bytes));
    let buffer_ptr = i32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());

    let mut types = wasm_encoder::TypeSection::new();
    // Type of `wait_for_message`.
    types.ty().function(
        [wasm_encoder::ValType::I32; 2],
        [wasm_encoder::ValType::I32],
    );
    // Type of `respond`.
    types.ty().function([wasm_encoder::ValType::I32; 4], []);
    // Type of `main`.
    types.ty().function([], []);

    // The imported functions have the indices 0 and 1, and `main` has the index 2.
    let mut imports = wasm_encoder::ImportSection::new();
    imports.import(
        "interface",
        "wait_for_message",
        wasm_encoder::EntityType::Function(0),
    );
    imports.import(
        "interface",
        "respond",
        wasm_encoder::EntityType::Function(1),
    );

    let mut functions = wasm_encoder::FunctionSection::new();
    functions.function(2);

    let mut memories = wasm_encoder::MemorySection::new();
    memories.memory(wasm_encoder::MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });

    let mut exports = wasm_encoder::ExportSection::new();
    exports.export("main", wasm_encoder::ExportKind::Func, 2);
    exports.export("memory", wasm_encoder::ExportKind::Memory, 0);

    // Messages are in the format described in the `program-mailbox` crate. The requests that this
    // program answers are made of, in order:
    //
    // - 2 bytes of header, then the public key of the sender, which takes 32 bytes.
    // - The kind of message, which is 1 for requests, on 1 byte.
    // - The identifier of the request, on 1, 2, 3, or 5 bytes, called `id_len` below.
    // - 2 bytes of header, then the hash of the interface, which takes 32 bytes. It isn't checked,
    //   as this program is only ever the handler of a single interface.
    // - 1 byte of header equal to 0x42, then the request itself, which takes 2 bytes: 0x81, which
    //   is the header of an array of one element, then the tag.
    let message_offset = |offset: u64| wasm_encoder::MemArg {
        offset: u64::from(buffer_ptr.unsigned_abs()) + offset,
        align: 0,
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    };

    // Locals: 0 is the length of the last message received, 1 is the size of the buffer, 2 is the
    // number of pages to add to the memory, 3 is `id_len`, and 4 is the tag of the request.
    let mut main = wasm_encoder::Function::new([(5, wasm_encoder::ValType::I32)]);
    main.instructions()
        .i32_const(65536 - buffer_ptr)
        .local_set(1)
        // Each iteration processes one message. Jumping to the loop ignores the message.
        .loop_(wasm_encoder::BlockType::Empty)
        .i32_const(buffer_ptr)
        .local_get(1)
        .call(0)
        .local_tee(0)
        // If the message didn't fit in the buffer, nothing was written, and the same message is
        // returned the next time. Grow the memory by the number of missing bytes, rounded up to a
        // number of pages, and try again. Trap if there isn't enough memory.
        .local_get(1)
        .i32_gt_u()
        .if_(wasm_encoder::BlockType::Empty)
        .local_get(0)
        .local_get(1)
        .i32_sub()
        .i32_const(1)
        .i32_sub()
        .i32_const(16)
        .i32_shr_u()
        .i32_const(1)
        .i32_add()
        .local_tee(2)
        .memory_grow(0)
        .i32_const(-1)
        .i32_eq()
        .if_(wasm_encoder::BlockType::Empty)
        .unreachable()
        .end()
        .local_get(1)
        .local_get(2)
        .i32_const(16)
        .i32_shl()
        .i32_add()
        .local_set(1)
        .br(1)
        .end()
        // Ignore the message if it isn't a request.
        .i32_const(0)
        .i32_load8_u(message_offset(34))
        .i32_const(1)
        .i32_ne()
        .br_if(0)
        // The first byte of the identifier is the identifier itself if it is less than 24.
        // Otherwise, 24, 25, and 26 mean that it is followed with respectively 1, 2, and 4 bytes.
        .i32_const(1)
        .i32_const(1)
        .i32_const(0)
        .i32_load8_u(message_offset(35))
        .i32_const(24)
        .i32_sub()
        .i32_shl()
        .i32_const(1)
        .i32_add()
        .i32_const(0)
        .i32_load8_u(message_offset(35))
        .i32_const(24)
        .i32_lt_u()
        .select()
        .local_tee(3)
        // Ignore the message if it doesn't have the right length.
        .i32_const(72)
        .i32_add()
        .local_get(0)
        .i32_ne()
        .br_if(0)
        // Ignore the message if the headers of the request are wrong.
        .local_get(3)
        .i32_load16_u(message_offset(69))
        .i32_const(0x8142)
        .i32_ne()
        .br_if(0)
        // Ignore the message if the tag isn't the one of any request.
        .local_get(3)
        .i32_load8_u(message_offset(71))
        .local_tee(4)
        .i32_const(0)
        .i32_ne()
        .local_get(4)
        .i32_const(2)
        .i32_ne()
        .i32_and()
        .br_if(0)
        // First parameter of `respond`: pointer to the public key of the sender.
        .i32_const(buffer_ptr + 2)
        // Second parameter: identifier of the request. The last four bytes of its encoding are
        // loaded in the local 0, which is no longer used, and are converted from big endian. If it
        // takes less than four bytes, the ones that precede it are then removed.
        .local_get(3)
        .i32_load(message_offset(31))
        .local_tee(0)
        .i32_const(8)
        .i32_rotl()
        .i32_const(0x00ff_00ff)
        .i32_and()
        .local_get(0)
        .i32_const(8)
        .i32_rotr()
        .i32_const(0xff00_ff00u32.cast_signed())
        .i32_and()
        .i32_or()
        .i32_const(0xff)
        .i32_const(0xffff)
        .i32_const(-1)
        .local_get(3)
        .i32_const(3)
        .i32_eq()
        .select()
        .local_get(3)
        .i32_const(3)
        .i32_lt_u()
        .select()
        .i32_and()
        // Third and fourth parameters: pointer and length of the response.
        .i32_const(private_key_response_len)
        .i32_const(0)
        .local_get(4)
        .select()
        .i32_const(buffer_ptr - private_key_response_len)
        .i32_const(private_key_response_len)
        .local_get(4)
        .select()
        .call(1)
        .br(0)
        .end()
        .end();
    let mut code = wasm_encoder::CodeSection::new();
    code.function(&main);

    let mut data = wasm_encoder::DataSection::new();
    data.active(0, &wasm_encoder::ConstExpr::i32_const(0), memory);

    let mut names = wasm_encoder::NameSection::new();
    names.module("p2p-server-config");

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
    module.finish()
}
