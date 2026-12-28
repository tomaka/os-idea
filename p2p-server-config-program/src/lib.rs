// Copyright 2026  Pierre Krieger

//! Generates a Wasm program that handles the `p2p-server-config` interface, and whose answers are
//! hardcoded in the program.
//!
//! See [`build_p2p_server_config`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod tests;

use alloc::vec::Vec;
use core::{fmt, net::IpAddr, num::NonZero};

interface_bindings::interface_bindings_definitions_only!("../interfaces/p2p-server-config.cddl");

/// Configuration passed to [`build_p2p_server_config`].
#[derive(Clone)]
pub struct Config {
    /// Ed25519 private key of the peer-to-peer server.
    pub private_key: [u8; 32],
    /// UDP port that the peer-to-peer server must listen on.
    pub udp_listening_port: NonZero<u16>,
    /// Nodes that the peer-to-peer server must contact in order to discover the rest of the
    /// network. Can contain the peer-to-peer server itself, which ignores this entry.
    pub bootstrap_nodes: Vec<BootstrapNode>,
}

/// See [`Config::bootstrap_nodes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapNode {
    /// Ed25519 public key of the node.
    pub public_key: [u8; 32],
    /// IP address of the node.
    pub ip: IpAddr,
    /// UDP port that the node listens on.
    pub udp_port: NonZero<u16>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The private key is left out, so that it doesn't end up in logs.
        f.debug_struct("Config")
            .field("udp_listening_port", &self.udp_listening_port)
            .field("bootstrap_nodes", &self.bootstrap_nodes)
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
///
/// # Panic
///
/// Panics if there are so many bootstrap nodes that the responses take 1 GiB or more.
pub fn build_p2p_server_config(config: &Config) -> Vec<u8> {
    // The responses are entirely encoded ahead of time and stored at the start of the memory. They
    // are followed with the buffer where messages are received, which covers all the rest of the
    // memory.
    let mut memory = Vec::new();
    p2p_server_config::PrivateKeyResponse {
        tag: (),
        private_key: config.private_key,
    }
    .encode_into(|bytes| memory.extend_from_slice(bytes));
    let private_key_response_end = memory.len();
    p2p_server_config::UdpListeningPortResponse {
        tag: (),
        port: u64::from(config.udp_listening_port.get()),
    }
    .encode_into(|bytes| memory.extend_from_slice(bytes));
    let udp_listening_port_response_end = memory.len();
    p2p_server_config::BootstrapNodesResponse {
        tag: (),
        nodes: config
            .bootstrap_nodes
            .iter()
            .map(|node| p2p_server_config::BootstrapNode {
                public_key: node.public_key,
                address: match node.ip {
                    IpAddr::V4(ip) => p2p_server_config::BootstrapNodeAddress::Ipv4Address(
                        p2p_server_config::Ipv4Address(ip.octets()),
                    ),
                    IpAddr::V6(ip) => p2p_server_config::BootstrapNodeAddress::Ipv6Address(
                        p2p_server_config::Ipv6Address(ip.octets()),
                    ),
                },
                port: u64::from(node.udp_port.get()),
            })
            .collect::<Vec<_>>(),
    }
    .encode_into(|bytes| memory.extend_from_slice(bytes));

    assert!(
        memory.len() < 1024 * 1024 * 1024,
        "too many bootstrap nodes"
    );
    // The check above guarantees that these conversions can't fail.
    let [
        private_key_response_end,
        udp_listening_port_response_end,
        buffer_ptr,
    ] = [
        private_key_response_end,
        udp_listening_port_response_end,
        memory.len(),
    ]
    .map(|offset| i32::try_from(offset).unwrap_or_else(|_| unreachable!()));
    // The buffer is never empty.
    let num_pages = buffer_ptr / 65536 + 1;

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
        minimum: u64::from(num_pages.unsigned_abs()),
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
    // number of pages to add to the memory, 3 is `id_len`, 4 is the tag of the request, and
    // 5 is the identifier of the request.
    let mut main = wasm_encoder::Function::new([(6, wasm_encoder::ValType::I32)]);
    let mut instructions = main.instructions();
    instructions
        .i32_const(num_pages * 65536 - buffer_ptr)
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
        .local_get(3)
        .i32_load8_u(message_offset(71))
        .local_set(4)
        // Decode the identifier of the request. The last four bytes of its encoding are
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
        .local_set(5);
    // Answer depending on the tag. The message is ignored if the tag isn't the one of any request.
    for (tag, response) in [
        (0, 0..private_key_response_end),
        (2, private_key_response_end..udp_listening_port_response_end),
        (4, udp_listening_port_response_end..buffer_ptr),
    ] {
        instructions
            .local_get(4)
            .i32_const(tag)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            // Pointer to the public key of the sender.
            .i32_const(buffer_ptr + 2)
            .local_get(5)
            .i32_const(response.start)
            .i32_const(response.end - response.start)
            .call(1)
            .end();
    }
    instructions.br(0).end().end();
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
