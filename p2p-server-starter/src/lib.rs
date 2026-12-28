// Copyright 2026  Pierre Krieger

//! Generates a Wasm program that asks the handler of the `p2p-server` interface to start a node,
//! whose configuration is hardcoded in the program.
//!
//! See [`build_p2p_server_starter`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod tests;

use alloc::{format, vec::Vec};
use core::{fmt, net::IpAddr, num::NonZero};

interface_bindings::interface_bindings_definitions_only!("../interfaces/p2p-server.cddl");

/// Configuration passed to [`build_p2p_server_starter`].
#[derive(Clone)]
pub struct Config {
    /// Ed25519 private key of the node.
    pub private_key: [u8; 32],
    /// UDP port that the node must listen on.
    pub udp_listening_port: NonZero<u16>,
    /// Nodes to contact in order to discover the rest of the network. Can contain the node itself,
    /// in which case this entry is ignored.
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

/// Generates a Wasm program that starts a node with the given configuration, by sending a request on
/// the `p2p-server` interface.
///
/// The generated program contains the private key, and must thus be kept secret.
///
/// The generated program never returns, as the node is shut down when the program that has started
/// it terminates. It traps if the node can't be started.
///
/// # Panic
///
/// Panics if there are so many bootstrap nodes that the request takes 1 GiB or more.
pub fn build_p2p_server_starter(config: &Config) -> Vec<u8> {
    // Size of the buffer where the response is written. Much larger than any valid response.
    const RESPONSE_BUFFER_LEN: u16 = 256;

    // The request is entirely encoded ahead of time and stored at the start of the memory. It is
    // followed with the buffer where the response is received.
    let mut memory = Vec::new();
    p2p_server::StartNodeRequest {
        tag: (),
        private_key: config.private_key,
        udp_listening_port: u64::from(config.udp_listening_port.get()),
        bootstrap_nodes: config
            .bootstrap_nodes
            .iter()
            .map(|node| p2p_server::BootstrapNode {
                public_key: node.public_key,
                address: match node.ip {
                    IpAddr::V4(ip) => p2p_server::BootstrapNodeAddress::Ipv4Address(
                        p2p_server::Ipv4Address(ip.octets()),
                    ),
                    IpAddr::V6(ip) => p2p_server::BootstrapNodeAddress::Ipv6Address(
                        p2p_server::Ipv6Address(ip.octets()),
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
    // The check above guarantees that this conversion can't fail.
    let request_len = i32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());
    let num_pages = (u64::from(request_len.unsigned_abs()) + u64::from(RESPONSE_BUFFER_LEN))
        .div_ceil(64 * 1024);

    // Message that indicates that the node has been started, without the public key of its sender,
    // which takes 34 bytes. The kind of message is 2, which indicates a response, and the
    // identifier of the request is 0. See the `program-mailbox` crate.
    let mut success = Vec::new();
    p2p_server::NodeStarted { tag: () }.encode_into(|bytes| success.extend_from_slice(bytes));
    let &[array_header, tag] = &*success else {
        // An array of one small integer always takes two bytes.
        unreachable!()
    };
    let success = [2, 0, 0x42, array_header, tag];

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
            blake3::Hash::from_bytes(p2p_server::HASH).to_hex()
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

    let mut main = wasm_encoder::Function::new([]);
    let mut instructions = main.instructions();
    instructions
        // Send the request, with the identifier 0.
        .i32_const(0)
        .i32_const(0)
        .i32_const(request_len)
        .call(0)
        // Wait for the response. As this program doesn't handle any interface and only sends one
        // request, the first message is always about this request.
        .i32_const(request_len)
        .i32_const(i32::from(RESPONSE_BUFFER_LEN))
        .call(1)
        // Trap if the message doesn't have the length of a successful response, which includes the
        // case where it didn't fit in the buffer and nothing was written.
        .i32_const(39)
        .i32_ne()
        .if_(wasm_encoder::BlockType::Empty)
        .unreachable()
        .end();
    // Trap if the message isn't a successful response.
    for (offset, byte) in (34..).zip(success) {
        instructions
            .i32_const(request_len)
            .i32_load8_u(wasm_encoder::MemArg {
                offset,
                align: 0,
                target: wasm_encoder::MemArgTarget::Memory(0),
                ordering: None,
            })
            .i32_const(i32::from(byte))
            .i32_ne()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end();
    }
    // The node is running. Wait forever, as no other message is ever received.
    instructions
        .loop_(wasm_encoder::BlockType::Empty)
        .i32_const(request_len)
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
    names.module("p2p-server-starter");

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
