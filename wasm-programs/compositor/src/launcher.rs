// Copyright 2026  Pierre Krieger

//! Starts the programs of the menu, with the `executor` interface.
//!
//! The programs that are started only have access to the following interfaces:
//!
//! - `input` and `vulkan`, which are handled by the compositor.
//! - `content-address-fetch` and `machine-id-public`, which are handled by the same programs as for
//!   the compositor.
//! - `random`, `realtime-clock`, `tcp`, `test`, `timer`, and `udp`, which are handled by the system.
//!
//! Starting a program that uses any other interface fails.

use crate::{
    PendingRequest, PendingRequests, content_address_fetch, executor, fatal_error, input,
    machine_id_public, random, realtime_clock, tcp, test, timer, udp, vulkan,
};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

/// See the documentation of the module.
pub struct Launcher {
    /// Programs that can be started.
    programs: Vec<Program>,
    /// Public key of the system. `None` until it is known.
    system: Option<[u8; 32]>,
    /// Public key of the handler of the `machine-id-public` interface. `None` until it is known, or
    /// if it has terminated.
    machine_id_handler: Option<[u8; 32]>,
    /// Public key of the handler of the `content-address-fetch` interface. `None` until it is known,
    /// or if it has terminated.
    content_fetch_handler: Option<[u8; 32]>,
    /// Programs to start, and number of the frame that must be drawn beforehand.
    waiting: Vec<(usize, u64)>,
}

/// See [`Launcher::programs`].
struct Program {
    name: String,
    /// Hash of the Wasm binary.
    hash: [u8; 32],
}

impl Launcher {
    /// Reads the list of programs from the arguments of the compositor, each of which is of the form
    /// `name=hash`. Stops the program if they are invalid.
    pub fn new(requests: &mut PendingRequests) -> Self {
        let programs = std::env::args()
            .skip(1)
            .map(|argument| {
                let Some((name, hash_hex)) = argument
                    .rsplit_once('=')
                    .filter(|(_, hash)| hash.len() == 64 && hash.is_ascii())
                else {
                    fatal_error("invalid argument")
                };
                let mut hash = [0; 32];
                for (index, byte) in hash.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&hash_hex[index * 2..index * 2 + 2], 16)
                        .unwrap_or_else(|_| fatal_error("invalid argument"));
                }
                Program {
                    name: String::from(name),
                    hash,
                }
            })
            .collect::<Vec<_>>();

        // The public key of the system is the one of the sender of the response. This request doesn't
        // do anything, as the compositor hasn't registered any external program.
        executor::emit_program_terminated_request_with_id(
            requests.insert(PendingRequest::SystemPublicKey),
            &executor::ProgramTerminatedRequest {
                tag: (),
                program: [0; 32],
            },
        );

        // Similarly, only the sender of the response matters.
        machine_id_public::emit_public_key_request_with_id(
            requests.insert(PendingRequest::MachineIdHandlerPublicKey),
            &machine_id_public::PublicKeyRequest { tag: () },
        );

        // The handler always provides the empty payload. The fetch is stopped once it has started.
        content_address_fetch::emit_fetch_start_request_with_id(
            requests.insert(PendingRequest::ContentFetchHandlerPublicKey),
            &content_address_fetch::FetchStartRequest {
                tag: (),
                hash: *blob_hash::Tree::new(&[]).hash(),
            },
        );

        Launcher {
            programs,
            system: None,
            machine_id_handler: None,
            content_fetch_handler: None,
            waiting: Vec::new(),
        }
    }

    /// Returns the names of the programs that can be started, by index.
    pub fn program_names_by_index(&self) -> Vec<String> {
        self.programs
            .iter()
            .map(|program| program.name.clone())
            .collect::<Vec<_>>()
    }

    /// Must be called with the public key of the sender of the response to
    /// [`PendingRequest::SystemPublicKey`].
    #[inline]
    pub fn on_system_public_key(&mut self, system: [u8; 32]) {
        self.system = Some(system);
    }

    /// Must be called with the public key of the sender of the response to
    /// [`PendingRequest::MachineIdHandlerPublicKey`].
    #[inline]
    pub fn on_machine_id_handler_public_key(&mut self, handler: [u8; 32]) {
        self.machine_id_handler = Some(handler);
    }

    /// Must be called with the public key of the sender of the response to
    /// [`PendingRequest::ContentFetchHandlerPublicKey`], and the content of this response.
    pub fn on_content_fetch_handler_response(&mut self, handler: [u8; 32], response: &[u8]) {
        self.content_fetch_handler = Some(handler);
        if let Ok(response) = content_address_fetch::FetchStarted::decode(response) {
            content_address_fetch::emit_fetch_stop(&content_address_fetch::FetchStop {
                tag: (),
                fetch_id: response.fetch_id,
            });
        }
    }

    /// Returns `true` if a program passed to [`Launcher::start_after_frame`] hasn't been started yet.
    #[inline]
    pub fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Starts a program once the GPU has finished drawing the given frame. `program` is an index in
    /// [`Launcher::program_names_by_index`].
    // TODO: the system doesn't do anything else while it compiles the program, which is the reason
    // why the user must be told beforehand that the program is starting
    pub fn start_after_frame(&mut self, program: usize, frame: u64) {
        self.waiting.push((program, frame));
    }

    /// Must be called when the GPU has finished drawing a frame.
    ///
    /// # Panic
    ///
    /// Panics if a program passed to [`Launcher::start_after_frame`] doesn't exist.
    pub fn on_frame_finished(&mut self, frame: u64, requests: &mut PendingRequests) {
        // The system and the handlers of `content-address-fetch` and `machine-id-public` answer the first requests long before the
        // user can click on anything. If that isn't the case for the system, the programs are started
        // after a later frame.
        let Some(system) = self.system else { return };
        for (program, _) in self.waiting.extract_if(.., |(_, after)| *after <= frame) {
            let mut interfaces = BTreeMap::from([
                // `nil` designates the compositor.
                (input::HASH, None),
                (random::HASH, Some(system)),
                (realtime_clock::HASH, Some(system)),
                (tcp::HASH, Some(system)),
                (test::HASH, Some(system)),
                (timer::HASH, Some(system)),
                (udp::HASH, Some(system)),
                (vulkan::HASH, None),
            ]);
            if let Some(handler) = self.machine_id_handler {
                interfaces.insert(machine_id_public::HASH, Some(handler));
            }
            if let Some(handler) = self.content_fetch_handler {
                interfaces.insert(content_address_fetch::HASH, Some(handler));
            }
            executor::emit_start_request_with_id(
                requests.insert(PendingRequest::StartProgram(program)),
                &executor::StartRequest {
                    tag: (),
                    hash: self.programs[program].hash,
                    interfaces: executor::Interfaces(interfaces),
                },
            );
        }
    }

    /// Must be called with the response to [`PendingRequest::StartProgram`]. Returns the public key
    /// of the program that has been started, or an error message to show to the user.
    ///
    /// # Panic
    ///
    /// Panics if there is no program with this index.
    pub fn on_program_started(&self, program: usize, response: &[u8]) -> Result<[u8; 32], String> {
        let reason = match executor::StartResponse::decode(response) {
            Ok(executor::StartResponse::ProgramStarted(started)) => return Ok(started.program),
            Ok(executor::StartResponse::InvalidProgram(_)) => "invalid program",
            Ok(executor::StartResponse::OutOfMemory(_)) => "not enough memory",
            Ok(executor::StartResponse::InterfaceNotBound(_)) => "forbidden interface",
            // The system implements all the interfaces except for `content-address-fetch` and
            // `machine-id-public`.
            Ok(executor::StartResponse::InvalidInterfaceHandler(_)) => {
                "the handler of `content-address-fetch` or `machine-id-public` has terminated"
            }
            // The system always sends valid responses.
            Err(_) => unreachable!(),
        };
        Err(format!(
            "{} can't start: {reason}",
            self.programs[program].name
        ))
    }
}
