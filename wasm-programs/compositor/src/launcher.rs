// Copyright 2026  Pierre Krieger

//! Starts the programs of the menu, with the `executor` interface.
//!
//! The programs that are started only have access to the following interfaces:
//!
//! - `input` and `vulkan`, which are handled by the compositor.
//! - `random`, `realtime-clock`, `tcp`, `test`, `timer`, and `udp`, which are handled by the system.
//!
//! Starting a program that uses any other interface fails.
//!
//! The handler of an interface must be either the system, or a program that belongs to the
//! compositor, which excludes the compositor itself. For this reason, the compositor registers an
//! external program, and uses it as the handler of `input` and `vulkan`. The messages sent to this
//! external program are obtained with [`Launcher::on_next_message`], and the responses to the
//! programs that have sent them must be sent with [`Launcher::respond`].

use crate::{
    PendingRequest, PendingRequests, executor, fatal_error, input, next_response, random,
    realtime_clock, tcp, test, timer, udp, vulkan,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use kernel_bindings::{DeliveryKind, Message};

/// See the documentation of the module.
pub struct Launcher {
    /// Programs that can be started.
    programs: Vec<Program>,
    /// Public key of the external program that handles the interfaces of the compositor.
    handler: [u8; 32],
    /// Public key of the system. `None` until it is known.
    system: Option<[u8; 32]>,
    /// Programs to start, and number of the frame that must be drawn beforehand.
    waiting: Vec<(usize, u64)>,
    /// Programs that have sent a message to [`Launcher::handler`]. They stay in this list after they
    /// have terminated, as the requests that they have sent are still answered.
    started: BTreeSet<[u8; 32]>,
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

        // Any public key that isn't already in use is suitable.
        random::emit_generate_request_with_id(
            0,
            &random::GenerateRequest {
                tag: (),
                length: 32,
            },
        );
        let Some(handler) = random::GenerateResponse::decode(&next_response())
            .ok()
            .and_then(|response| <[u8; 32]>::try_from(response.data).ok())
        else {
            // The system always sends valid responses.
            unreachable!()
        };
        executor::emit_new_program_request_with_id(
            requests.insert(PendingRequest::RegisterHandler),
            &executor::NewProgramRequest {
                tag: (),
                program: handler,
                interfaces: executor::Interfaces(BTreeMap::new()),
            },
        );

        Launcher {
            programs,
            handler,
            system: None,
            waiting: Vec::new(),
            started: BTreeSet::new(),
        }
    }

    /// Returns the names of the programs that can be started, by index.
    pub fn program_names_by_index(&self) -> Vec<String> {
        self.programs
            .iter()
            .map(|program| program.name.clone())
            .collect::<Vec<_>>()
    }

    /// Must be called with the response to [`PendingRequest::RegisterHandler`]. `system` is the
    /// public key of the sender of the response.
    pub fn on_handler_registered(
        &mut self,
        system: [u8; 32],
        response: &[u8],
        requests: &mut PendingRequests,
    ) {
        if !executor::NewProgramResponse::decode(response).is_ok_and(|response| response.success) {
            fatal_error("failed to register the handler of the interfaces")
        }
        self.system = Some(system);
        self.request_next_message(requests);
    }

    /// Must be called with the response to [`PendingRequest::NextMessage`]. Returns the message that
    /// a program has sent. It must be processed as if the compositor had received it directly.
    pub fn on_next_message(&mut self, response: &[u8], requests: &mut PendingRequests) -> Message {
        // There is only one such request at a time, so that the messages stay in order.
        self.request_next_message(requests);
        let Ok(executor::NextMessageResponse::NextMessage(executor::NextMessage {
            message, ..
        })) = executor::NextMessageResponse::decode(response)
        else {
            // The external program is never unregistered.
            unreachable!()
        };
        let Ok(delivery) = program_mailbox::decode(message) else {
            // The system always sends valid messages.
            unreachable!()
        };
        self.started.insert(*delivery.sender_public_key);
        Message {
            sender_public_key: *delivery.sender_public_key,
            kind: delivery.kind,
            content: delivery.message.to_vec(),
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
        // The system answers the first request long before the user can click on anything. If that
        // isn't the case, the programs are started after a later frame.
        let Some(system) = self.system else { return };
        for (program, _) in self.waiting.extract_if(.., |(_, after)| *after <= frame) {
            executor::emit_start_request_with_id(
                requests.insert(PendingRequest::StartProgram(program)),
                &executor::StartRequest {
                    tag: (),
                    hash: self.programs[program].hash,
                    interfaces: executor::Interfaces(BTreeMap::from([
                        (input::HASH, self.handler),
                        (random::HASH, system),
                        (realtime_clock::HASH, system),
                        (tcp::HASH, system),
                        (test::HASH, system),
                        (timer::HASH, system),
                        (udp::HASH, system),
                        (vulkan::HASH, self.handler),
                    ])),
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
            // The system always sends valid responses, and implements all the interfaces.
            Ok(executor::StartResponse::InvalidInterfaceHandler(_)) | Err(_) => unreachable!(),
        };
        Err(format!(
            "{} can't start: {reason}",
            self.programs[program].name
        ))
    }

    /// Sends a response to a client, no matter whether it has been started by this module.
    pub fn respond(
        &self,
        requester: &[u8; 32],
        id: u32,
        response: &[u8],
        requests: &mut PendingRequests,
    ) {
        if !self.started.contains(requester) {
            kernel_bindings::respond(requester, id, response);
            return;
        }
        let mut message = Vec::new();
        program_mailbox::Delivery {
            sender_public_key: &self.handler,
            kind: DeliveryKind::Response { id },
            message: response,
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        executor::emit_send_message_request_with_id(
            requests.insert(PendingRequest::SendMessage),
            &executor::SendMessageRequest {
                tag: (),
                message: &message,
                requester: Some(*requester),
            },
        );
    }

    /// Asks for the next message sent to [`Launcher::handler`].
    fn request_next_message(&self, requests: &mut PendingRequests) {
        executor::emit_next_message_request_with_id(
            requests.insert(PendingRequest::NextMessage),
            &executor::NextMessageRequest {
                tag: (),
                program: self.handler,
            },
        );
    }
}
