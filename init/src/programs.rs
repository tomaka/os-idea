//! Starts the programs of the startup programs document, and implements the `executor` interface.
//!
//! The [`Programs`] struct wraps around an [`ExecutorInterface`], and fetches the programs that
//! can't be found locally through the `content-address-fetch` interface, once the program that the
//! document designates for this purpose has been started.
//!
//! `init` starts the programs of the document as if it was a user of the `executor` interface whose
//! public key is the one of `init`. The other users of the interface consequently can't access these
//! programs.
//!
//! The messages that `init` exchanges with the handler of `content-address-fetch` go through an
//! external program registered in the executor with the public key of `init`.
//!
//! The user is expected to call [`Programs::make_progress`] after calling any other function, to
//! load and compile the programs returned by [`Programs::next_program_to_prepare`], to pass
//! the events of the `executor` interface, to send the responses that are returned, and to call
//! [`Programs::on_message_ready`] when the executor generates
//! [`executor::RunOutcome::ExternalMessageReady`].

use crate::{
    alloc_mmap::Mmap,
    compiler::{PrepareProgramError, PreparedProgram, ProgramToPrepare},
    executor_interface::{
        ExecutorInterface, FetchProgramError, InvalidMessage, Response,
        bindings::executor as executor_bindings,
    },
    memory_budget::Limited,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use startup_programs_document::{Document, Handler};

mod content_address_fetch_bindings {
    interface_bindings::interface_bindings_definitions_only!(
        "../interfaces/content-address-fetch.cddl"
    );
}

use content_address_fetch_bindings::content_address_fetch;

/// Programs started by `init`, and state of the native implementation of the `executor` interface.
pub struct Programs {
    /// Public key of `init`, that all the native interfaces have been registered with in the
    /// executor.
    public_key: [u8; 32],
    /// Implementation of the wrapped `executor` interface.
    executor_interface: ExecutorInterface,
    /// Programs of the document. Each program is found after all the programs that handle the
    /// interfaces that it uses. The requests that start them have their index as identifier.
    startup_programs: Vec<StartupProgram>,
    /// Program to use as the handler of the `content-address-fetch` interface. `None` if the
    /// document doesn't designate any, or once an attempt has been made at setting it.
    pending_fetch_handler: Option<FetchHandler>,
    /// `true` if the handler of the `content-address-fetch` interface has been set, in which case an
    /// external program whose public key is [`Programs::public_key`] is registered in the
    /// executor and uses this interface. The handler might have terminated.
    fetch_handler_set: bool,
    /// Programs being fetched, indexed by the identifier returned by
    /// [`ExecutorInterface::next_program_to_fetch`]. For each of them, exactly one request that has
    /// this identifier has been sent to the handler and hasn't been answered yet.
    fetches: BTreeMap<u32, Fetch>,
}

/// See [`Programs::startup_programs`].
struct StartupProgram {
    /// Name of the program in the document.
    name: String,
    /// Hash of the program.
    hash: [u8; 32],
    /// For each interface that the program has access to, the index of the program that handles it,
    /// or `None` if it is implemented natively.
    interfaces: BTreeMap<[u8; 32], Option<usize>>,
    /// Progress of the start of the program.
    state: StartupProgramState,
}

/// See [`StartupProgram::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupProgramState {
    /// Some of the programs that handle the interfaces that it uses haven't been started yet.
    WaitingForHandlers,
    /// The request to start the program has been sent, and hasn't been answered yet.
    Starting,
    /// The program has been started, and has the given public key. It might have terminated.
    Started([u8; 32]),
    /// The program, or one of the programs that handle the interfaces that it uses, has failed to
    /// start.
    Failed,
}

/// See [`Programs::pending_fetch_handler`].
struct FetchHandler {
    /// Index of the program in [`Programs::startup_programs`].
    program: usize,
    /// Indices of the other programs that must have been started beforehand.
    after: Vec<usize>,
}

/// See [`Programs::fetches`].
struct Fetch {
    /// Identifier chosen by the handler, and total length of the program. `None` if the
    /// `fetch-start-request` hasn't been answered yet.
    started: Option<(u64, usize)>,
    /// Start of the Wasm code of the program. Never longer than the total length, for which enough
    /// memory has been reserved.
    wasm: Vec<u8>,
}

impl Programs {
    /// Initializes a new [`Programs`]. No program is started until
    /// [`Programs::make_progress`] is called.
    ///
    /// `public_key` must be the public key that all the native interfaces have been registered with
    /// in the executor. No external program with this public key must be registered in the executor.
    ///
    /// # Panic
    ///
    /// Panics if the document isn't valid. See [`Document::validate`].
    pub fn new(public_key: [u8; 32], document: &Document) -> Self {
        let ordered = document
            .programs_by_start_order()
            .unwrap_or_else(|err| panic!("invalid startup programs document: {err}"));
        // Index of each program in `ordered`.
        let indices = ordered
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (*name, index))
            .collect::<BTreeMap<_, _>>();

        Programs {
            public_key,
            executor_interface: ExecutorInterface::new(public_key),
            // The names below all exist, as the document is valid.
            startup_programs: ordered
                .iter()
                .map(|(name, program)| StartupProgram {
                    name: String::from(*name),
                    hash: program.hash,
                    interfaces: program
                        .interfaces
                        .iter()
                        .map(|(interface, binding)| {
                            let handler = match &binding.handler {
                                Handler::Program { name, .. } => Some(indices[name.as_str()]),
                                Handler::System => None,
                            };
                            (*interface, handler)
                        })
                        .collect::<BTreeMap<_, _>>(),
                    state: StartupProgramState::WaitingForHandlers,
                })
                .collect::<Vec<_>>(),
            pending_fetch_handler: document.programs_fetch_handler.as_ref().map(|handler| {
                FetchHandler {
                    program: indices[handler.name.as_str()],
                    after: handler
                        .after
                        .iter()
                        .map(|(name, _)| indices[name.as_str()])
                        .collect::<Vec<_>>(),
                }
            }),
            fetch_handler_set: false,
            fetches: BTreeMap::new(),
        }
    }

    /// Must be called when a user of the interface is destroyed. See
    /// [`ExecutorInterface::user_terminated`].
    #[inline]
    pub fn user_terminated(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        user: &[u8; 32],
    ) {
        self.executor_interface.user_terminated(executor, user);
    }

    /// Requests to start the programs of the document that haven't been started yet and whose handlers
    /// have all been started, sets the handler of the `content-address-fetch` interface if it is
    /// ready, then starts fetching the programs that have been found to be missing.
    ///
    /// Must be called after initialization and after calling the other functions, although not
    /// necessarily immediately. Programs can then be returned by
    /// [`Programs::next_program_to_prepare`].
    ///
    /// A program that fails to start doesn't prevent the other ones from starting, except for the
    /// ones that use it as a handler.
    pub fn make_progress(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
    ) {
        // A program is always found after its handlers.
        for index in 0..self.startup_programs.len() {
            let program = &self.startup_programs[index];
            if program.state != StartupProgramState::WaitingForHandlers {
                continue;
            }

            let mut interfaces = BTreeMap::new();
            let mut handler_failed = false;
            for (interface, handler) in &program.interfaces {
                let public_key = match handler.map(|handler| self.startup_programs[handler].state) {
                    None => self.public_key,
                    Some(StartupProgramState::Started(public_key)) => public_key,
                    Some(StartupProgramState::Failed) => {
                        handler_failed = true;
                        break;
                    }
                    Some(
                        StartupProgramState::WaitingForHandlers | StartupProgramState::Starting,
                    ) => continue,
                };
                interfaces.insert(*interface, Some(public_key));
            }
            if handler_failed {
                println!(
                    "Not starting `{}`, as a program that it uses has failed to start",
                    program.name
                );
                self.startup_programs[index].state = StartupProgramState::Failed;
                continue;
            }
            if interfaces.len() != program.interfaces.len() {
                continue;
            }

            let mut request = Vec::new();
            executor_bindings::StartRequest {
                tag: (),
                hash: program.hash,
                interfaces: executor_bindings::Interfaces(interfaces),
            }
            .encode_into(|bytes| request.extend_from_slice(bytes));
            self.startup_programs[index].state = StartupProgramState::Starting;
            let responses = self
                .executor_interface
                .request(
                    executor,
                    self.public_key,
                    // `u32::MAX` programs don't fit in memory.
                    u32::try_from(index).unwrap_or_else(|_| unreachable!()),
                    &request,
                )
                .unwrap_or_else(|InvalidMessage| unreachable!());
            for response in responses {
                // Starting a program can only answer the request that starts it.
                let None = self.process_response(response) else {
                    unreachable!()
                };
            }
        }

        if let Some(handler) = &self.pending_fetch_handler {
            let states = core::iter::once(&handler.program)
                .chain(&handler.after)
                .map(|index| self.startup_programs[*index].state)
                .collect::<Vec<_>>();
            if states.contains(&StartupProgramState::Failed) {
                println!(
                    "Programs that aren't on the disk can't be fetched, as `{}` or a program that it \
                     needs has failed to start",
                    self.startup_programs[handler.program].name
                );
                self.pending_fetch_handler = None;
            } else if states
                .iter()
                .all(|state| matches!(state, StartupProgramState::Started(_)))
                && let StartupProgramState::Started(public_key) = states[0]
            {
                match executor.register_external_program(
                    self.public_key,
                    [(content_address_fetch::HASH, public_key)],
                ) {
                    Ok(()) => self.fetch_handler_set = true,
                    // Happens if the program has terminated.
                    Err(err) => println!(
                        "Programs that aren't on the disk can't be fetched through `{}`: {err}",
                        self.startup_programs[handler.program].name
                    ),
                }
                self.pending_fetch_handler = None;
            }
        }

        while self.fetch_handler_set
            && let Some((fetch_id, hash)) = self.executor_interface.next_program_to_fetch()
        {
            let mut request = Vec::new();
            content_address_fetch::FetchStartRequest { tag: (), hash }
                .encode_into(|bytes| request.extend_from_slice(bytes));
            self.send_to_fetch_handler(executor, Some(fetch_id), &request);
            self.fetches.insert(
                fetch_id,
                Fetch {
                    started: None,
                    wasm: Vec::new(),
                },
            );
        }
    }

    /// Returns a program that must be loaded and compiled, or `None` if there isn't any. See
    /// [`ExecutorInterface::next_program_to_prepare`].
    #[inline]
    pub fn next_program_to_prepare(&mut self) -> Option<ProgramToPrepare> {
        self.executor_interface.next_program_to_prepare()
    }

    /// Must be called when a program returned by [`Programs::next_program_to_prepare`] is ready to be
    /// started, or can't be. Returns the response to a request, if any. See
    /// [`ExecutorInterface::prepare_finished`].
    ///
    /// In case of [`PrepareProgramError::NotFound`], the program is fetched through the
    /// `content-address-fetch` interface, as soon as its handler is set.
    ///
    /// # Panic
    ///
    /// Panics if the identifier is invalid.
    pub fn prepare_finished(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        start_id: u32,
        outcome: Result<PreparedProgram, PrepareProgramError>,
    ) -> Option<Response> {
        let response = self
            .executor_interface
            .prepare_finished(executor, start_id, outcome)?;
        self.process_response(response)
    }

    /// Must be called when a user sends a request on the `executor` interface. See
    /// [`ExecutorInterface::request`].
    #[inline]
    pub fn request(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
    ) -> Result<Vec<Response>, InvalidMessage> {
        self.executor_interface
            .request(executor, sender, id, message)
    }

    /// Processes the messages delivered to the given external program, and returns the responses to
    /// the requests that can now be answered, in the order in which they must be sent.
    ///
    /// Must be called when the executor generates
    /// [`executor::RunOutcome::ExternalMessageReady`], but can also be called at any time. Does
    /// nothing if the external program isn't registered.
    ///
    /// # Panic
    ///
    /// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that
    /// this program runs on.
    pub fn on_message_ready(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        public_key: &[u8; 32],
    ) -> Vec<Response> {
        if *public_key != self.public_key {
            return self
                .executor_interface
                .on_message_ready(executor, public_key);
        }

        let mut responses = Vec::new();
        while let Some(message) = executor.next_external_message(public_key) {
            // The executor always returns valid messages.
            let message = program_mailbox::decode(&message).unwrap_or_else(|_| unreachable!());
            let (id, outcome) = match message.kind {
                program_mailbox::DeliveryKind::Response { id } => {
                    let Some(outcome) = self.on_fetch_response(executor, id, message.message)
                    else {
                        continue;
                    };
                    (id, outcome)
                }
                program_mailbox::DeliveryKind::HandlerTerminated { id } => {
                    println!("Failed to fetch a program: the program that fetches has terminated");
                    (id, Err(FetchProgramError::NotFound))
                }
                // No program can use `init` as a handler through the executor.
                program_mailbox::DeliveryKind::Notification { .. }
                | program_mailbox::DeliveryKind::Request { .. }
                | program_mailbox::DeliveryKind::UserConnected
                | program_mailbox::DeliveryKind::UserTerminated => unreachable!(),
            };
            self.fetches.remove(&id);
            if let Some(response) = self.executor_interface.fetch_finished(id, outcome) {
                responses.extend(self.process_response(response));
            }
        }
        responses
    }

    /// If the response is destined to `init`, updates the state of the corresponding program of the
    /// document and returns `None`. Otherwise, returns the response.
    fn process_response(&mut self, response: Response) -> Option<Response> {
        if response.requester != self.public_key {
            return Some(response);
        }
        let program = usize::try_from(response.id)
            .ok()
            .and_then(|index| self.startup_programs.get_mut(index))
            .unwrap_or_else(|| unreachable!());
        program.state = match executor_bindings::StartResponse::decode(&response.message) {
            Ok(executor_bindings::StartResponse::ProgramStarted(
                executor_bindings::ProgramStarted { tag: (), program },
            )) => StartupProgramState::Started(program),
            Ok(err) => {
                println!("Failed to start `{}`: {err:?}", program.name);
                StartupProgramState::Failed
            }
            Err(_) => unreachable!(),
        };
        None
    }

    /// Processes the response to the request that has been sent to the handler of the
    /// `content-address-fetch` interface about the given fetch.
    ///
    /// Returns `None` if the fetch continues, in which case another request has been sent.
    /// Otherwise, returns the outcome of the fetch, which must be removed from the list.
    ///
    /// # Panic
    ///
    /// Panics if there is no such fetch.
    fn on_fetch_response(
        &mut self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        fetch_id: u32,
        response: &[u8],
    ) -> Option<Result<Vec<u8>, FetchProgramError>> {
        let Some(fetch) = self.fetches.get_mut(&fetch_id) else {
            panic!("no such fetch")
        };

        // Contains the error if the fetch must stop.
        let mut result = Ok(());
        let handler_fetch_id = if let Some((handler_fetch_id, len)) = fetch.started {
            match content_address_fetch::FetchNextResponse::decode(response) {
                Ok(content_address_fetch::FetchNextResponse::FetchData(
                    content_address_fetch::FetchData { tag: (), data },
                )) if !data.is_empty() && data.len() <= len - fetch.wasm.len() => {
                    fetch.wasm.extend_from_slice(data);
                }
                Ok(content_address_fetch::FetchNextResponse::FetchFinished(
                    content_address_fetch::FetchFinished { tag: () },
                )) => {
                    // The handler has already forgotten about this fetch.
                    return Some(if fetch.wasm.len() == len {
                        Ok(core::mem::take(&mut fetch.wasm))
                    } else {
                        println!("Failed to fetch a program: truncated payload");
                        Err(FetchProgramError::NotFound)
                    });
                }
                _ => {
                    println!("Failed to fetch a program: invalid content-address-fetch response");
                    result = Err(FetchProgramError::NotFound);
                }
            }
            handler_fetch_id
        } else {
            let Ok(content_address_fetch::FetchStarted {
                tag: (),
                fetch_id: handler_fetch_id,
                payload_length,
            }) = content_address_fetch::FetchStarted::decode(response)
            else {
                println!("Failed to fetch a program: invalid content-address-fetch response");
                return Some(Err(FetchProgramError::NotFound));
            };
            // The programs are entirely loaded in memory before being compiled.
            match usize::try_from(payload_length) {
                Ok(len) if fetch.wasm.try_reserve_exact(len).is_ok() => {
                    fetch.started = Some((handler_fetch_id, len));
                }
                _ => result = Err(FetchProgramError::OutOfMemory),
            }
            handler_fetch_id
        };

        if self.executor_interface.is_fetch_cancelled(fetch_id) {
            result = Err(FetchProgramError::NotFound);
        }

        let mut message = Vec::new();
        if let Err(err) = result {
            content_address_fetch::FetchStop {
                tag: (),
                fetch_id: handler_fetch_id,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            self.send_to_fetch_handler(executor, None, &message);
            Some(Err(err))
        } else {
            content_address_fetch::FetchNextRequest {
                tag: (),
                fetch_id: handler_fetch_id,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            self.send_to_fetch_handler(executor, Some(fetch_id), &message);
            None
        }
    }

    /// Sends a message to the handler of the `content-address-fetch` interface. The message is a
    /// request if `request_id` is `Some`, or a notification otherwise.
    ///
    /// # Panic
    ///
    /// Panics if the handler hasn't been set.
    fn send_to_fetch_handler(
        &self,
        executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
        request_id: Option<u32>,
        message: &[u8],
    ) {
        let interface = content_address_fetch::HASH;
        executor
            .send_external_message(
                None,
                program_mailbox::Delivery {
                    sender_public_key: &self.public_key,
                    kind: match request_id {
                        Some(id) => program_mailbox::DeliveryKind::Request { interface, id },
                        None => program_mailbox::DeliveryKind::Notification { interface },
                    },
                    message,
                },
            )
            .unwrap_or_else(|err| panic!("the handler hasn't been set: {err}"));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Mmap, PrepareProgramError, Programs, Response, StartupProgramState, executor_bindings,
    };
    use crate::{
        compiler::prepare_program,
        memory_budget::{Limited, MemoryBudget},
    };
    use alloc::{collections::BTreeMap, format, sync::Arc, vec::Vec};
    use startup_programs_document::{Binding, Document, Handler, Program, ProgramsFetchHandler};

    /// Starts the programs of random documents, then performs random operations, and compares the
    /// outcome with a model of what is expected.
    ///
    /// The programs that are fetched have hashes whose first byte determines how the handler of
    /// `content-address-fetch` reacts to the request.
    #[test]
    fn fuzz() {
        const PUBLIC_KEY: [u8; 32] = [0xff; 32];

        /// Starts everything that can be started, and returns the responses to send. All the programs
        /// that are on the disk contain `wasm` and have a hash whose first byte is `0xdd`.
        fn start_all(
            programs: &mut Programs,
            executor: &executor::Executor<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
            wasm: &[u8],
        ) -> Vec<Response> {
            let mut responses = Vec::new();
            loop {
                programs.make_progress(executor);
                let Some(program) = programs.next_program_to_prepare() else {
                    break responses;
                };
                let start_id = program.id;
                let outcome = prepare_program(
                    program,
                    |hash| match hash[0] {
                        0xdd => Ok(wasm.to_vec()),
                        _ => Err(PrepareProgramError::NotFound),
                    },
                    &Arc::new(MemoryBudget::new(usize::MAX)),
                    &std::alloc::System,
                );
                responses.extend(programs.prepare_finished(executor, start_id, outcome));
            }
        }

        /// Program of the document.
        struct Startup {
            /// `Some` with the first byte of the hash if the program isn't on the disk.
            missing: Option<u8>,
            /// `true` if the document doesn't mention an interface that the program needs.
            broken: bool,
            /// Indices of the programs that handle the interfaces that it uses.
            handlers: Vec<usize>,
        }

        // Handles `content-address-fetch`. How a fetch behaves depends on the first byte of its hash:
        //
        // - 0: Valid program, sent in multiple parts.
        // - 1: Payload that isn't a valid program.
        // - 2: Invalid response to the `fetch-start-request`.
        // - 3: The `fetch-start-request` is never answered.
        // - 4: The handler traps.
        // - 5: The payload is shorter than what has been announced.
        // - 6: The payload is longer than what has been announced.
        // - 7: The payload has the maximum possible length.
        //
        // The identifiers of the requests, always less than 24, are used as fetch identifiers. The
        // `fetch-stop` notifications are forwarded on the interface `[1; 32]`. The handler traps if a
        // message is about a fetch that doesn't exist.
        //
        // The content of the messages received starts at offset 72 for `fetch-start-request`, where
        // the hash is at offset 84, at offset 71 for `fetch-next-request`, where the fetch identifier
        // is at offset 81, and at offset 71 for `fetch-stop`, where it is also at offset 81.
        //
        // Memory: messages received at 0, behavior plus 1 of each fetch at 1024, number of bytes
        // already sent at 1056, payload at 1088, responses at 1152 and above.
        let handler_wasm = wat_to_wasm::wat_to_wasm!(
            r#"
            (module
              (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
                "notification" (func $report (param i32 i32)))
              (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
              (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
              (memory 1)
              (data (i32.const 1088) "\00asm\01\00\00\00" "\01\04\01\60\00\00" "\03\02\01\00"
                "\07\08\01\04main\00\00" "\0a\04\01\02\00\0b")
              ;; `fetch-started`, with a placeholder for the identifier and the length.
              (data (i32.const 1152) "\83\1b\f6\18\4e\70\f2\28\cd\ec\00\1b\ff\ff\ff\ff\ff\ff\ff\ff")
              ;; `fetch-data`, with a placeholder for the length and the data.
              (data (i32.const 1216) "\82\1b\2b\1e\8f\ca\b9\37\b9\c7\00")
              (data (i32.const 1280) "\81\1b\21\e0\d8\df\d9\a9\a9\ea")
              (func (export "main")
                (local $request i32) (local $fetch i32) (local $behavior i32) (local $sent i32)
                (local $len i32)
                (loop $next
                  (drop (call $wait (i32.const 0) (i32.const 1024)))
                  (local.set $request (i32.load8_u (i32.const 35)))

                  ;; `fetch-stop`.
                  (if (i32.eqz (i32.load8_u (i32.const 34)))
                    (then
                      (local.set $fetch (i32.load8_u (i32.const 81)))
                      (if (i32.eqz (i32.load8_u offset=1024 (local.get $fetch)))
                        (then (unreachable)))
                      (i32.store8 offset=1024 (local.get $fetch) (i32.const 0))
                      (call $report (i32.const 81) (i32.const 1))))

                  (if (i32.eq (i32.load8_u (i32.const 34)) (i32.const 1))
                    (then
                      (if (i32.eq (i32.load8_u (i32.const 70)) (i32.const 0x58))
                        (then
                          ;; `fetch-start-request`.
                          (local.set $behavior (i32.load8_u (i32.const 84)))
                          (if (i32.eq (local.get $behavior) (i32.const 4)) (then (unreachable)))
                          (br_if $next (i32.eq (local.get $behavior) (i32.const 3)))
                          (if (i32.eq (local.get $behavior) (i32.const 2))
                            (then
                              (call $respond (i32.const 2) (local.get $request)
                                (i32.const 1280) (i32.const 10))
                              (br $next)))
                          (i32.store8 offset=1024 (local.get $request)
                            (i32.add (local.get $behavior) (i32.const 1)))
                          (i32.store8 offset=1056 (local.get $request) (i32.const 0))
                          (i32.store8 (i32.const 1162) (local.get $request))
                          (if (i32.eq (local.get $behavior) (i32.const 7))
                            (then
                              (i32.store8 (i32.const 1163) (i32.const 0x1b))
                              (i32.store8 (i32.const 1164) (i32.const 0xff))
                              (call $respond (i32.const 2) (local.get $request)
                                (i32.const 1152) (i32.const 20)))
                            (else
                              ;; Announce the length of the program, minus 10 for the behavior 6.
                              (i32.store8 (i32.const 1163) (i32.const 0x18))
                              (i32.store8 (i32.const 1164)
                                (select (i32.const 24) (i32.const 34)
                                  (i32.eq (local.get $behavior) (i32.const 6))))
                              (call $respond (i32.const 2) (local.get $request)
                                (i32.const 1152) (i32.const 13)))))
                        (else
                          ;; `fetch-next-request`.
                          (local.set $fetch (i32.load8_u (i32.const 81)))
                          (local.set $behavior
                            (i32.sub (i32.load8_u offset=1024 (local.get $fetch)) (i32.const 1)))
                          (if (i32.lt_s (local.get $behavior) (i32.const 0)) (then (unreachable)))
                          (local.set $sent (i32.load8_u offset=1056 (local.get $fetch)))
                          (if (i32.or
                              (i32.eq (local.get $sent) (i32.const 34))
                              (i32.and
                                (i32.eq (local.get $sent) (i32.const 12))
                                (i32.eq (local.get $behavior) (i32.const 5))))
                            (then
                              (i32.store8 offset=1024 (local.get $fetch) (i32.const 0))
                              (call $respond (i32.const 2) (local.get $request)
                                (i32.const 1280) (i32.const 10)))
                            (else
                              ;; At most 12 bytes at a time. For the behavior 1, each part contains
                              ;; what precedes the payload in memory.
                              (local.set $len (i32.sub (i32.const 34) (local.get $sent)))
                              (if (i32.gt_u (local.get $len) (i32.const 12))
                                (then (local.set $len (i32.const 12))))
                              (i32.store8 (i32.const 1226)
                                (i32.add (local.get $len) (i32.const 0x40)))
                              (memory.copy (i32.const 1227)
                                (i32.sub
                                  (i32.add (local.get $sent) (i32.const 1088))
                                  (i32.eq (local.get $behavior) (i32.const 1)))
                                (local.get $len))
                              (i32.store8 offset=1056 (local.get $fetch)
                                (i32.add (local.get $sent) (local.get $len)))
                              (call $respond (i32.const 2) (local.get $request)
                                (i32.const 1216)
                                (i32.add (local.get $len) (i32.const 11)))))))))
                  (br $next))))
            "#
        );

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        // Number of times each outcome has happened, to make sure that they are all covered.
        let mut num_outcomes = [0usize; 16];

        for _ in 0..120 {
            // Generate the document. The programs only use the ones that precede them.
            let mut startup = Vec::<Startup>::new();
            let mut document = Document {
                programs: BTreeMap::new(),
                programs_fetch_handler: None,
            };
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let picks = rng.to_le_bytes();
            for index in 0..usize::from(picks[0] % 12) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let random = rng.to_le_bytes();
                // Traps are less likely, as nothing can be fetched afterwards. The first program is most
                // of the time on the disk, as nothing can be fetched otherwise.
                let missing = (random[0] % 8 < if index == 0 { 1 } else { 4 }).then_some(
                    match random[1] % 32 {
                        30.. => 4,
                        n => [0, 0, 0, 0, 1, 2, 3, 5, 6, 7][usize::from(n % 10)],
                    },
                );
                let broken = missing.is_none() && random[2] < 16;
                let handlers = random[4..]
                    .iter()
                    .take(usize::from(random[3] % 4))
                    .filter(|_| index != 0)
                    .map(|pick| usize::from(*pick) % index)
                    // The programs that are fetched terminate immediately, and might thus no longer
                    // be available once another program has been fetched.
                    .filter(|handler| missing.is_none() || startup[*handler].missing.is_none())
                    .collect::<Vec<_>>();
                let mut interfaces = (2..)
                    .zip(&handlers)
                    .map(|(interface, handler)| {
                        (
                            [interface; 32],
                            Binding {
                                interface_span: 0..0,
                                handler: Handler::Program {
                                    name: format!("p{handler}"),
                                    name_span: 0..0,
                                },
                            },
                        )
                    })
                    .collect::<BTreeMap<_, _>>();
                if !broken {
                    interfaces.insert(
                        [1; 32],
                        Binding {
                            interface_span: 0..0,
                            handler: Handler::System,
                        },
                    );
                }
                document.programs.insert(
                    format!("p{index}"),
                    Program {
                        name_span: 0..0,
                        hash: [missing.unwrap_or(0xdd); 32],
                        hash_span: 0..0,
                        interfaces,
                    },
                );
                startup.push(Startup {
                    missing,
                    broken,
                    handlers,
                });
            }
            // Program that fetches the other ones, followed with the ones that it needs. Only the
            // first programs are chosen, as they are more likely to start.
            let fetch_programs = picks[2..]
                .iter()
                .take(usize::from(picks[1] % 8).div_ceil(3))
                .filter(|_| !startup.is_empty())
                .map(|pick| usize::from(*pick) % startup.len().min(2))
                .collect::<Vec<_>>();
            if let [handler, after @ ..] = &fetch_programs[..] {
                document.programs_fetch_handler = Some(ProgramsFetchHandler {
                    name: format!("p{handler}"),
                    name_span: 0..0,
                    after: after
                        .iter()
                        .map(|index| (format!("p{index}"), 0..0))
                        .collect::<Vec<_>>(),
                });
            }

            // Expected state of each program, without then with fetching the ones that are missing.
            // The public keys are replaced with zeroes.
            let [expected_before, expected_after] = [false, true].map(|fetch| {
                let mut states = Vec::<StartupProgramState>::new();
                for program in &startup {
                    let handlers = program
                        .handlers
                        .iter()
                        .map(|handler| states[*handler])
                        .collect::<Vec<_>>();
                    states.push(if handlers.contains(&StartupProgramState::Failed) {
                        StartupProgramState::Failed
                    } else if handlers
                        .iter()
                        .any(|state| *state != StartupProgramState::Started([0; 32]))
                    {
                        StartupProgramState::WaitingForHandlers
                    } else {
                        match program.missing {
                            None if program.broken => StartupProgramState::Failed,
                            Some(1 | 7) if fetch => StartupProgramState::Failed,
                            None => StartupProgramState::Started([0; 32]),
                            Some(0) if fetch => StartupProgramState::Started([0; 32]),
                            Some(_) => StartupProgramState::Starting,
                        }
                    });
                }
                states
            });
            let fetch_handler_set = !fetch_programs.is_empty()
                && fetch_programs
                    .iter()
                    .all(|index| expected_before[*index] == StartupProgramState::Started([0; 32]));

            let mut executor_builder = executor::ExecutorBuilder::new();
            assert!(
                executor_builder
                    .register_native_interface([1; 32], PUBLIC_KEY)
                    .is_ok()
            );
            let executor = executor_builder.build();
            let mut programs = Programs::new(PUBLIC_KEY, &document);
            assert!(start_all(&mut programs, &executor, &handler_wasm).is_empty());
            assert_eq!(programs.fetch_handler_set, fetch_handler_set);
            assert!(programs.pending_fetch_handler.is_none() || !fetch_handler_set);
            for program in &programs.startup_programs {
                let index = program.name[1..]
                    .parse::<usize>()
                    .unwrap_or_else(|err| panic!("{err}"));
                let state = match program.state {
                    StartupProgramState::Started(_) => StartupProgramState::Started([0; 32]),
                    state => state,
                };
                assert_eq!(state, expected_before[index]);
            }

            // `true` once the program that fetches the other ones has terminated.
            let mut fetch_handler_dead = false;
            // `true` once the programs of the document have been fetched.
            let mut startup_finished = false;
            // Requests waiting for a program to be fetched, in order: user, identifier, and first
            // byte of the hash. The user is `None` if it has terminated in the meantime.
            let mut missing = Vec::<(Option<[u8; 32]>, u32, u8)>::new();

            // The identifiers used by the document and by these requests must be less than 24.
            for id in 0..12u32 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let random = rng.to_le_bytes();
                let user = [0x10 + random[1] % 2; 32];
                let mut request = Vec::new();

                match random[0] % 16 {
                    // Start a program that is on the disk.
                    0..3 => {
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [0xdd; 32],
                            interfaces: executor_bindings::Interfaces(BTreeMap::from([(
                                [1; 32],
                                Some(PUBLIC_KEY),
                            )])),
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) = programs.request(&executor, user, id, &request) else {
                            panic!()
                        };
                        assert!(responses.is_empty());
                        let responses = start_all(&mut programs, &executor, &handler_wasm);
                        assert_eq!(responses.len(), 1);
                        assert_eq!((responses[0].requester, responses[0].id), (user, id));
                        assert!(
                            executor_bindings::ProgramStarted::decode(&responses[0].message)
                                .is_ok()
                        );
                    }
                    // Start a program that isn't on the disk.
                    3..9 => {
                        // Traps are less likely, as nothing can be fetched afterwards.
                        let behavior = match random[2] % 16 {
                            15 => 4,
                            n => [0, 1, 2, 3, 5, 6, 7][usize::from(n % 7)],
                        };
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [behavior; 32],
                            interfaces: executor_bindings::Interfaces(BTreeMap::new()),
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) = programs.request(&executor, user, id, &request) else {
                            panic!()
                        };
                        assert!(responses.is_empty());
                        let responses = start_all(&mut programs, &executor, &handler_wasm);
                        assert!(responses.is_empty());
                        if fetch_handler_set {
                            missing.push((Some(user), id, behavior));
                        } else {
                            num_outcomes[0] += 1;
                        }
                    }
                    // Try to use a program of the document as a handler.
                    9..11 => {
                        let Some(public_key) =
                            programs.startup_programs.iter().find_map(|program| {
                                match program.state {
                                    StartupProgramState::Started(public_key) => Some(public_key),
                                    _ => None,
                                }
                            })
                        else {
                            continue;
                        };
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [0xdd; 32],
                            interfaces: executor_bindings::Interfaces(BTreeMap::from([(
                                [2; 32],
                                Some(public_key),
                            )])),
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) = programs.request(&executor, user, id, &request) else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        assert!(
                            executor_bindings::InvalidInterfaceHandler::decode(
                                &responses[0].message
                            )
                            .is_ok()
                        );
                        num_outcomes[1] += 1;
                    }
                    // Try to register an external program that has the public key of `init`.
                    11 => {
                        executor_bindings::NewProgramRequest {
                            tag: (),
                            program: PUBLIC_KEY,
                            interfaces: executor_bindings::Interfaces(BTreeMap::new()),
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) = programs.request(&executor, user, id, &request) else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        let Ok(response) =
                            executor_bindings::NewProgramResponse::decode(&responses[0].message)
                        else {
                            panic!()
                        };
                        assert!(!response.success);
                        assert!(
                            programs
                                .request(&executor, user, id, &request[1..])
                                .is_err()
                        );
                    }
                    // Terminate a user.
                    12 => {
                        programs.user_terminated(&executor, &user);
                        for (requester, _, _) in &mut missing {
                            *requester = requester.filter(|requester| *requester != user);
                        }
                        num_outcomes[5] += 1;
                    }
                    _ => {}
                }

                // Everything that can be started has already been started.
                programs.make_progress(&executor);
                assert!(programs.next_program_to_prepare().is_none());

                // The events of the executor are often processed late.
                if random[4] >= 56 {
                    continue;
                }

                let mut responses = BTreeMap::new();
                // Number of fetches that have been stopped.
                let mut num_stopped = 0usize;
                loop {
                    // The programs that are fetched terminate as soon as they are executed, and the
                    // ones that use them must have been started before that.
                    for response in start_all(&mut programs, &executor, &handler_wasm) {
                        let previous =
                            responses.insert((response.requester, response.id), response.message);
                        assert!(previous.is_none());
                    }
                    match executor.run() {
                        executor::RunOutcome::Idle => break,
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            assert_eq!(program, PUBLIC_KEY);
                            for response in programs.on_message_ready(&executor, &program) {
                                let previous = responses
                                    .insert((response.requester, response.id), response.message);
                                assert!(previous.is_none());
                            }
                        }
                        executor::RunOutcome::NativeNotification { .. } => num_stopped += 1,
                        executor::RunOutcome::Ran
                        | executor::RunOutcome::NativeUserConnected { .. }
                        | executor::RunOutcome::NativeUserTerminated { .. } => {}
                        _ => panic!(),
                    }
                }

                if !fetch_handler_set {
                    assert!(responses.is_empty() && num_stopped == 0);
                    continue;
                }

                let mut expected_stopped = 0;
                let was_alive = !fetch_handler_dead;
                // If the handler traps, the outcome of the other fetches depends on the order in
                // which everything is executed.
                let mut traps = missing.iter().any(|(_, _, behavior)| *behavior == 4);
                if !startup_finished {
                    for (program, state) in startup.iter().zip(&expected_after) {
                        let fetched = !matches!(state, StartupProgramState::WaitingForHandlers)
                            && program.handlers.iter().all(|handler| {
                                expected_after[*handler] == StartupProgramState::Started([0; 32])
                            });
                        if fetched {
                            traps |= program.missing == Some(4);
                            expected_stopped += usize::from(matches!(program.missing, Some(6 | 7)));
                        }
                    }
                    for program in &programs.startup_programs {
                        let index = program.name[1..]
                            .parse::<usize>()
                            .unwrap_or_else(|err| panic!("{err}"));
                        let state = match program.state {
                            StartupProgramState::Started(_) => {
                                StartupProgramState::Started([0; 32])
                            }
                            state => state,
                        };
                        if traps {
                            assert!(
                                state == expected_before[index]
                                    || state == expected_after[index]
                                    || (state == StartupProgramState::Starting
                                        && startup[index].missing.is_some())
                            );
                            num_outcomes[2] += 1;
                        } else {
                            assert_eq!(state, expected_after[index]);
                            if state != expected_before[index] && startup[index].missing.is_none() {
                                num_outcomes[3] += 1;
                            }
                            if state == StartupProgramState::Failed
                                && startup[index].missing.is_some()
                            {
                                num_outcomes[4] += 1;
                            }
                        }
                    }
                    startup_finished = true;
                }
                fetch_handler_dead |= traps;

                for (user, id, behavior) in missing.drain(..) {
                    if !was_alive {
                        num_outcomes[6] += 1;
                        continue;
                    }
                    if matches!(behavior, 6 | 7) || (user.is_none() && !matches!(behavior, 2..=4)) {
                        expected_stopped += 1;
                    }
                    let Some(user) = user else {
                        num_outcomes[7] += 1;
                        continue;
                    };
                    let response = responses.remove(&(user, id));
                    if !matches!(behavior, 0 | 1 | 7) {
                        assert!(response.is_none());
                        num_outcomes[8 + usize::from(behavior)] += 1;
                        continue;
                    }
                    let Some(response) = response else {
                        assert!(traps);
                        continue;
                    };
                    match (
                        behavior,
                        executor_bindings::StartResponse::decode(&response),
                    ) {
                        (0, Ok(executor_bindings::StartResponse::ProgramStarted(_)))
                        | (1, Ok(executor_bindings::StartResponse::InvalidProgram(_)))
                        | (7, Ok(executor_bindings::StartResponse::OutOfMemory(_))) => {}
                        _ => panic!(),
                    }
                    num_outcomes[8 + usize::from(behavior)] += 1;
                }
                assert!(responses.is_empty());
                if !was_alive || traps {
                    assert!(num_stopped <= expected_stopped);
                } else {
                    assert_eq!(num_stopped, expected_stopped);
                }
            }
        }

        assert!(num_outcomes.iter().all(|n| *n >= 5), "{num_outcomes:?}");
    }
}
