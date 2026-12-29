//! Native implementation of the `init-startup` interface.
//!
//! The [`InitStartup`] struct wraps around an [`ExecutorInterface`], and fetches the programs that
//! can't be found locally through the `content-address-fetch` interface, once a program that handles
//! it has been chosen.
//!
//! The messages that `init` exchanges with this handler go through an external program registered in
//! the executor with the public key of `init`.
//!
//! The user is expected to pass to it the events of the `init-startup` interface, to send the
//! responses that it returns, and to call [`InitStartup::on_message_ready`] when the executor
//! generates [`executor::RunOutcome::ExternalMessageReady`].

use crate::{
    alloc_mmap::Mmap,
    executor_interface::{ExecutorInterface, InvalidMessage, LoadProgramError, Response},
};
use alloc::{collections::BTreeMap, vec::Vec};

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/init-startup.cddl");
}

mod content_address_fetch_bindings {
    interface_bindings::interface_bindings_definitions_only!(
        "../interfaces/content-address-fetch.cddl"
    );
}

use bindings::init_startup as init_startup_bindings;
use content_address_fetch_bindings::content_address_fetch;

/// State of the native implementation of the `init-startup` interface.
pub struct InitStartup {
    /// Public key of `init`, that all the native interfaces have been registered with in the
    /// executor.
    public_key: [u8; 32],
    /// Implementation of the wrapped `executor` interface.
    executor_interface: ExecutorInterface,
    /// `true` if the handler of the `content-address-fetch` interface has been set, in which case an
    /// external program whose public key is [`InitStartup::public_key`] is registered in the
    /// executor and uses this interface. The handler might have terminated.
    fetch_handler_set: bool,
    /// Programs being fetched, indexed by the identifier returned by
    /// [`ExecutorInterface::next_program_to_fetch`]. For each of them, exactly one request that has
    /// this identifier has been sent to the handler and hasn't been answered yet.
    fetches: BTreeMap<u32, Fetch>,
}

/// See [`InitStartup::fetches`].
struct Fetch {
    /// Identifier chosen by the handler, and total length of the program. `None` if the
    /// `fetch-start-request` hasn't been answered yet.
    started: Option<(u64, usize)>,
    /// Start of the Wasm code of the program. Never longer than the total length, for which enough
    /// memory has been reserved.
    wasm: Vec<u8>,
}

impl InitStartup {
    /// Initializes a new [`InitStartup`] with no program.
    ///
    /// `public_key` must be the public key that all the native interfaces have been registered with
    /// in the executor. No external program with this public key must be registered in the executor.
    #[inline]
    pub fn new(public_key: [u8; 32]) -> Self {
        InitStartup {
            public_key,
            executor_interface: ExecutorInterface::new(public_key),
            fetch_handler_set: false,
            fetches: BTreeMap::new(),
        }
    }

    /// Must be called when a user of the interface is destroyed. See
    /// [`ExecutorInterface::user_terminated`].
    #[inline]
    pub fn user_terminated(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        user: &[u8; 32],
    ) {
        self.executor_interface.user_terminated(executor, user);
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// `load_program` is called at most once, in order to obtain the Wasm code of the program that
    /// has the given hash. If it returns [`LoadProgramError::NotFound`], the program is fetched
    /// through the `content-address-fetch` interface, as soon as its handler is known.
    ///
    /// Returns the responses to all the requests that can now be answered, in the order in which
    /// they must be sent. This doesn't necessarily include a response to this request, in which
    /// case it will be returned later.
    ///
    /// # Panic
    ///
    /// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that
    /// this program runs on.
    pub fn request(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
        load_program: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, LoadProgramError>,
    ) -> Result<Vec<Response>, InvalidMessage> {
        let mut responses = Vec::new();

        if let Ok(init_startup_bindings::ExecutorRequest { tag: (), message }) =
            init_startup_bindings::ExecutorRequest::decode(message)
        {
            responses.extend(
                self.executor_interface
                    .request(executor, sender, id, message, load_program)?
                    .into_iter()
                    .map(wrap_response),
            );
        } else if let Ok(init_startup_bindings::GetPublicKeyRequest { tag: () }) =
            init_startup_bindings::GetPublicKeyRequest::decode(message)
        {
            let mut response = Vec::new();
            init_startup_bindings::GetPublicKeyResponse {
                tag: (),
                public_key: self.public_key,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            responses.push(Response {
                requester: sender,
                id,
                message: response,
            });
        } else if let Ok(init_startup_bindings::SetProgramsFetchHandlerRequest {
            tag: (),
            program,
        }) = init_startup_bindings::SetProgramsFetchHandlerRequest::decode(message)
        {
            let outcome = if self.fetch_handler_set {
                init_startup_bindings::SetProgramsFetchHandlerResponse::ProgramsFetchHandlerAlreadySet(
                    init_startup_bindings::ProgramsFetchHandlerAlreadySet { tag: () },
                )
            } else if self.executor_interface.has_started(&sender, &program)
                // Fails if the program has terminated.
                && executor
                    .register_external_program(
                        self.public_key,
                        [(content_address_fetch::HASH, program)],
                    )
                    .is_ok()
            {
                self.fetch_handler_set = true;
                init_startup_bindings::SetProgramsFetchHandlerResponse::ProgramsFetchHandlerSet(
                    init_startup_bindings::ProgramsFetchHandlerSet { tag: () },
                )
            } else {
                init_startup_bindings::SetProgramsFetchHandlerResponse::InvalidProgramsFetchHandler(
                    init_startup_bindings::InvalidProgramsFetchHandler { tag: () },
                )
            };
            let mut response = Vec::new();
            outcome.encode_into(|bytes| response.extend_from_slice(bytes));
            responses.push(Response {
                requester: sender,
                id,
                message: response,
            });
        } else {
            return Err(InvalidMessage);
        }

        // Either a program has just been found to be missing, or the handler has just been set, in
        // which case all the programs that were already missing are fetched.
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

        Ok(responses)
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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        public_key: &[u8; 32],
    ) -> Vec<Response> {
        if *public_key != self.public_key {
            return self
                .executor_interface
                .on_message_ready(executor, public_key)
                .into_iter()
                .map(wrap_response)
                .collect::<Vec<_>>();
        }

        let mut responses = Vec::new();
        while let Some(message) = executor.next_external_message(public_key) {
            // The executor always returns valid messages.
            let message = program_mailbox::decode(&message).unwrap_or_else(|_| unreachable!());
            match message.kind {
                program_mailbox::DeliveryKind::Response { id } => {
                    if let Some(outcome) = self.on_fetch_response(executor, id, message.message) {
                        self.fetches.remove(&id);
                        responses.extend(
                            self.executor_interface
                                .fetch_finished(executor, id, outcome)
                                .map(wrap_response),
                        );
                    }
                }
                program_mailbox::DeliveryKind::HandlerTerminated { id } => {
                    println!("Failed to fetch a program: the program that fetches has terminated");
                    self.fetches.remove(&id);
                    responses.extend(
                        self.executor_interface
                            .fetch_finished(executor, id, Err(LoadProgramError::NotFound))
                            .map(wrap_response),
                    );
                }
                // No program can use `init` as a handler through the executor.
                program_mailbox::DeliveryKind::Notification { .. }
                | program_mailbox::DeliveryKind::Request { .. }
                | program_mailbox::DeliveryKind::UserConnected
                | program_mailbox::DeliveryKind::UserTerminated => unreachable!(),
            }
        }
        responses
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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        fetch_id: u32,
        response: &[u8],
    ) -> Option<Result<Vec<u8>, LoadProgramError>> {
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
                        Err(LoadProgramError::NotFound)
                    });
                }
                _ => {
                    println!("Failed to fetch a program: invalid content-address-fetch response");
                    result = Err(LoadProgramError::NotFound);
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
                return Some(Err(LoadProgramError::NotFound));
            };
            // The programs are entirely loaded in memory before being compiled.
            match usize::try_from(payload_length) {
                Ok(len) if fetch.wasm.try_reserve_exact(len).is_ok() => {
                    fetch.started = Some((handler_fetch_id, len));
                }
                _ => result = Err(LoadProgramError::OutOfMemory),
            }
            handler_fetch_id
        };

        if self.executor_interface.is_fetch_cancelled(fetch_id) {
            result = Err(LoadProgramError::NotFound);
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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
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

/// Turns a response of the `executor` interface into a response of the `init-startup` interface.
fn wrap_response(response: Response) -> Response {
    let mut message = Vec::new();
    init_startup_bindings::ExecutorResponse {
        tag: (),
        message: &response.message,
    }
    .encode_into(|bytes| message.extend_from_slice(bytes));
    Response {
        requester: response.requester,
        id: response.id,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{InitStartup, LoadProgramError, init_startup_bindings};
    use crate::executor_interface::bindings::executor as executor_bindings;
    use alloc::{collections::BTreeMap, vec::Vec};

    /// Performs random operations on an [`InitStartup`], and compares the outcome with a model of
    /// what is expected.
    ///
    /// The programs that are fetched have hashes whose first byte determines how the handler of
    /// `content-address-fetch` reacts to the request.
    #[test]
    fn fuzz() {
        const PUBLIC_KEY: [u8; 32] = [0xff; 32];

        /// Program that has been started from the disk.
        struct Handler {
            public_key: [u8; 32],
            owner: [u8; 32],
            alive: bool,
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

        for _ in 0..80 {
            let mut executor_builder = executor::ExecutorBuilder::new();
            assert!(
                executor_builder
                    .register_native_interface([1; 32], PUBLIC_KEY)
                    .is_ok()
            );
            let executor = executor_builder.build();
            let mut init_startup = InitStartup::new(PUBLIC_KEY);

            let mut handlers = Vec::<Handler>::new();
            // Index in `handlers` of the program that has been set, if any.
            let mut fetch_handler = None::<usize>;
            // Requests waiting for a program to be fetched, in order: user, identifier, first byte
            // of the hash, and whether the handler has been asked. The user is `None` if it has
            // terminated after the handler has been asked.
            let mut missing = Vec::<(Option<[u8; 32]>, u32, u8, bool)>::new();

            for id in 0..20u32 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let random = rng.to_le_bytes();
                let user = [0x10 + random[1] % 2; 32];
                let mut request = Vec::new();

                match random[0] % 16 {
                    // Start a program that is on the disk.
                    0..3 => {
                        let mut message = Vec::new();
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [0xdd; 32],
                            interfaces: executor_bindings::Interfaces(BTreeMap::from([(
                                [1; 32], PUBLIC_KEY,
                            )])),
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        init_startup_bindings::ExecutorRequest {
                            tag: (),
                            message: &message,
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) =
                            init_startup.request(&executor, user, id, &request, |hash| {
                                assert_eq!(*hash, [0xdd; 32]);
                                Ok(handler_wasm.to_vec())
                            })
                        else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        assert_eq!((responses[0].requester, responses[0].id), (user, id));
                        let Ok(response) =
                            init_startup_bindings::ExecutorResponse::decode(&responses[0].message)
                        else {
                            panic!()
                        };
                        let Ok(response) =
                            executor_bindings::ProgramStarted::decode(response.message)
                        else {
                            panic!()
                        };
                        handlers.push(Handler {
                            public_key: response.program,
                            owner: user,
                            alive: true,
                        });
                    }
                    // Start a program that isn't on the disk.
                    3..9 => {
                        // Traps are less likely, as nothing can be fetched afterwards.
                        let behavior = match random[2] % 16 {
                            15 => 4,
                            n => [0, 1, 2, 3, 5, 6, 7][usize::from(n % 7)],
                        };
                        let mut message = Vec::new();
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [behavior; 32],
                            interfaces: executor_bindings::Interfaces(BTreeMap::new()),
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        init_startup_bindings::ExecutorRequest {
                            tag: (),
                            message: &message,
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) =
                            init_startup.request(&executor, user, id, &request, |hash| {
                                assert_eq!(*hash, [behavior; 32]);
                                Err(LoadProgramError::NotFound)
                            })
                        else {
                            panic!()
                        };
                        assert!(responses.is_empty());
                        missing.push((Some(user), id, behavior, fetch_handler.is_some()));
                        if fetch_handler.is_none() {
                            num_outcomes[0] += 1;
                        }
                    }
                    // Ask for the public key.
                    9 => {
                        init_startup_bindings::GetPublicKeyRequest { tag: () }
                            .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) =
                            init_startup.request(&executor, user, id, &request, |_| panic!())
                        else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        assert_eq!((responses[0].requester, responses[0].id), (user, id));
                        let Ok(response) = init_startup_bindings::GetPublicKeyResponse::decode(
                            &responses[0].message,
                        ) else {
                            panic!()
                        };
                        assert_eq!(response.public_key, PUBLIC_KEY);
                        assert!(
                            init_startup
                                .request(&executor, user, id, &request[1..], |_| panic!())
                                .is_err()
                        );
                    }
                    // Try to register an external program that has the public key of `init`.
                    10 => {
                        let mut message = Vec::new();
                        executor_bindings::NewProgramRequest {
                            tag: (),
                            program: PUBLIC_KEY,
                            interfaces: executor_bindings::Interfaces(BTreeMap::new()),
                        }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                        init_startup_bindings::ExecutorRequest {
                            tag: (),
                            message: &message,
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) =
                            init_startup.request(&executor, user, id, &request, |_| panic!())
                        else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        let Ok(response) =
                            init_startup_bindings::ExecutorResponse::decode(&responses[0].message)
                        else {
                            panic!()
                        };
                        let Ok(response) =
                            executor_bindings::NewProgramResponse::decode(response.message)
                        else {
                            panic!()
                        };
                        assert!(!response.success);
                    }
                    // Set the handler.
                    11..14 => {
                        let index = usize::from(random[2]) % handlers.len().max(1);
                        let handler = handlers.get(index).filter(|_| random[3] >= 16);
                        init_startup_bindings::SetProgramsFetchHandlerRequest {
                            tag: (),
                            program: handler.map_or([0x77; 32], |handler| handler.public_key),
                        }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                        let Ok(responses) =
                            init_startup.request(&executor, user, id, &request, |_| panic!())
                        else {
                            panic!()
                        };
                        assert_eq!(responses.len(), 1);
                        assert_eq!((responses[0].requester, responses[0].id), (user, id));
                        match init_startup_bindings::SetProgramsFetchHandlerResponse::decode(
                            &responses[0].message,
                        ) {
                            Ok(init_startup_bindings::SetProgramsFetchHandlerResponse::ProgramsFetchHandlerSet(_)) => {
                                assert!(fetch_handler.is_none());
                                assert!(handler.is_some_and(|h| h.owner == user && h.alive));
                                fetch_handler = Some(index);
                                if !missing.is_empty() {
                                    num_outcomes[1] += 1;
                                }
                                for (_, _, _, asked) in &mut missing {
                                    *asked = true;
                                }
                            }
                            Ok(init_startup_bindings::SetProgramsFetchHandlerResponse::ProgramsFetchHandlerAlreadySet(_)) => {
                                assert!(fetch_handler.is_some());
                                num_outcomes[2] += 1;
                            }
                            Ok(init_startup_bindings::SetProgramsFetchHandlerResponse::InvalidProgramsFetchHandler(_)) => {
                                assert!(fetch_handler.is_none());
                                match handler {
                                    Some(handler) => {
                                        assert!(handler.owner != user || !handler.alive);
                                        num_outcomes[3] += 1;
                                    }
                                    None => num_outcomes[4] += 1,
                                }
                            }
                            Err(err) => panic!("{err:?}"),
                        }
                    }
                    // Terminate a user.
                    14 | 15 if random[2] < 128 => {
                        init_startup.user_terminated(&executor, &user);
                        missing
                            .retain(|(requester, _, _, asked)| *asked || *requester != Some(user));
                        for (requester, _, _, _) in &mut missing {
                            *requester = requester.filter(|requester| *requester != user);
                        }
                        for handler in &mut handlers {
                            handler.alive &= handler.owner != user;
                        }
                        num_outcomes[5] += 1;
                    }
                    _ => {}
                }

                // The events of the executor are often processed late.
                if random[4] >= 56 {
                    continue;
                }

                let mut responses = BTreeMap::new();
                // Number of fetches that have been stopped.
                let mut num_stopped = 0usize;
                loop {
                    match executor.run() {
                        executor::RunOutcome::Idle => break,
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            assert_eq!(program, PUBLIC_KEY);
                            for response in init_startup.on_message_ready(&executor, &program) {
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

                let asked = missing
                    .extract_if(.., |(_, _, _, asked)| *asked)
                    .collect::<Vec<_>>();
                if asked.is_empty() {
                    assert!(responses.is_empty() && num_stopped == 0);
                    continue;
                }
                let Some(handler) = fetch_handler.and_then(|index| handlers.get_mut(index)) else {
                    unreachable!()
                };
                // If the handler traps, the outcome of the other fetches depends on the order in
                // which everything is executed.
                let traps = asked.iter().any(|(_, _, behavior, _)| *behavior == 4);
                let was_alive = handler.alive;
                handler.alive &= !traps;
                let mut expected_stopped = 0;
                for (user, id, behavior, _) in asked {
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
                    let Ok(response) = init_startup_bindings::ExecutorResponse::decode(&response)
                    else {
                        panic!()
                    };
                    match (
                        behavior,
                        executor_bindings::StartResponse::decode(response.message),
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
