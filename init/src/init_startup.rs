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
use alloc::vec::Vec;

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
            content_address_fetch::FetchRequest { tag: (), hash }
                .encode_into(|bytes| request.extend_from_slice(bytes));
            executor
                .send_external_message(
                    None,
                    program_mailbox::Delivery {
                        sender_public_key: &self.public_key,
                        kind: program_mailbox::DeliveryKind::Request {
                            interface: content_address_fetch::HASH,
                            id: fetch_id,
                        },
                        message: &request,
                    },
                )
                .unwrap_or_else(|_| unreachable!());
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
                    if let Ok(content_address_fetch::FetchResponse { tag: (), payload }) =
                        content_address_fetch::FetchResponse::decode(message.message)
                    {
                        responses.extend(
                            self.executor_interface
                                .program_fetched(executor, id, payload.to_vec())
                                .map(wrap_response),
                        );
                    } else {
                        println!(
                            "Failed to fetch a program: invalid content-address-fetch response"
                        );
                        self.executor_interface.program_fetch_failed(id);
                    }
                }
                program_mailbox::DeliveryKind::HandlerTerminated { id } => {
                    println!("Failed to fetch a program: the program that fetches has terminated");
                    self.executor_interface.program_fetch_failed(id);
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

        // Answers `fetch-request`s depending on the first byte of the hash, which is at offset 84 of
        // the message: with a valid program if it is 0, with a payload that isn't a valid program if
        // it is 1, with an invalid response if it is 2. Doesn't answer if it is 3, and traps if it is
        // 4. The identifiers are always less than 24.
        let handler_wasm = wat_to_wasm::wat_to_wasm!(
            r#"
            (module
              (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
              (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
              (memory 1)
              (data (i32.const 1024) "\82\1b\51\f6\6e\02\15\9d\1a\4a\58\22"
                "\00asm\01\00\00\00" "\01\04\01\60\00\00" "\03\02\01\00"
                "\07\08\01\04main\00\00" "\0a\04\01\02\00\0b")
              (data (i32.const 1088) "\82\1b\51\f6\6e\02\15\9d\1a\4a\43abc")
              (func (export "main")
                (local $behavior i32)
                (loop $next
                  (drop (call $wait (i32.const 0) (i32.const 1024)))
                  (if (i32.eq (i32.load8_u (i32.const 34)) (i32.const 1))
                    (then
                      (local.set $behavior (i32.load8_u (i32.const 84)))
                      (if (i32.eq (local.get $behavior) (i32.const 0))
                        (then (call $respond (i32.const 2) (i32.load8_u (i32.const 35))
                          (i32.const 1024) (i32.const 46))))
                      (if (i32.eq (local.get $behavior) (i32.const 1))
                        (then (call $respond (i32.const 2) (i32.load8_u (i32.const 35))
                          (i32.const 1088) (i32.const 14))))
                      (if (i32.eq (local.get $behavior) (i32.const 2))
                        (then (call $respond (i32.const 2) (i32.load8_u (i32.const 35))
                          (i32.const 1088) (i32.const 13))))
                      (if (i32.eq (local.get $behavior) (i32.const 4))
                        (then (unreachable)))))
                  (br $next))))
            "#
        );

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        // Number of times each outcome has happened, to make sure that they are all covered.
        let mut num_outcomes = [0usize; 12];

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
                            n => n % 4,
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
                    14 if random[2] < 64 => {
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
                if random[4] >= 128 {
                    continue;
                }

                let mut responses = Vec::new();
                loop {
                    match executor.run() {
                        executor::RunOutcome::Idle => break,
                        executor::RunOutcome::Ran => {}
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            assert_eq!(program, PUBLIC_KEY);
                            responses.extend(init_startup.on_message_ready(&executor, &program));
                        }
                        _ => panic!(),
                    }
                }

                let mut responses = responses.into_iter();
                // The requests that the handler doesn't answer fail once it terminates, which has
                // no visible effect.
                let mut index = 0;
                while let Some((user, id, behavior, asked)) = missing.get(index).copied() {
                    if !asked {
                        index += 1;
                        continue;
                    }
                    missing.remove(index);
                    let Some(handler) = fetch_handler.and_then(|index| handlers.get_mut(index))
                    else {
                        unreachable!()
                    };
                    if !handler.alive {
                        num_outcomes[6] += 1;
                        continue;
                    }
                    match behavior {
                        0..=3 if user.is_none() => {}
                        0 | 1 => {
                            let Some(response) = responses.next() else {
                                panic!()
                            };
                            assert_eq!((Some(response.requester), response.id), (user, id));
                            let Ok(response) =
                                init_startup_bindings::ExecutorResponse::decode(&response.message)
                            else {
                                panic!()
                            };
                            match executor_bindings::StartResponse::decode(response.message) {
                                Ok(executor_bindings::StartResponse::ProgramStarted(_)) => {
                                    assert_eq!(behavior, 0);
                                    num_outcomes[7] += 1;
                                }
                                Ok(executor_bindings::StartResponse::InvalidProgram(_)) => {
                                    assert_eq!(behavior, 1);
                                    num_outcomes[8] += 1;
                                }
                                _ => panic!(),
                            }
                        }
                        2 => num_outcomes[9] += 1,
                        3 => num_outcomes[10] += 1,
                        _ => {
                            handler.alive = false;
                            num_outcomes[11] += 1;
                        }
                    }
                }
                assert!(responses.next().is_none());
            }
        }

        assert!(num_outcomes.iter().all(|n| *n >= 5), "{num_outcomes:?}");
    }
}
