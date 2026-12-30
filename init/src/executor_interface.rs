//! Native implementation of the `executor` interface.
//!
//! The programs run in the same [`executor::Executor`] as the program that has requested to start
//! them. The external programs are registered in the executor as well, which stores the messages
//! delivered to them. The [`ExecutorInterface`] struct keeps track of which user has started or
//! registered each program, and of the requests that are waiting for a message or for a program to
//! be fetched.
//!
//! `init` itself uses this interface in order to start the programs of the startup programs document.
//! See the `programs` module.
//!
//! The user is expected to pass to it the requests of the `executor` interface, to send the responses
//! that it returns, and to call [`ExecutorInterface::on_message_ready`] when the executor generates
//! [`executor::RunOutcome::ExternalMessageReady`].

use crate::alloc_mmap::Mmap;
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::{fmt, num::NonZero};

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");
}

use bindings::executor as executor_bindings;

/// State of the native implementation of the `executor` interface.
pub struct ExecutorInterface {
    /// Public key that all the native interfaces have been registered with in the executor.
    native_public_key: [u8; 32],
    /// Programs that have been started or registered by a user that is still alive, indexed by
    /// public key. All the external programs that are registered in the executor are in this list.
    // TODO: programs that have been started aren't removed when they terminate, but only when their
    // owner does
    programs: hashbrown::HashMap<[u8; 32], Program, fnv::FnvBuildHasher>,
    /// `start-request`s that haven't been answered because the program can't be found, indexed by
    /// fetch identifier. See [`ExecutorInterface::next_program_to_fetch`].
    missing_programs: BTreeMap<u32, MissingProgram>,
    /// Next key to try to use in [`ExecutorInterface::missing_programs`].
    next_fetch_id: u32,
}

/// See [`ExecutorInterface::missing_programs`].
struct MissingProgram {
    /// Public key of the user that has sent the request.
    requester: [u8; 32],
    /// Identifier of the request.
    id: u32,
    /// Hash of the program to start.
    hash: [u8; 32],
    /// Interfaces that the program has access to.
    interfaces: BTreeMap<[u8; 32], [u8; 32]>,
    /// `true` if the program has been returned by [`ExecutorInterface::next_program_to_fetch`].
    fetching: bool,
    /// `true` if the user has terminated since the program has started being fetched.
    cancelled: bool,
}

/// See [`ExecutorInterface::programs`].
struct Program {
    /// Public key of the user that has started or registered this program.
    owner: [u8; 32],
    /// Which kind of program this is.
    kind: ProgramKind,
}

/// See [`Program::kind`].
enum ProgramKind {
    /// Program started by a `start-request`. It might have terminated.
    Local,
    /// External program that is currently registered in the executor.
    External {
        /// Identifiers of the `next-message-request`s sent by the owner for this program and that
        /// haven't been answered yet, from the oldest to the newest.
        pending_requests: VecDeque<u32>,
    },
}

/// Response to send to a user of the interface, as returned by the functions of
/// [`ExecutorInterface`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `executor` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

/// Error to return when the Wasm code of a program can't be loaded. See
/// [`ExecutorInterface::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadProgramError {
    /// The program can't be found.
    NotFound,
    /// Not enough memory to load the program.
    OutOfMemory,
}

impl ExecutorInterface {
    /// Initializes a new [`ExecutorInterface`] with no program.
    ///
    /// `native_public_key` must be the public key that all the native interfaces have been
    /// registered with in the executor.
    #[inline]
    pub fn new(native_public_key: [u8; 32]) -> Self {
        ExecutorInterface {
            native_public_key,
            programs: hashbrown::HashMap::default(),
            missing_programs: BTreeMap::new(),
            next_fetch_id: 0,
        }
    }

    /// Must be called when a user of the interface is destroyed. Terminates all the programs that
    /// this user has started, unregisters all its external programs, and forgets about its
    /// requests.
    pub fn user_terminated(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        user: &[u8; 32],
    ) {
        self.missing_programs.retain(|_, program| {
            if program.requester != *user {
                return true;
            }
            program.cancelled = true;
            // The fetch identifier remains in use until the end of the fetch.
            program.fetching
        });
        self.programs.retain(|public_key, program| {
            if program.owner != *user {
                return true;
            }
            match program.kind {
                // Does nothing if the program has already terminated.
                ProgramKind::Local => executor.terminate_instance(public_key),
                ProgramKind::External { .. } => executor.unregister_external_program(public_key),
            }
            false
        });
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// `load_program` is called at most once, in order to obtain the Wasm code of the program that
    /// has the given hash. If it returns [`LoadProgramError::NotFound`], the request isn't
    /// answered until [`ExecutorInterface::fetch_finished`] is called.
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
        let mut response = Vec::new();

        if let Ok(executor_bindings::StartRequest {
            tag: (),
            hash,
            interfaces: executor_bindings::Interfaces(interfaces),
        }) = executor_bindings::StartRequest::decode(message)
        {
            let interfaces = interfaces
                .into_iter()
                .map(|(interface, handler)| (interface, handler.unwrap_or(sender)))
                .collect::<BTreeMap<_, _>>();
            let Some(start_response) =
                self.start(executor, &sender, &hash, &interfaces, load_program)
            else {
                // `u32::MAX` requests don't fit in memory.
                let fetch_id = (self.next_fetch_id..=u32::MAX)
                    .chain(0..self.next_fetch_id)
                    .find(|fetch_id| !self.missing_programs.contains_key(fetch_id))
                    .unwrap_or_else(|| unreachable!());
                self.next_fetch_id = fetch_id.wrapping_add(1);
                self.missing_programs.insert(
                    fetch_id,
                    MissingProgram {
                        requester: sender,
                        id,
                        hash,
                        interfaces,
                        fetching: false,
                        cancelled: false,
                    },
                );
                return Ok(responses);
            };
            start_response.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(executor_bindings::NewProgramRequest {
            tag: (),
            program,
            interfaces: executor_bindings::Interfaces(interfaces),
        }) = executor_bindings::NewProgramRequest::decode(message)
        {
            let interfaces = interfaces
                .into_iter()
                .map(|(interface, handler)| (interface, handler.unwrap_or(sender)))
                .collect::<BTreeMap<_, _>>();
            // The executor lets the native implementation be registered as an external program.
            let success = program != self.native_public_key
                && self
                    .find_inaccessible_handler(&sender, &interfaces)
                    .is_none()
                && executor
                    .register_external_program(program, interfaces)
                    .is_ok();
            if success {
                // This might replace a local program that has terminated.
                self.programs.insert(
                    program,
                    Program {
                        owner: sender,
                        kind: ProgramKind::External {
                            pending_requests: VecDeque::new(),
                        },
                    },
                );
            }
            executor_bindings::NewProgramResponse { tag: (), success }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(executor_bindings::ProgramTerminatedRequest { tag: (), program }) =
            executor_bindings::ProgramTerminatedRequest::decode(message)
        {
            if let Some(Program {
                owner,
                kind: ProgramKind::External { pending_requests },
            }) = self.programs.get_mut(&program)
                && *owner == sender
            {
                let pending_requests = core::mem::take(pending_requests);
                self.programs.remove(&program);
                executor.unregister_external_program(&program);
                for id in pending_requests {
                    let mut response = Vec::new();
                    executor_bindings::ProgramNotRegistered { tag: () }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    responses.push(Response {
                        requester: sender,
                        id,
                        message: response,
                    });
                }
            }
            executor_bindings::ProgramTerminatedResponse { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(executor_bindings::NextMessageRequest { tag: (), program }) =
            executor_bindings::NextMessageRequest::decode(message)
        {
            match self.programs.get_mut(&program) {
                Some(Program {
                    owner,
                    kind: ProgramKind::External { pending_requests },
                }) if *owner == sender => {
                    pending_requests.push_back(id);
                    return Ok(self.on_message_ready(executor, &program));
                }
                _ => executor_bindings::ProgramNotRegistered { tag: () }
                    .encode_into(|bytes| response.extend_from_slice(bytes)),
            }
        } else if let Ok(executor_bindings::SendMessageRequest {
            tag: (),
            message,
            requester,
        }) = executor_bindings::SendMessageRequest::decode(message)
        {
            let message = program_mailbox::decode(message).map_err(|_| InvalidMessage)?;
            let success = self
                .programs
                .get(message.sender_public_key)
                .is_some_and(|program| {
                    program.owner == sender && matches!(program.kind, ProgramKind::External { .. })
                })
                && executor
                    .send_external_message(requester.as_ref(), message)
                    .is_ok();
            executor_bindings::SendMessageResponse { tag: (), success }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            return Err(InvalidMessage);
        }

        responses.push(Response {
            requester: sender,
            id,
            message: response,
        });
        Ok(responses)
    }

    /// Answers the requests waiting for a message delivered to the given external program, for as
    /// long as messages are available, and returns the responses in the order in which they must
    /// be sent.
    ///
    /// Must be called when the executor generates
    /// [`executor::RunOutcome::ExternalMessageReady`], but can also be called at any time. Does
    /// nothing if the external program isn't registered.
    pub fn on_message_ready(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        public_key: &[u8; 32],
    ) -> Vec<Response> {
        let mut responses = Vec::new();
        let Some(Program {
            owner,
            kind: ProgramKind::External { pending_requests },
        }) = self.programs.get_mut(public_key)
        else {
            return responses;
        };
        while let Some(id) = pending_requests.front().copied()
            && let Some(message) = executor.next_external_message(public_key)
        {
            pending_requests.pop_front();
            let mut response = Vec::new();
            executor_bindings::NextMessage {
                tag: (),
                message: &message,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            responses.push(Response {
                requester: *owner,
                id,
                message: response,
            });
        }
        responses
    }

    /// Returns a program that hasn't been found and that must be fetched from elsewhere, or `None`
    /// if there isn't any. Each program is only returned once.
    ///
    /// Returns an identifier, and the hash of the program. The identifier must later be passed to
    /// [`ExecutorInterface::fetch_finished`], and remains valid until then.
    pub fn next_program_to_fetch(&mut self) -> Option<(u32, [u8; 32])> {
        let (fetch_id, program) = self
            .missing_programs
            .iter_mut()
            .find(|(_, program)| !program.fetching)?;
        program.fetching = true;
        Some((*fetch_id, program.hash))
    }

    /// Returns `true` if it is no longer necessary to fetch this program, as the user that has
    /// asked for it has terminated. [`ExecutorInterface::fetch_finished`] must still be called.
    ///
    /// # Panic
    ///
    /// Panics if the identifier is invalid.
    pub fn is_fetch_cancelled(&self, fetch_id: u32) -> bool {
        let Some(program) = self.missing_programs.get(&fetch_id) else {
            panic!("invalid fetch identifier")
        };
        program.cancelled
    }

    /// Must be called when a program returned by [`ExecutorInterface::next_program_to_fetch`] has
    /// been obtained, or can't be obtained. `outcome` is the Wasm code of the program. The
    /// identifier is no longer valid afterwards.
    ///
    /// Returns the response to the request that was waiting for this program, if there is one.
    /// Similarly to [`ExecutorInterface::request`], the request is never answered in case of
    /// [`LoadProgramError::NotFound`].
    ///
    /// # Panic
    ///
    /// Panics if the identifier is invalid.
    /// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that
    /// this program runs on.
    pub fn fetch_finished(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        fetch_id: u32,
        outcome: Result<Vec<u8>, LoadProgramError>,
    ) -> Option<Response> {
        let Some(program) = self.missing_programs.remove(&fetch_id) else {
            panic!("invalid fetch identifier")
        };
        if program.cancelled {
            return None;
        }
        // The handlers are checked again, as they might have terminated in the meantime.
        let response = self.start(
            executor,
            &program.requester,
            &program.hash,
            &program.interfaces,
            |_| outcome,
        )?;
        let mut message = Vec::new();
        response.encode_into(|bytes| message.extend_from_slice(bytes));
        Some(Response {
            requester: program.requester,
            id: program.id,
            message,
        })
    }

    /// Starts a program on behalf of `user`, and returns the response to its request.
    ///
    /// Returns `None` if `load_program`, which is called at most once, returns
    /// [`LoadProgramError::NotFound`].
    fn start(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        user: &[u8; 32],
        hash: &[u8; 32],
        interfaces: &BTreeMap<[u8; 32], [u8; 32]>,
        load_program: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, LoadProgramError>,
    ) -> Option<executor_bindings::StartResponse> {
        if let Some(interface) = self.find_inaccessible_handler(user, interfaces) {
            return Some(executor_bindings::StartResponse::InvalidInterfaceHandler(
                executor_bindings::InvalidInterfaceHandler { tag: (), interface },
            ));
        }

        // TODO: this blocks all the programs while the new one is being compiled
        let outcome = match load_program(hash) {
            Ok(wasm) => start_program(executor, self.native_public_key, &wasm, interfaces),
            Err(LoadProgramError::OutOfMemory) => Err(StartProgramError::OutOfMemory),
            Err(LoadProgramError::NotFound) => return None,
        };
        if let Err(err) = &outcome {
            print!("Failed to start program ");
            for byte in hash {
                print!("{byte:02x}");
            }
            println!(": {err}");
        }
        Some(match outcome {
            Ok(program) => {
                self.programs.insert(
                    program,
                    Program {
                        owner: *user,
                        kind: ProgramKind::Local,
                    },
                );
                executor_bindings::StartResponse::ProgramStarted(
                    executor_bindings::ProgramStarted { tag: (), program },
                )
            }
            Err(
                StartProgramError::OutOfMemory
                | StartProgramError::Compile(executor::ModuleBuilderError::Vm(
                    executor::low_level_vm::Error::Allocation,
                ))
                | StartProgramError::Instantiate(executor::InstanceBuilderError::Vm(
                    executor::low_level_vm::Error::Allocation,
                )),
            ) => executor_bindings::StartResponse::OutOfMemory(executor_bindings::OutOfMemory {
                tag: (),
            }),
            Err(
                StartProgramError::Compile(_)
                | StartProgramError::Instantiate(executor::InstanceBuilderError::Vm(_)),
            ) => executor_bindings::StartResponse::InvalidProgram(
                executor_bindings::InvalidProgram { tag: () },
            ),
            Err(StartProgramError::MissingInterface { interface }) => {
                executor_bindings::StartResponse::InterfaceNotBound(
                    executor_bindings::InterfaceNotBound { tag: (), interface },
                )
            }
            // `UnknownInterfaceHandler` happens if the handler has terminated, and
            // `MissingInterfaceHandler` if the interface is bound to the native
            // implementation but isn't implemented natively.
            Err(StartProgramError::Instantiate(
                executor::InstanceBuilderError::UnknownInterfaceHandler { interface, .. }
                | executor::InstanceBuilderError::MissingInterfaceHandler { interface },
            )) => executor_bindings::StartResponse::InvalidInterfaceHandler(
                executor_bindings::InvalidInterfaceHandler { tag: (), interface },
            ),
            // The interfaces come from a map, and the public key is random.
            Err(StartProgramError::Instantiate(
                executor::InstanceBuilderError::DuplicateInterfaceHandler { .. }
                | executor::InstanceBuilderError::DuplicatePublicKey,
            )) => unreachable!(),
        })
    }

    /// Returns one of the interfaces whose handler is neither the native implementation, nor `user`
    /// itself, nor a program that belongs to `user`, or `None` if there isn't any.
    ///
    /// Doesn't check whether the handlers are still alive.
    fn find_inaccessible_handler(
        &self,
        user: &[u8; 32],
        interfaces: &BTreeMap<[u8; 32], [u8; 32]>,
    ) -> Option<[u8; 32]> {
        interfaces
            .iter()
            .find(|(_, handler)| {
                **handler != self.native_public_key
                    && *handler != user
                    && self
                        .programs
                        .get(*handler)
                        .is_none_or(|program| program.owner != *user)
            })
            .map(|(interface, _)| *interface)
    }
}

/// Compiles the given Wasm program, and adds an instance of it to the given executor. Returns the
/// public key of the instance, which is randomly generated.
///
/// `interfaces` contains, for each interface that the program has access to, the public key of the
/// program that handles it. `native_public_key` designates the native implementation, and must be
/// the public key that all the native interfaces have been registered with in `executor`.
///
/// If the program supports it, the instance has one thread per CPU core.
///
/// Returns an error if the program uses an interface that isn't in `interfaces`, even if this
/// interface is implemented natively. Interfaces that the program doesn't use are allowed.
///
/// # Panic
///
/// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that this
/// program runs on.
pub fn start_program(
    executor: &executor::Executor<Mmap, Mmap, Mmap>,
    native_public_key: [u8; 32],
    wasm: &[u8],
    interfaces: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<[u8; 32], StartProgramError> {
    let module = executor::ModuleBuilder::new(wasm, Mmap::read_write_exec())
        .build()
        .map_err(StartProgramError::Compile)?;

    // The program is going to be run by other CPU cores than the one that has compiled it. Make sure
    // that they don't execute stale instructions. See the documentation of `ModuleBuilder::build`.
    // SAFETY: `membarrier` doesn't modify the memory of this program.
    if let Err(err) = unsafe {
        // Registering multiple times is allowed and does nothing.
        // MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        syscalls::syscall!(syscalls::Sysno::membarrier, 1usize << 6, 0usize, 0usize)
            // MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
            .and_then(|_| {
                syscalls::syscall!(syscalls::Sysno::membarrier, 1usize << 5, 0usize, 0usize)
            })
    } {
        println!("membarrier failed: {err}");
    }

    // The executor gives access to the native interfaces to all the instances, so this must be
    // checked here.
    if let Some(interface) = module
        .used_interfaces_unordered()
        .find(|interface| !interfaces.contains_key(*interface))
    {
        return Err(StartProgramError::MissingInterface {
            interface: *interface,
        });
    }

    // TODO: the private key should be generated when the program is launched for
    // the first time, and then persisted
    let mut private_key = [0u8; 32];
    // SAFETY: `private_key` is a valid writable buffer of the given length.
    unsafe {
        syscalls::syscall!(
            syscalls::Sysno::getrandom,
            private_key.as_mut_ptr(),
            private_key.len(),
            0
        )
    }
    .unwrap_or_else(|err| panic!("getrandom failed: {err}"));
    let public_key =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key)).to_bytes();

    let num_threads = if module.is_multithreaded() {
        std::thread::available_parallelism().map_or(1, NonZero::get)
    } else {
        1
    };
    // Each thread has a Wasm stack of 1 MiB.
    let mut stacks = Vec::with_capacity(num_threads);
    for _ in 0..num_threads {
        let mut stack = Vec::new_in(Mmap::read_write());
        stack
            .try_reserve_exact(131_072)
            .map_err(|_| StartProgramError::OutOfMemory)?;
        stack.resize(131_072, 0u64);
        stacks.push(stack.into_boxed_slice());
    }
    let mut stacks = stacks.into_iter();
    let mut instance = executor::InstanceBuilder::new(
        &module,
        public_key,
        // There is always at least one thread.
        stacks.next().unwrap_or_else(|| unreachable!()),
        if module.is_multithreaded() {
            // The maximum size of the memory is allocated immediately.
            Mmap::read_write_no_reserve()
        } else {
            Mmap::read_write()
        },
    );
    for stack in stacks {
        instance.add_thread(stack);
    }
    for (interface, handler) in interfaces {
        // The native implementation is used by default. If the interface isn't actually implemented
        // natively, building the instance fails because of the missing handler.
        if *handler != native_public_key {
            instance.register_interface_handler(*interface, *handler);
        }
    }
    instance
        .build(executor)
        .map_err(StartProgramError::Instantiate)?;
    Ok(public_key)
}

/// Error returned by [`start_program`].
#[derive(Debug)]
pub enum StartProgramError {
    /// Not enough memory to load the program or to allocate its stack.
    OutOfMemory,
    /// Failed to compile the program.
    Compile(executor::ModuleBuilderError),
    /// The program uses an interface that it hasn't been given access to.
    MissingInterface {
        /// The offending interface.
        interface: [u8; 32],
    },
    /// Failed to instantiate the program.
    Instantiate(executor::InstanceBuilderError),
}

impl fmt::Display for StartProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartProgramError::OutOfMemory => write!(f, "not enough memory"),
            StartProgramError::Compile(err) => write!(f, "failed to compile: {err}"),
            StartProgramError::MissingInterface { interface } => {
                write!(f, "no handler provided for interface: ")?;
                for byte in interface {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            StartProgramError::Instantiate(err) => write!(f, "failed to instantiate: {err}"),
        }
    }
}

impl core::error::Error for StartProgramError {}

#[cfg(test)]
mod tests {
    use super::{ExecutorInterface, InvalidMessage, LoadProgramError, executor_bindings};
    use alloc::{
        collections::{BTreeMap, VecDeque},
        vec::Vec,
    };
    use program_mailbox::{Delivery, DeliveryKind};

    /// Makes multiple users start programs and register external programs, that use random
    /// interfaces with random handlers, and checks the outcome.
    #[test]
    fn fuzz_start() {
        const NATIVE_PUBLIC_KEY: [u8; 32] = [0xff; 32];

        // The interfaces `[0; 32]` and `[1; 32]` are native, and the ones up to `[4; 32]` aren't.
        let mut executor_builder = executor::ExecutorBuilder::new();
        for interface in 0..2 {
            assert!(
                executor_builder
                    .register_native_interface([interface; 32], NATIVE_PUBLIC_KEY)
                    .is_ok()
            );
        }
        let executor = executor_builder.build();
        let mut interface_state = ExecutorInterface::new(NATIVE_PUBLIC_KEY);
        // The users must exist in the executor in order to be handlers.
        for user in 0x10..0x13 {
            assert!(
                executor
                    .register_external_program([user; 32], BTreeMap::new())
                    .is_ok()
            );
        }
        // Number of interfaces of successfully-started programs that are handled by the user itself.
        let mut num_handled_by_user = 0usize;

        // Public key of each program known to the interface, its owner, whether it is external, and
        // whether it is alive.
        let mut programs = Vec::<([u8; 32], [u8; 32], bool, bool)>::new();
        // Native interfaces used by the programs that have been started since the last time that
        // the executor has run.
        let mut expected_connections = Vec::new();
        // Programs started since the last time that the executor has run, that haven't been
        // terminated in the meantime, and that send a request on a native interface.
        let mut expected_requests = Vec::<[u8; 32]>::new();
        // Number of programs started since the last time that the executor has run, including the
        // ones terminated in the meantime.
        let mut num_started = 0;
        // Number of times each outcome has happened.
        let mut num_outcomes = [0usize; 12];
        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        for step in 0..1000u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng.to_le_bytes();
            let user = [0x10 + random[5] % 3; 32];

            // From time to time, terminate a user.
            if random[6] < 4 {
                interface_state.user_terminated(&executor, &user);
                expected_requests.retain(|key| {
                    programs
                        .iter()
                        .any(|(program, owner, _, _)| program == key && *owner != user)
                });
                programs.retain(|(_, owner, _, _)| *owner != user);
                num_outcomes[0] += 1;
                continue;
            }

            // From time to time, run the executor, which terminates all the local programs.
            if random[6] < 12 {
                let mut connections = Vec::new();
                let mut requests = Vec::new();
                let mut num_ran = 0;
                while executor.run_thread() {
                    num_ran += 1;
                }
                while let Some(event) = executor.next_event() {
                    match event {
                        executor::RunOutcome::NativeUserConnected { interface, user } => {
                            connections.push((interface, user));
                        }
                        executor::RunOutcome::NativeRequest { sender, .. } => requests.push(sender),
                        executor::RunOutcome::NativeUserTerminated { .. }
                        | executor::RunOutcome::ExternalMessageReady { .. } => {}
                        _ => panic!(),
                    }
                }
                // Only the programs that have been successfully started exist in the executor. The
                // ones that send a request run a second time afterwards.
                assert_eq!(
                    num_ran,
                    core::mem::take(&mut num_started) + expected_requests.len()
                );
                // The programs whose user has terminated don't run.
                requests.sort_unstable();
                expected_requests.sort_unstable();
                assert_eq!(requests, core::mem::take(&mut expected_requests));
                // The same external program can be registered multiple times in a row.
                connections.sort_unstable();
                expected_connections.sort_unstable();
                assert_eq!(connections, core::mem::take(&mut expected_connections));
                for (_, _, external, alive) in &mut programs {
                    *alive = *external;
                }
                continue;
            }

            // From time to time, check that the messages about external programs have no effect on
            // the local programs and on the programs of the other users.
            if random[6] < 28 {
                let Some((program, owner, external, _)) = programs
                    .get(usize::from(random[0]) % programs.len().max(1))
                    .copied()
                else {
                    continue;
                };
                if external && owner == user {
                    continue;
                }
                let mut message = Vec::new();
                Delivery {
                    sender_public_key: &program,
                    kind: DeliveryKind::Notification { interface: [0; 32] },
                    message: &[],
                }
                .encode_into(|bytes| message.extend_from_slice(bytes));
                let mut requests = [const { Vec::new() }; 3];
                executor_bindings::ProgramTerminatedRequest { tag: (), program }
                    .encode_into(|bytes| requests[0].extend_from_slice(bytes));
                executor_bindings::NextMessageRequest { tag: (), program }
                    .encode_into(|bytes| requests[1].extend_from_slice(bytes));
                executor_bindings::SendMessageRequest {
                    tag: (),
                    message: &message,
                    requester: None,
                }
                .encode_into(|bytes| requests[2].extend_from_slice(bytes));
                let mut expected = [const { Vec::new() }; 3];
                executor_bindings::ProgramTerminatedResponse { tag: () }
                    .encode_into(|bytes| expected[0].extend_from_slice(bytes));
                executor_bindings::ProgramNotRegistered { tag: () }
                    .encode_into(|bytes| expected[1].extend_from_slice(bytes));
                executor_bindings::SendMessageResponse {
                    tag: (),
                    success: false,
                }
                .encode_into(|bytes| expected[2].extend_from_slice(bytes));
                for (request, expected) in requests.iter().zip(expected) {
                    let Ok(responses) =
                        interface_state.request(&executor, user, step, request, |_| panic!())
                    else {
                        panic!()
                    };
                    assert_eq!(responses.len(), 1);
                    assert_eq!((responses[0].requester, responses[0].id), (user, step));
                    assert_eq!(responses[0].message, expected);
                }
                num_outcomes[1] += 1;
                continue;
            }

            let mut used = Vec::new();
            let mut interfaces = BTreeMap::new();
            // Interfaces whose handler is refused, no matter whether the program uses them.
            let mut refused = Vec::new();
            for (interface, pick) in (0u8..5).zip(random) {
                if pick % 3 == 0 {
                    used.push(interface);
                }
                let native = interface < 2;
                // Most of the time, use a valid handler.
                let candidates = programs
                    .iter()
                    .filter(|(_, owner, _, alive)| pick >= 250 || (*owner == user && *alive))
                    .collect::<Vec<_>>();
                let handler = match pick / 3 {
                    0..3 => continue,
                    3 => {
                        refused.push(interface);
                        [0xee; 32]
                    }
                    4 if !native => NATIVE_PUBLIC_KEY,
                    5..15 => user,
                    pick if native && pick % 2 == 0 => NATIVE_PUBLIC_KEY,
                    pick => match candidates.get(usize::from(pick) % candidates.len().max(1)) {
                        Some((handler, owner, _, alive)) => {
                            if *owner != user {
                                num_outcomes[2] += 1;
                                refused.push(interface);
                            } else if !*alive {
                                num_outcomes[3] += 1;
                                refused.push(interface);
                            }
                            *handler
                        }
                        None => continue,
                    },
                };
                interfaces.insert([interface; 32], handler);
            }
            // The user can either use its own public key or `nil`.
            let encoded_interfaces = interfaces
                .iter()
                .map(|(interface, handler)| {
                    let handler =
                        Some(*handler).filter(|handler| *handler != user || random[5] >= 128);
                    (*interface, handler)
                })
                .collect::<BTreeMap<_, _>>();

            // Register an external program.
            if random[6] < 80 {
                let program = [0x80 + random[7] % 16; 32];
                let success = refused.is_empty()
                    && !programs.iter().any(|(key, _, _, _)| *key == program)
                    && !interfaces.iter().any(|(interface, handler)| {
                        interface[0] >= 2 && *handler == NATIVE_PUBLIC_KEY
                    });
                if success {
                    expected_connections.extend(
                        interfaces
                            .iter()
                            .filter(|(_, handler)| **handler == NATIVE_PUBLIC_KEY)
                            .map(|(interface, _)| (*interface, program)),
                    );
                    programs.push((program, user, true, true));
                }
                let mut request = Vec::new();
                executor_bindings::NewProgramRequest {
                    tag: (),
                    program,
                    interfaces: executor_bindings::Interfaces(encoded_interfaces),
                }
                .encode_into(|bytes| request.extend_from_slice(bytes));
                let Ok(responses) =
                    interface_state.request(&executor, user, step, &request, |_| panic!())
                else {
                    panic!()
                };
                assert_eq!(responses.len(), 1);
                assert_eq!((responses[0].requester, responses[0].id), (user, step));
                let Ok(response) =
                    executor_bindings::NewProgramResponse::decode(&responses[0].message)
                else {
                    panic!()
                };
                assert_eq!(response.success, success);
                num_outcomes[if success { 4 } else { 5 }] += 1;
                continue;
            }

            // Module with one imported function per interface, and a `main` function.
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            // Types: `(i32, i32, i32) -> ()` and `() -> ()`.
            wasm.extend([1, 10, 2, 0x60, 3, 0x7f, 0x7f, 0x7f, 0, 0x60, 0, 0]);
            let num_imports = u8::try_from(used.len()).unwrap_or_else(|_| panic!());
            let mut imports = Vec::from([num_imports]);
            for interface in &used {
                imports.push(74);
                imports.extend(b"interface-");
                imports.extend(format!("{interface:02x}").repeat(32).bytes());
                imports.push(7);
                imports.extend(b"request");
                imports.extend([0, 0]);
            }
            // The length is encoded in LEB128. It is always less than 2^14.
            wasm.push(2);
            wasm.push(u8::try_from(imports.len() % 128).unwrap_or_else(|_| panic!()) | 0x80);
            wasm.push(u8::try_from(imports.len() / 128).unwrap_or_else(|_| panic!()));
            wasm.extend(imports);
            wasm.extend([3, 2, 1, 1]);
            wasm.extend([7, 8, 1, 4]);
            wasm.extend(b"main");
            wasm.extend([0, num_imports]);
            // If possible, `main` sends a request on an interface handled natively.
            let sends_request = used.first().is_some_and(|interface| {
                interfaces.get(&[*interface; 32]) == Some(&NATIVE_PUBLIC_KEY)
            });
            if sends_request {
                wasm.extend([10, 12, 1, 10, 0, 0x41, 0, 0x41, 0, 0x41, 0, 0x10, 0, 0x0b]);
            } else {
                wasm.extend([10, 4, 1, 2, 0, 0x0b]);
            }
            let truncated = random[7] < 16;
            if truncated {
                wasm.pop();
            }
            let load_error = match random[7] {
                16..24 => Some(LoadProgramError::NotFound),
                24..32 => Some(LoadProgramError::OutOfMemory),
                _ => None,
            };

            let hash = [random[0]; 32];
            let unbound = used
                .iter()
                .any(|interface| !interfaces.contains_key(&[*interface; 32]));
            let not_native = used.iter().any(|interface| {
                *interface >= 2 && interfaces.get(&[*interface; 32]) == Some(&NATIVE_PUBLIC_KEY)
            });

            let mut request = Vec::new();
            executor_bindings::StartRequest {
                tag: (),
                hash,
                interfaces: executor_bindings::Interfaces(encoded_interfaces),
            }
            .encode_into(|bytes| request.extend_from_slice(bytes));
            assert_eq!(
                interface_state.request(&executor, user, step, &request[1..], |_| panic!()),
                Err(InvalidMessage)
            );
            let Ok(responses) =
                interface_state.request(&executor, user, step, &request, |requested| {
                    assert_eq!(*requested, hash);
                    load_error.clone().map_or(Ok(wasm), Err)
                })
            else {
                panic!()
            };
            let Some(response) = responses.first() else {
                assert_eq!(load_error, Some(LoadProgramError::NotFound));
                num_outcomes[6] += 1;
                continue;
            };
            assert_eq!(responses.len(), 1);
            assert_eq!((response.requester, response.id), (user, step));
            let outcome_index = match executor_bindings::StartResponse::decode(&response.message) {
                Ok(executor_bindings::StartResponse::InvalidProgram(_)) => {
                    assert!(truncated);
                    7
                }
                Ok(executor_bindings::StartResponse::OutOfMemory(_)) => {
                    assert_eq!(load_error, Some(LoadProgramError::OutOfMemory));
                    8
                }
                Ok(executor_bindings::StartResponse::InterfaceNotBound(response)) => {
                    assert!(!truncated && load_error.is_none());
                    assert!(used.contains(&response.interface[0]));
                    assert!(!interfaces.contains_key(&response.interface));
                    9
                }
                Ok(executor_bindings::StartResponse::InvalidInterfaceHandler(response)) => {
                    if refused.is_empty() {
                        assert!(!truncated && !unbound && not_native);
                        assert!(response.interface[0] >= 2);
                        assert_eq!(interfaces[&response.interface], NATIVE_PUBLIC_KEY);
                    } else {
                        assert!(refused.contains(&response.interface[0]));
                    }
                    10
                }
                Ok(executor_bindings::StartResponse::ProgramStarted(response)) => {
                    assert!(!truncated && load_error.is_none());
                    assert!(!unbound && !not_native && refused.is_empty());
                    assert!(
                        !programs
                            .iter()
                            .any(|(key, _, _, _)| *key == response.program)
                    );
                    programs.push((response.program, user, false, true));
                    // The user is told about the programs whose interfaces it handles.
                    let mut connections = Vec::new();
                    while let Some(message) = executor.next_external_message(&user) {
                        let Ok(message) = program_mailbox::decode(&message) else {
                            panic!()
                        };
                        if message.kind == DeliveryKind::UserConnected
                            && *message.sender_public_key == response.program
                        {
                            connections.push(message.message[0]);
                        }
                    }
                    connections.sort_unstable();
                    assert_eq!(
                        connections,
                        used.iter()
                            .copied()
                            .filter(|interface| interfaces[&[*interface; 32]] == user)
                            .collect::<Vec<_>>()
                    );
                    num_handled_by_user += connections.len();
                    num_started += 1;
                    if sends_request {
                        expected_requests.push(response.program);
                    }
                    expected_connections.extend(
                        used.iter()
                            .map(|interface| [*interface; 32])
                            .filter(|interface| interfaces[interface] == NATIVE_PUBLIC_KEY)
                            .map(|interface| (interface, response.program)),
                    );
                    11
                }
                Err(err) => panic!("{err:?}"),
            };
            num_outcomes[outcome_index] += 1;
        }

        assert!(num_outcomes.iter().all(|n| *n != 0), "{num_outcomes:?}");
        assert!(num_handled_by_user > 10);
    }

    /// Performs random operations on a [`ExecutorInterface`], with external programs that
    /// exchange messages with each other, and compares the outcome with a model of what is
    /// expected.
    #[test]
    fn fuzz_external_programs() {
        /// Model of an external program. A program that has terminated isn't the same as a later
        /// program with the same public key.
        struct Model {
            public_key: [u8; 32],
            owner: [u8; 32],
            alive: bool,
            /// For each interface, index of the program that handles it.
            handlers: BTreeMap<[u8; 32], usize>,
            /// Whether the program uses the interface implemented natively.
            native: bool,
            /// Messages that must be delivered to this program: step when the message has been
            /// sent, index of the sender, kind, content. The order within the same step is unspecified.
            queue: VecDeque<(u32, usize, DeliveryKind, Vec<u8>)>,
            /// Identifiers of the `next-message-request`s waiting for a message.
            waiting: VecDeque<u32>,
            /// Index of the sender and identifier of the requests received and not answered.
            unanswered: Vec<(usize, u32)>,
        }

        const NATIVE: [u8; 32] = [0xf0; 32];
        const OTHER_NATIVE: [u8; 32] = [0xf1; 32];
        // Used in place of an index in `models`.
        const NATIVE_SENDER: usize = usize::MAX;

        let mut executor_builder = executor::ExecutorBuilder::new();
        assert!(
            executor_builder
                .register_native_interface(NATIVE, [0xff; 32])
                .is_ok()
        );
        assert!(
            executor_builder
                .register_native_interface(OTHER_NATIVE, [0xfe; 32])
                .is_ok()
        );
        let executor = executor_builder.build();
        let mut interface_state = ExecutorInterface::new([0xff; 32]);

        // Every program that has ever existed.
        let mut models = Vec::<Model>::new();
        // Events of the native interface that the executor must report, in the same format as
        // `Model::queue`.
        let mut native_queue = VecDeque::<(u32, usize, DeliveryKind, Vec<u8>)>::new();
        let mut num_native_responses = 0usize;
        // Number of times each kind of message has been received, to make sure that they are all
        // covered.
        let mut num_received = [0usize; 6];

        // Number of times a handler belonging to a different user has been used.
        let mut num_foreign_handlers = 0usize;

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        for step in 0..60000u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng;
            // Returns a number between 0 and `max` excluded, using the given bits of `random`.
            let pick = [8, 16, 24, 32, 40, 48]
                .map(|shift| usize::try_from((random >> shift) % 256).unwrap_or(0));

            // Identifier of the request sent to the interface.
            let id = step;
            // Identifier and content of the messages exchanged by the programs. Identifiers are
            // often reused.
            let message_id = u32::try_from(pick[3] % 4).unwrap_or(0);
            let content = step.to_le_bytes();

            // Target a program that is alive most of the time.
            let alive = (0..models.len())
                .filter(|index| models[*index].alive)
                .collect::<Vec<_>>();
            let target = alive.get(pick[0] % alive.len().max(1)).copied();
            // Most of the time, the user is the owner of the target, except when registering a
            // program, so that programs belong to various users.
            let user = match target {
                Some(target) if pick[1] >= 16 && random % 16 >= 2 => models[target].owner,
                _ => [u8::try_from(pick[1] % 3).unwrap_or(0); 32],
            };

            // Expected response, other than the ones to `next-message-request`s.
            let mut expected_success = None;
            let mut expect_not_registered = Vec::<u32>::new();
            // Program terminated by this step, or index of the program and message sent.
            let mut terminated = Vec::<usize>::new();
            let mut request = Vec::new();

            match random % 16 {
                0 | 1 => {
                    let public_key = [0x80 + u8::try_from(pick[2] % 8).unwrap_or(0); 32];
                    let mut interfaces = BTreeMap::new();
                    let mut handlers = BTreeMap::new();
                    let native = pick[4] < 128;
                    if native {
                        interfaces.insert(NATIVE, Some([0xff; 32]));
                    }
                    let mut success = !alive.iter().any(|i| models[*i].public_key == public_key);
                    let owned = alive
                        .iter()
                        .copied()
                        .filter(|index| models[*index].owner == user)
                        .collect::<Vec<_>>();
                    for (interface, pick) in (0u8..).zip(pick).take(pick[3] % 5) {
                        match owned.get(pick % owned.len().max(1)) {
                            // Alive, but belongs to a different user.
                            _ if pick >= 240 && alive.len() != owned.len() => {
                                let Some(handler) =
                                    alive.iter().find(|index| models[**index].owner != user)
                                else {
                                    unreachable!()
                                };
                                interfaces
                                    .insert([interface; 32], Some(models[*handler].public_key));
                                success = false;
                                num_foreign_handlers += 1;
                            }
                            Some(handler) if pick >= 8 => {
                                interfaces
                                    .insert([interface; 32], Some(models[*handler].public_key));
                                handlers.insert([interface; 32], *handler);
                            }
                            Some(handler) if pick >= 4 => {
                                // Not the native implementation, but nevertheless valid.
                                interfaces.insert(OTHER_NATIVE, Some(models[*handler].public_key));
                                handlers.insert(OTHER_NATIVE, *handler);
                            }
                            _ => {
                                interfaces.insert([interface; 32], Some([0x99; 32]));
                                success = false;
                            }
                        }
                    }
                    if success {
                        let index = models.len();
                        for (interface, handler) in &handlers {
                            models[*handler].queue.push_back((
                                step,
                                index,
                                DeliveryKind::UserConnected,
                                interface.to_vec(),
                            ));
                        }
                        if native {
                            native_queue.push_back((
                                step,
                                index,
                                DeliveryKind::UserConnected,
                                Vec::new(),
                            ));
                        }
                        models.push(Model {
                            native,
                            public_key,
                            owner: user,
                            alive: true,
                            handlers,
                            queue: VecDeque::new(),
                            waiting: VecDeque::new(),
                            unanswered: Vec::new(),
                        });
                    }
                    expected_success = Some(success);
                    executor_bindings::NewProgramRequest {
                        tag: (),
                        program: public_key,
                        interfaces: executor_bindings::Interfaces(interfaces),
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                }
                2 if pick[4] < 64 => {
                    interface_state.user_terminated(&executor, &user);
                    terminated.extend(alive.iter().filter(|i| models[**i].owner == user));
                    for index in &terminated {
                        models[*index].waiting.clear();
                    }
                }
                2 => {
                    let Some(target) = target else { continue };
                    if models[target].owner == user {
                        terminated.push(target);
                        expect_not_registered.extend(models[target].waiting.drain(..));
                    }
                    executor_bindings::ProgramTerminatedRequest {
                        tag: (),
                        program: models[target].public_key,
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                }
                3..9 => {
                    let Some(target) = target else { continue };
                    if models[target].owner == user {
                        models[target].waiting.push_back(id);
                    } else {
                        expect_not_registered.push(id);
                    }
                    executor_bindings::NextMessageRequest {
                        tag: (),
                        program: models[target].public_key,
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                }
                operation => {
                    let Some(target) = target else { continue };
                    let owned = models[target].owner == user;
                    let sender_public_key = models[target].public_key;
                    let mut content = &content[..];

                    // The recipient is identified by its index in `models`, or `None` if it is the
                    // native implementation.
                    let mut valid = owned;
                    let (requester_public_key, recipient, kind) = if operation < 12 {
                        let mut interfaces = models[target]
                            .handlers
                            .iter()
                            .map(|(interface, handler)| (*interface, Some(*handler)))
                            .collect::<Vec<_>>();
                        if models[target].native {
                            interfaces.push((NATIVE, None));
                        }
                        let (interface, recipient) = interfaces
                            .get(pick[2] % interfaces.len().max(1))
                            .copied()
                            .unwrap_or_else(|| {
                                valid = false;
                                (NATIVE, None)
                            });
                        let kind = if operation == 9 {
                            DeliveryKind::Notification { interface }
                        } else {
                            DeliveryKind::Request {
                                interface,
                                id: message_id,
                            }
                        };
                        (None, recipient, kind)
                    } else if operation < 15 {
                        let unanswered = &models[target].unanswered;
                        let (public_key, message_id, requester) =
                            match unanswered.get(pick[2] % unanswered.len().max(1)) {
                                Some((requester, message_id)) => {
                                    let public_key = models[*requester].public_key;
                                    // Requests with the same public key and identifier are
                                    // answered in order.
                                    let Some(position) = unanswered.iter().position(|(r, i)| {
                                        models[*r].public_key == public_key && i == message_id
                                    }) else {
                                        unreachable!()
                                    };
                                    let message_id = *message_id;
                                    let requester = if owned {
                                        models[target].unanswered.remove(position).0
                                    } else {
                                        *requester
                                    };
                                    (public_key, message_id, Some(requester))
                                }
                                None => {
                                    valid = false;
                                    ([0x80; 32], message_id, None)
                                }
                            };
                        if operation == 14 {
                            content = &[];
                            let kind = DeliveryKind::HandlerTerminated { id: message_id };
                            (Some(public_key), requester, kind)
                        } else {
                            let kind = DeliveryKind::Response { id: message_id };
                            (Some(public_key), requester, kind)
                        }
                    } else {
                        valid = false;
                        (None, None, DeliveryKind::UserConnected)
                    };

                    expected_success = Some(valid);
                    match recipient {
                        _ if !valid => {}
                        None => {
                            native_queue.push_back((step, target, kind, content.to_vec()));
                        }
                        Some(recipient) if models[recipient].alive => {
                            models[recipient].queue.push_back((
                                step,
                                target,
                                kind,
                                content.to_vec(),
                            ));
                        }
                        Some(recipient) => {
                            if let DeliveryKind::Request { id, .. } = kind {
                                models[target].queue.push_back((
                                    step,
                                    recipient,
                                    DeliveryKind::HandlerTerminated { id },
                                    Vec::new(),
                                ));
                            }
                        }
                    }

                    let mut message = Vec::new();
                    Delivery {
                        sender_public_key: &sender_public_key,
                        kind,
                        message: content,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    executor_bindings::SendMessageRequest {
                        tag: (),
                        message: &message,
                        requester: requester_public_key,
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                }
            }

            // Programs terminate one after the other, in an unspecified order. A message sent by
            // the termination of one to another one that also terminates is never received.
            for index in &terminated {
                models[*index].alive = false;
            }
            for index in terminated {
                let mut failed = core::mem::take(&mut models[index].unanswered);
                for (_, sender, kind, _) in core::mem::take(&mut models[index].queue) {
                    if let DeliveryKind::Request { id, .. } = kind {
                        failed.push((sender, id));
                    }
                }
                if models[index].native {
                    native_queue.push_back((step, index, DeliveryKind::UserTerminated, Vec::new()));
                }
                for (requester, id) in failed {
                    if models[requester].alive {
                        models[requester].queue.push_back((
                            step,
                            index,
                            DeliveryKind::HandlerTerminated { id },
                            Vec::new(),
                        ));
                    }
                }
                for (interface, handler) in core::mem::take(&mut models[index].handlers) {
                    if models[handler].alive {
                        models[handler].queue.push_back((
                            step,
                            index,
                            DeliveryKind::UserTerminated,
                            interface.to_vec(),
                        ));
                    }
                }
            }

            let mut responses = Vec::new();
            if !request.is_empty() {
                let Ok(new_responses) =
                    interface_state.request(&executor, user, id, &request, |_| panic!())
                else {
                    panic!()
                };
                responses.extend(new_responses);
                assert_eq!(
                    interface_state.request(&executor, user, id, &request[1..], |_| panic!()),
                    Err(InvalidMessage)
                );
            }
            // The events of the executor are often processed late.
            if pick[5] < 128 {
                loop {
                    let (interface, public_key, kind, content) = match executor.run() {
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            responses.extend(interface_state.on_message_ready(&executor, &program));
                            continue;
                        }
                        executor::RunOutcome::Idle => break,
                        executor::RunOutcome::Ran => panic!(),
                        executor::RunOutcome::NativeUserConnected { interface, user } => {
                            (interface, user, DeliveryKind::UserConnected, Vec::new())
                        }
                        executor::RunOutcome::NativeUserTerminated { interface, user } => {
                            (interface, user, DeliveryKind::UserTerminated, Vec::new())
                        }
                        executor::RunOutcome::NativeNotification {
                            interface,
                            sender,
                            message,
                        } => {
                            let kind = DeliveryKind::Notification { interface };
                            (interface, sender, kind, message)
                        }
                        executor::RunOutcome::NativeRequest {
                            interface,
                            sender,
                            id,
                            message,
                        } => {
                            let kind = DeliveryKind::Request { interface, id };
                            (interface, sender, kind, message)
                        }
                    };
                    assert_eq!(interface, NATIVE);
                    let first_step = native_queue.front().map(|(step, _, _, _)| *step);
                    let Some((_, sender, _, _)) = native_queue
                        .iter()
                        .position(|(step, sender, k, c)| {
                            Some(*step) == first_step
                                && models[*sender].public_key == public_key
                                && *k == kind
                                && *c == content
                        })
                        .and_then(|position| native_queue.remove(position))
                    else {
                        panic!()
                    };
                    // Answer with the content of the request.
                    if let DeliveryKind::Request { id, .. } = kind
                        && models[sender].alive
                    {
                        models[sender].queue.push_back((
                            step,
                            NATIVE_SENDER,
                            DeliveryKind::Response { id },
                            content.clone(),
                        ));
                        executor.respond_native(&NATIVE, &public_key, id, content);
                    }
                }
                assert!(native_queue.is_empty());
            }

            for response in responses {
                if let Ok(executor_bindings::NextMessageResponse::NextMessage(
                    executor_bindings::NextMessage { tag: (), message },
                )) = executor_bindings::NextMessageResponse::decode(&response.message)
                {
                    // The identifiers of the requests are unique.
                    let Some(index) = models
                        .iter()
                        .position(|model| model.waiting.front() == Some(&response.id))
                    else {
                        panic!()
                    };
                    models[index].waiting.pop_front();
                    assert_eq!(models[index].owner, response.requester);
                    let Ok(message) = program_mailbox::decode(message) else {
                        panic!()
                    };
                    let public_keys = models.iter().map(|m| m.public_key).collect::<Vec<_>>();
                    let queue = &mut models[index].queue;
                    let first_step = queue.front().map(|(step, _, _, _)| *step);
                    let Some(position) = queue.iter().position(|(step, sender, kind, content)| {
                        Some(*step) == first_step
                            && public_keys.get(*sender).unwrap_or(&[0xff; 32])
                                == message.sender_public_key
                            && *kind == message.kind
                            && *content == message.message
                    }) else {
                        panic!()
                    };
                    let Some((_, sender, _, _)) = queue.remove(position) else {
                        unreachable!()
                    };
                    if sender == NATIVE_SENDER {
                        num_native_responses += 1;
                    }
                    num_received[match message.kind {
                        DeliveryKind::Notification { .. } => 0,
                        DeliveryKind::Request { .. } => 1,
                        DeliveryKind::Response { .. } => 2,
                        DeliveryKind::UserConnected => 3,
                        DeliveryKind::UserTerminated => 4,
                        DeliveryKind::HandlerTerminated { .. } => 5,
                    }] += 1;
                    if let DeliveryKind::Request { id, .. } = message.kind {
                        models[index].unanswered.push((sender, id));
                    }
                } else if executor_bindings::ProgramNotRegistered::decode(&response.message).is_ok()
                {
                    assert_eq!(response.requester, user);
                    let position = expect_not_registered.iter().position(|i| *i == response.id);
                    let Some(position) = position else { panic!() };
                    expect_not_registered.remove(position);
                } else if executor_bindings::ProgramTerminatedResponse::decode(&response.message)
                    .is_ok()
                {
                    assert_eq!((response.requester, response.id), (user, id));
                } else {
                    let success = executor_bindings::NewProgramResponse::decode(&response.message)
                        .map(|response| response.success)
                        .or_else(|_| {
                            executor_bindings::SendMessageResponse::decode(&response.message)
                                .map(|response| response.success)
                        });
                    assert_eq!((response.requester, response.id), (user, id));
                    assert_eq!(success.ok(), expected_success.take());
                }
            }

            assert_eq!(expected_success, None);
            assert!(expect_not_registered.is_empty());
            // No request is left waiting if a message is available.
            if pick[5] < 128 {
                assert!(
                    models
                        .iter()
                        .filter(|model| model.alive)
                        .all(|model| model.waiting.is_empty() || model.queue.is_empty())
                );
            }
        }

        assert!(num_native_responses >= 100);
        assert!(num_foreign_handlers >= 100, "{num_foreign_handlers}");
        assert!(
            num_received.iter().all(|num| *num >= 100),
            "{num_received:?}"
        );
    }
}
