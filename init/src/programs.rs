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
//! If the document designates a program for this purpose, the artifacts of the compilation of the
//! programs are stored through the `cache` interface, and are looked up before compiling a program. This
//! program isn't trusted to return the correct artifacts. See the `compiler` module. `init` uses this
//! interface through a second external program, as the two handlers aren't ready at the same
//! time.
//!
//! Before starting anything else, `init` asks for the public key of the machine through the
//! `machine-id-public` interface. The interfaces implemented by `init` only accept to be used for
//! this machine, and the other programs can thus rely on it being known.
//!
//! As the entries of a program disappear from the cache when it terminates, and as `init` only terminates
//! when the system stops, all the programs are compiled again after a reboot.
//!
//! The user is expected to call [`Programs::make_progress`] after calling any other function, to
//! load and compile the programs returned by [`Programs::next_program_to_prepare`], to pass
//! the events of the `executor` interface, to send the responses that are returned, and to call
//! [`Programs::on_message_ready`] when the executor generates
//! [`executor::RunOutcome::ExternalMessageReady`].

use crate::{
    alloc_mmap::Mmap,
    compiler::{
        NewArtifact, PrepareProgramError, PreparedProgram, ProgramArtifact, ProgramToPrepare,
    },
    executor_interface::{
        ExecutorInterface, FetchProgramError, InvalidMessage, Response,
        bindings::executor as executor_bindings,
    },
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    vec::Vec,
};
use startup_programs_document::{DesignatedProgram, Document, Handler};

mod content_address_fetch_bindings {
    interface_bindings::interface_bindings_definitions_only!(
        "../interfaces/content-address-fetch.cddl"
    );
}

use content_address_fetch_bindings::content_address_fetch;

mod cache_bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/cache.cddl");
}

use cache_bindings::cache;

mod machine_id_bindings {
    interface_bindings::interface_bindings_definitions_only!(
        "../interfaces/machine-id-public.cddl"
    );
}

use machine_id_bindings::machine_id_public;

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
    /// Identity of the machine.
    machine_id: MachineId,
    /// Program to use as the handler of the `content-address-fetch` interface. `None` if the
    /// document doesn't designate any, or once an attempt has been made at setting it.
    pending_fetch_handler: Option<PendingHandler>,
    /// `true` if the handler of the `content-address-fetch` interface has been set, in which case an
    /// external program whose public key is [`Programs::public_key`] is registered in the
    /// executor and uses this interface. The handler might have terminated.
    fetch_handler_set: bool,
    /// Programs being fetched, indexed by the identifier returned by
    /// [`ExecutorInterface::next_program_to_fetch`]. For each of them, exactly one request that has
    /// this identifier has been sent to the handler and hasn't been answered yet.
    fetches: BTreeMap<u32, Fetch>,
    /// Public key of the external program that uses the `machine-id-public` interface as long as
    /// [`Programs::machine_id`] is [`MachineId::Pending`], then the `cache` interface.
    cache_user_public_key: [u8; 32],
    /// Secret key passed to the `compiler` module.
    artifacts_key: [u8; 32],
    /// Where the artifacts are stored.
    artifacts_cache: ArtifactsCache,
    /// Requests that have been sent on the `cache` interface and that haven't been answered yet,
    /// indexed by identifier.
    cache_requests: BTreeMap<u32, CacheRequest>,
    /// Next key to try to use in [`Programs::cache_requests`].
    next_cache_request_id: u32,
    /// Programs to return from [`Programs::next_program_to_prepare`].
    programs_to_prepare: VecDeque<ProgramToPrepare>,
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

/// See [`Programs::machine_id`].
enum MachineId {
    /// The public key isn't known yet. Until then, only the programs of the handler, and the ones that
    /// handle the interfaces that they use, are started.
    // TODO: if the handler never answers, or if one of these programs isn't on the boot disk, the other
    // programs never start
    Pending {
        /// Program to use as the handler of the `machine-id-public` interface.
        handler: PendingHandler,
        /// `true` if the public key has been asked for. In that case, an external program whose public
        /// key is [`Programs::cache_user_public_key`] is registered in the executor and has sent
        /// exactly one request, which hasn't been answered yet.
        requested: bool,
    },
    /// Public key of the machine, or `None` if the document doesn't designate any program or if this
    /// program can't be used.
    Done(Option<[u8; 32]>),
}

/// See [`Programs::artifacts_cache`].
// TODO: the content of the cache must be much better isolated from the other programs. It is sensitive, as
// a modified artifact that gets used gives control of the whole machine, and as artifacts can contain
// secrets, such as the private key embedded in `machine-id`. Right now it is only protected by
// `artifacts_key`, which detects the modifications but doesn't hide anything
enum ArtifactsCache {
    /// The document doesn't designate any program, or this program can't be used or has terminated.
    Unavailable,
    /// The program isn't ready yet. In the meantime, programs are compiled without looking for an
    /// artifact.
    Pending {
        /// Program to use as the handler of the `cache` interface.
        handler: PendingHandler,
        /// Artifacts to store once the handler is ready.
        artifacts: Vec<NewArtifact>,
    },
    /// An external program whose public key is [`Programs::cache_user_public_key`] is registered
    /// in the executor and uses the `cache` interface. The public key of the machine is known.
    Ready,
}

/// See [`Programs::cache_requests`].
enum CacheRequest {
    /// Asks for the artifact of the given program, which must be prepared afterwards.
    // TODO: if the handler never answers, the program never starts
    Get(ProgramToPrepare),
    /// Stores an artifact.
    Set,
}

/// Program of the document that `init` uses once it is ready. See [`MachineId::Pending`],
/// [`Programs::pending_fetch_handler`], and [`ArtifactsCache::Pending`].
struct PendingHandler {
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
    /// in the executor. `cache_user_public_key` must be a different public key. No external program with
    /// one of these public keys must be registered in the executor.
    ///
    /// `artifacts_key` must be secret and randomly generated every time that this program starts. See
    /// the documentation of the `compiler` module.
    ///
    /// # Panic
    ///
    /// Panics if the document isn't valid. See [`Document::validate`].
    pub fn new(
        public_key: [u8; 32],
        cache_user_public_key: [u8; 32],
        artifacts_key: [u8; 32],
        document: &Document,
    ) -> Self {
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
            machine_id: match &document.machine_id_handler {
                Some(program) => MachineId::Pending {
                    handler: PendingHandler::new(program, &indices),
                    requested: false,
                },
                None => MachineId::Done(None),
            },
            pending_fetch_handler: document
                .programs_fetch_handler
                .as_ref()
                .map(|program| PendingHandler::new(program, &indices)),
            fetch_handler_set: false,
            fetches: BTreeMap::new(),
            cache_user_public_key,
            artifacts_key,
            artifacts_cache: match &document.programs_compilation_cache {
                Some(program) => ArtifactsCache::Pending {
                    handler: PendingHandler::new(program, &indices),
                    artifacts: Vec::new(),
                },
                None => ArtifactsCache::Unavailable,
            },
            cache_requests: BTreeMap::new(),
            next_cache_request_id: 0,
            programs_to_prepare: VecDeque::new(),
        }
    }

    /// Returns the public key of the machine, as returned by the handler of the `machine-id-public`
    /// interface.
    ///
    /// Returns `None` if it isn't known, or isn't known yet. In the latter case, the only programs that
    /// are running are the ones necessary to obtain it.
    #[inline]
    pub fn machine_public_key(&self) -> Option<&[u8; 32]> {
        match &self.machine_id {
            MachineId::Done(public_key) => public_key.as_ref(),
            MachineId::Pending { .. } => None,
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

    /// Requests to start the programs of the document that haven't been started yet and whose handlers
    /// have all been started, sets the handlers of the `content-address-fetch` and `cache` interfaces
    /// if they are ready, starts fetching the programs that have been found to be missing, then
    /// looks for the artifacts of the programs to compile.
    ///
    /// Must be called after initialization and after calling the other functions, although not
    /// necessarily immediately. Programs can then be returned by
    /// [`Programs::next_program_to_prepare`].
    ///
    /// A program that fails to start doesn't prevent the other ones from starting, except for the
    /// ones that use it as a handler.
    pub fn make_progress(&mut self, executor: &executor::Executor<Mmap, Mmap, Mmap>) {
        // A program is always found after its handlers.
        // The last iteration only checks whether the public key of the machine can be asked for, as
        // programs might have failed during the previous ones.
        for index in 0..=self.startup_programs.len() {
            if let MachineId::Pending {
                handler,
                requested: requested @ false,
            } = &mut self.machine_id
            {
                match handler.state(&self.startup_programs) {
                    StartupProgramState::Started(public_key) => {
                        match executor.register_external_program(
                            self.cache_user_public_key,
                            [(machine_id_public::HASH, public_key)],
                        ) {
                            Ok(()) => {
                                let mut message = Vec::new();
                                machine_id_public::PublicKeyRequest { tag: () }
                                    .encode_into(|bytes| message.extend_from_slice(bytes));
                                executor
                                    .send_external_message(
                                        None,
                                        program_mailbox::Delivery {
                                            sender_public_key: &self.cache_user_public_key,
                                            kind: program_mailbox::DeliveryKind::Request {
                                                interface: machine_id_public::HASH,
                                                id: 0,
                                            },
                                            message: &message,
                                        },
                                    )
                                    .unwrap_or_else(|_| unreachable!());
                                *requested = true;
                            }
                            // Happens if the program has terminated.
                            Err(err) => {
                                println!(
                                    "The public key of the machine can't be obtained from `{}`: {err}",
                                    self.startup_programs[handler.program].name
                                );
                                self.machine_id = MachineId::Done(None);
                            }
                        }
                    }
                    StartupProgramState::Failed => {
                        println!(
                            "The public key of the machine is unknown, as `{}` or a program that it \
                             needs has failed to start",
                            self.startup_programs[handler.program].name
                        );
                        self.machine_id = MachineId::Done(None);
                    }
                    StartupProgramState::WaitingForHandlers | StartupProgramState::Starting => {}
                }
            }

            // The programs necessary to obtain the public key are found before all the other ones.
            if let MachineId::Pending { handler, .. } = &self.machine_id
                && index > handler.program
                && handler.after.iter().all(|after| index > *after)
            {
                break;
            }
            let Some(program) = self.startup_programs.get(index) else {
                break;
            };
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
            match handler.state(&self.startup_programs) {
                StartupProgramState::Started(public_key) => {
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
                StartupProgramState::Failed => {
                    println!(
                        "Programs that aren't on the disk can't be fetched, as `{}` or a program \
                         that it needs has failed to start",
                        self.startup_programs[handler.program].name
                    );
                    self.pending_fetch_handler = None;
                }
                StartupProgramState::WaitingForHandlers | StartupProgramState::Starting => {}
            }
        }

        if let MachineId::Done(machine_public_key) = &self.machine_id
            && let ArtifactsCache::Pending { handler, artifacts } = &mut self.artifacts_cache
        {
            match handler.state(&self.startup_programs) {
                StartupProgramState::Started(_) if machine_public_key.is_none() => {
                    println!(
                        "Compiled programs can't be stored, as the public key of the machine is unknown"
                    );
                    self.artifacts_cache = ArtifactsCache::Unavailable;
                }
                StartupProgramState::Started(public_key) => {
                    match executor.register_external_program(
                        self.cache_user_public_key,
                        [(cache::HASH, public_key)],
                    ) {
                        Ok(()) => {
                            let artifacts = core::mem::take(artifacts);
                            self.artifacts_cache = ArtifactsCache::Ready;
                            for artifact in artifacts {
                                self.store_artifact(executor, artifact);
                            }
                        }
                        // Happens if the program has terminated.
                        Err(err) => {
                            println!(
                                "Compiled programs can't be stored in `{}`: {err}",
                                self.startup_programs[handler.program].name
                            );
                            self.artifacts_cache = ArtifactsCache::Unavailable;
                        }
                    }
                }
                StartupProgramState::Failed => {
                    println!(
                        "Compiled programs can't be stored, as `{}` or a program that it needs has \
                         failed to start",
                        self.startup_programs[handler.program].name
                    );
                    self.artifacts_cache = ArtifactsCache::Unavailable;
                }
                StartupProgramState::WaitingForHandlers | StartupProgramState::Starting => {}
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

        while let Some(mut program) = self.executor_interface.next_program_to_prepare() {
            match self.artifacts_cache {
                ArtifactsCache::Ready => {
                    // If the program isn't on the disk, its artifact is looked up a second time once
                    // it has been fetched.
                    let mut request = Vec::new();
                    cache::GetRequest {
                        tag: (),
                        machine_public_key: *self
                            .machine_public_key()
                            .unwrap_or_else(|| unreachable!()),
                        key: &program.hash,
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                    self.send_to_cache(executor, CacheRequest::Get(program), &request);
                }
                ArtifactsCache::Pending { .. } => {
                    program.artifact = ProgramArtifact::Create {
                        key: self.artifacts_key,
                    };
                    self.programs_to_prepare.push_back(program);
                }
                ArtifactsCache::Unavailable => self.programs_to_prepare.push_back(program),
            }
        }
    }

    /// Returns a program that must be loaded and compiled, or `None` if there isn't any. Each program is
    /// only returned once, except if it has been fetched in the meantime.
    ///
    /// [`Programs::prepare_finished`] must later be called with the identifier of the program.
    #[inline]
    pub fn next_program_to_prepare(&mut self) -> Option<ProgramToPrepare> {
        self.programs_to_prepare.pop_front()
    }

    /// Must be called when a program returned by [`Programs::next_program_to_prepare`] is ready to be
    /// started, or can't be. Returns the response to a request, if any. See
    /// [`ExecutorInterface::prepare_finished`].
    ///
    /// In case of [`PrepareProgramError::NotFound`], the program is fetched through the
    /// `content-address-fetch` interface, as soon as its handler is set.
    ///
    /// If the program has been compiled, its artifact is sent to the handler of the `cache` interface.
    ///
    /// # Panic
    ///
    /// Panics if the identifier is invalid.
    pub fn prepare_finished(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        start_id: u32,
        mut outcome: Result<PreparedProgram, PrepareProgramError>,
    ) -> Option<Response> {
        if let Ok(program) = &mut outcome
            && let Some(artifact) = program.new_artifact.take()
        {
            match &mut self.artifacts_cache {
                ArtifactsCache::Unavailable => {}
                ArtifactsCache::Pending { artifacts, .. } => artifacts.push(artifact),
                ArtifactsCache::Ready => self.store_artifact(executor, artifact),
            }
        }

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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        public_key: &[u8; 32],
    ) -> Vec<Response> {
        if *public_key == self.cache_user_public_key {
            while let Some(message) = executor.next_external_message(public_key) {
                // The executor always returns valid messages.
                let message = program_mailbox::decode(&message).unwrap_or_else(|_| unreachable!());
                if let MachineId::Pending { handler, .. } = &self.machine_id {
                    // There is only one request. Its response is the only possible message.
                    let machine_public_key = match message.kind {
                        program_mailbox::DeliveryKind::Response { .. } => {
                            machine_id_public::PublicKeyResponse::decode(message.message)
                                .ok()
                                .map(|response| response.public_key)
                        }
                        _ => None,
                    };
                    if machine_public_key.is_none() {
                        println!(
                            "`{}` has failed to return the public key of the machine",
                            self.startup_programs[handler.program].name
                        );
                    }
                    self.machine_id = MachineId::Done(machine_public_key);
                    // The same public key is later used for the `cache` interface.
                    executor.unregister_external_program(public_key);
                    break;
                }
                let (id, artifact) = match message.kind {
                    program_mailbox::DeliveryKind::Response { id } => (
                        id,
                        // The response to `CacheRequest::Set` doesn't contain anything.
                        cache::GetResponse::decode(message.message)
                            .ok()
                            .and_then(|response| response.value),
                    ),
                    program_mailbox::DeliveryKind::HandlerTerminated { id } => {
                        if let ArtifactsCache::Ready = self.artifacts_cache {
                            println!(
                                "Compiled programs are no longer stored: the program that stores \
                                 them has terminated"
                            );
                            self.artifacts_cache = ArtifactsCache::Unavailable;
                        }
                        (id, None)
                    }
                    // No program can use `init` as a handler through the executor.
                    program_mailbox::DeliveryKind::Notification { .. }
                    | program_mailbox::DeliveryKind::Request { .. }
                    | program_mailbox::DeliveryKind::UserConnected
                    | program_mailbox::DeliveryKind::UserTerminated => unreachable!(),
                };
                let Some(request) = self.cache_requests.remove(&id) else {
                    // The executor only accepts one response per request.
                    unreachable!()
                };
                if let CacheRequest::Get(mut program) = request {
                    program.artifact = match (artifact, &self.artifacts_cache) {
                        (Some(artifact), _) => ProgramArtifact::Use {
                            key: self.artifacts_key,
                            artifact: artifact.to_vec(),
                        },
                        (None, ArtifactsCache::Unavailable) => ProgramArtifact::Disabled,
                        (None, _) => ProgramArtifact::Create {
                            key: self.artifacts_key,
                        },
                    };
                    self.programs_to_prepare.push_back(program);
                }
            }
            return Vec::new();
        }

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
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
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
    /// Sends an artifact to the handler of the `cache` interface.
    ///
    /// # Panic
    ///
    /// Panics if [`Programs::artifacts_cache`] has never been [`ArtifactsCache::Ready`].
    fn store_artifact(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        artifact: NewArtifact,
    ) {
        let mut request = Vec::with_capacity(artifact.artifact.len() + 64);
        cache::SetRequest {
            tag: (),
            machine_public_key: *self.machine_public_key().unwrap_or_else(|| {
                // It is always known once the cache is ready.
                unreachable!()
            }),
            key: &artifact.program_hash,
            value: &artifact.artifact,
            expiration: None,
        }
        .encode_into(|bytes| request.extend_from_slice(bytes));
        self.send_to_cache(executor, CacheRequest::Set, &request);
    }

    /// Sends a request to the handler of the `cache` interface. `message` is the encoding of
    /// `request`.
    ///
    /// # Panic
    ///
    /// Panics if [`Programs::artifacts_cache`] has never been [`ArtifactsCache::Ready`].
    fn send_to_cache(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        request: CacheRequest,
        message: &[u8],
    ) {
        // `u32::MAX` requests don't fit in memory.
        let id = (self.next_cache_request_id..=u32::MAX)
            .chain(0..self.next_cache_request_id)
            .find(|id| !self.cache_requests.contains_key(id))
            .unwrap_or_else(|| unreachable!());
        self.next_cache_request_id = id.wrapping_add(1);
        self.cache_requests.insert(id, request);
        executor
            .send_external_message(
                None,
                program_mailbox::Delivery {
                    sender_public_key: &self.cache_user_public_key,
                    kind: program_mailbox::DeliveryKind::Request {
                        interface: cache::HASH,
                        id,
                    },
                    message,
                },
            )
            .unwrap_or_else(|err| panic!("the handler hasn't been set: {err}"));
    }
}

impl PendingHandler {
    /// `indices` contains the index in [`Programs::startup_programs`] of each program of the document.
    ///
    /// # Panic
    ///
    /// Panics if one of the programs isn't in `indices`.
    fn new(program: &DesignatedProgram, indices: &BTreeMap<&str, usize>) -> Self {
        PendingHandler {
            program: indices[program.name.as_str()],
            after: program
                .after
                .iter()
                .map(|(name, _)| indices[name.as_str()])
                .collect::<Vec<_>>(),
        }
    }

    /// Returns [`StartupProgramState::Started`] with the public key of the handler if all the programs
    /// have been started, [`StartupProgramState::Failed`] if any of them has failed to start, or
    /// [`StartupProgramState::Starting`] otherwise.
    fn state(&self, startup_programs: &[StartupProgram]) -> StartupProgramState {
        let mut outcome = startup_programs[self.program].state;
        for index in core::iter::once(&self.program).chain(&self.after) {
            match startup_programs[*index].state {
                StartupProgramState::Started(_) => {}
                StartupProgramState::Failed => return StartupProgramState::Failed,
                StartupProgramState::WaitingForHandlers | StartupProgramState::Starting => {
                    outcome = StartupProgramState::Starting;
                }
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArtifactsCache, Mmap, PrepareProgramError, Programs, Response, StartupProgramState, cache,
        executor_bindings, machine_id_public,
    };
    use crate::compiler::{ProgramArtifact, prepare_program};
    use alloc::{
        collections::{BTreeMap, VecDeque},
        format,
        string::String,
        vec::Vec,
    };
    use startup_programs_document::{Binding, DesignatedProgram, Document, Handler, Program};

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
            executor: &executor::Executor<Mmap, Mmap, Mmap>,
            wasm: &[u8],
        ) -> Vec<Response> {
            let mut responses = Vec::new();
            loop {
                programs.make_progress(executor);
                let Some(program) = programs.next_program_to_prepare() else {
                    break responses;
                };
                let start_id = program.id;
                let outcome = prepare_program(program, |hash| match hash[0] {
                    0xdd => Ok(wasm.to_vec()),
                    _ => Err(PrepareProgramError::NotFound),
                });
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
                machine_id_handler: None,
                programs_fetch_handler: None,
                programs_compilation_cache: None,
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
                document.programs_fetch_handler = Some(DesignatedProgram {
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
            let mut programs = Programs::new(PUBLIC_KEY, [0xfe; 32], [0; 32], &document);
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
    /// Starts random programs while the program that handles the `cache` interface answers the
    /// requests in various incorrect ways, and checks that the artifacts are used only if they are the
    /// right ones and haven't been altered, and that the correct programs are executed.
    #[test]
    fn fuzz_compilation_cache() {
        const PUBLIC_KEY: [u8; 32] = [0xff; 32];
        const CACHE_USER_PUBLIC_KEY: [u8; 32] = [0xfe; 32];
        const MACHINE_PUBLIC_KEY: [u8; 32] = [0xfd; 32];

        // Forwards the messages that it receives as requests on the interface `[1; 32]`, and the
        // responses in the other direction. The identifiers of the requests must be less than 24.
        // Assumes that there is a single user, whose public key is stored at 65536.
        let cache_wasm = wat_to_wasm::wat_to_wasm!(
            r#"
            (module
              (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
                "request" (func $request (param i32 i32 i32)))
              (import "interface" "wait_for_message" (func $wait (param i32 i32) (result i32)))
              (import "interface" "respond" (func $respond (param i32 i32 i32 i32)))
              (memory 2)
              (func (export "main") (local $len i32) (local $start i32)
                (loop $next
                  (local.set $len (call $wait (i32.const 0) (i32.const 65536)))
                  (if (i32.gt_u (local.get $len) (i32.const 65536)) (then (unreachable)))
                  (if (i32.eq (i32.load8_u (i32.const 34)) (i32.const 1))
                    (then
                      (memory.copy (i32.const 65536) (i32.const 2) (i32.const 32))
                      (call $request (i32.load8_u (i32.const 35)) (i32.const 0) (local.get $len))))
                  (if (i32.eq (i32.load8_u (i32.const 34)) (i32.const 2))
                    (then
                      ;; The length of the message is encoded in 0, 1, or 2 bytes.
                      (local.set $start
                        (select
                          (i32.sub (i32.load8_u (i32.const 36)) (i32.const 0x57))
                          (i32.const 0)
                          (i32.ge_u (i32.load8_u (i32.const 36)) (i32.const 0x58))))
                      (local.set $start (i32.add (local.get $start) (i32.const 37)))
                      (call $respond (i32.const 65536) (i32.load8_u (i32.const 35))
                        (local.get $start) (i32.sub (local.get $len) (local.get $start)))))
                  (br $next))))
            "#
        );
        // Sends a notification that contains one byte, and terminates.
        let notify_wasm = wat_to_wasm::wat_to_wasm!(
            r#"
            (module
              (import "interface-0101010101010101010101010101010101010101010101010101010101010101"
                "notification" (func $notify (param i32 i32)))
              (memory 1)
              (func (export "main")
                (i32.store8 (i32.const 0) (i32.const 0x11))
                (call $notify (i32.const 0) (i32.const 1))))
            "#
        );
        // Location of the value of the byte in the Wasm code.
        let notify_byte = 3 + notify_wasm
            .windows(5)
            .position(|bytes| *bytes == [0x41, 0, 0x41, 0x11, 0x3a])
            .unwrap_or_else(|| panic!());

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        // Artifacts stored before the last "reboot".
        let mut previous_entries = BTreeMap::<Vec<u8>, (u8, Vec<u8>)>::new();
        // Number of times that an artifact has been used, and that each behavior of the cache has
        // led to a compilation.
        let mut num_used = 0;
        let mut num_rejected = [0usize; 8];
        let mut num_cancelled = 0;
        let mut num_unavailable = 0;

        for iteration in 0..80u8 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng.to_le_bytes();

            // The program `n` has `[n; 32]` as hash.
            let is_designated = random[0] % 16 != 0;
            let is_broken = random[1] % 16 == 0;
            let has_machine_id = random[2] % 16 != 0;
            // What `machine-id-public` does when it is asked for the public key: terminate, send an
            // invalid response, or answer.
            let machine_id_behavior = random[3] % 16;
            let is_machine_known = has_machine_id && machine_id_behavior >= 2;
            let system_interface = BTreeMap::from([(
                [1; 32],
                Binding {
                    interface_span: 0..0,
                    handler: Handler::System,
                },
            )]);
            let document = Document {
                programs: [
                    ("cache", 0xcc, system_interface.clone()),
                    // Forwards the messages in the same way as `cache`.
                    ("machine-id", 0xcd, system_interface.clone()),
                    (
                        "dependency",
                        1,
                        if is_broken {
                            BTreeMap::new()
                        } else {
                            system_interface.clone()
                        },
                    ),
                    ("other", 2, system_interface),
                ]
                .into_iter()
                .map(|(name, hash, interfaces)| {
                    (
                        String::from(name),
                        Program {
                            name_span: 0..0,
                            hash: [hash; 32],
                            hash_span: 0..0,
                            interfaces,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
                machine_id_handler: has_machine_id.then(|| DesignatedProgram {
                    name: String::from("machine-id"),
                    name_span: 0..0,
                    after: Vec::new(),
                }),
                programs_fetch_handler: None,
                programs_compilation_cache: is_designated.then(|| DesignatedProgram {
                    name: String::from("cache"),
                    name_span: 0..0,
                    after: Vec::from([(String::from("dependency"), 0..0)]),
                }),
            };
            let mut executor_builder = executor::ExecutorBuilder::new();
            assert!(
                executor_builder
                    .register_native_interface([1; 32], PUBLIC_KEY)
                    .is_ok()
            );
            let executor = executor_builder.build();
            let mut programs = Programs::new(
                PUBLIC_KEY,
                CACHE_USER_PUBLIC_KEY,
                [iteration; 32],
                &document,
            );

            // Entries of the cache, with the byte that the program they come from sends.
            let mut entries = BTreeMap::<Vec<u8>, (u8, Vec<u8>)>::new();
            // For each program, a value that is added to the byte that it sends. Modifying it
            // simulates a disk that contains the wrong program.
            let mut variants = [0u8; 8];
            let mut cache_terminated = false;

            // The first round only starts the programs of the document. There are at most 23
            // requests in total on the `cache` interface.
            for round in 0..6u32 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let random = rng.to_le_bytes();
                let was_terminated = cache_terminated;

                // Bytes that are expected to be sent, and requests that must be answered.
                let mut expected_bytes = Vec::new();
                let mut expected_responses = Vec::new();
                if round == 0 {
                    expected_bytes.push(2);
                    if !is_broken {
                        expected_bytes.push(1);
                    }
                } else {
                    if random[0] % 4 == 0 {
                        variants[usize::from(random[1] % 8)] ^= 0x20;
                    }
                    for (id, pick) in (0..).zip(&random[2..3 + usize::from(random[0] >> 7)]) {
                        // Mostly the same programs, so that they are in the cache.
                        let program = 2 + pick % 3;
                        let user = [0x10 + u8::try_from(id).unwrap_or_else(|_| panic!()); 32];
                        let mut request = Vec::new();
                        executor_bindings::StartRequest {
                            tag: (),
                            hash: [program; 32],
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
                        programs.make_progress(&executor);
                        if *pick >= 224 {
                            programs.user_terminated(&executor, &user);
                            num_cancelled += 1;
                        } else {
                            expected_bytes.push(program + variants[usize::from(program)]);
                            expected_responses.push((user, id));
                        }
                    }
                }

                // For each response of the cache that `init` hasn't processed yet, whether it
                // contains an artifact that can be used, and the behavior.
                let mut answers = VecDeque::<(bool, usize)>::new();
                let mut bytes = Vec::new();
                let mut responses = Vec::new();
                loop {
                    programs.make_progress(&executor);
                    while let Some(program) = programs.next_program_to_prepare() {
                        let start_id = program.id;
                        let hash = program.hash[0];
                        let is_disabled = matches!(program.artifact, ProgramArtifact::Disabled);
                        // There is no lookup until the cache is ready.
                        let answer = if round == 0 || cache_terminated {
                            None
                        } else {
                            answers.pop_front()
                        };
                        let outcome = prepare_program(program, |_| {
                            if hash >= 0xcc {
                                return Ok(cache_wasm.to_vec());
                            }
                            let mut wasm = notify_wasm.to_vec();
                            wasm[notify_byte] = hash + variants[usize::from(hash)];
                            Ok(wasm)
                        });
                        match &outcome {
                            Ok(prepared) => {
                                let is_used = !is_disabled && prepared.new_artifact.is_none();
                                if let Some((can_use, behavior)) = answer {
                                    assert!(!is_disabled);
                                    assert_eq!(is_used, can_use, "{behavior}");
                                    num_used += usize::from(is_used);
                                    num_rejected[behavior] += usize::from(!is_used);
                                } else if !cache_terminated {
                                    assert!(!is_used);
                                }
                                if is_disabled {
                                    assert!(prepared.new_artifact.is_none());
                                    num_unavailable += 1;
                                }
                            }
                            Err(PrepareProgramError::Cancelled) => {}
                            Err(err) => panic!("{err}"),
                        }
                        responses.extend(programs.prepare_finished(&executor, start_id, outcome));
                        programs.make_progress(&executor);
                    }

                    match executor.run() {
                        executor::RunOutcome::Idle => break,
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            assert_eq!(program, CACHE_USER_PUBLIC_KEY);
                            assert!(programs.on_message_ready(&executor, &program).is_empty());
                        }
                        executor::RunOutcome::NativeNotification { message, .. } => {
                            bytes.extend(message);
                        }
                        executor::RunOutcome::NativeRequest {
                            sender,
                            id,
                            message,
                            ..
                        } => {
                            let Ok(message) = program_mailbox::decode(&message) else {
                                panic!()
                            };
                            assert_eq!(*message.sender_public_key, CACHE_USER_PUBLIC_KEY);
                            let mut response = Vec::new();
                            if machine_id_public::PublicKeyRequest::decode(message.message).is_ok()
                            {
                                assert!(has_machine_id && round == 0);
                                // No other program has been started yet.
                                assert!(programs.startup_programs.iter().all(|program| {
                                    matches!(program.state, StartupProgramState::Started(_))
                                        == (program.name == "machine-id")
                                }));
                                assert!(bytes.is_empty());
                                assert!(programs.machine_public_key().is_none());
                                match machine_id_behavior {
                                    0 => {
                                        executor.terminate_instance(&sender);
                                        continue;
                                    }
                                    1 => response.push(0xff),
                                    _ => machine_id_public::PublicKeyResponse {
                                        tag: (),
                                        public_key: MACHINE_PUBLIC_KEY,
                                    }
                                    .encode_into(|bytes| response.extend_from_slice(bytes)),
                                }
                                executor.respond_native(&[1; 32], &sender, id, response);
                                continue;
                            }
                            assert!(is_designated && !is_broken && is_machine_known);
                            if let Ok(request) = cache::SetRequest::decode(message.message) {
                                assert_eq!(request.machine_public_key, MACHINE_PUBLIC_KEY);
                                let byte = match request.key[0] {
                                    byte @ 0xcc.. => byte,
                                    program => program + variants[usize::from(program)],
                                };
                                entries
                                    .insert(request.key.to_vec(), (byte, request.value.to_vec()));
                                cache::SetResponse { tag: () }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                                executor.respond_native(&[1; 32], &sender, id, response);
                                continue;
                            }
                            let Ok(request) = cache::GetRequest::decode(message.message) else {
                                panic!()
                            };
                            assert_eq!(request.machine_public_key, MACHINE_PUBLIC_KEY);
                            let expected_byte =
                                request.key[0] + variants[usize::from(request.key[0])];

                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            let random = rng.to_le_bytes();
                            let pick = usize::from(random[1]) * 256 + usize::from(random[2]);
                            let behavior = usize::from(random[0] % 16).saturating_sub(8);
                            let mut value = entries.get(request.key).cloned();
                            let mut is_altered = false;
                            match behavior {
                                // Correct behavior.
                                0 => {}
                                // The entry has disappeared.
                                1 => value = None,
                                // One bit is different.
                                2 => {
                                    if let Some((_, value)) = &mut value {
                                        let index = pick % value.len();
                                        value[index] ^= 1 << (random[3] % 8);
                                        is_altered = true;
                                    }
                                }
                                // Truncated.
                                3 => {
                                    if let Some((_, value)) = &mut value {
                                        value.truncate(pick % value.len());
                                        is_altered = true;
                                    }
                                }
                                // Another entry, which might be the right one.
                                4 => value = entries.values().nth(pick % entries.len()).cloned(),
                                // Entry from before the last reboot.
                                5 => {
                                    value = previous_entries.get(request.key).cloned();
                                    is_altered = true;
                                }
                                // Invalid response.
                                6 => {
                                    answers.push_back((false, behavior));
                                    executor.respond_native(&[1; 32], &sender, id, vec![0xff]);
                                    continue;
                                }
                                _ => {
                                    executor.terminate_instance(&sender);
                                    cache_terminated = true;
                                    num_rejected[behavior] += 1;
                                    continue;
                                }
                            }
                            answers.push_back((
                                !is_altered
                                    && value.as_ref().is_some_and(|(b, _)| *b == expected_byte),
                                behavior,
                            ));
                            cache::GetResponse {
                                tag: (),
                                value: value.as_ref().map(|(_, value)| &value[..]),
                            }
                            .encode_into(|bytes| response.extend_from_slice(bytes));
                            executor.respond_native(&[1; 32], &sender, id, response);
                        }
                        executor::RunOutcome::Ran
                        | executor::RunOutcome::NativeUserConnected { .. }
                        | executor::RunOutcome::NativeUserTerminated { .. } => {}
                    }
                }

                // All the programs have been started, no matter what the cache has done.
                bytes.sort_unstable();
                expected_bytes.sort_unstable();
                assert_eq!(bytes, expected_bytes);
                let mut responded = responses
                    .iter()
                    .map(|response| {
                        assert!(
                            executor_bindings::ProgramStarted::decode(&response.message).is_ok()
                        );
                        (response.requester, response.id)
                    })
                    .collect::<Vec<_>>();
                responded.sort_unstable();
                assert_eq!(responded, expected_responses);
                assert!(programs.cache_requests.is_empty());

                let is_ready = matches!(programs.artifacts_cache, ArtifactsCache::Ready);
                assert_eq!(
                    is_ready,
                    is_designated && !is_broken && is_machine_known && !cache_terminated
                );
                assert_eq!(
                    programs.machine_public_key(),
                    is_machine_known.then_some(&MACHINE_PUBLIC_KEY)
                );
                if round == 0 && is_ready {
                    // Includes what has been compiled before the cache was ready.
                    assert!(entries.keys().map(|key| key[0]).eq([1, 2, 0xcc, 0xcd]));
                }
                if was_terminated {
                    assert!(answers.is_empty());
                }
            }

            if !entries.is_empty() {
                previous_entries = entries;
            }
        }

        assert!(num_used >= 50, "{num_used}");
        // The correct behavior leads to a compilation if the program isn't in the cache yet.
        assert!(num_rejected.iter().all(|n| *n >= 5), "{num_rejected:?}");
        assert!(num_cancelled >= 5, "{num_cancelled}");
        assert!(num_unavailable >= 5, "{num_unavailable}");
    }
}
