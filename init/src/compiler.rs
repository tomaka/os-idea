//! Loads and compiles programs in the background.
//!
//! Compiling a program uses all the CPU cores, but at a low priority, so that the programs that are
//! already running and the rest of `init` aren't slowed down noticeably.
//!
//! # Artifacts
//!
//! The outcome of a compilation, called an artifact, can be stored in order to not compile the same
//! program again. As it contains machine code that `init` executes, whoever could modify it would have
//! full control over the system. For this reason, an artifact starts with a BLAKE3 hash keyed
//! with a secret key, and is only used if this hash is correct. It can thus be stored by
//! a program that isn't trusted.
//!
//! What is hashed is the BLAKE3 hash of the Wasm code followed with the machine code, so that an
//! artifact is never used for a different program.
//!
//! An artifact depends on the version of `init` and on the CPU, and contains addresses of functions of
//! `init`. The key must consequently be generated every time that `init` starts, which makes the
//! artifacts of the previous executions invalid.

use crate::{alloc_cache::ThreadCache, alloc_mmap::Mmap, wakers::EventsWaker};
use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt,
    num::NonZero,
    sync::atomic::{AtomicBool, Ordering},
};
use std::sync::mpsc;

/// Loads and compiles programs in the background.
pub struct Compiler {
    /// Where the threads send the identifier and the outcome of each program.
    finished_tx: mpsc::Sender<(u32, Result<PreparedProgram, PrepareProgramError>)>,
    /// Receiving side of [`Compiler::finished_tx`].
    finished_rx: mpsc::Receiver<(u32, Result<PreparedProgram, PrepareProgramError>)>,
    /// Woken up after sending on [`Compiler::finished_tx`].
    events_waker: Arc<EventsWaker>,
}

/// Program that must be loaded and compiled.
pub struct ProgramToPrepare {
    /// Identifier chosen by whoever has created this object.
    pub id: u32,
    /// Hash of the program.
    pub hash: [u8; 32],
    /// Where to find the Wasm code of the program.
    pub source: ProgramSource,
    /// Whether the program has already been compiled in the past.
    pub artifact: ProgramArtifact,
    /// Set to `true` when the program is no longer needed.
    pub cancelled: Arc<AtomicBool>,
}

/// See [`ProgramToPrepare::source`].
pub enum ProgramSource {
    /// The Wasm code must be loaded from the disk.
    Disk,
    /// The Wasm code itself.
    Wasm(Vec<u8>),
}

/// See [`ProgramToPrepare::artifact`].
pub enum ProgramArtifact {
    /// The program must be compiled, and no artifact is needed.
    Disabled,
    /// The program must be compiled, and [`PreparedProgram::new_artifact`] must be set.
    Create {
        /// Secret key to use. See the documentation of the module.
        key: [u8; 32],
    },
    /// Use the given artifact. If it isn't valid, equivalent to [`ProgramArtifact::Create`].
    Use {
        /// See [`ProgramArtifact::Create::key`].
        key: [u8; 32],
        /// The artifact. Doesn't need to be trusted.
        artifact: Vec<u8>,
    },
}

/// Program that is ready to be started.
pub struct PreparedProgram {
    /// Public key of the instance, which is randomly generated.
    pub public_key: [u8; 32],
    /// The instance. No interface handler has been registered.
    pub instance: executor::InstanceBuilder<Mmap, Mmap, Mmap>,
    /// Artifact to store, or `None` if it isn't needed or if an existing artifact has been used.
    pub new_artifact: Option<NewArtifact>,
}

/// See [`PreparedProgram::new_artifact`].
pub struct NewArtifact {
    /// Same value as [`ProgramToPrepare::hash`].
    pub program_hash: [u8; 32],
    /// The artifact. See the documentation of the module.
    pub artifact: Vec<u8>,
}

/// Error that can happen when loading and compiling a program.
#[derive(Debug)]
pub enum PrepareProgramError {
    /// The program can't be found on the disk.
    NotFound,
    /// Not enough memory to load the program or to allocate its stack.
    OutOfMemory,
    /// [`ProgramToPrepare::cancelled`] has been set to `true`.
    Cancelled,
    /// Failed to compile the program.
    Compile(executor::ModuleBuilderError),
    /// Failed to instantiate the program.
    Instantiate(executor::InstanceBuilderError),
}

impl fmt::Display for PrepareProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrepareProgramError::NotFound => write!(f, "program not found"),
            PrepareProgramError::OutOfMemory => write!(f, "not enough memory"),
            PrepareProgramError::Cancelled => write!(f, "program no longer needed"),
            PrepareProgramError::Compile(err) => write!(f, "failed to compile: {err}"),
            PrepareProgramError::Instantiate(err) => write!(f, "failed to instantiate: {err}"),
        }
    }
}

impl core::error::Error for PrepareProgramError {}

impl Compiler {
    /// Initializes a new [`Compiler`].
    ///
    /// `events_waker` is woken up every time [`Compiler::next_finished`] has something to return.
    pub fn new(events_waker: Arc<EventsWaker>) -> Self {
        let (finished_tx, finished_rx) = mpsc::channel();
        Compiler {
            finished_tx,
            finished_rx,
            events_waker,
        }
    }

    /// Starts loading and compiling a program in the background.
    ///
    /// If multiple programs are being compiled at the same time, they share the CPU cores.
    ///
    /// `load_from_disk` returns the Wasm code of the program that has the given hash.
    pub fn start(
        &self,
        program: ProgramToPrepare,
        load_from_disk: fn(&[u8; 32]) -> Result<Vec<u8>, PrepareProgramError>,
    ) {
        let id = program.id;
        let finished_tx = self.finished_tx.clone();
        let events_waker = Arc::clone(&self.events_waker);
        let result = std::thread::Builder::new()
            .name(String::from("compiler"))
            .spawn(move || {
                // The threads that this thread creates have the same priority. The programs that are
                // running are given about ten times more CPU time than this thread. It isn't lower,
                // so that programs that use all the CPU cores can't prevent others from starting.
                // SAFETY: `setpriority` doesn't access the memory of this program.
                if let Err(err) = unsafe {
                    // PRIO_PROCESS, which only concerns the current thread if the identifier is 0
                    syscalls::syscall!(syscalls::Sysno::setpriority, 0usize, 0usize, 10usize)
                } {
                    println!("setpriority failed: {err}");
                }
                let outcome = prepare_program(program, load_from_disk);
                // Fails if the `Compiler` has been destroyed, in which case nobody is interested.
                let _ = finished_tx.send((id, outcome));
                alloc::task::Wake::wake(events_waker);
            });
        if let Err(err) = result {
            println!("Failed to create a thread: {err}");
            // Can't fail, as `self` contains the receiver.
            let _ = self
                .finished_tx
                .send((id, Err(PrepareProgramError::OutOfMemory)));
            alloc::task::Wake::wake_by_ref(&self.events_waker);
        }
    }

    /// Returns the identifier and the outcome of a program passed to [`Compiler::start`] that has
    /// finished, or `None` if there isn't any. The programs don't necessarily finish in the order
    /// in which they have been started.
    #[inline]
    pub fn next_finished(&self) -> Option<(u32, Result<PreparedProgram, PrepareProgramError>)> {
        self.finished_rx.try_recv().ok()
    }
}

/// Loads and compiles the given program, and allocates everything that it needs in order to run.
/// Uses all the CPU cores, but only returns once everything is finished.
///
/// If the program supports it, the instance has one thread per CPU core.
///
/// The keys found in [`ProgramToPrepare::artifact`] must be secret, and must have been generated during
/// this execution of `init`. See the documentation of the module.
///
/// # Panic
///
/// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that this
/// program runs on.
pub fn prepare_program(
    program: ProgramToPrepare,
    load_from_disk: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, PrepareProgramError>,
) -> Result<PreparedProgram, PrepareProgramError> {
    let wasm = match program.source {
        ProgramSource::Disk => load_from_disk(&program.hash)?,
        ProgramSource::Wasm(wasm) => wasm,
    };
    let num_cores = std::thread::available_parallelism().map_or(1, NonZero::get);

    let mut compilation = executor::ModuleBuilder::new(&wasm, Mmap::read_write_exec())
        .prepare()
        .map_err(PrepareProgramError::Compile)?;
    let (key, existing_artifact) = match program.artifact {
        ProgramArtifact::Disabled => (None, None),
        ProgramArtifact::Create { key } => (Some(key), None),
        ProgramArtifact::Use { key, artifact } => (Some(key), Some(artifact)),
    };
    let mut is_imported = false;
    if let (Some(key), Some(artifact)) = (&key, existing_artifact) {
        if let Some((hash, code)) = artifact.split_first_chunk::<32>()
            // This comparison takes a constant time.
            && authenticate_artifact(key, &wasm, code) == *hash
        {
            // SAFETY: only this function knows how to calculate this hash, as the key is secret and
            // is different every time that `init` starts. The code has thus been returned below by
            // `export_code`, for this Wasm code.
            unsafe { compilation.import_code(code) };
            is_imported = true;
        } else {
            println!("Compiling a program again, as its compilation artifact has been altered");
        }
    }
    if !is_imported {
        std::thread::scope(|scope| {
            // Creating many threads isn't worth it for small programs.
            for _ in 0..num_cores.min(compilation.functions_size().div_ceil(16384)) {
                let result = std::thread::Builder::new()
                    .name(String::from("compiler"))
                    .spawn_scoped(scope, || {
                        let _cache = ThreadCache::enable();
                        let mut buffers = executor::low_level_vm::CompilationBuffers::new();
                        while !program.cancelled.load(Ordering::Relaxed)
                            && compilation.compile_next(&mut buffers)
                        {}
                    });
                // The functions are compiled below if no thread could be created.
                if let Err(err) = result {
                    println!("Failed to create a thread: {err}");
                    break;
                }
            }
        });
    }
    if program.cancelled.load(Ordering::Relaxed) {
        return Err(PrepareProgramError::Cancelled);
    }
    let new_artifact = if let Some(key) = key
        && !is_imported
        // `None` if the compilation has failed, in which case `finish` returns the error.
        && let Some(code) = compilation.export_code()
    {
        let mut artifact = Vec::with_capacity(32 + code.len());
        artifact.extend_from_slice(authenticate_artifact(&key, &wasm, &code).as_bytes());
        artifact.extend_from_slice(&code);
        Some(NewArtifact {
            program_hash: program.hash,
            artifact,
        })
    } else {
        None
    };
    let module = compilation.finish().map_err(PrepareProgramError::Compile)?;

    // The program is going to be run by other CPU cores than the one that has written the compiled
    // code. Make sure that they don't execute stale instructions. See the documentation of
    // `ModuleCompilation::finish`.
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
        num_cores
    } else {
        1
    };
    // Each thread has a Wasm stack of 1 MiB.
    let mut stacks = Vec::with_capacity(num_threads);
    for _ in 0..num_threads {
        let mut stack = Vec::new_in(Mmap::read_write());
        stack
            .try_reserve_exact(131_072)
            .map_err(|_| PrepareProgramError::OutOfMemory)?;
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
    )
    .map_err(PrepareProgramError::Instantiate)?;
    for stack in stacks {
        instance
            .add_thread(stack)
            .map_err(PrepareProgramError::Instantiate)?;
    }
    Ok(PreparedProgram {
        public_key,
        instance,
        new_artifact,
    })
}

/// Calculates the hash found at the start of an artifact. See the documentation of the module.
fn authenticate_artifact(key: &[u8; 32], wasm: &[u8], code: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(blake3::hash(wasm).as_bytes());
    hasher.update(code);
    hasher.finalize()
}
