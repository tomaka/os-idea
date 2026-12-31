//! Loads and compiles programs in the background.
//!
//! Compiling a program uses all the CPU cores, but at a low priority, so that the programs that are
//! already running and the rest of `init` aren't slowed down noticeably.

use crate::{
    alloc_cache::ThreadCache,
    alloc_mmap::Mmap,
    memory_budget::{Limited, MemoryBudget},
    wakers::EventsWaker,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    alloc::Allocator,
    fmt,
    num::NonZero,
    sync::atomic::{AtomicBool, Ordering},
};
use std::{alloc::System, sync::mpsc};

/// Loads and compiles programs in the background.
pub struct Compiler {
    /// Where the threads send the identifier and the outcome of each program.
    finished_tx: mpsc::Sender<(u32, Result<PreparedProgram, PrepareProgramError>)>,
    /// Receiving side of [`Compiler::finished_tx`].
    finished_rx: mpsc::Receiver<(u32, Result<PreparedProgram, PrepareProgramError>)>,
    /// Woken up after sending on [`Compiler::finished_tx`].
    events_waker: Arc<EventsWaker>,
    /// Memory that the programs and their compilation can use.
    memory_budget: Arc<MemoryBudget>,
    /// Where the memory used by the compilation comes from.
    compilation_allocator: &'static (dyn Allocator + Sync),
}

/// Program that must be loaded and compiled.
pub struct ProgramToPrepare {
    /// Identifier chosen by whoever has created this object.
    pub id: u32,
    /// Where to find the Wasm code of the program.
    pub source: ProgramSource,
    /// Set to `true` when the program is no longer needed.
    pub cancelled: Arc<AtomicBool>,
}

/// See [`ProgramToPrepare::source`].
pub enum ProgramSource {
    /// The Wasm code must be loaded from the disk, and has the given hash.
    Disk([u8; 32]),
    /// The Wasm code itself.
    Wasm(Vec<u8>),
}

/// Program that is ready to be started.
pub struct PreparedProgram {
    /// Public key of the instance, which is randomly generated.
    pub public_key: [u8; 32],
    /// The instance. No interface handler has been registered.
    pub instance: executor::InstanceBuilder<Limited<Mmap>, Limited<Mmap>, Limited<Mmap>>,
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
    ///
    /// `memory_budget` limits the memory used by the programs and by their compilation.
    pub fn new(events_waker: Arc<EventsWaker>, memory_budget: Arc<MemoryBudget>) -> Self {
        let (finished_tx, finished_rx) = mpsc::channel();
        Compiler {
            finished_tx,
            finished_rx,
            events_waker,
            // The memory might be freed by any thread at any time, and the allocator must thus never be
            // destroyed.
            compilation_allocator: Box::leak(Box::new(Limited::compilation(
                System,
                Arc::clone(&memory_budget),
            ))),
            memory_budget,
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
        let memory_budget = Arc::clone(&self.memory_budget);
        let compilation_allocator = self.compilation_allocator;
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
                let outcome = prepare_program(
                    program,
                    load_from_disk,
                    &memory_budget,
                    compilation_allocator,
                );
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
/// The functions are compiled with the memory of `compilation_allocator`. `memory_budget` must be
/// the one that this allocator uses.
///
/// If the program supports it, the instance has one thread per CPU core.
///
/// # Panic
///
/// Panics if the kernel fails to provide random bytes, which can't happen on the kernels that this
/// program runs on.
pub fn prepare_program(
    program: ProgramToPrepare,
    load_from_disk: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, PrepareProgramError>,
    memory_budget: &Arc<MemoryBudget>,
    compilation_allocator: &'static (dyn Allocator + Sync),
) -> Result<PreparedProgram, PrepareProgramError> {
    let wasm = match program.source {
        ProgramSource::Disk(hash) => load_from_disk(&hash)?,
        ProgramSource::Wasm(wasm) => wasm,
    };
    let num_cores = std::thread::available_parallelism().map_or(1, NonZero::get);

    let compilation = executor::ModuleBuilder::new(
        &wasm,
        Limited::programs(Mmap::read_write_exec(), Arc::clone(memory_budget)),
    )
    .prepare()
    .map_err(PrepareProgramError::Compile)?;
    std::thread::scope(|scope| {
        // Creating many threads isn't worth it for small programs.
        for _ in 0..num_cores.min(compilation.functions_size().div_ceil(16384)) {
            let result = std::thread::Builder::new()
                .name(String::from("compiler"))
                .spawn_scoped(scope, || {
                    let cache = ThreadCache::enable(compilation_allocator);
                    let mut buffers = executor::low_level_vm::CompilationBuffers::new();
                    while !program.cancelled.load(Ordering::Relaxed) {
                        // If another thread compiles this function in the meantime, the one compiled
                        // below isn't larger.
                        let _reservation = memory_budget.reserve_compilation(
                            compilation.next_function_size(),
                            || {
                                // Memory kept while waiting would prevent the other threads from
                                // compiling functions at the same time.
                                buffers = executor::low_level_vm::CompilationBuffers::new();
                                cache.clear();
                            },
                        );
                        if !compilation.compile_next(&mut buffers) {
                            break;
                        }
                    }
                });
            // The functions are compiled below if no thread could be created.
            if let Err(err) = result {
                println!("Failed to create a thread: {err}");
                break;
            }
        }
    });
    if program.cancelled.load(Ordering::Relaxed) {
        return Err(PrepareProgramError::Cancelled);
    }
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
        let mut stack = Vec::new_in(Limited::programs(
            Mmap::read_write(),
            Arc::clone(memory_budget),
        ));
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
            // TODO: as this size says nothing about how much memory is used, it isn't counted; a
            // program with multiple threads can thus still use all the memory of the machine
            Limited::not_counted(Mmap::read_write_no_reserve())
        } else {
            Limited::programs(Mmap::read_write(), Arc::clone(memory_budget))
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
    })
}
