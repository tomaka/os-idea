//! Collection of Wasm instances and scheduling of their execution.
//!
//! Each instance consists in one or more threads, which share the same memory and the same queue of
//! messages. The [`Executor`] holds a queue of threads that are ready to execute. Threads are added
//! to it with [`InstanceBuilder::build`], and [`Executor::run`] pops a thread from the queue
//! and runs it until it parks itself. Nothing ever interrupts a thread that doesn't park itself.
//!
//! In order to use multiple CPU cores, call [`Executor::run_thread`] in a loop on each of them. The
//! events that the host must handle are then obtained with [`Executor::next_event`].
//!
//! Programs that don't run in the executor, called external programs, can be registered with
//! [`Executor::register_external_program`]. Instances exchange messages with them the same way
//! as with other instances.
//!
//! This crate is `#![no_std]`, and neither it nor its dependencies interact with the operating
//! system. All the memory used by the Wasm instances is obtained from the allocators passed by
//! the user.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod low_level_vm;

mod test_alloc_mmap;
mod tests;

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    alloc::Allocator,
    fmt,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    task::Waker,
    time::Duration,
};
use program_mailbox::{Delivery, DeliveryKind};

/// Queue of threads of Wasm instances that are ready to execute.
pub struct Executor<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Threads that are ready to unpark, alongside with what to do when unparking them.
    /// [`Executor::threads_waker`] must be woken up after pushing to this queue.
    ready: crossbeam_queue::SegQueue<ReadyThread<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// See [`ExecutorBuilder::set_threads_waker`].
    threads_waker: Waker,
    /// Interfaces implemented natively by the host, with the public key of their handler. See
    /// [`ExecutorBuilder::register_native_interface`].
    native_interfaces: hashbrown::HashMap<[u8; 32], [u8; 32], fnv::FnvBuildHasher>,
    /// Events that must be returned by [`Executor::next_event`]. Never [`RunOutcome::Idle`] nor
    /// [`RunOutcome::Ran`]. [`Executor::events_waker`] must be woken up after pushing to this queue.
    host_events: crossbeam_queue::SegQueue<RunOutcome>,
    /// See [`ExecutorBuilder::set_events_waker`].
    events_waker: Waker,
    /// See [`ExecutorBuilder::set_clock`].
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Mailbox containing each [`AtomicWaiter`] whose [`AtomicWaiter::timeout`] is `Some`, indexed
    /// by the value of this field. Entries are inserted while the lock of this mailbox is held. An
    /// entry can be missing for a short time while its [`AtomicWaiter`] is being woken up, and can
    /// remain for a short time after the mailbox has been destroyed.
    ///
    /// This lock can be locked while the one of a [`Mailbox`] is held, but not the other way
    /// around.
    // TODO: do better than a spin::Mutex
    timeouts:
        spin::Mutex<BTreeMap<(Duration, u64), Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>>,
    /// Value that makes the next key of [`Executor::timeouts`] unique.
    next_timeout_id: AtomicU64,
    /// Mailbox of each instance that hasn't been destroyed yet and of each external program,
    /// indexed by public key.
    ///
    /// If both this lock and the one of [`Executor::external_programs`] are held at the same
    /// time, this one must be locked first. The lock of a [`Mailbox`] must always be locked after
    /// these two, and the locks of two different [`Mailbox`]es must never be held at the same time.
    // TODO: do better than a spin::Mutex
    mailboxes: spin::Mutex<
        hashbrown::HashMap<
            [u8; 32],
            Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
            fnv::FnvBuildHasher,
        >,
    >,
    /// Programs registered with [`Executor::register_external_program`], indexed by public key.
    // TODO: do better than a spin::Mutex
    external_programs: spin::Mutex<
        hashbrown::HashMap<
            [u8; 32],
            ExternalProgram<TCodeAlloc, TStackAlloc, TMemAlloc>,
            fnv::FnvBuildHasher,
        >,
    >,
}

/// Prototype for an [`Executor`].
pub struct ExecutorBuilder {
    /// See [`Executor::native_interfaces`].
    native_interfaces: hashbrown::HashMap<[u8; 32], [u8; 32], fnv::FnvBuildHasher>,
    /// See [`ExecutorBuilder::set_threads_waker`].
    threads_waker: Waker,
    /// See [`ExecutorBuilder::set_events_waker`].
    events_waker: Waker,
    /// See [`ExecutorBuilder::set_clock`].
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
}

impl ExecutorBuilder {
    /// Initializes a new builder. Initially, no interface is implemented natively, and the clock
    /// always returns zero.
    #[inline]
    pub fn new() -> Self {
        ExecutorBuilder {
            native_interfaces: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
            threads_waker: Waker::noop().clone(),
            events_waker: Waker::noop().clone(),
            clock: Box::new(|| Duration::ZERO),
        }
    }

    /// Sets the [`Waker`] that is woken up every time a thread becomes ready to be run by
    /// [`Executor::run_thread`]. It is woken up once per thread.
    ///
    /// The waker can be woken up while locks of the executor are held, and must thus not call any
    /// method of the [`Executor`].
    #[inline]
    pub fn set_threads_waker(&mut self, waker: Waker) {
        self.threads_waker = waker;
    }

    /// Sets the [`Waker`] that is woken up every time an event is ready to be returned by
    /// [`Executor::next_event`], and every time the duration that [`Executor::wake_timed_out`] has
    /// returned might have become too long. The restrictions are the same as for
    /// [`ExecutorBuilder::set_threads_waker`].
    #[inline]
    pub fn set_events_waker(&mut self, waker: Waker) {
        self.events_waker = waker;
    }

    /// Sets the function that returns the current time, used for the timeouts of the
    /// `memory.atomic.wait32` and `memory.atomic.wait64` instructions. The origin is arbitrary, but
    /// the value must never decrease, including between two CPU cores.
    ///
    /// The restrictions are the same as for [`ExecutorBuilder::set_threads_waker`]. If no clock is
    /// set, only timeouts of zero elapse.
    #[inline]
    pub fn set_clock(&mut self, clock: Box<dyn Fn() -> Duration + Send + Sync>) {
        self.clock = clock;
    }

    /// Registers the given interface as being implemented natively by the host, for all the
    /// instances of the executor that don't have another handler for this interface. See
    /// [`InstanceBuilder::register_interface_handler`].
    ///
    /// `handler_public_key` is the public key of the handler of the interface, reported to
    /// instances as the sender of the responses passed to [`Executor::respond_native`]. A
    /// handler can implement multiple interfaces, in which case they are registered with the
    /// same public key. The public key of a handler can't be used by any instance.
    ///
    /// Returns an error, and does nothing, if the interface is already registered.
    pub fn register_native_interface(
        &mut self,
        interface: [u8; 32],
        handler_public_key: [u8; 32],
    ) -> Result<(), RegisterNativeInterfaceError> {
        if self.native_interfaces.contains_key(&interface) {
            return Err(RegisterNativeInterfaceError::AlreadyRegistered);
        }
        self.native_interfaces.insert(interface, handler_public_key);
        Ok(())
    }

    /// Builds the [`Executor`]. It initially doesn't contain any instance.
    #[inline]
    pub fn build<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>(
        self,
    ) -> Executor<TCodeAlloc, TStackAlloc, TMemAlloc> {
        Executor {
            ready: crossbeam_queue::SegQueue::new(),
            threads_waker: self.threads_waker,
            native_interfaces: self.native_interfaces,
            host_events: crossbeam_queue::SegQueue::new(),
            events_waker: self.events_waker,
            clock: self.clock,
            timeouts: spin::Mutex::new(BTreeMap::new()),
            next_timeout_id: AtomicU64::new(0),
            mailboxes: spin::Mutex::new(hashbrown::HashMap::with_hasher(
                fnv::FnvBuildHasher::default(),
            )),
            external_programs: spin::Mutex::new(hashbrown::HashMap::with_hasher(
                fnv::FnvBuildHasher::default(),
            )),
        }
    }
}

/// Error that can happen in [`ExecutorBuilder::register_native_interface`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterNativeInterfaceError {
    /// The interface is already registered.
    AlreadyRegistered,
}

impl fmt::Display for RegisterNativeInterfaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegisterNativeInterfaceError::AlreadyRegistered => {
                write!(f, "interface already implemented natively")
            }
        }
    }
}

/// Entry in [`Executor::ready`].
struct ReadyThread<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The thread ready to unpark. If its instance is being destroyed, the thread must be destroyed
    /// instead of being run.
    thread: Thread<TCodeAlloc, TStackAlloc, TMemAlloc>,
    /// How to unpark the thread.
    status: ReadyStatus,
}

/// How to unpark a thread in [`Executor::ready`].
enum ReadyStatus {
    /// The thread has never been executed. The `main` function must be called.
    NotStarted {
        /// Identifier to pass as parameter to `main`, or `None` if the memory of the instance
        /// isn't shared.
        thread_id: Option<u32>,
    },
    /// The thread is suspended in a call to an imported function of type
    /// [`ModuleImport::Request`], [`ModuleImport::Notification`], or [`ModuleImport::Respond`],
    /// and the message has been delivered, discarded, or handed to the host. The call must
    /// return.
    MessageDelivered,
    /// The thread is suspended in a `memory.atomic.wait32` or `memory.atomic.wait64` instruction,
    /// which must return the given value: 0 if the thread has been woken up by a
    /// `memory.atomic.notify` instruction, or 2 if the timeout has elapsed.
    AtomicWaitEnded { result: i32 },
    /// The thread is suspended in a call to an imported function of type
    /// [`ModuleImport::WaitForMessage`], [`ModuleImport::WaitForResponse`], or
    /// [`ModuleImport::WaitForInterfaceMessage`], and must check whether [`MailboxState::queue`]
    /// contains a message that matches the filter. There might be none, if another thread of the
    /// same instance has received the message in the meantime.
    WaitingForMessage(MessageWait),
}

/// Parameters of a call to an imported function of type [`ModuleImport::WaitForMessage`],
/// [`ModuleImport::WaitForResponse`], or [`ModuleImport::WaitForInterfaceMessage`].
#[derive(Debug, Clone, Copy)]
struct MessageWait {
    /// Messages that the thread is waiting for.
    filter: MessageFilter,
    /// Offset in the linear memory of the instance of the buffer where to write the message.
    buffer_ptr: u32,
    /// Size in bytes of the buffer where to write the message. The range
    /// `buffer_ptr..buffer_ptr + buffer_len` is always within the bounds of the linear memory, as
    /// the linear memory can only grow.
    buffer_len: u32,
}

/// Messages that a thread is waiting for.
#[derive(Debug, Clone, Copy)]
enum MessageFilter {
    /// Any message.
    Any,
    /// Response to the request sent with the given identifier, or
    /// [`DeliveryKind::HandlerTerminated`] if this request has failed.
    Response { id: u32 },
    /// Notifications and requests sent on the given interface, and creation and termination of the
    /// users of this interface.
    Interface { interface: [u8; 32] },
}

/// Messages waiting to be delivered to an instance or an external program, alongside with the
/// threads of the instance that are parked.
struct Mailbox<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Public key of the instance or external program owning the mailbox.
    public_key: [u8; 32],
    /// Everything that is modified after the creation of the mailbox.
    // TODO: do better than a spin::Mutex
    state: spin::Mutex<MailboxState<TCodeAlloc, TStackAlloc, TMemAlloc>>,
}

/// See [`Mailbox::state`].
struct MailboxState<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Messages waiting to be delivered, in order. Always empty if the owner is
    /// [`MailboxOwner::Destroyed`].
    queue: VecDeque<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Requests delivered to the owner of the mailbox and not answered yet, indexed by public key
    /// of the sender and request identifier. The value contains the mailbox of the sender of each
    /// of these requests, in order of delivery, as a sender can use the same identifier multiple
    /// times. Never contains any empty list. Always empty if the owner is
    /// [`MailboxOwner::Destroyed`].
    pending_responses: hashbrown::HashMap<
        ([u8; 32], u32),
        VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
        fnv::FnvBuildHasher,
    >,
    /// Instance or external program owning the mailbox.
    owner: MailboxOwner<TCodeAlloc, TStackAlloc, TMemAlloc>,
}

/// See [`MailboxState::owner`].
enum MailboxOwner<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The mailbox is owned by an instance. The threads that aren't in the lists below are either
    /// in [`Executor::ready`], or being executed, or suspended sending a message that hasn't been
    /// received yet, in which case they are in the [`DeliverySource::Thread`] of this message, or
    /// have returned from their `main` function.
    Instance {
        /// Threads that are waiting for a message, ordered by when they have started waiting.
        /// [`MailboxState::queue`] never contains any message that matches the filter of one of
        /// these threads, except for messages that didn't fit in the buffer of another thread.
        message_waiters: VecDeque<(Thread<TCodeAlloc, TStackAlloc, TMemAlloc>, MessageWait)>,
        /// Threads suspended in a `memory.atomic.wait32` or `memory.atomic.wait64` instruction,
        /// ordered by when they have started waiting.
        // TODO: finding the threads to notify is `O(n)`; this only matters if there are many cores
        atomic_waiters: VecDeque<AtomicWaiter<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    },
    /// The mailbox is owned by an external program.
    External {
        /// `true` if [`RunOutcome::ExternalMessageReady`] must be generated when a message is
        /// pushed to [`MailboxState::queue`].
        notify: bool,
    },
    /// The instance or external program owning the mailbox no longer exists, or is an instance
    /// whose remaining threads must be destroyed instead of being run. Messages sent to it must be
    /// discarded, and requests must fail. This state is final.
    Destroyed,
}

/// Thread suspended in a `memory.atomic.wait32` or `memory.atomic.wait64` instruction.
struct AtomicWaiter<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The suspended thread.
    thread: Thread<TCodeAlloc, TStackAlloc, TMemAlloc>,
    /// Address that the thread is waiting on.
    address: u32,
    /// Key in [`Executor::timeouts`], or `None` if the thread waits forever. Contains the value of
    /// the clock when the timeout elapses, and a unique identifier.
    timeout: Option<(Duration, u64)>,
}

/// Entry in [`MailboxState::queue`].
struct PendingDelivery<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Where the message comes from.
    source: DeliverySource<TCodeAlloc, TStackAlloc, TMemAlloc>,
    /// Kind of message.
    kind: DeliveryKind,
}

/// See [`PendingDelivery::source`].
enum DeliverySource<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The message is a request or a notification that has been sent by a thread of an instance.
    Thread {
        /// Thread that has sent the message. Suspended in a call to an imported function of
        /// type [`ModuleImport::Request`] or [`ModuleImport::Notification`].
        thread: Thread<TCodeAlloc, TStackAlloc, TMemAlloc>,
        /// Where the message is.
        message: ThreadMessage,
    },
    /// The message has been passed to [`Executor::send_external_message`].
    External {
        /// Mailbox of the external program that has sent the message.
        sender: Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        /// The message.
        message: Vec<u8>,
    },
    /// The message has been passed to [`Executor::respond_native`], or is a copy of a message
    /// sent with [`ModuleImport::Respond`], or has been generated by the executor itself.
    Host {
        /// Public key reported as the sender of the message. For messages passed to
        /// [`Executor::respond_native`], this is the public key of the handler of the interface
        /// implemented natively the message has been sent on. For messages sent with
        /// [`ModuleImport::Respond`], this is the public key of the instance that has answered. For
        /// [`DeliveryKind::HandlerTerminated`], this is the public key of the instance that the
        /// request was sent to. For
        /// [`DeliveryKind::UserConnected`] and [`DeliveryKind::UserTerminated`], this is the
        /// public key of the user.
        sender_public_key: [u8; 32],
        /// The message.
        message: Vec<u8>,
    },
}

/// Message sent by a thread. See [`DeliverySource::Thread`].
enum ThreadMessage {
    /// The message is in the linear memory of the thread, which isn't shared, and thus can't be
    /// modified while the thread is suspended.
    InMemory {
        /// Offset in the linear memory of the buffer containing the message.
        buffer_ptr: u32,
        /// Size in bytes of the buffer containing the message. The range
        /// `buffer_ptr..buffer_ptr + buffer_len` is always within the bounds of the linear
        /// memory, as the linear memory can only grow.
        buffer_len: u32,
    },
    /// Copy of the message, as the other threads might modify the linear memory.
    Copied(Vec<u8>),
}

/// Program registered with [`Executor::register_external_program`].
struct ExternalProgram<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Interfaces that the external program uses, in no particular order and without duplicates.
    used_interfaces: Vec<[u8; 32]>,
    /// Mailbox of the instance or external program handling each interface used by the external
    /// program, indexed by interface. Doesn't contain the interfaces that are handled by their
    /// native implementation.
    interface_handlers: hashbrown::HashMap<
        [u8; 32],
        Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        fnv::FnvBuildHasher,
    >,
    /// Messages waiting to be delivered to the external program.
    mailbox: Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
}

/// Thread of an instance.
struct Thread<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The low-level instance. If the instance has multiple threads, they share their memory.
    vm: low_level_vm::Instance<
        Arc<low_level_vm::Module<TCodeAlloc>>,
        TCodeAlloc,
        TStackAlloc,
        TMemAlloc,
    >,
    /// Instance that the thread belongs to.
    instance: Arc<Instance<TCodeAlloc, TStackAlloc, TMemAlloc>>,
}

/// Instantiated [`Module`]. Shared between all its threads.
struct Instance<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Imported functions of the module, ordered by import index. See [`Module::imports`].
    imports: Arc<[ModuleImport]>,
    /// See [`Module::used_interfaces`].
    used_interfaces: Arc<[[u8; 32]]>,
    /// Mailbox of the instance or external program handling each interface used by the module,
    /// indexed by interface. Doesn't contain the interfaces that are handled by their native
    /// implementation. All the other interfaces used by the module are in this list, which is
    /// checked by [`InstanceBuilder::build`].
    interface_handlers: hashbrown::HashMap<
        [u8; 32],
        Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        fnv::FnvBuildHasher,
    >,
    /// Messages waiting to be delivered to this instance, and parked threads.
    mailbox: Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Number of threads that haven't been destroyed yet.
    num_threads: AtomicUsize,
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    Executor<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Equivalent to calling [`Executor::next_event`], then, if there is no event,
    /// [`Executor::run_thread`], then [`Executor::next_event`] again.
    ///
    /// Returns [`RunOutcome::Ran`] if a thread has been run and there is no event, or
    /// [`RunOutcome::Idle`] if there is no event and no thread is ready.
    pub fn run(&self) -> RunOutcome {
        if let Some(event) = self.next_event() {
            return event;
        }
        if !self.run_thread() {
            return RunOutcome::Idle;
        }
        self.next_event().unwrap_or(RunOutcome::Ran)
    }

    /// Returns the next event that the host must handle, if any. Never returns
    /// [`RunOutcome::Idle`] nor [`RunOutcome::Ran`].
    ///
    /// The events that concern a given instance or external program are returned in the order in
    /// which they have happened. If [`Executor::next_event`] or [`Executor::run`] are called by
    /// multiple CPU cores at the same time, the host is responsible for preserving this order.
    #[inline]
    pub fn next_event(&self) -> Option<RunOutcome> {
        self.host_events.pop()
    }

    /// Marks as ready the threads that are suspended in a `memory.atomic.wait32` or
    /// `memory.atomic.wait64` instruction whose timeout has elapsed.
    ///
    /// Returns the duration after which this function must be called again, or `None` if no thread
    /// is waiting with a timeout. If a thread starts waiting with a shorter timeout in the
    /// meantime, the waker passed to [`ExecutorBuilder::set_events_waker`] is woken up, and this
    /// function must be called again as well.
    pub fn wake_timed_out(&self) -> Option<Duration> {
        let now = (self.clock)();
        loop {
            // The lock is released at the end of the block, before locking the mailbox.
            let (timeout, mailbox) = {
                let mut timeouts = self.timeouts.lock();
                let entry = timeouts.first_entry()?;
                if entry.key().0 > now {
                    return Some(entry.key().0 - now);
                }
                entry.remove_entry()
            };

            let Some(mailbox) = mailbox.upgrade() else {
                continue;
            };
            // The thread might have been notified or its instance terminated since the lock has been
            // released, in which case there is nothing to do.
            if let MailboxOwner::Instance { atomic_waiters, .. } = &mut mailbox.state.lock().owner
                && let Some(index) = atomic_waiters
                    .iter()
                    .position(|waiter| waiter.timeout == Some(timeout))
            {
                let Some(waiter) = atomic_waiters.remove(index) else {
                    unreachable!()
                };
                self.ready.push(ReadyThread {
                    thread: waiter.thread,
                    status: ReadyStatus::AtomicWaitEnded { result: 2 },
                });
                self.threads_waker.wake_by_ref();
            }
        }
    }

    /// Pops a thread from the queue of threads that are ready, and runs it until it parks itself,
    /// sends a message, returns from its `main` function, or fails.
    ///
    /// When a thread returns from its `main` function, only this thread is destroyed. The instance
    /// is destroyed once all its threads have returned. When a thread fails, the whole instance is
    /// destroyed.
    ///
    /// If the instance of the thread is being destroyed, either because another thread has failed or
    /// because [`Executor::terminate_instance`] has been called, the thread is destroyed without
    /// being run.
    ///
    /// Returns `false` if no thread is ready. Threads become ready again when a message is
    /// delivered to them, which includes calls to [`Executor::respond_native`], when another
    /// thread notifies them, or when [`Executor::wake_timed_out`] is called. See [`ExecutorBuilder::set_threads_waker`].
    ///
    /// This function can be called by multiple CPU cores at the same time, in which case they run
    /// different threads. [`low_level_vm::Compilation::finish`] describes what is necessary in order for
    /// a CPU core to run a module that has been compiled by another one.
    pub fn run_thread(&self) -> bool {
        let Some(ReadyThread { mut thread, status }) = self.ready.pop() else {
            return false;
        };

        let must_terminate = matches!(
            thread.instance.mailbox.state.lock().owner,
            MailboxOwner::Destroyed
        );
        if must_terminate {
            self.destroy_thread(thread);
            return true;
        }

        let mut outcome = match status {
            ReadyStatus::NotStarted { thread_id: None } => thread.vm.call("main", &[]),
            ReadyStatus::NotStarted {
                thread_id: Some(thread_id),
            } => thread
                .vm
                .call("main", &[low_level_vm::Value::I32(thread_id.cast_signed())]),
            ReadyStatus::MessageDelivered => thread.vm.resume(None),
            ReadyStatus::AtomicWaitEnded { result } => {
                thread.vm.resume(Some(low_level_vm::Value::I32(result)))
            }
            ReadyStatus::WaitingForMessage(wait) => {
                let Some((unparked, message_len)) = self.receive(thread, wait) else {
                    return true;
                };
                thread = unparked;
                thread
                    .vm
                    .resume(Some(low_level_vm::Value::I32(message_len.cast_signed())))
            }
        };

        loop {
            match outcome {
                // TODO: report the error somehow
                Err(_) => break,
                Ok(low_level_vm::RunOutcome::Return(_)) => {
                    self.destroy_thread(thread);
                    return true;
                }
                Ok(low_level_vm::RunOutcome::MemoryGrow { delta }) => {
                    let result = match thread.vm.grow_memory(delta) {
                        // The number of pages is at most 65536, and thus always fits in an `i32`.
                        Some(old_pages) => {
                            i32::try_from(old_pages).unwrap_or_else(|_| unreachable!())
                        }
                        None => -1,
                    };
                    outcome = thread.vm.resume(Some(low_level_vm::Value::I32(result)));
                }
                Ok(low_level_vm::RunOutcome::AtomicWait {
                    address,
                    expected,
                    timeout,
                }) => {
                    let instance = Arc::clone(&thread.instance);
                    let mut state = instance.mailbox.state.lock();
                    // The value must be read while the lock is held, as otherwise another thread
                    // could modify it and execute `memory.atomic.notify` before this thread is
                    // added to the list.
                    // The low-level VM only reports valid addresses.
                    let Some(value) = thread.vm.atomic_load(address, expected) else {
                        unreachable!()
                    };
                    if value != expected || timeout == 0 {
                        drop(state);
                        let result = if value != expected { 1 } else { 2 };
                        outcome = thread.vm.resume(Some(low_level_vm::Value::I32(result)));
                        continue;
                    }
                    let MailboxOwner::Instance { atomic_waiters, .. } = &mut state.owner else {
                        drop(state);
                        self.destroy_thread(thread);
                        return true;
                    };
                    // A negative timeout means that the thread waits forever.
                    let timeout = u64::try_from(timeout).ok().map(|timeout| {
                        (
                            (self.clock)().saturating_add(Duration::from_nanos(timeout)),
                            self.next_timeout_id.fetch_add(1, Ordering::Relaxed),
                        )
                    });
                    atomic_waiters.push_back(AtomicWaiter {
                        thread,
                        address,
                        timeout,
                    });
                    if let Some(timeout) = timeout {
                        let mut timeouts = self.timeouts.lock();
                        timeouts.insert(timeout, Arc::downgrade(&instance.mailbox));
                        if timeouts
                            .first_key_value()
                            .is_some_and(|(first, _)| *first == timeout)
                        {
                            self.events_waker.wake_by_ref();
                        }
                    }
                    return true;
                }
                Ok(low_level_vm::RunOutcome::AtomicNotify { address, count }) => {
                    let mut num_notified = 0u32;
                    if let MailboxOwner::Instance { atomic_waiters, .. } =
                        &mut thread.instance.mailbox.state.lock().owner
                    {
                        while num_notified < count
                            && let Some(index) = atomic_waiters
                                .iter()
                                .position(|waiter| waiter.address == address)
                        {
                            let Some(waiter) = atomic_waiters.remove(index) else {
                                unreachable!()
                            };
                            if let Some(timeout) = waiter.timeout {
                                self.timeouts.lock().remove(&timeout);
                            }
                            self.ready.push(ReadyThread {
                                thread: waiter.thread,
                                status: ReadyStatus::AtomicWaitEnded { result: 0 },
                            });
                            self.threads_waker.wake_by_ref();
                            num_notified += 1;
                        }
                    }
                    outcome = thread
                        .vm
                        .resume(Some(low_level_vm::Value::I32(num_notified.cast_signed())));
                }
                Ok(low_level_vm::RunOutcome::ImportCall { import, args }) => {
                    // The low-level VM only reports imports that exist in the module, and
                    // `imports` contains all the imports of the module.
                    let import = usize::try_from(import)
                        .ok()
                        .and_then(|import| thread.instance.imports.get(import))
                        .copied()
                        .unwrap_or_else(|| unreachable!());
                    // The parameters of all the imports are only `i32`s and end with a pointer
                    // and a length, which has been checked when building the module.
                    let [
                        ref extra_args @ ..,
                        low_level_vm::Value::I32(buffer_ptr),
                        low_level_vm::Value::I32(buffer_len),
                    ] = args[..]
                    else {
                        unreachable!()
                    };
                    let buffer_ptr = buffer_ptr.cast_unsigned();
                    let buffer_len = buffer_len.cast_unsigned();

                    match import {
                        ModuleImport::Request { interface }
                        | ModuleImport::Notification { interface } => {
                            // TODO: report the error somehow
                            let Some(message) = thread.vm.read_memory(buffer_ptr, buffer_len)
                            else {
                                break;
                            };
                            let id = match *extra_args {
                                [low_level_vm::Value::I32(id)] => Some(id.cast_unsigned()),
                                [] => None,
                                _ => unreachable!(),
                            };

                            let Some(handler) = thread
                                .instance
                                .interface_handlers
                                .get(&interface)
                                .map(Arc::clone)
                            else {
                                // The interface is implemented natively.
                                let sender = thread.instance.mailbox.public_key;
                                let message = message.into_owned();
                                self.host_events.push(match id {
                                    Some(id) => RunOutcome::NativeRequest {
                                        interface,
                                        sender,
                                        id,
                                        message,
                                    },
                                    None => RunOutcome::NativeNotification {
                                        interface,
                                        sender,
                                        message,
                                    },
                                });
                                self.events_waker.wake_by_ref();
                                self.ready.push(ReadyThread {
                                    thread,
                                    status: ReadyStatus::MessageDelivered,
                                });
                                self.threads_waker.wake_by_ref();
                                return true;
                            };

                            let message = match message {
                                Cow::Borrowed(_) => ThreadMessage::InMemory {
                                    buffer_ptr,
                                    buffer_len,
                                },
                                Cow::Owned(message) => ThreadMessage::Copied(message),
                            };
                            self.deliver(
                                &handler,
                                PendingDelivery {
                                    source: DeliverySource::Thread { thread, message },
                                    kind: match id {
                                        Some(id) => DeliveryKind::Request { interface, id },
                                        None => DeliveryKind::Notification { interface },
                                    },
                                },
                            );
                            return true;
                        }
                        ModuleImport::Respond => {
                            let [
                                low_level_vm::Value::I32(requester_ptr),
                                low_level_vm::Value::I32(id),
                            ] = *extra_args
                            else {
                                unreachable!()
                            };
                            let id = id.cast_unsigned();
                            // The response is copied, so that the thread doesn't have to wait for
                            // the requester to receive it. Otherwise, the two instances would wait
                            // for each other if the requester is itself suspended sending another
                            // message to this instance.
                            // TODO: report the error somehow
                            let (Some(response), Some(requester)) = (
                                thread.vm.read_memory(buffer_ptr, buffer_len),
                                thread.vm.read_memory(requester_ptr.cast_unsigned(), 32),
                            ) else {
                                break;
                            };
                            let response = response.into_owned();
                            let requester = <[u8; 32]>::try_from(&requester[..])
                                .unwrap_or_else(|_| unreachable!());

                            // Only requests that have been delivered and not answered yet can be
                            // answered. The lock is released at the end of the block, before
                            // delivering the response.
                            let mailbox = {
                                let mut state = thread.instance.mailbox.state.lock();
                                let hashbrown::hash_map::Entry::Occupied(mut entry) =
                                    state.pending_responses.entry((requester, id))
                                else {
                                    // TODO: report the error somehow
                                    break;
                                };
                                let mailbox = entry
                                    .get_mut()
                                    .pop_front()
                                    .unwrap_or_else(|| unreachable!());
                                if entry.get().is_empty() {
                                    entry.remove();
                                }
                                mailbox
                            };

                            // If the requester has been destroyed, the response is discarded.
                            if let Some(mailbox) = mailbox.upgrade() {
                                self.deliver(
                                    &mailbox,
                                    PendingDelivery {
                                        source: DeliverySource::Host {
                                            sender_public_key: thread.instance.mailbox.public_key,
                                            message: response,
                                        },
                                        kind: DeliveryKind::Response { id },
                                    },
                                );
                            }
                            self.ready.push(ReadyThread {
                                thread,
                                status: ReadyStatus::MessageDelivered,
                            });
                            self.threads_waker.wake_by_ref();
                            return true;
                        }
                        ModuleImport::WaitForMessage
                        | ModuleImport::WaitForResponse
                        | ModuleImport::WaitForInterfaceMessage => {
                            // TODO: report the error somehow
                            if !thread.vm.is_in_bounds(buffer_ptr, buffer_len) {
                                break;
                            }
                            let filter = match (import, extra_args) {
                                (ModuleImport::WaitForMessage, []) => MessageFilter::Any,
                                (ModuleImport::WaitForResponse, [low_level_vm::Value::I32(id)]) => {
                                    MessageFilter::Response {
                                        id: id.cast_unsigned(),
                                    }
                                }
                                (
                                    ModuleImport::WaitForInterfaceMessage,
                                    [low_level_vm::Value::I32(interface_ptr)],
                                ) => {
                                    // TODO: report the error somehow
                                    let Some(interface) =
                                        thread.vm.read_memory(interface_ptr.cast_unsigned(), 32)
                                    else {
                                        break;
                                    };
                                    MessageFilter::Interface {
                                        interface: <[u8; 32]>::try_from(&interface[..])
                                            .unwrap_or_else(|_| unreachable!()),
                                    }
                                }
                                _ => unreachable!(),
                            };

                            let wait = MessageWait {
                                filter,
                                buffer_ptr,
                                buffer_len,
                            };
                            let instance = Arc::clone(&thread.instance);
                            let mut state = instance.mailbox.state.lock();
                            let has_message = state
                                .queue
                                .iter()
                                .any(|delivery| delivery.matches(&wait.filter));
                            if !has_message
                                && let MailboxOwner::Instance {
                                    message_waiters, ..
                                } = &mut state.owner
                            {
                                message_waiters.push_back((thread, wait));
                            } else {
                                // If there is a message, the thread goes back to the end of the
                                // queue, so that the other threads get a chance to run.
                                // If the instance is being destroyed, the thread will be as well.
                                self.ready.push(ReadyThread {
                                    thread,
                                    status: ReadyStatus::WaitingForMessage(wait),
                                });
                                self.threads_waker.wake_by_ref();
                            }
                            return true;
                        }
                    }
                }
            }
        }

        // Reached if the thread has failed.
        self.terminate(&thread.instance.mailbox);
        self.destroy_thread(thread);
        true
    }

    /// Writes the oldest message that matches the filter to the memory of the given thread, and
    /// returns the thread and the size of the message. If the message doesn't fit in the buffer,
    /// nothing is written and the message stays in the queue.
    ///
    /// If there is no such message, the thread is parked and `None` is returned.
    fn receive(
        &self,
        mut thread: Thread<TCodeAlloc, TStackAlloc, TMemAlloc>,
        wait: MessageWait,
    ) -> Option<(Thread<TCodeAlloc, TStackAlloc, TMemAlloc>, u32)> {
        let instance = Arc::clone(&thread.instance);
        let mut state = instance.mailbox.state.lock();

        let Some(index) = state
            .queue
            .iter()
            .position(|delivery| delivery.matches(&wait.filter))
        else {
            if let MailboxOwner::Instance {
                message_waiters, ..
            } = &mut state.owner
            {
                message_waiters.push_back((thread, wait));
            } else {
                drop(state);
                self.destroy_thread(thread);
            }
            return None;
        };

        // If the encoded message doesn't fit in a `u32`, it doesn't fit in the buffer either, and
        // returning `u32::MAX` conveys that.
        let encoded_len = state.queue[index].as_delivery().encoded_len();
        let encoded_len_u32 = u32::try_from(encoded_len).unwrap_or(u32::MAX);
        if encoded_len_u32 > wait.buffer_len {
            return Some((thread, encoded_len_u32));
        }

        let Some(delivery) = state.queue.remove(index) else {
            unreachable!()
        };
        // This is done before releasing the lock, so that the request fails if the instance is
        // destroyed by another thread in the meantime.
        state.add_pending_response(&delivery);
        drop(state);

        let mut address = wait.buffer_ptr;
        delivery.as_delivery().encode_into(|bytes| {
            // The buffer is within the bounds of the memory, as checked when the thread started
            // waiting, and the memory can only grow.
            thread
                .vm
                .write_memory(address, bytes)
                .unwrap_or_else(|| unreachable!());
            // Can only overflow after the last byte of the address space has been written.
            address =
                address.wrapping_add(u32::try_from(bytes.len()).unwrap_or_else(|_| unreachable!()));
        });
        self.resume_sender(delivery);
        Some((thread, encoded_len_u32))
    }

    /// Delivers a response to a request that the instance whose public key is `requester` has
    /// sent with the identifier `id` on `interface`, which is implemented natively. See
    /// [`RunOutcome::NativeRequest`]. The sender of the response is reported as being the
    /// public key passed to [`ExecutorBuilder::register_native_interface`] for this interface.
    ///
    /// Does nothing if no instance with this public key exists. The executor doesn't check
    /// whether such a request has been sent and not answered yet.
    ///
    /// # Panic
    ///
    /// Panics if `interface` isn't implemented natively.
    pub fn respond_native(
        &self,
        interface: &[u8; 32],
        requester: &[u8; 32],
        id: u32,
        response: Vec<u8>,
    ) {
        let Some(sender_public_key) = self.native_interfaces.get(interface).copied() else {
            panic!()
        };
        let Some(mailbox) = self.mailboxes.lock().get(requester).map(Arc::clone) else {
            return;
        };
        self.deliver(
            &mailbox,
            PendingDelivery {
                source: DeliverySource::Host {
                    sender_public_key,
                    message: response,
                },
                kind: DeliveryKind::Response { id },
            },
        );
    }

    /// Pushes a message to the queue of the given mailbox, and marks one of the threads that are
    /// waiting for this message, if any, as ready.
    ///
    /// If the mailbox is owned by an external program, [`RunOutcome::ExternalMessageReady`] is
    /// generated if necessary.
    ///
    /// If the instance or external program owning this mailbox no longer exists,
    /// [`Executor::fail_delivery`] is called instead.
    fn deliver(
        &self,
        mailbox: &Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>,
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        let mut state = mailbox.state.lock();
        match &mut state.owner {
            MailboxOwner::Destroyed => {
                drop(state);
                self.fail_delivery(&mailbox.public_key, delivery);
                return;
            }
            MailboxOwner::Instance {
                message_waiters, ..
            } => {
                if let Some((thread, wait)) = message_waiters
                    .iter()
                    .position(|(_, wait)| delivery.matches(&wait.filter))
                    .and_then(|index| message_waiters.remove(index))
                {
                    self.ready.push(ReadyThread {
                        thread,
                        status: ReadyStatus::WaitingForMessage(wait),
                    });
                    self.threads_waker.wake_by_ref();
                }
            }
            MailboxOwner::External { notify } => {
                if core::mem::replace(notify, false) {
                    self.host_events.push(RunOutcome::ExternalMessageReady {
                        program: mailbox.public_key,
                    });
                    self.events_waker.wake_by_ref();
                }
            }
        }
        // The thread or the host that has been woken up needs the lock in order to access the
        // queue, and thus necessarily sees the message.
        state.queue.push_back(delivery);
    }

    /// Must be called after a message has been copied to its recipient. If the message has been
    /// sent by a thread, this thread continues its execution.
    fn resume_sender(&self, delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>) {
        if let DeliverySource::Thread { thread, .. } = delivery.source {
            self.ready.push(ReadyThread {
                thread,
                status: ReadyStatus::MessageDelivered,
            });
            self.threads_waker.wake_by_ref();
        }
    }

    /// Discards a message sent to the instance or external program whose public key is
    /// `recipient`, which no longer exists.
    ///
    /// If the message has been sent by a thread, this thread continues its execution. If it
    /// is a request, [`DeliveryKind::HandlerTerminated`] is additionally delivered to its sender.
    fn fail_delivery(
        &self,
        recipient: &[u8; 32],
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        if let DeliveryKind::Request { id, .. } = delivery.kind
            && let Some(sender) = delivery.sender_mailbox()
        {
            self.deliver(
                sender,
                PendingDelivery {
                    source: DeliverySource::Host {
                        sender_public_key: *recipient,
                        message: Vec::new(),
                    },
                    kind: DeliveryKind::HandlerTerminated { id },
                },
            );
        }
        self.resume_sender(delivery);
    }

    /// Makes the instance whose public key is `public_key` terminate, no matter what it is doing.
    /// This has the same consequences as if the execution of one of its threads had failed.
    ///
    /// The messages waiting to be delivered to the instance are immediately discarded, and the
    /// requests that it hasn't answered immediately fail. Its threads are destroyed by later calls
    /// to [`Executor::run_thread`], and don't execute any code in the meantime, except for the ones
    /// that are currently being run by a different CPU core. A thread that is suspended sending a
    /// message to another instance or to an external program is only destroyed once this message has
    /// been received, or once the recipient has terminated. The instance is destroyed once all its
    /// threads are.
    ///
    /// Does nothing if there is no such instance, or if it is an external program.
    pub fn terminate_instance(&self, public_key: &[u8; 32]) {
        let Some(mailbox) = self.mailboxes.lock().get(public_key).map(Arc::clone) else {
            return;
        };
        let is_external = matches!(mailbox.state.lock().owner, MailboxOwner::External { .. });
        if !is_external {
            self.terminate(&mailbox);
        }
    }

    /// Switches the given mailbox to [`MailboxOwner::Destroyed`]. The messages waiting to be
    /// delivered to it are discarded, and the threads that have sent them continue their execution.
    /// All the requests sent to it and not answered yet fail with
    /// [`DeliveryKind::HandlerTerminated`].
    ///
    /// If the mailbox is owned by an instance, its parked threads are marked as ready, in order for
    /// them to be destroyed.
    ///
    /// Does nothing if the owner of the mailbox is already destroyed.
    fn terminate(&self, mailbox: &Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>) {
        // The lock is released at the end of the block.
        let (queue, pending_responses, owner) = {
            let mut state = mailbox.state.lock();
            (
                core::mem::take(&mut state.queue),
                core::mem::take(&mut state.pending_responses),
                core::mem::replace(&mut state.owner, MailboxOwner::Destroyed),
            )
        };

        for delivery in queue {
            self.fail_delivery(&mailbox.public_key, delivery);
        }

        for ((_, id), requesters) in pending_responses {
            // Requesters that have been destroyed are skipped.
            for requester in requesters.iter().filter_map(Weak::upgrade) {
                self.deliver(
                    &requester,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: mailbox.public_key,
                            message: Vec::new(),
                        },
                        kind: DeliveryKind::HandlerTerminated { id },
                    },
                );
            }
        }

        if let MailboxOwner::Instance {
            message_waiters,
            atomic_waiters,
        } = owner
        {
            for timeout in atomic_waiters.iter().filter_map(|waiter| waiter.timeout) {
                self.timeouts.lock().remove(&timeout);
            }
            for thread in message_waiters
                .into_iter()
                .map(|(thread, _)| thread)
                .chain(atomic_waiters.into_iter().map(|waiter| waiter.thread))
            {
                self.ready.push(ReadyThread {
                    thread,
                    // Doesn't matter, as the thread isn't going to be run.
                    status: ReadyStatus::MessageDelivered,
                });
                self.threads_waker.wake_by_ref();
            }
        }
    }

    /// Destroys the given thread. If it was the last thread of its instance, the instance is
    /// destroyed as well.
    fn destroy_thread(&self, thread: Thread<TCodeAlloc, TStackAlloc, TMemAlloc>) {
        let Thread { vm, instance } = thread;
        // The memory of the thread is no longer needed.
        drop(vm);

        // All the messages sent by the threads must have been delivered before the end of the
        // instance is reported, hence the ordering.
        if instance.num_threads.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.terminate(&instance.mailbox);
            self.unregister(
                &instance.used_interfaces,
                &instance.interface_handlers,
                &instance.mailbox,
            );
        }
    }

    /// Must be called after [`Executor::terminate`], once the instance or external program can't
    /// send any message anymore. Notifies the handlers of the interfaces it uses with
    /// [`DeliveryKind::UserTerminated`] or [`RunOutcome::NativeUserTerminated`], then makes its
    /// public key available again.
    fn unregister(
        &self,
        used_interfaces: &[[u8; 32]],
        interface_handlers: &hashbrown::HashMap<
            [u8; 32],
            Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
            fnv::FnvBuildHasher,
        >,
        mailbox: &Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        for interface in used_interfaces {
            match interface_handlers.get(interface) {
                Some(handler) => self.deliver(
                    handler,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: mailbox.public_key,
                            message: interface.to_vec(),
                        },
                        kind: DeliveryKind::UserTerminated,
                    },
                ),
                // Interfaces without a handler are always implemented natively, as checked when
                // the instance or external program was created.
                None => {
                    self.host_events.push(RunOutcome::NativeUserTerminated {
                        interface: *interface,
                        user: mailbox.public_key,
                    });
                    self.events_waker.wake_by_ref();
                }
            }
        }

        // Removed last, so that a new instance or external program with the same public key can't
        // be created before the handlers have been notified.
        self.mailboxes.lock().remove(&mailbox.public_key);
    }

    /// Registers a program that doesn't run in the executor, whose public key is `public_key`.
    ///
    /// Instances can then use this program as the handler of an interface by passing its public
    /// key to [`InstanceBuilder::register_interface_handler`]. The messages sent to it are
    /// obtained with [`Executor::next_external_message`].
    ///
    /// `interface_handlers` is the list of interfaces that the program uses, with the public key
    /// of the handler of each of them. Contrary to instances, the interfaces implemented natively
    /// that the program uses must be present in this list, with the public key passed to
    /// [`ExecutorBuilder::register_native_interface`]. Similar to what happens when an instance is
    /// created, each handler is notified with [`DeliveryKind::UserConnected`] or
    /// [`RunOutcome::NativeUserConnected`]. The program can then send messages on these interfaces
    /// with [`Executor::send_external_message`].
    ///
    /// `public_key` can be the public key of the handler of interfaces implemented natively, which
    /// makes it possible for the host to use the interfaces handled by the instances. In that
    /// case, the program can't be the handler of any interface, other than the ones that it
    /// implements natively.
    ///
    /// Returns an error, and does nothing, if an instance or external program with the same
    /// public key exists, or if an interface is found multiple times in the list, or if a handler
    /// is neither an instance, nor an external program, nor the native implementation of the
    /// interface.
    pub fn register_external_program(
        &self,
        public_key: [u8; 32],
        interface_handlers: impl IntoIterator<Item = ([u8; 32], [u8; 32])>,
    ) -> Result<(), RegisterExternalProgramError> {
        // The lock is held until the end of the function, so that no other program with the same
        // public key can be registered in the meantime.
        let mut mailboxes = self.mailboxes.lock();
        if mailboxes.contains_key(&public_key) {
            return Err(RegisterExternalProgramError::DuplicatePublicKey);
        }

        let mut used_interfaces = Vec::new();
        let mut handlers = hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default());
        for (interface, handler_public_key) in interface_handlers {
            if used_interfaces.contains(&interface) {
                return Err(RegisterExternalProgramError::DuplicateInterfaceHandler { interface });
            }
            used_interfaces.push(interface);
            if self.native_interfaces.get(&interface) == Some(&handler_public_key) {
                continue;
            }
            let Some(mailbox) = mailboxes.get(&handler_public_key).filter(|_| {
                !self
                    .native_interfaces
                    .values()
                    .any(|key| *key == handler_public_key)
            }) else {
                return Err(RegisterExternalProgramError::UnknownInterfaceHandler {
                    interface,
                    handler_public_key,
                });
            };
            handlers.insert(interface, Arc::clone(mailbox));
        }

        let mailbox = Arc::new(Mailbox {
            public_key,
            state: spin::Mutex::new(MailboxState {
                queue: VecDeque::new(),
                pending_responses: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
                owner: MailboxOwner::External { notify: true },
            }),
        });
        mailboxes.insert(public_key, Arc::clone(&mailbox));

        // The lock is held until the handlers have been notified, so that they are notified
        // before receiving any message from the program.
        let mut external_programs = self.external_programs.lock();
        for interface in &used_interfaces {
            match handlers.get(interface) {
                Some(handler) => self.deliver(
                    handler,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: public_key,
                            message: interface.to_vec(),
                        },
                        kind: DeliveryKind::UserConnected,
                    },
                ),
                None => {
                    self.host_events.push(RunOutcome::NativeUserConnected {
                        interface: *interface,
                        user: public_key,
                    });
                    self.events_waker.wake_by_ref();
                }
            }
        }
        external_programs.insert(
            public_key,
            ExternalProgram {
                used_interfaces,
                interface_handlers: handlers,
                mailbox,
            },
        );

        Ok(())
    }

    /// Unregisters a program registered with [`Executor::register_external_program`]. This has
    /// the same consequences as the destruction of an instance: the messages waiting to be
    /// delivered to the program are discarded, the requests that it hasn't answered fail with
    /// [`DeliveryKind::HandlerTerminated`], and the handlers of the interfaces that it uses are
    /// notified with [`DeliveryKind::UserTerminated`].
    ///
    /// Does nothing if there is no such external program.
    pub fn unregister_external_program(&self, public_key: &[u8; 32]) {
        // The lock is released at the end of this statement.
        let Some(ExternalProgram {
            used_interfaces,
            interface_handlers,
            mailbox,
        }) = self.external_programs.lock().remove(public_key)
        else {
            return;
        };

        self.terminate(&mailbox);
        self.unregister(&used_interfaces, &interface_handlers, &mailbox);
    }

    /// Returns the next message delivered to the given external program, in the format described
    /// in the `program-mailbox` crate, which is the same as the one of the messages delivered to
    /// instances.
    ///
    /// Returns `None` if no message is available, in which case [`Executor::run`] will later
    /// return [`RunOutcome::ExternalMessageReady`]. Also returns `None` if there is no such
    /// external program.
    pub fn next_external_message(&self, public_key: &[u8; 32]) -> Option<Vec<u8>> {
        let external_programs = self.external_programs.lock();
        let program = external_programs.get(public_key)?;

        let mut state = program.mailbox.state.lock();
        let Some(delivery) = state.queue.pop_front() else {
            state.owner = MailboxOwner::External { notify: true };
            return None;
        };
        state.add_pending_response(&delivery);
        drop(state);

        let encoded = delivery.as_delivery();
        let mut message = Vec::with_capacity(encoded.encoded_len());
        encoded.encode_into(|bytes| message.extend_from_slice(bytes));
        self.resume_sender(delivery);
        Some(message)
    }

    /// Delivers a message sent by the external program whose public key is
    /// [`Delivery::sender_public_key`].
    ///
    /// A [`DeliveryKind::Notification`] or [`DeliveryKind::Request`] is delivered to the handler
    /// of its interface, which must be one of the interfaces passed to
    /// [`Executor::register_external_program`]. If this handler is the native implementation of
    /// the interface, [`Executor::run`] will later return [`RunOutcome::NativeNotification`] or
    /// [`RunOutcome::NativeRequest`]. `requester` must be `None`.
    ///
    /// A [`DeliveryKind::Response`] or [`DeliveryKind::HandlerTerminated`] is delivered to
    /// `requester`, which must be `Some`, and must correspond to a request returned by
    /// [`Executor::next_external_message`] and not answered yet.
    ///
    /// Other kinds of messages can't be sent.
    ///
    /// Success doesn't mean that the recipient will receive the message, as it might have
    /// terminated. If the recipient of a request has terminated,
    /// [`DeliveryKind::HandlerTerminated`] is delivered to the external program.
    pub fn send_external_message(
        &self,
        requester: Option<&[u8; 32]>,
        message: Delivery<'_>,
    ) -> Result<(), SendExternalMessageError> {
        let external_programs = self.external_programs.lock();
        let Some(program) = external_programs.get(message.sender_public_key) else {
            return Err(SendExternalMessageError::UnknownSender);
        };

        let recipient = match (message.kind, requester) {
            (
                DeliveryKind::Notification { interface } | DeliveryKind::Request { interface, .. },
                None,
            ) => {
                if !program.used_interfaces.contains(&interface) {
                    return Err(SendExternalMessageError::InterfaceNotUsed);
                }
                match program.interface_handlers.get(&interface) {
                    Some(handler) => Arc::clone(handler),
                    // The interface is implemented natively.
                    None => {
                        let sender = *message.sender_public_key;
                        let content = message.message.to_vec();
                        self.host_events.push(
                            if let DeliveryKind::Request { id, .. } = message.kind {
                                RunOutcome::NativeRequest {
                                    interface,
                                    sender,
                                    id,
                                    message: content,
                                }
                            } else {
                                RunOutcome::NativeNotification {
                                    interface,
                                    sender,
                                    message: content,
                                }
                            },
                        );
                        self.events_waker.wake_by_ref();
                        return Ok(());
                    }
                }
            }
            (DeliveryKind::HandlerTerminated { .. }, _) if !message.message.is_empty() => {
                return Err(SendExternalMessageError::InvalidMessage);
            }
            (
                DeliveryKind::Response { id } | DeliveryKind::HandlerTerminated { id },
                Some(requester),
            ) => {
                let mut state = program.mailbox.state.lock();
                let hashbrown::hash_map::Entry::Occupied(mut entry) =
                    state.pending_responses.entry((*requester, id))
                else {
                    return Err(SendExternalMessageError::NoSuchRequest);
                };
                let requester = entry
                    .get_mut()
                    .pop_front()
                    .unwrap_or_else(|| unreachable!());
                if entry.get().is_empty() {
                    entry.remove();
                }
                match requester.upgrade() {
                    Some(requester) => requester,
                    // The requester has been destroyed. Discard the response.
                    None => return Ok(()),
                }
            }
            _ => {
                return Err(SendExternalMessageError::InvalidMessage);
            }
        };

        self.deliver(
            &recipient,
            PendingDelivery {
                source: DeliverySource::External {
                    sender: Arc::clone(&program.mailbox),
                    message: message.message.to_vec(),
                },
                kind: message.kind,
            },
        );
        Ok(())
    }
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    MailboxState<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Must be called when a message is removed from the queue in order to be received. If the
    /// message is a request, adds it to [`MailboxState::pending_responses`].
    fn add_pending_response(
        &mut self,
        delivery: &PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        if let DeliveryKind::Request { id, .. } = delivery.kind {
            // The host never sends requests.
            let sender = delivery.sender_mailbox().unwrap_or_else(|| unreachable!());
            self.pending_responses
                .entry((sender.public_key, id))
                .or_default()
                .push_back(Arc::downgrade(sender));
        }
    }
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Returns the mailbox of the instance or external program that has sent the message, or `None`
    /// if it has been sent by the host.
    fn sender_mailbox(&self) -> Option<&Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>> {
        match &self.source {
            DeliverySource::Thread { thread, .. } => Some(&thread.instance.mailbox),
            DeliverySource::External { sender, .. } => Some(sender),
            DeliverySource::Host { .. } => None,
        }
    }

    /// Returns `true` if a thread that is waiting for the messages described by the filter must
    /// receive this message.
    fn matches(&self, filter: &MessageFilter) -> bool {
        match (filter, self.kind) {
            (MessageFilter::Any, _) => true,
            (
                MessageFilter::Response { id: expected },
                DeliveryKind::Response { id } | DeliveryKind::HandlerTerminated { id },
            ) => id == *expected,
            (
                MessageFilter::Interface {
                    interface: expected,
                },
                DeliveryKind::Notification { interface } | DeliveryKind::Request { interface, .. },
            ) => interface == *expected,
            // The message is the interface.
            (
                MessageFilter::Interface { interface },
                DeliveryKind::UserConnected | DeliveryKind::UserTerminated,
            ) => self.as_delivery().message == interface,
            _ => false,
        }
    }

    /// Returns the message in the form that its recipient must receive.
    fn as_delivery(&self) -> Delivery<'_> {
        let (sender_public_key, message) = match &self.source {
            DeliverySource::Thread {
                thread,
                message:
                    ThreadMessage::InMemory {
                        buffer_ptr,
                        buffer_len,
                    },
            } => {
                // The range is within the bounds of the memory of the sender, as it has been checked
                // when the sender sent the message and the memory can only grow. The memory isn't
                // shared, and thus isn't copied.
                let Some(Cow::Borrowed(message)) = thread.vm.read_memory(*buffer_ptr, *buffer_len)
                else {
                    unreachable!()
                };
                (&thread.instance.mailbox.public_key, message)
            }
            DeliverySource::Thread {
                thread,
                message: ThreadMessage::Copied(message),
            } => (&thread.instance.mailbox.public_key, &message[..]),
            DeliverySource::External { sender, message } => (&sender.public_key, &message[..]),
            DeliverySource::Host {
                sender_public_key,
                message,
            } => (sender_public_key, &message[..]),
        };

        Delivery {
            sender_public_key,
            kind: self.kind,
            message,
        }
    }
}

/// Error that can happen in [`Executor::register_external_program`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterExternalProgramError {
    /// The public key is already used by an instance or by an external program.
    DuplicatePublicKey,
    /// The interface is present multiple times in the list.
    DuplicateInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
    },
    /// The handler of the interface is neither an instance, nor an external program, nor the
    /// native implementation of the interface.
    UnknownInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
        /// Public key of the handler that doesn't exist.
        handler_public_key: [u8; 32],
    },
}

impl fmt::Display for RegisterExternalProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (message, public_key) = match self {
            RegisterExternalProgramError::DuplicatePublicKey => {
                return write!(f, "program with the same public key already exists");
            }
            RegisterExternalProgramError::DuplicateInterfaceHandler { interface } => {
                ("interface present multiple times", interface)
            }
            RegisterExternalProgramError::UnknownInterfaceHandler {
                handler_public_key, ..
            } => ("interface handler doesn't exist", handler_public_key),
        };

        write!(f, "{message}: ")?;
        for byte in public_key {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Error that can happen in [`Executor::send_external_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendExternalMessageError {
    /// The sender of the message isn't an external program.
    UnknownSender,
    /// The sender hasn't been registered as using the interface that the notification or request
    /// is sent on.
    InterfaceNotUsed,
    /// The response doesn't correspond to any request waiting for an answer.
    NoSuchRequest,
    /// Messages of this kind can't be sent, or the message is a
    /// [`DeliveryKind::HandlerTerminated`] that isn't empty, or the presence of the requester
    /// doesn't match the kind of message.
    InvalidMessage,
}

impl fmt::Display for SendExternalMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SendExternalMessageError::UnknownSender => "sender isn't an external program",
            SendExternalMessageError::InterfaceNotUsed => "interface not used by the sender",
            SendExternalMessageError::NoSuchRequest => "response to an unknown request",
            SendExternalMessageError::InvalidMessage => "message of a kind that can't be sent",
        })
    }
}

/// Outcome of [`Executor::run`], or event returned by [`Executor::next_event`].
#[derive(Debug)]
pub enum RunOutcome {
    /// No thread was ready.
    Idle,
    /// A thread has run, and has parked itself, returned from its `main` function, or failed.
    Ran,
    /// An instance or external program has sent a request on an interface implemented natively.
    /// The host is expected to call [`Executor::respond_native`] later. The instance continues
    /// its execution in the meanwhile.
    NativeRequest {
        /// Interface the request has been sent on.
        interface: [u8; 32],
        /// Public key of the instance or external program that has sent the request.
        sender: [u8; 32],
        /// Identifier of the request chosen by the sender. Must be passed back to
        /// [`Executor::respond_native`].
        id: u32,
        /// The request.
        message: Vec<u8>,
    },
    /// An instance or external program has sent a notification on an interface implemented
    /// natively. The instance continues its execution in the meanwhile.
    NativeNotification {
        /// Interface the notification has been sent on.
        interface: [u8; 32],
        /// Public key of the instance or external program that has sent the notification.
        sender: [u8; 32],
        /// The notification.
        message: Vec<u8>,
    },
    /// An instance or external program that uses an interface implemented natively has been
    /// created. This is reported before any request or notification that this instance sends on
    /// this interface.
    NativeUserConnected {
        /// Interface used by the instance.
        interface: [u8; 32],
        /// Public key of the instance or external program.
        user: [u8; 32],
    },
    /// An instance or external program that uses an interface implemented natively has been
    /// destroyed. This is reported after all the requests and notifications that this instance has
    /// sent on this interface.
    /// Calling [`Executor::respond_native`] with this instance as the requester does nothing.
    NativeUserTerminated {
        /// Interface used by the instance.
        interface: [u8; 32],
        /// Public key of the instance or external program.
        user: [u8; 32],
    },
    /// A message is available for an external program for which
    /// [`Executor::next_external_message`] has returned `None`, or has never been called. Not
    /// generated again until [`Executor::next_external_message`] returns `None`.
    ExternalMessageReady {
        /// Public key of the external program. Might have been unregistered in the meantime.
        program: [u8; 32],
    },
}

/// Prototype for a [`Module`].
pub struct ModuleBuilder<'a, TCodeAlloc: Allocator> {
    /// The low-level builder.
    inner: low_level_vm::Builder<'a, TCodeAlloc>,
}

impl<'a, TCodeAlloc: Allocator> ModuleBuilder<'a, TCodeAlloc> {
    /// Initializes a new builder for the given Wasm module.
    ///
    /// The compiled code will be written to memory allocated with `code_allocator`. This memory
    /// must be executable.
    #[inline]
    pub fn new(wasm: &'a [u8], code_allocator: TCodeAlloc) -> Self {
        ModuleBuilder {
            inner: low_level_vm::Builder::new(wasm, code_allocator),
        }
    }

    /// Parses, validates and compiles the Wasm module.
    ///
    /// Each imported function of the module must be in a Wasm module named `interface-<hex>`,
    /// where `<hex>` is the lowercase hexadecimal representation of the 32 bytes identifier of
    /// the interface, and must be named either `request` or `notification`, or must be in a Wasm
    /// module named `interface` and be named `wait_for_message`, `wait_for_response`,
    /// `wait_for_interface_message`, or `respond`.
    ///
    /// The `wait_for_message` function must have the signature `(i32, i32) -> i32`, the
    /// `wait_for_response` and `wait_for_interface_message` functions `(i32, i32, i32) -> i32`, the
    /// `request` function `(i32, i32, i32) -> ()`, the `notification` function
    /// `(i32, i32) -> ()`, and the `respond` function `(i32, i32, i32, i32) -> ()`.
    ///
    /// The module must export a function named `main`. If the memory of the module isn't shared, the
    /// instance has a single thread, and `main` must have the signature `() -> ()`. If the memory is
    /// shared, the instance has one thread per CPU core, and `main` must have the signature
    /// `(i32) -> ()`. Each thread calls `main` once and passes its identifier, which goes from 0 to
    /// the number of threads minus one. Each thread has its own globals. No thread can be created
    /// afterwards. A thread that returns from `main` no longer exists, and the instance is destroyed
    /// once all its threads have returned. If a thread traps, the entire instance is destroyed.
    ///
    /// The threads of an instance are never interrupted. A thread that has nothing to do must either
    /// wait for a message or use the `memory.atomic.wait32` or `memory.atomic.wait64` instruction.
    /// All the functions below only suspend the thread that calls them.
    ///
    /// The parameters of `notification` are a pointer and a length of a buffer containing the
    /// message. The parameters of `request` are the same, preceded with an identifier of the
    /// request, whose meaning is decided by the caller and is opaque to everyone else.
    ///
    /// The parameters of `respond` are a pointer to the 32 bytes public key of the sender of a
    /// request, the identifier of that request, and a pointer and a length of a buffer
    /// containing the response. Only requests that have been received by the instance and that
    /// haven't been answered yet can be answered, otherwise the instance is destroyed.
    /// The function returns without waiting for the response to be received.
    ///
    /// The parameters of `wait_for_message` are a pointer and a length of a buffer. When a
    /// message is received, it is written to this buffer in the format described in the
    /// `program-mailbox` crate, which is a CBOR sequence of the public key of the sender as a
    /// `bstr`, then the kind of message as a `uint` (`0` for a
    /// notification, `1` for a request, `2` for a response, `3` for a new user, `4` for a
    /// terminated user, `5` for a request whose handler has terminated), then the identifier of
    /// the request as a `uint` (with the same bits as the `i32` passed by the requester), or
    /// `nil` for kinds `0`, `3` and `4`, then, only for kinds `0` and `1`, the 32 bytes identifier
    /// of the interface as a `bstr`, then the message itself as a `bstr`. The function
    /// returns the length in bytes of this CBOR sequence, interpreted as a `u32`. If this length
    /// is greater than the size of the buffer, nothing is written, and the same message will be
    /// returned at the next call, except if another thread receives it first.
    ///
    /// All the threads of an instance receive messages from the same queue. Each message is received
    /// by a single thread, which can be any of the threads waiting for this message. A request can
    /// be answered by a different thread than the one that has received it, and the response to a
    /// request can be received by a different thread than the one that has sent it.
    ///
    /// The `wait_for_response` and `wait_for_interface_message` functions are the same as
    /// `wait_for_message`, except that they only return some of the messages. The other messages
    /// are left untouched, and are returned by later calls to any of the three functions that
    /// accept them. Each function returns the messages that it accepts in the order in which they
    /// have been received.
    ///
    /// The first parameter of `wait_for_response` is the identifier of a request. The function only
    /// returns messages of kinds `2` and `5` that have this identifier. If multiple requests with
    /// the same identifier are in progress, even on different interfaces, the first response to any
    /// of them is returned.
    ///
    /// The first parameter of `wait_for_interface_message` is a pointer to the 32 bytes identifier
    /// of an interface. The function only returns messages of kinds `0`, `1`, `3`, and `4` that
    /// concern this interface.
    ///
    /// Messages of kind `3` and `4` are generated by the executor. A message of kind `3` is
    /// delivered to the handler of an interface when an instance that sends requests or
    /// notifications on this interface is created, before any of these requests or
    /// notifications. A message of kind `4` is delivered to the handler when that instance is
    /// destroyed, after all of these requests or notifications. In both cases, the public key
    /// of the sender is the public key of that instance, and the message is the 32 bytes
    /// identifier of the interface. If an instance uses multiple interfaces handled by the same
    /// handler, one message is delivered for each interface.
    ///
    /// Messages of kind `5` are generated by the executor, and are delivered in place of the
    /// response to a request if its handler has terminated without answering it, no matter
    /// whether the request was sent before or after the termination. The public key of the
    /// sender is the public key of the handler, and the message is empty. All future requests to
    /// this handler will fail as well. Notifications sent to a handler that has terminated are
    /// silently discarded.
    ///
    /// This function is equivalent to calling [`ModuleBuilder::prepare`] then
    /// [`ModuleCompilation::finish`].
    #[inline]
    pub fn build(self) -> Result<Module<TCodeAlloc>, ModuleBuilderError> {
        self.prepare()?.finish()
    }

    /// Parses the Wasm module, but leaves the validation and compilation of its functions, which can
    /// take a long time, to the [`ModuleCompilation`].
    ///
    /// See [`ModuleBuilder::build`] for what is expected of the Wasm module.
    #[inline]
    pub fn prepare(self) -> Result<ModuleCompilation<'a, TCodeAlloc>, ModuleBuilderError> {
        Ok(ModuleCompilation {
            inner: self.inner.prepare().map_err(ModuleBuilderError::Vm)?,
        })
    }
}

/// Module whose functions are being compiled. See [`ModuleBuilder::prepare`].
///
/// In order to use multiple CPU cores, call [`ModuleCompilation::compile_next`] in a loop on each of
/// them, then call [`ModuleCompilation::finish`].
pub struct ModuleCompilation<'a, TCodeAlloc: Allocator> {
    /// The low-level compilation.
    inner: low_level_vm::Compilation<'a, TCodeAlloc>,
}

impl<'a, TCodeAlloc: Allocator> ModuleCompilation<'a, TCodeAlloc> {
    /// See [`low_level_vm::Compilation::functions_size`].
    #[inline]
    pub fn functions_size(&self) -> usize {
        self.inner.functions_size()
    }

    /// See [`low_level_vm::Compilation::compile_next`].
    #[inline]
    pub fn compile_next(&self, buffers: &mut low_level_vm::CompilationBuffers) -> bool {
        self.inner.compile_next(buffers)
    }

    /// See [`low_level_vm::Compilation::export_code`].
    ///
    /// # Panic
    ///
    /// Panics if a call to [`ModuleCompilation::compile_next`] has panicked.
    #[inline]
    pub fn export_code(&mut self) -> Option<Vec<u8>> {
        self.inner.export_code()
    }

    /// See [`low_level_vm::Compilation::import_code`].
    ///
    /// # Safety
    ///
    /// `code` must have been returned by [`ModuleCompilation::export_code`] for the exact same Wasm
    /// module, during the same execution of the program that uses this library.
    ///
    /// # Panic
    ///
    /// Panics if `code` is truncated.
    #[inline]
    pub unsafe fn import_code(&mut self, code: &[u8]) {
        // SAFETY: same requirements.
        unsafe { self.inner.import_code(code) }
    }

    /// Compiles the functions that haven't been compiled yet, if any, and builds the [`Module`].
    ///
    /// See [`low_level_vm::Compilation::finish`] for what is necessary in order to run the module on
    /// a different CPU core than the one that has called this function.
    ///
    /// # Panic
    ///
    /// Panics if a call to [`ModuleCompilation::compile_next`] has panicked.
    pub fn finish(self) -> Result<Module<TCodeAlloc>, ModuleBuilderError> {
        let inner = self.inner.finish().map_err(ModuleBuilderError::Vm)?;

        let mut imports = Vec::with_capacity(inner.imports_by_index().len());
        let mut used_interfaces = Vec::new();
        for (module_name, name, signature) in inner.imports_by_index() {
            let interface = module_name
                .strip_prefix("interface-")
                .filter(|hex| hex.len() == 64)
                .and_then(|hex| {
                    let mut interface = [0u8; 32];
                    for (byte, digits) in interface.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
                        for digit in digits {
                            let nibble = match digit {
                                b'0'..=b'9' => digit - b'0',
                                b'a'..=b'f' => digit - b'a' + 10,
                                _ => return None,
                            };
                            *byte = (*byte << 4) | nibble;
                        }
                    }
                    Some(interface)
                });

            let import = match (module_name, interface, name) {
                ("interface", _, "wait_for_message") => ModuleImport::WaitForMessage,
                ("interface", _, "wait_for_response") => ModuleImport::WaitForResponse,
                ("interface", _, "wait_for_interface_message") => {
                    ModuleImport::WaitForInterfaceMessage
                }
                ("interface", _, "respond") => ModuleImport::Respond,
                (_, Some(interface), "request") => ModuleImport::Request { interface },
                (_, Some(interface), "notification") => ModuleImport::Notification { interface },
                _ => {
                    return Err(ModuleBuilderError::InvalidImport {
                        module: String::from(module_name),
                        name: String::from(name),
                    });
                }
            };

            let (expected_params, expected_results): (&[_], &[_]) = match import {
                ModuleImport::WaitForMessage => (
                    &[low_level_vm::ValueType::I32, low_level_vm::ValueType::I32],
                    &[low_level_vm::ValueType::I32],
                ),
                ModuleImport::WaitForResponse | ModuleImport::WaitForInterfaceMessage => (
                    &[
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                    ],
                    &[low_level_vm::ValueType::I32],
                ),
                ModuleImport::Request { .. } => (
                    &[
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                    ],
                    &[],
                ),
                ModuleImport::Notification { .. } => (
                    &[low_level_vm::ValueType::I32, low_level_vm::ValueType::I32],
                    &[],
                ),
                ModuleImport::Respond => (
                    &[
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                        low_level_vm::ValueType::I32,
                    ],
                    &[],
                ),
            };
            if !signature
                .params_ordered()
                .eq(expected_params.iter().copied())
                || !signature
                    .results_ordered()
                    .eq(expected_results.iter().copied())
            {
                return Err(ModuleBuilderError::InvalidImportSignature {
                    module: String::from(module_name),
                    name: String::from(name),
                });
            }

            if let ModuleImport::Request { interface } | ModuleImport::Notification { interface } =
                import
                && !used_interfaces.contains(&interface)
            {
                used_interfaces.push(interface);
            }

            imports.push(import);
        }

        Ok(Module {
            inner: Arc::new(inner),
            imports: Arc::from(imports),
            used_interfaces: Arc::from(used_interfaces),
        })
    }
}

/// Error that can happen in [`ModuleBuilder::build`].
#[derive(Debug)]
pub enum ModuleBuilderError {
    /// Failed to parse, validate or compile the module.
    // TODO: don't expose low_level_vm::Error
    Vm(low_level_vm::Error),
    /// An imported function isn't in a Wasm module named `interface-<hex>`, where `<hex>` is
    /// the lowercase hexadecimal representation of 32 bytes, or its name is neither `request`
    /// nor `notification`. Imported functions named `wait_for_message`, `wait_for_response`,
    /// `wait_for_interface_message`, or `respond` in the Wasm module named `interface` are an
    /// exception and are allowed.
    InvalidImport {
        /// Wasm module name of the offending imported function.
        module: String,
        /// Name of the offending imported function.
        name: String,
    },
    /// An imported function doesn't have the signature expected for its name.
    InvalidImportSignature {
        /// Wasm module name of the offending imported function.
        module: String,
        /// Name of the offending imported function.
        name: String,
    },
}

impl fmt::Display for ModuleBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModuleBuilderError::Vm(err) => fmt::Display::fmt(err, f),
            ModuleBuilderError::InvalidImport { module, name } => {
                write!(f, "invalid imported function: {module:?}.{name:?}")
            }
            ModuleBuilderError::InvalidImportSignature { module, name } => {
                write!(
                    f,
                    "invalid signature of imported function: {module:?}.{name:?}"
                )
            }
        }
    }
}

/// A compiled Wasm module whose imported functions are all interface requests or
/// notifications, waiting for a message, or responding to a request. See [`ModuleBuilder`].
///
/// Cloning a `Module` is cheap, as the compiled code is shared between the clones.
pub struct Module<TCodeAlloc: Allocator> {
    /// The compiled module.
    inner: Arc<low_level_vm::Module<TCodeAlloc>>,
    /// Imported functions of the module, ordered by import index.
    imports: Arc<[ModuleImport]>,
    /// Interfaces that the module sends requests or notifications on, in no particular order
    /// and without duplicates.
    used_interfaces: Arc<[[u8; 32]]>,
}

impl<TCodeAlloc: Allocator> Module<TCodeAlloc> {
    /// Returns the interfaces that the module sends requests or notifications on, in no
    /// particular order and without duplicates.
    #[inline]
    pub fn used_interfaces_unordered(&self) -> impl ExactSizeIterator<Item = &[u8; 32]> {
        self.used_interfaces.iter()
    }

    /// Returns `true` if the memory of the module is shared, meaning that its instances can have
    /// multiple threads. See [`InstanceBuilder::add_thread`].
    #[inline]
    pub fn is_multithreaded(&self) -> bool {
        self.inner.has_shared_memory()
    }
}

impl<TCodeAlloc: Allocator> Clone for Module<TCodeAlloc> {
    #[inline]
    fn clone(&self) -> Self {
        Module {
            inner: Arc::clone(&self.inner),
            imports: Arc::clone(&self.imports),
            used_interfaces: Arc::clone(&self.used_interfaces),
        }
    }
}

/// Function imported by a [`Module`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModuleImport {
    /// Function named `request` in the Wasm module `interface-<hex>`, where `<hex>` is the
    /// given interface.
    Request {
        /// Interface the request is sent on.
        interface: [u8; 32],
    },
    /// Function named `notification` in the Wasm module `interface-<hex>`, where `<hex>` is
    /// the given interface.
    Notification {
        /// Interface the notification is sent on.
        interface: [u8; 32],
    },
    /// Function named `wait_for_message` in the Wasm module `interface`.
    WaitForMessage,
    /// Function named `wait_for_response` in the Wasm module `interface`.
    WaitForResponse,
    /// Function named `wait_for_interface_message` in the Wasm module `interface`.
    WaitForInterfaceMessage,
    /// Function named `respond` in the Wasm module `interface`.
    Respond,
}

/// Prototype for an instance of a [`Module`].
pub struct InstanceBuilder<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Module that is instantiated.
    module: Module<TCodeAlloc>,
    /// Public key of the instance.
    public_key: [u8; 32],
    /// List of `(interface, handler public key)` registered with
    /// [`InstanceBuilder::register_interface_handler`], in order of registration. Might contain
    /// duplicate interfaces, which are reported by [`InstanceBuilder::build`].
    interface_handlers: Vec<([u8; 32], [u8; 32])>,
    /// Virtual machine of each thread, ordered by thread identifier. Never empty. They all share the
    /// same memory.
    vms: Vec<
        low_level_vm::Instance<
            Arc<low_level_vm::Module<TCodeAlloc>>,
            TCodeAlloc,
            TStackAlloc,
            TMemAlloc,
        >,
    >,
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    InstanceBuilder<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Initializes a new builder for an instance of the given module, whose public key is
    /// `public_key`.
    ///
    /// The instance initially has a single thread. See [`InstanceBuilder::add_thread`].
    ///
    /// `stack` is used as the Wasm stack of this thread, and its linear memory is allocated
    /// with `memory_allocator`. The size of `stack` never changes, and the instance traps if
    /// the Wasm stack overflows. See [`low_level_vm::Instance::new`] for more details.
    ///
    /// Initially, no interface has a handler.
    ///
    /// Returns an error if allocating the linear memory of the instance fails, or if a data segment of
    /// the module doesn't fit in its linear memory. This function initializes the entire linear
    /// memory, which can take a long time for large programs.
    pub fn new(
        module: &Module<TCodeAlloc>,
        public_key: [u8; 32],
        stack: Box<[u64], TStackAlloc>,
        memory_allocator: TMemAlloc,
    ) -> Result<Self, InstanceBuilderError> {
        let vm = low_level_vm::Instance::new(Arc::clone(&module.inner), stack, memory_allocator)
            .map_err(InstanceBuilderError::Vm)?;
        Ok(InstanceBuilder {
            module: module.clone(),
            public_key,
            interface_handlers: Vec::new(),
            vms: Vec::from([vm]),
        })
    }

    /// Returns the module passed to [`InstanceBuilder::new`].
    #[inline]
    pub fn module(&self) -> &Module<TCodeAlloc> {
        &self.module
    }

    /// Adds a thread to the instance, whose Wasm stack is `stack`. The identifier of each thread is
    /// the number of threads that were present before it was added.
    ///
    /// Programs expect one thread per CPU core. Returns an error if [`Module::is_multithreaded`]
    /// returns `false`.
    pub fn add_thread(
        &mut self,
        stack: Box<[u64], TStackAlloc>,
    ) -> Result<(), InstanceBuilderError> {
        let vm = self.vms[0]
            .new_thread(stack)
            .map_err(InstanceBuilderError::Vm)?;
        self.vms.push(vm);
        Ok(())
    }

    /// Registers the program whose public key is `handler_public_key` as the handler of the
    /// messages that the instance sends on `interface`.
    ///
    /// If the interface is also implemented natively by the executor, the instance doesn't use the
    /// native implementation. The handler can itself use it, for example in order to share it
    /// between multiple instances.
    ///
    /// Each interface must be registered at most once, and the handler must have already been
    /// instantiated in the executor or be registered with
    /// [`Executor::register_external_program`]. This is checked by [`InstanceBuilder::build`].
    /// Registering an interface that the module doesn't use is allowed.
    #[inline]
    pub fn register_interface_handler(
        &mut self,
        interface: [u8; 32],
        handler_public_key: [u8; 32],
    ) {
        self.interface_handlers
            .push((interface, handler_public_key));
    }

    /// Adds the instance to the given executor, and pushes the threads of the new instance to the queue of threads
    /// that are ready in the given executor. The `main` function of the instance will be called by
    /// [`Executor::run_thread`], once per thread.
    ///
    /// Returns an error if an interface has been registered multiple times with
    /// [`InstanceBuilder::register_interface_handler`], or if an interface used by the module
    /// is neither implemented natively nor registered, or if the handler of an interface is
    /// neither an instance nor an external program, or if an instance or external program with
    /// the same public key already exists or is the public key of the handler of an
    /// interface implemented natively.
    pub fn build(
        self,
        executor: &Executor<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) -> Result<(), InstanceBuilderError> {
        // The lock is held until the end of the function, so that no other instance with the
        // same public key can be registered in the meantime.
        let mut mailboxes = executor.mailboxes.lock();
        if mailboxes.contains_key(&self.public_key)
            || executor
                .native_interfaces
                .values()
                .any(|key| *key == self.public_key)
        {
            return Err(InstanceBuilderError::DuplicatePublicKey);
        }

        let mut interface_handlers = hashbrown::HashMap::with_capacity_and_hasher(
            self.interface_handlers.len(),
            fnv::FnvBuildHasher::default(),
        );
        for (interface, handler_public_key) in self.interface_handlers {
            let Some(mailbox) = mailboxes.get(&handler_public_key).filter(|_| {
                !executor
                    .native_interfaces
                    .values()
                    .any(|key| *key == handler_public_key)
            }) else {
                return Err(InstanceBuilderError::UnknownInterfaceHandler {
                    interface,
                    handler_public_key,
                });
            };
            if interface_handlers
                .insert(interface, Arc::clone(mailbox))
                .is_some()
            {
                return Err(InstanceBuilderError::DuplicateInterfaceHandler { interface });
            }
        }

        for interface in self.module.used_interfaces.iter() {
            if !executor.native_interfaces.contains_key(interface)
                && !interface_handlers.contains_key(interface)
            {
                return Err(InstanceBuilderError::MissingInterfaceHandler {
                    interface: *interface,
                });
            }
        }

        let is_multithreaded = self.module.is_multithreaded();
        let mailbox = Arc::new(Mailbox {
            public_key: self.public_key,
            state: spin::Mutex::new(MailboxState {
                queue: VecDeque::new(),
                pending_responses: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
                owner: MailboxOwner::Instance {
                    message_waiters: VecDeque::new(),
                    atomic_waiters: VecDeque::new(),
                },
            }),
        });
        mailboxes.insert(self.public_key, Arc::clone(&mailbox));

        // The handlers are notified before the threads are pushed to the queue of threads
        // that are ready, so that they are notified before receiving any message from it.
        for interface in self.module.used_interfaces.iter() {
            match interface_handlers.get(interface) {
                Some(handler) => executor.deliver(
                    handler,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: self.public_key,
                            message: interface.to_vec(),
                        },
                        kind: DeliveryKind::UserConnected,
                    },
                ),
                None => {
                    executor.host_events.push(RunOutcome::NativeUserConnected {
                        interface: *interface,
                        user: self.public_key,
                    });
                    executor.events_waker.wake_by_ref();
                }
            }
        }

        let instance = Arc::new(Instance {
            imports: self.module.imports,
            used_interfaces: self.module.used_interfaces,
            interface_handlers,
            mailbox,
            num_threads: AtomicUsize::new(self.vms.len()),
        });
        for (thread_id, vm) in self.vms.into_iter().enumerate() {
            executor.ready.push(ReadyThread {
                thread: Thread {
                    vm,
                    instance: Arc::clone(&instance),
                },
                status: ReadyStatus::NotStarted {
                    // There can't be as many threads, as each of them has a stack.
                    thread_id: is_multithreaded
                        .then(|| u32::try_from(thread_id).unwrap_or_else(|_| unreachable!())),
                },
            });
            executor.threads_waker.wake_by_ref();
        }

        Ok(())
    }
}

/// Error that can happen when using an [`InstanceBuilder`].
#[derive(Debug)]
pub enum InstanceBuilderError {
    /// The interface has been registered multiple times with
    /// [`InstanceBuilder::register_interface_handler`].
    DuplicateInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
    },
    /// The module uses an interface that is neither implemented natively by the executor nor
    /// registered with [`InstanceBuilder::register_interface_handler`].
    MissingInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
    },
    /// The program registered with [`InstanceBuilder::register_interface_handler`] as the
    /// handler of the interface is neither an instance nor an external program.
    UnknownInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
        /// Public key of the handler that doesn't exist.
        handler_public_key: [u8; 32],
    },
    /// An instance or external program with the same public key already exists, or the public
    /// key is the one of the handler of an interface implemented natively.
    DuplicatePublicKey,
    /// Failed to instantiate the module.
    // TODO: don't expose low_level_vm::Error
    Vm(low_level_vm::Error),
}

impl fmt::Display for InstanceBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (message, interface) = match self {
            InstanceBuilderError::DuplicateInterfaceHandler { interface } => {
                ("interface handler registered multiple times", interface)
            }
            InstanceBuilderError::MissingInterfaceHandler { interface } => {
                ("no handler for interface", interface)
            }
            InstanceBuilderError::UnknownInterfaceHandler {
                interface,
                handler_public_key,
            } => {
                write!(f, "handler of interface ")?;
                for byte in interface {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, " not instantiated: ")?;
                for byte in handler_public_key {
                    write!(f, "{byte:02x}")?;
                }
                return Ok(());
            }
            InstanceBuilderError::DuplicatePublicKey => {
                return write!(f, "instance with the same public key already exists");
            }
            InstanceBuilderError::Vm(err) => return fmt::Display::fmt(err, f),
        };

        write!(f, "{message}: ")?;
        for byte in interface {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
