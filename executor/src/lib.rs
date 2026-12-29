//! Collection of Wasm instances and scheduling of their execution.
//!
//! The [`Executor`] holds a queue of instances that are ready to execute. Instances are added
//! to it with [`InstanceBuilder::build`], and [`Executor::run`] pops an instance from the queue
//! and runs it until it parks itself.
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
    boxed::Box,
    collections::VecDeque,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{alloc::Allocator, fmt};
use program_mailbox::{Delivery, DeliveryKind};

/// Queue of Wasm instances that are ready to execute.
pub struct Executor<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Instances that are ready to unpark, alongside with what to do when unparking them.
    ready: crossbeam_queue::SegQueue<ReadyInstance<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Interfaces implemented natively by the host, with the public key of their handler. See
    /// [`ExecutorBuilder::register_native_interface`].
    native_interfaces: hashbrown::HashMap<[u8; 32], [u8; 32], fnv::FnvBuildHasher>,
    /// Events that don't come from the execution of an instance and that must be returned by
    /// [`Executor::run`]. Never [`RunOutcome::Idle`] nor [`RunOutcome::Ran`].
    host_events: crossbeam_queue::SegQueue<RunOutcome>,
    /// Mailbox of each instance that hasn't been destroyed yet and of each external program,
    /// indexed by public key.
    ///
    /// If both this lock and the one of [`Executor::external_programs`] are held at the same
    /// time, this one must be locked first.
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
}

impl ExecutorBuilder {
    /// Initializes a new builder. Initially, no interface is implemented natively.
    #[inline]
    pub fn new() -> Self {
        ExecutorBuilder {
            native_interfaces: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
        }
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
            native_interfaces: self.native_interfaces,
            host_events: crossbeam_queue::SegQueue::new(),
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
struct ReadyInstance<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The instance ready to unpark.
    instance: Instance<TCodeAlloc, TStackAlloc, TMemAlloc>,
    /// How to unpark the instance.
    status: ReadyStatus,
}

/// How to unpark an instance in [`Executor::ready`].
enum ReadyStatus {
    /// The instance has never been executed. Its `main` function must be called.
    NotStarted,
    /// The instance is suspended in a call to an imported function of type
    /// [`ModuleImport::Request`], [`ModuleImport::Notification`], or [`ModuleImport::Respond`],
    /// and the message has been delivered, discarded, or handed to the host. The call must
    /// return.
    MessageDelivered,
    /// The instance is suspended in a call to an imported function of type
    /// [`ModuleImport::WaitForMessage`], [`ModuleImport::WaitForResponse`], or
    /// [`ModuleImport::WaitForInterfaceMessage`]. Unless the instance is parked or must terminate, a
    /// message that matches the filter is ready to be delivered to it, either in [`Instance::undelivered`] or
    /// in the queue of its [`Mailbox`].
    WaitingForMessage {
        /// Messages that the instance is waiting for.
        filter: MessageFilter,
        /// Offset in the linear memory of the instance of the buffer where to write the
        /// message.
        buffer_ptr: u32,
        /// Size in bytes of the buffer where to write the message. The range
        /// `buffer_ptr..buffer_ptr + buffer_len` is always within the bounds of the linear
        /// memory, as the linear memory can only grow.
        buffer_len: u32,
    },
}

/// Messages that an instance is waiting for.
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
/// instance itself if it is waiting for one of these messages.
struct Mailbox<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Public key of the instance or external program owning the mailbox.
    public_key: [u8; 32],
    /// Messages waiting to be delivered, in order.
    queue: crossbeam_queue::SegQueue<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// State of the instance or external program owning the mailbox.
    ///
    /// In order to avoid missing a wake-up, the instance checks whether [`Mailbox::queue`]
    /// contains a message that it is waiting for while holding the lock before parking itself, and senders hold the lock while
    /// pushing to [`Mailbox::queue`], unless they know that the instance isn't parked.
    /// Nothing is ever pushed to [`Mailbox::queue`] after the switch to
    /// [`MailboxOwner::Destroyed`].
    owner: spin::Mutex<MailboxOwner<TCodeAlloc, TStackAlloc, TMemAlloc>>,
}

/// See [`Mailbox::owner`].
enum MailboxOwner<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The instance owning the mailbox is either in [`Executor::ready`], or being executed, or
    /// suspended sending a message that hasn't been received yet, in which case it is in the
    /// [`DeliverySource::Instance`] of this message.
    Running {
        /// `true` if [`Executor::terminate_instance`] has been called. The instance must be
        /// destroyed instead of being run.
        terminate: bool,
    },
    /// The instance owning the mailbox is suspended in a call to an imported function of type
    /// [`ModuleImport::WaitForMessage`], [`ModuleImport::WaitForResponse`], or
    /// [`ModuleImport::WaitForInterfaceMessage`], and hasn't received any message that matches the
    /// filter. Its status is always [`ReadyStatus::WaitingForMessage`].
    Parked(ReadyInstance<TCodeAlloc, TStackAlloc, TMemAlloc>),
    /// The mailbox is owned by an external program.
    External {
        /// `true` if [`RunOutcome::ExternalMessageReady`] must be generated when a message is
        /// pushed to [`Mailbox::queue`].
        notify: bool,
    },
    /// The instance or external program owning the mailbox no longer exists. Messages sent to it
    /// must be discarded, and requests must fail. This state is final.
    Destroyed,
}

/// Entry in [`Mailbox::queue`].
struct PendingDelivery<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Where the message comes from.
    source: DeliverySource<TCodeAlloc, TStackAlloc, TMemAlloc>,
    /// Kind of message.
    kind: DeliveryKind,
}

/// See [`PendingDelivery::source`].
enum DeliverySource<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The message is a request or a notification that has been sent by an instance.
    Instance {
        /// Instance that has sent the message. Suspended in a call to an imported function of
        /// type [`ModuleImport::Request`] or [`ModuleImport::Notification`].
        instance: Instance<TCodeAlloc, TStackAlloc, TMemAlloc>,
        /// Offset in the linear memory of `instance` of the buffer containing the message.
        buffer_ptr: u32,
        /// Size in bytes of the buffer containing the message. The range
        /// `buffer_ptr..buffer_ptr + buffer_len` is always within the bounds of the linear
        /// memory of `instance`, as the linear memory can only grow.
        buffer_len: u32,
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
    /// Same as [`Instance::pending_responses`].
    pending_responses: hashbrown::HashMap<
        ([u8; 32], u32),
        VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
        fnv::FnvBuildHasher,
    >,
}

/// Instantiated [`Module`].
struct Instance<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The low-level instance.
    vm: low_level_vm::Instance<
        Arc<low_level_vm::Module<TCodeAlloc>>,
        TCodeAlloc,
        TStackAlloc,
        TMemAlloc,
    >,
    /// Imported functions of the module, ordered by import index. See [`Module::imports`].
    imports: Arc<[ModuleImport]>,
    /// See [`Module::used_interfaces`].
    used_interfaces: Arc<[[u8; 32]]>,
    /// Public key of the instance.
    public_key: [u8; 32],
    /// Mailbox of the instance or external program handling each interface used by the module,
    /// indexed by interface. Doesn't contain the interfaces that are handled by their native
    /// implementation. All the other interfaces used by the module are in this list, which is
    /// checked by [`InstanceBuilder::build`].
    interface_handlers: hashbrown::HashMap<
        [u8; 32],
        Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        fnv::FnvBuildHasher,
    >,
    /// Messages waiting to be delivered to this instance.
    mailbox: Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Messages that have been extracted from [`Instance::mailbox`] but not delivered yet, in
    /// order, either because the instance was waiting for other messages, or because they didn't
    /// fit in the buffer. They are older than the ones in [`Instance::mailbox`].
    undelivered: VecDeque<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Requests delivered to this instance and not answered yet, indexed by public key of the
    /// sender and request identifier. The value contains the mailbox of the sender of each of
    /// these requests, in order of delivery, as a sender can use the same identifier multiple
    /// times. Never contains any empty list.
    pending_responses: hashbrown::HashMap<
        ([u8; 32], u32),
        VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
        fnv::FnvBuildHasher,
    >,
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    Executor<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Pops an instance from the queue of instances that are ready, and runs it until it parks
    /// itself, sends a message on an interface implemented natively, returns from its `main`
    /// function, or fails. In the last two cases, the instance is destroyed.
    ///
    /// If [`Executor::terminate_instance`] has been called for this instance, it is destroyed
    /// without being run.
    ///
    /// Before that, if an instance that uses an interface implemented natively has been created
    /// or destroyed, or if an external program has received a message or has sent a message on an
    /// interface implemented natively, returns the corresponding outcome instead, without running
    /// any instance.
    ///
    /// Returns [`RunOutcome::Idle`] if no instance is ready. Instances become ready again when
    /// a message is delivered to them, which includes calls to [`Executor::respond_native`].
    pub fn run(&self) -> RunOutcome {
        if let Some(event) = self.host_events.pop() {
            return event;
        }

        let Some(ReadyInstance {
            mut instance,
            status,
        }) = self.ready.pop()
        else {
            return RunOutcome::Idle;
        };

        let must_terminate = matches!(
            *instance.mailbox.owner.lock(),
            MailboxOwner::Running { terminate: true }
        );
        if must_terminate {
            self.destroy(instance);
            return RunOutcome::Ran;
        }

        let mut outcome = match status {
            ReadyStatus::NotStarted => instance.vm.call("main", &[]),
            ReadyStatus::MessageDelivered => instance.vm.resume(None),
            ReadyStatus::WaitingForMessage {
                filter,
                buffer_ptr,
                buffer_len,
            } => {
                // An instance is only pushed with this status if a message that matches the
                // filter is available, and nothing else than the instance itself pops from its
                // mailbox.
                let Some(delivery_index) = instance.find_message(&filter) else {
                    unreachable!()
                };

                let encoded = instance.undelivered[delivery_index].as_delivery();
                let total_len = encoded.encoded_len();
                // If the encoded message doesn't fit in a `u32`, it doesn't fit in the buffer
                // either, and returning `u32::MAX` conveys that.
                let total_len_u32 = u32::try_from(total_len).unwrap_or(u32::MAX);
                if total_len_u32 <= buffer_len {
                    // The buffer is within the bounds of the memory, as checked when the instance
                    // started waiting, and the memory can only grow.
                    let Some(destination) = usize::try_from(buffer_ptr).ok().and_then(|ptr| {
                        instance
                            .vm
                            .memory_mut()
                            .get_mut(ptr..)?
                            .get_mut(..total_len)
                    }) else {
                        unreachable!()
                    };
                    let mut written = 0;
                    encoded.encode_into(|bytes| {
                        destination[written..][..bytes.len()].copy_from_slice(bytes);
                        written += bytes.len();
                    });
                    let Some(delivery) = instance.undelivered.remove(delivery_index) else {
                        unreachable!()
                    };
                    self.finish_delivery(&mut instance.pending_responses, delivery);
                }

                instance
                    .vm
                    .resume(Some(low_level_vm::Value::I32(total_len_u32.cast_signed())))
            }
        };

        loop {
            match outcome {
                // TODO: report the error somehow
                Err(_) | Ok(low_level_vm::RunOutcome::Return(_)) => {
                    self.destroy(instance);
                    return RunOutcome::Ran;
                }
                Ok(low_level_vm::RunOutcome::ImportCall { import, args }) => {
                    // The low-level VM only reports imports that exist in the module, and
                    // `instance.imports` contains all the imports of the module.
                    let import = usize::try_from(import)
                        .ok()
                        .and_then(|import| instance.imports.get(import))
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
                    // TODO: report the error somehow
                    let Some(buffer) = usize::try_from(buffer_ptr)
                        .ok()
                        .zip(usize::try_from(buffer_len).ok())
                        .and_then(|(ptr, len)| instance.vm.memory().get(ptr..)?.get(..len))
                    else {
                        self.destroy(instance);
                        return RunOutcome::Ran;
                    };
                    match import {
                        ModuleImport::Request { interface }
                            if !instance.interface_handlers.contains_key(&interface) =>
                        {
                            let [low_level_vm::Value::I32(id)] = *extra_args else {
                                unreachable!()
                            };
                            let outcome = RunOutcome::NativeRequest {
                                interface,
                                sender: instance.public_key,
                                id: id.cast_unsigned(),
                                message: buffer.to_vec(),
                            };
                            self.ready.push(ReadyInstance {
                                instance,
                                status: ReadyStatus::MessageDelivered,
                            });
                            return outcome;
                        }
                        ModuleImport::Notification { interface }
                            if !instance.interface_handlers.contains_key(&interface) =>
                        {
                            let outcome = RunOutcome::NativeNotification {
                                interface,
                                sender: instance.public_key,
                                message: buffer.to_vec(),
                            };
                            self.ready.push(ReadyInstance {
                                instance,
                                status: ReadyStatus::MessageDelivered,
                            });
                            return outcome;
                        }
                        ModuleImport::Request { interface }
                        | ModuleImport::Notification { interface } => {
                            let mailbox = Arc::clone(
                                instance
                                    .interface_handlers
                                    .get(&interface)
                                    .unwrap_or_else(|| unreachable!()),
                            );
                            let kind = match *extra_args {
                                [low_level_vm::Value::I32(id)] => DeliveryKind::Request {
                                    interface,
                                    id: id.cast_unsigned(),
                                },
                                [] => DeliveryKind::Notification { interface },
                                _ => unreachable!(),
                            };
                            self.deliver(
                                &mailbox,
                                PendingDelivery {
                                    source: DeliverySource::Instance {
                                        instance,
                                        buffer_ptr,
                                        buffer_len,
                                    },
                                    kind,
                                },
                            );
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
                            let Some(requester) = usize::try_from(requester_ptr.cast_unsigned())
                                .ok()
                                .and_then(|ptr| instance.vm.memory().get(ptr..)?.get(..32))
                            else {
                                // TODO: report the error somehow
                                self.destroy(instance);
                                return RunOutcome::Ran;
                            };
                            let requester =
                                <[u8; 32]>::try_from(requester).unwrap_or_else(|_| unreachable!());

                            // Only requests that have been delivered and not answered yet can be
                            // answered.
                            let hashbrown::hash_map::Entry::Occupied(mut entry) =
                                instance.pending_responses.entry((requester, id))
                            else {
                                // TODO: report the error somehow
                                self.destroy(instance);
                                return RunOutcome::Ran;
                            };
                            let mailbox = entry
                                .get_mut()
                                .pop_front()
                                .unwrap_or_else(|| unreachable!());
                            if entry.get().is_empty() {
                                entry.remove();
                            }

                            // The response is copied, so that the instance doesn't have to wait for
                            // the requester to receive it. Otherwise, the two instances would wait
                            // for each other if the requester is itself suspended sending another
                            // message to this instance.
                            // If the requester has been destroyed, the response is discarded.
                            if let Some(mailbox) = mailbox.upgrade() {
                                self.deliver(
                                    &mailbox,
                                    PendingDelivery {
                                        source: DeliverySource::Host {
                                            sender_public_key: instance.public_key,
                                            message: buffer.to_vec(),
                                        },
                                        kind: DeliveryKind::Response { id },
                                    },
                                );
                            }
                            self.ready.push(ReadyInstance {
                                instance,
                                status: ReadyStatus::MessageDelivered,
                            });
                        }
                        ModuleImport::WaitForMessage
                        | ModuleImport::WaitForResponse
                        | ModuleImport::WaitForInterfaceMessage => {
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
                                    let Some(interface) =
                                        usize::try_from(interface_ptr.cast_unsigned())
                                            .ok()
                                            .and_then(|ptr| {
                                                instance.vm.memory().get(ptr..)?.get(..32)
                                            })
                                    else {
                                        // TODO: report the error somehow
                                        self.destroy(instance);
                                        return RunOutcome::Ran;
                                    };
                                    MessageFilter::Interface {
                                        interface: <[u8; 32]>::try_from(interface)
                                            .unwrap_or_else(|_| unreachable!()),
                                    }
                                }
                                _ => unreachable!(),
                            };

                            let mailbox = Arc::clone(&instance.mailbox);
                            let mut owner = mailbox.owner.lock();
                            let status = ReadyStatus::WaitingForMessage {
                                filter,
                                buffer_ptr,
                                buffer_len,
                            };
                            // If the instance must terminate, the next call to `run` destroys it.
                            if !matches!(*owner, MailboxOwner::Running { terminate: true })
                                && instance.find_message(&filter).is_none()
                            {
                                *owner = MailboxOwner::Parked(ReadyInstance { instance, status });
                            } else {
                                self.ready.push(ReadyInstance { instance, status });
                            }
                        }
                    }
                    return RunOutcome::Ran;
                }
                Ok(low_level_vm::RunOutcome::MemoryGrow { delta }) => {
                    let result = match instance.vm.grow_memory(delta) {
                        // The number of pages is at most 65536, and thus always fits in an `i32`.
                        Some(old_pages) => {
                            i32::try_from(old_pages).unwrap_or_else(|_| unreachable!())
                        }
                        None => -1,
                    };
                    outcome = instance.vm.resume(Some(low_level_vm::Value::I32(result)));
                }
            }
        }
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

    /// Pushes a message to the queue of the given mailbox, and marks the instance owning this
    /// mailbox as ready if it is waiting for this message.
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
        let mut owner = mailbox.owner.lock();

        if let MailboxOwner::Destroyed = *owner {
            drop(owner);
            self.fail_delivery(&mailbox.public_key, delivery);
            return;
        }

        let is_waited_for = match &*owner {
            MailboxOwner::Parked(ReadyInstance {
                status: ReadyStatus::WaitingForMessage { filter, .. },
                ..
            }) => delivery.matches(filter),
            _ => false,
        };

        mailbox.queue.push(delivery);
        match &mut *owner {
            MailboxOwner::Running { .. } => {}
            MailboxOwner::Parked(_) if !is_waited_for => {}
            MailboxOwner::Parked(_) => {
                let MailboxOwner::Parked(parked) =
                    core::mem::replace(&mut *owner, MailboxOwner::Running { terminate: false })
                else {
                    unreachable!()
                };
                self.ready.push(parked);
            }
            MailboxOwner::External { notify } => {
                if core::mem::replace(notify, false) {
                    self.host_events.push(RunOutcome::ExternalMessageReady {
                        program: mailbox.public_key,
                    });
                }
            }
            // Checked above.
            MailboxOwner::Destroyed => unreachable!(),
        }
    }

    /// Must be called after a message has been copied to its recipient, whose requests waiting
    /// for an answer are `pending_responses`.
    ///
    /// If the message is a request, it is added to `pending_responses`. If the message has been
    /// sent by an instance, this instance continues its execution.
    fn finish_delivery(
        &self,
        pending_responses: &mut hashbrown::HashMap<
            ([u8; 32], u32),
            VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
            fnv::FnvBuildHasher,
        >,
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        if let DeliveryKind::Request { id, .. } = delivery.kind {
            let sender = match &delivery.source {
                DeliverySource::Instance { instance, .. } => &instance.mailbox,
                DeliverySource::External { sender, .. } => sender,
                // The host never sends requests.
                DeliverySource::Host { .. } => unreachable!(),
            };
            pending_responses
                .entry((sender.public_key, id))
                .or_default()
                .push_back(Arc::downgrade(sender));
        }

        if let DeliverySource::Instance { instance, .. } = delivery.source {
            self.ready.push(ReadyInstance {
                instance,
                status: ReadyStatus::MessageDelivered,
            });
        }
    }

    /// Discards a message sent to the instance or external program whose public key is
    /// `recipient`, which no longer exists.
    ///
    /// If the message has been sent by an instance, this instance continues its execution. If it
    /// is a request, [`DeliveryKind::HandlerTerminated`] is additionally delivered to its sender.
    fn fail_delivery(
        &self,
        recipient: &[u8; 32],
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        let failure = if let DeliveryKind::Request { id, .. } = delivery.kind {
            Some(PendingDelivery {
                source: DeliverySource::Host {
                    sender_public_key: *recipient,
                    message: Vec::new(),
                },
                kind: DeliveryKind::HandlerTerminated { id },
            })
        } else {
            None
        };

        match delivery.source {
            DeliverySource::Instance { instance, .. } => {
                if let Some(failure) = failure {
                    // The sender is suspended in the call that sends the request, and thus isn't
                    // parked.
                    instance.mailbox.queue.push(failure);
                }
                self.ready.push(ReadyInstance {
                    instance,
                    status: ReadyStatus::MessageDelivered,
                });
            }
            DeliverySource::External { sender, .. } => {
                if let Some(failure) = failure {
                    self.deliver(&sender, failure);
                }
            }
            DeliverySource::Host { .. } => {}
        }
    }

    /// Makes the instance whose public key is `public_key` terminate, no matter what it is doing.
    /// This has the same consequences as if its execution had failed.
    ///
    /// The instance is destroyed by a later call to [`Executor::run`], and doesn't execute any code
    /// in the meantime, except if it is currently being run by a different thread. If the instance
    /// is suspended sending a message to another instance or to an external program, it is only
    /// destroyed once this message has been received, or once the recipient has terminated.
    ///
    /// Does nothing if there is no such instance, or if it is an external program.
    pub fn terminate_instance(&self, public_key: &[u8; 32]) {
        let Some(mailbox) = self.mailboxes.lock().get(public_key).map(Arc::clone) else {
            return;
        };

        let mut owner = mailbox.owner.lock();
        match &mut *owner {
            MailboxOwner::Running { terminate } => *terminate = true,
            MailboxOwner::Parked(_) => {
                let MailboxOwner::Parked(parked) =
                    core::mem::replace(&mut *owner, MailboxOwner::Running { terminate: true })
                else {
                    unreachable!()
                };
                self.ready.push(parked);
            }
            MailboxOwner::External { .. } | MailboxOwner::Destroyed => {}
        }
    }

    /// Destroys the given instance.
    ///
    /// The messages waiting to be delivered to it are discarded, and the instances that have
    /// sent them continue their execution. All the requests sent to it and that it hasn't
    /// answered fail with [`DeliveryKind::HandlerTerminated`]. The handlers of the interfaces it
    /// uses are notified with [`DeliveryKind::UserTerminated`] or
    /// [`RunOutcome::NativeUserTerminated`].
    fn destroy(&self, instance: Instance<TCodeAlloc, TStackAlloc, TMemAlloc>) {
        let Instance {
            vm,
            used_interfaces,
            interface_handlers,
            mailbox,
            undelivered,
            pending_responses,
            ..
        } = instance;

        // The memory of the instance is no longer needed.
        drop(vm);

        self.terminate(
            &used_interfaces,
            &interface_handlers,
            &mailbox,
            undelivered,
            pending_responses,
        );
    }

    /// Common implementation of [`Executor::destroy`] and
    /// [`Executor::unregister_external_program`]. The parameters are the properties of the
    /// instance or external program.
    fn terminate(
        &self,
        used_interfaces: &[[u8; 32]],
        interface_handlers: &hashbrown::HashMap<
            [u8; 32],
            Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
            fnv::FnvBuildHasher,
        >,
        mailbox: &Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>,
        undelivered: VecDeque<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        pending_responses: hashbrown::HashMap<
            ([u8; 32], u32),
            VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
            fnv::FnvBuildHasher,
        >,
    ) {
        // Nothing can be pushed to the queue anymore after this. See `Mailbox::owner`.
        *mailbox.owner.lock() = MailboxOwner::Destroyed;
        for delivery in undelivered
            .into_iter()
            .chain(core::iter::from_fn(|| mailbox.queue.pop()))
        {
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
                None => self.host_events.push(RunOutcome::NativeUserTerminated {
                    interface: *interface,
                    user: mailbox.public_key,
                }),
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
            queue: crossbeam_queue::SegQueue::new(),
            owner: spin::Mutex::new(MailboxOwner::External { notify: true }),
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
                None => self.host_events.push(RunOutcome::NativeUserConnected {
                    interface: *interface,
                    user: public_key,
                }),
            }
        }
        external_programs.insert(
            public_key,
            ExternalProgram {
                used_interfaces,
                interface_handlers: handlers,
                mailbox,
                pending_responses: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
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
            pending_responses,
        }) = self.external_programs.lock().remove(public_key)
        else {
            return;
        };

        self.terminate(
            &used_interfaces,
            &interface_handlers,
            &mailbox,
            VecDeque::new(),
            pending_responses,
        );
    }

    /// Returns the next message delivered to the given external program, in the format described
    /// in the `program-mailbox` crate, which is the same as the one of the messages delivered to
    /// instances.
    ///
    /// Returns `None` if no message is available, in which case [`Executor::run`] will later
    /// return [`RunOutcome::ExternalMessageReady`]. Also returns `None` if there is no such
    /// external program.
    pub fn next_external_message(&self, public_key: &[u8; 32]) -> Option<Vec<u8>> {
        let mut external_programs = self.external_programs.lock();
        let program = external_programs.get_mut(public_key)?;

        let mut owner = program.mailbox.owner.lock();
        let Some(delivery) = program.mailbox.queue.pop() else {
            *owner = MailboxOwner::External { notify: true };
            return None;
        };
        drop(owner);

        let encoded = delivery.as_delivery();
        let mut message = Vec::with_capacity(encoded.encoded_len());
        encoded.encode_into(|bytes| message.extend_from_slice(bytes));
        self.finish_delivery(&mut program.pending_responses, delivery);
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
        let mut external_programs = self.external_programs.lock();
        let Some(program) = external_programs.get_mut(message.sender_public_key) else {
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
                let hashbrown::hash_map::Entry::Occupied(mut entry) =
                    program.pending_responses.entry((*requester, id))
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
    Instance<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Returns the index within [`Instance::undelivered`] of the oldest message that matches the
    /// filter, or `None` if there isn't any.
    ///
    /// Moves messages from [`Instance::mailbox`] to [`Instance::undelivered`] until one of them
    /// matches the filter.
    fn find_message(&mut self, filter: &MessageFilter) -> Option<usize> {
        if let Some(index) = self
            .undelivered
            .iter()
            .position(|delivery| delivery.matches(filter))
        {
            return Some(index);
        }

        while let Some(delivery) = self.mailbox.queue.pop() {
            let matches = delivery.matches(filter);
            self.undelivered.push_back(delivery);
            if matches {
                return Some(self.undelivered.len() - 1);
            }
        }

        None
    }
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Returns `true` if an instance that is waiting for the messages described by the filter must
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
            // The range is within the bounds of the memory of the sender, as it has been checked
            // when the sender sent the message and the memory can only grow.
            DeliverySource::Instance {
                instance,
                buffer_ptr,
                buffer_len,
            } => (
                &instance.public_key,
                usize::try_from(*buffer_ptr)
                    .ok()
                    .zip(usize::try_from(*buffer_len).ok())
                    .and_then(|(ptr, len)| instance.vm.memory().get(ptr..)?.get(..len))
                    .unwrap_or_else(|| unreachable!()),
            ),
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

/// Outcome of [`Executor::run`].
#[derive(Debug)]
pub enum RunOutcome {
    /// No instance was ready.
    Idle,
    /// An instance has run, and has parked itself, returned from its `main` function, or
    /// failed.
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
    /// created. If [`Executor::run`] isn't called by multiple threads at the same
    /// time, this is reported before any request or notification that this instance sends on
    /// this interface.
    NativeUserConnected {
        /// Interface used by the instance.
        interface: [u8; 32],
        /// Public key of the instance or external program.
        user: [u8; 32],
    },
    /// An instance or external program that uses an interface implemented natively has been
    /// destroyed. If [`Executor::run`] isn't called by multiple threads at the same
    /// time, this is reported after all the requests and notifications that this instance has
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
    /// returned at the next call.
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
    pub fn build(self) -> Result<Module<TCodeAlloc>, ModuleBuilderError> {
        let inner = self.inner.build().map_err(ModuleBuilderError::Vm)?;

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
    /// Module to instantiate.
    module: Module<TCodeAlloc>,
    /// Public key of the instance.
    public_key: [u8; 32],
    /// List of `(interface, handler public key)` registered with
    /// [`InstanceBuilder::register_interface_handler`], in order of registration. Might contain
    /// duplicate interfaces, which are reported by [`InstanceBuilder::build`].
    interface_handlers: Vec<([u8; 32], [u8; 32])>,
    /// Wasm stack of the instance.
    stack: Box<[u64], TStackAlloc>,
    /// Allocator of the linear memory of the instance.
    memory_allocator: TMemAlloc,
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    InstanceBuilder<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Initializes a new builder for an instance of the given module, whose public key is
    /// `public_key`.
    ///
    /// `stack` is used as the Wasm stack of the instance, and its linear memory is allocated
    /// with `memory_allocator`. The size of `stack` never changes, and the instance traps if
    /// the Wasm stack overflows. See [`low_level_vm::Instance::new`] for more details.
    ///
    /// Initially, no interface has a handler.
    #[inline]
    pub fn new(
        module: &Module<TCodeAlloc>,
        public_key: [u8; 32],
        stack: Box<[u64], TStackAlloc>,
        memory_allocator: TMemAlloc,
    ) -> Self {
        InstanceBuilder {
            module: module.clone(),
            public_key,
            interface_handlers: Vec::new(),
            stack,
            memory_allocator,
        }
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

    /// Instantiates the module and pushes the new instance to the queue of instances that are
    /// ready in the given executor. The `main` function of the instance will be called by
    /// [`Executor::run`].
    ///
    /// Returns an error if an interface has been registered multiple times with
    /// [`InstanceBuilder::register_interface_handler`], or if an interface used by the module
    /// is neither implemented natively nor registered, or if the handler of an interface is
    /// neither an instance nor an external program, or if an instance or external program with
    /// the same public key already exists or is the public key of the handler of an
    /// interface implemented natively. Also returns an error if allocating the
    /// linear memory of the instance fails, or if a data segment of the module doesn't fit in
    /// its linear memory.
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

        let vm = low_level_vm::Instance::new(self.module.inner, self.stack, self.memory_allocator)
            .map_err(InstanceBuilderError::Vm)?;

        let mailbox = Arc::new(Mailbox {
            public_key: self.public_key,
            queue: crossbeam_queue::SegQueue::new(),
            owner: spin::Mutex::new(MailboxOwner::Running { terminate: false }),
        });
        mailboxes.insert(self.public_key, Arc::clone(&mailbox));

        // The handlers are notified before the instance is pushed to the queue of instances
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
                None => executor.host_events.push(RunOutcome::NativeUserConnected {
                    interface: *interface,
                    user: self.public_key,
                }),
            }
        }

        executor.ready.push(ReadyInstance {
            instance: Instance {
                vm,
                imports: self.module.imports,
                used_interfaces: self.module.used_interfaces,
                public_key: self.public_key,
                interface_handlers,
                mailbox,
                undelivered: VecDeque::new(),
                pending_responses: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
            },
            status: ReadyStatus::NotStarted,
        });

        Ok(())
    }
}

/// Error that can happen in [`InstanceBuilder::build`].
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
