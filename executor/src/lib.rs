//! Collection of Wasm instances and scheduling of their execution.
//!
//! The [`Executor`] holds a queue of instances that are ready to execute. Instances are added
//! to it with [`InstanceBuilder::build`], and [`Executor::run`] pops an instance from the queue
//! and runs it until it parks itself.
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
use core::{
    alloc::Allocator,
    fmt,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Queue of Wasm instances that are ready to execute.
pub struct Executor<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Instances that are ready to unpark, alongside with what to do when unparking them.
    ready: crossbeam_queue::SegQueue<ReadyInstance<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Interfaces implemented natively by the host, with the public key of their handler. See
    /// [`ExecutorBuilder::register_native_interface`].
    native_interfaces: hashbrown::HashMap<[u8; 32], [u8; 32], fnv::FnvBuildHasher>,
    /// Events concerning the interfaces implemented natively that must be returned by
    /// [`Executor::run`]. Always either [`RunOutcome::NativeUserConnected`] or
    /// [`RunOutcome::NativeUserTerminated`].
    native_events: crossbeam_queue::SegQueue<RunOutcome>,
    /// Mailbox of each instance that hasn't been destroyed yet, indexed by public key of the
    /// instance.
    // TODO: do better than a spin::Mutex
    mailboxes: spin::Mutex<
        hashbrown::HashMap<
            [u8; 32],
            Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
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
    /// instances of the executor.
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
            native_events: crossbeam_queue::SegQueue::new(),
            mailboxes: spin::Mutex::new(hashbrown::HashMap::with_hasher(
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
    /// [`ModuleImport::WaitForMessage`], and a message is ready to be delivered to it, either
    /// in [`Instance::oversized_delivery`] or in the queue of its [`Mailbox`].
    WaitingForMessage {
        /// Offset in the linear memory of the instance of the buffer where to write the
        /// message.
        buffer_ptr: u32,
        /// Size in bytes of the buffer where to write the message. The range
        /// `buffer_ptr..buffer_ptr + buffer_len` is always within the bounds of the linear
        /// memory, as the linear memory can only grow.
        buffer_len: u32,
    },
}

/// Messages waiting to be delivered to an instance, alongside with the instance itself if it is
/// waiting for one of these messages.
struct Mailbox<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// Public key of the instance owning the mailbox.
    public_key: [u8; 32],
    /// Messages waiting to be delivered, in order.
    ///
    /// The number of requests and notifications is limited by
    /// [`Mailbox::max_incoming_messages`], and the number of responses and failures is limited
    /// by [`Instance::max_unanswered_requests`]. Messages of kind
    /// [`DeliveryKind::UserConnected`] and [`DeliveryKind::UserTerminated`] can't be discarded,
    /// and their number is only limited by the number of instances that the host creates.
    queue: crossbeam_queue::SegQueue<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Number of requests and notifications in [`Mailbox::queue`] and
    /// [`Instance::oversized_delivery`]. Only increased while [`Mailbox::owner`] is locked.
    num_incoming_messages: AtomicUsize,
    /// Maximum value of [`Mailbox::num_incoming_messages`].
    max_incoming_messages: usize,
    /// State of the instance owning the mailbox.
    ///
    /// In order to avoid missing a wake-up, the instance checks whether [`Mailbox::queue`] is
    /// empty while holding the lock before parking itself, and senders hold the lock while
    /// pushing to [`Mailbox::queue`], unless they know that the instance isn't parked.
    /// Nothing is ever pushed to [`Mailbox::queue`] after the switch to
    /// [`MailboxOwner::Destroyed`].
    owner: spin::Mutex<MailboxOwner<TCodeAlloc, TStackAlloc, TMemAlloc>>,
}

/// See [`Mailbox::owner`].
enum MailboxOwner<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator> {
    /// The instance owning the mailbox is either in [`Executor::ready`] or being executed.
    Running,
    /// The instance owning the mailbox is suspended in a call to an imported function of type
    /// [`ModuleImport::WaitForMessage`] and [`Mailbox::queue`] was empty at the time of the
    /// call. Its status is always [`ReadyStatus::WaitingForMessage`].
    Parked(ReadyInstance<TCodeAlloc, TStackAlloc, TMemAlloc>),
    /// The instance owning the mailbox has been destroyed. Messages sent to it must be
    /// discarded, and requests must fail. This state is final.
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
    /// The message has been passed to [`Executor::respond_native`], or is a copy of a message
    /// sent with [`ModuleImport::Respond`], or has been generated by the executor itself.
    Host {
        /// Public key reported as the sender of the message. For messages passed to
        /// [`Executor::respond_native`], this is the public key of the handler of the interface
        /// implemented natively the message has been sent on. For messages sent with
        /// [`ModuleImport::Respond`], this is the public key of the instance that has answered.
        /// For [`DeliveryKind::HandlerTerminated`] and [`DeliveryKind::HandlerOverloaded`], this
        /// is the public key of the instance that the request was sent to. For
        /// [`DeliveryKind::UserConnected`] and [`DeliveryKind::UserTerminated`], this is the
        /// public key of the user.
        sender_public_key: [u8; 32],
        /// The message.
        message: Vec<u8>,
    },
}

/// See [`PendingDelivery::kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryKind {
    /// Message sent with [`ModuleImport::Notification`].
    Notification,
    /// Message sent with [`ModuleImport::Request`].
    Request {
        /// Identifier passed by the sender. Opaque to the executor.
        id: u32,
    },
    /// Message sent with [`ModuleImport::Respond`].
    Response {
        /// Identifier of the request being answered.
        id: u32,
    },
    /// Generated by the executor when the instance that a request has been sent to has been
    /// destroyed, either before or after the request was sent, without answering it. The message
    /// is empty.
    HandlerTerminated {
        /// Identifier of the request that has failed.
        id: u32,
    },
    /// Generated by the executor when a request has been discarded because too many messages
    /// were already waiting to be delivered to its recipient. The message is empty.
    HandlerOverloaded {
        /// Identifier of the request that has failed.
        id: u32,
    },
    /// Generated by the executor when an instance that uses an interface handled by the
    /// recipient has been created. The message is the interface.
    UserConnected,
    /// Generated by the executor when an instance that uses an interface handled by the
    /// recipient has been destroyed. The message is the interface.
    UserTerminated,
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
    /// Mailbox of the instance handling each interface used by the module, indexed by
    /// interface. Doesn't contain the interfaces implemented natively.
    interface_handlers: hashbrown::HashMap<
        [u8; 32],
        Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
        fnv::FnvBuildHasher,
    >,
    /// Messages waiting to be delivered to this instance.
    mailbox: Arc<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>,
    /// Message that didn't fit in the buffer passed to `wait_for_message`. Delivered before
    /// the ones in [`Instance::mailbox`], in order to preserve the ordering.
    oversized_delivery: Option<Box<PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
    /// Requests delivered to this instance and not answered yet, indexed by public key of the
    /// sender and request identifier. The value contains the mailbox of the sender of each of
    /// these requests, in order of delivery, as a sender can use the same identifier multiple
    /// times. Never contains any empty list.
    pending_responses: hashbrown::HashMap<
        ([u8; 32], u32),
        VecDeque<Weak<Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>>>,
        fnv::FnvBuildHasher,
    >,
    /// Number of requests sent by this instance, including on interfaces implemented natively,
    /// whose response or failure hasn't been delivered to this instance yet. In other words,
    /// the amount of space that is reserved for responses in [`Instance::mailbox`].
    num_unanswered_requests: usize,
    /// Maximum value of [`Instance::num_unanswered_requests`]. The instance is destroyed if it
    /// tries to exceed it.
    max_unanswered_requests: usize,
}

impl<TCodeAlloc: Allocator, TStackAlloc: Allocator, TMemAlloc: Allocator>
    Executor<TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Pops an instance from the queue of instances that are ready, and runs it until it parks
    /// itself, sends a message on an interface implemented natively, returns from its `main`
    /// function, or fails. In the last two cases, the instance is destroyed.
    ///
    /// Before that, if an instance that uses an interface implemented natively has been created
    /// or destroyed, returns [`RunOutcome::NativeUserConnected`] or
    /// [`RunOutcome::NativeUserTerminated`] instead, without running any instance.
    ///
    /// Returns [`RunOutcome::Idle`] if no instance is ready. Instances become ready again when
    /// a message is delivered to them, which includes calls to [`Executor::respond_native`].
    pub fn run(&self) -> RunOutcome {
        if let Some(event) = self.native_events.pop() {
            return event;
        }

        let Some(ReadyInstance {
            mut instance,
            status,
        }) = self.ready.pop()
        else {
            return RunOutcome::Idle;
        };

        let mut outcome = match status {
            ReadyStatus::NotStarted => instance.vm.call("main", &[]),
            ReadyStatus::MessageDelivered => instance.vm.resume(None),
            ReadyStatus::WaitingForMessage {
                buffer_ptr,
                buffer_len,
            } => {
                // An instance is only pushed with this status if a message is available, and
                // nothing else than the instance itself pops from its mailbox.
                let delivery = instance
                    .oversized_delivery
                    .take()
                    .map(|delivery| *delivery)
                    .or_else(|| instance.mailbox.queue.pop())
                    .unwrap_or_else(|| unreachable!());

                let (sender_public_key, message) = match &delivery.source {
                    // The range is within the bounds of the memory of the sender, as it has
                    // been checked when the sender sent the message and the memory can only
                    // grow.
                    DeliverySource::Instance {
                        instance: sender,
                        buffer_ptr,
                        buffer_len,
                    } => (
                        &sender.public_key,
                        usize::try_from(*buffer_ptr)
                            .ok()
                            .zip(usize::try_from(*buffer_len).ok())
                            .and_then(|(ptr, len)| sender.vm.memory().get(ptr..)?.get(..len))
                            .unwrap_or_else(|| unreachable!()),
                    ),
                    DeliverySource::Host {
                        sender_public_key,
                        message,
                    } => (sender_public_key, &message[..]),
                };

                // The message is delivered as a CBOR sequence of the public key of the sender
                // as a `bstr`, the kind of message as a `uint`, the identifier of the request
                // as a `uint` or `nil` for notifications, and the message as a `bstr`.
                // If the message doesn't fit in a `u32`, it doesn't fit in the buffer either,
                // and the head of the `bstr` is irrelevant.
                let mut prefix = arrayvec::ArrayVec::<u8, 45>::new();
                push_cbor_head(&mut prefix, 2, 32);
                prefix
                    .try_extend_from_slice(sender_public_key)
                    .unwrap_or_else(|_| unreachable!());
                match delivery.kind {
                    DeliveryKind::Notification => {
                        prefix.push(0x00);
                        prefix.push(0xf6);
                    }
                    DeliveryKind::Request { id } => {
                        prefix.push(0x01);
                        push_cbor_head(&mut prefix, 0, id);
                    }
                    DeliveryKind::Response { id } => {
                        prefix.push(0x02);
                        push_cbor_head(&mut prefix, 0, id);
                    }
                    DeliveryKind::HandlerTerminated { id } => {
                        prefix.push(0x05);
                        push_cbor_head(&mut prefix, 0, id);
                    }
                    DeliveryKind::HandlerOverloaded { id } => {
                        prefix.push(0x06);
                        push_cbor_head(&mut prefix, 0, id);
                    }
                    DeliveryKind::UserConnected => {
                        prefix.push(0x03);
                        prefix.push(0xf6);
                    }
                    DeliveryKind::UserTerminated => {
                        prefix.push(0x04);
                        prefix.push(0xf6);
                    }
                }
                push_cbor_head(
                    &mut prefix,
                    2,
                    u32::try_from(message.len()).unwrap_or(u32::MAX),
                );

                // If the encoded message doesn't fit in a `u32`, it doesn't fit in the buffer
                // either, and returning `u32::MAX` conveys that.
                let total_len = prefix.len().saturating_add(message.len());
                let total_len_u32 = u32::try_from(total_len).unwrap_or(u32::MAX);
                if total_len_u32 <= buffer_len {
                    // The buffer is within the bounds of the memory, as checked when
                    // `wait_for_message` was called, and the memory can only grow.
                    let Some(destination) = usize::try_from(buffer_ptr).ok().and_then(|ptr| {
                        instance
                            .vm
                            .memory_mut()
                            .get_mut(ptr..)?
                            .get_mut(..total_len)
                    }) else {
                        unreachable!()
                    };
                    let (destination_prefix, destination_message) =
                        destination.split_at_mut(prefix.len());
                    destination_prefix.copy_from_slice(&prefix);
                    destination_message.copy_from_slice(message);
                    // Free the space that the message was using in the mailbox.
                    match delivery.kind {
                        DeliveryKind::Request { .. } | DeliveryKind::Notification => {
                            instance
                                .mailbox
                                .num_incoming_messages
                                .fetch_sub(1, Ordering::Relaxed);
                        }
                        DeliveryKind::Response { .. }
                        | DeliveryKind::HandlerTerminated { .. }
                        | DeliveryKind::HandlerOverloaded { .. } => {
                            // Saturates if the host has answered the same request multiple
                            // times.
                            instance.num_unanswered_requests =
                                instance.num_unanswered_requests.saturating_sub(1);
                        }
                        DeliveryKind::UserConnected | DeliveryKind::UserTerminated => {}
                    }
                    if let DeliveryKind::Request { id } = delivery.kind {
                        // The host never sends requests.
                        let DeliverySource::Instance {
                            instance: sender, ..
                        } = &delivery.source
                        else {
                            unreachable!()
                        };
                        instance
                            .pending_responses
                            .entry((*sender_public_key, id))
                            .or_default()
                            .push_back(Arc::downgrade(&sender.mailbox));
                    }
                    if let DeliverySource::Instance {
                        instance: sender, ..
                    } = delivery.source
                    {
                        self.ready.push(ReadyInstance {
                            instance: sender,
                            status: ReadyStatus::MessageDelivered,
                        });
                    }
                } else {
                    instance.oversized_delivery = Some(Box::new(delivery));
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

                    // Reserve space in the mailbox for the response.
                    if let ModuleImport::Request { .. } = import {
                        if instance.num_unanswered_requests >= instance.max_unanswered_requests {
                            // TODO: report the error somehow
                            self.destroy(instance);
                            return RunOutcome::Ran;
                        }
                        instance.num_unanswered_requests += 1;
                    }

                    match import {
                        ModuleImport::Request { interface }
                            if self.native_interfaces.contains_key(&interface) =>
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
                            if self.native_interfaces.contains_key(&interface) =>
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
                            // `InstanceBuilder::build` makes sure that all the interfaces used
                            // by the module are either implemented natively or have a handler.
                            let mailbox = Arc::clone(
                                instance
                                    .interface_handlers
                                    .get(&interface)
                                    .unwrap_or_else(|| unreachable!()),
                            );
                            let kind = match *extra_args {
                                [low_level_vm::Value::I32(id)] => DeliveryKind::Request {
                                    id: id.cast_unsigned(),
                                },
                                [] => DeliveryKind::Notification,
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
                            // the requester to receive it. Otherwise, the two instances would
                            // wait for each other if the requester is itself waiting for this
                            // instance to receive another message. Space for the response has
                            // been reserved in the mailbox of the requester.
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
                        ModuleImport::WaitForMessage => {
                            let mailbox = Arc::clone(&instance.mailbox);
                            let mut owner = mailbox.owner.lock();
                            let status = ReadyStatus::WaitingForMessage {
                                buffer_ptr,
                                buffer_len,
                            };
                            if instance.oversized_delivery.is_none() && mailbox.queue.is_empty() {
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
    /// whether such a request has been sent and not answered yet. Answering the same request
    /// multiple times makes the instance use more memory than its limits allow.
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
    /// mailbox as ready if it is waiting for a message.
    ///
    /// If the instance owning this mailbox has been destroyed, or if the message is a request or
    /// a notification and the mailbox is full, [`Executor::fail_delivery`] is called instead.
    fn deliver(
        &self,
        mailbox: &Mailbox<TCodeAlloc, TStackAlloc, TMemAlloc>,
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
    ) {
        let mut owner = mailbox.owner.lock();

        if let MailboxOwner::Destroyed = *owner {
            drop(owner);
            self.fail_delivery(&mailbox.public_key, delivery, |id| {
                DeliveryKind::HandlerTerminated { id }
            });
            return;
        }

        // All the other kinds of messages either have space reserved for them or can't be
        // discarded.
        if let DeliveryKind::Request { .. } | DeliveryKind::Notification = delivery.kind {
            // The value can only be decreased by other threads, as `owner` is locked.
            if mailbox.num_incoming_messages.load(Ordering::Relaxed)
                >= mailbox.max_incoming_messages
            {
                drop(owner);
                self.fail_delivery(&mailbox.public_key, delivery, |id| {
                    DeliveryKind::HandlerOverloaded { id }
                });
                return;
            }
            mailbox
                .num_incoming_messages
                .fetch_add(1, Ordering::Relaxed);
        }

        mailbox.queue.push(delivery);
        if let MailboxOwner::Parked(parked) = core::mem::replace(&mut *owner, MailboxOwner::Running)
        {
            self.ready.push(parked);
        }
    }

    /// Discards a message that can't be delivered to the instance whose public key is
    /// `recipient`.
    ///
    /// If the message has been sent by an instance, this instance continues its execution. If it
    /// is a request, a message whose kind is the return value of `failure_kind`, to which the
    /// identifier of the request is passed, is additionally delivered to its sender.
    fn fail_delivery(
        &self,
        recipient: &[u8; 32],
        delivery: PendingDelivery<TCodeAlloc, TStackAlloc, TMemAlloc>,
        failure_kind: impl FnOnce(u32) -> DeliveryKind,
    ) {
        let DeliverySource::Instance {
            instance: sender, ..
        } = delivery.source
        else {
            return;
        };

        if let DeliveryKind::Request { id } = delivery.kind {
            // The sender is suspended in the call that sends the request, and thus isn't parked.
            // Space has been reserved in its mailbox when it has sent the request.
            sender.mailbox.queue.push(PendingDelivery {
                source: DeliverySource::Host {
                    sender_public_key: *recipient,
                    message: Vec::new(),
                },
                kind: failure_kind(id),
            });
        }

        self.ready.push(ReadyInstance {
            instance: sender,
            status: ReadyStatus::MessageDelivered,
        });
    }

    /// Destroys the given instance.
    ///
    /// The messages waiting to be delivered to it are discarded, and the instances that have
    /// sent them continue their execution. All the requests sent to it and that it hasn't
    /// answered fail with [`DeliveryKind::HandlerTerminated`]. The handlers of the interfaces it uses are notified
    /// with [`DeliveryKind::UserTerminated`] or [`RunOutcome::NativeUserTerminated`].
    fn destroy(&self, instance: Instance<TCodeAlloc, TStackAlloc, TMemAlloc>) {
        let Instance {
            vm,
            used_interfaces,
            public_key,
            interface_handlers,
            mailbox,
            oversized_delivery,
            pending_responses,
            ..
        } = instance;

        // The memory of the instance is no longer needed.
        drop(vm);

        // Nothing can be pushed to the queue anymore after this. See `Mailbox::owner`.
        *mailbox.owner.lock() = MailboxOwner::Destroyed;
        for delivery in oversized_delivery
            .map(|delivery| *delivery)
            .into_iter()
            .chain(core::iter::from_fn(|| mailbox.queue.pop()))
        {
            self.fail_delivery(&public_key, delivery, |id| {
                DeliveryKind::HandlerTerminated { id }
            });
        }

        for ((_, id), requesters) in pending_responses {
            // Requesters that have been destroyed are skipped.
            for requester in requesters.iter().filter_map(Weak::upgrade) {
                self.deliver(
                    &requester,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: public_key,
                            message: Vec::new(),
                        },
                        kind: DeliveryKind::HandlerTerminated { id },
                    },
                );
            }
        }

        for interface in used_interfaces.iter() {
            if self.native_interfaces.contains_key(interface) {
                self.native_events.push(RunOutcome::NativeUserTerminated {
                    interface: *interface,
                    user: public_key,
                });
            } else {
                // `InstanceBuilder::build` makes sure that all the interfaces used by the
                // module are either implemented natively or have a handler.
                let handler = interface_handlers
                    .get(interface)
                    .unwrap_or_else(|| unreachable!());
                self.deliver(
                    handler,
                    PendingDelivery {
                        source: DeliverySource::Host {
                            sender_public_key: public_key,
                            message: interface.to_vec(),
                        },
                        kind: DeliveryKind::UserTerminated,
                    },
                );
            }
        }

        // Removed last, so that a new instance with the same public key can't be created before
        // the handlers have been notified.
        self.mailboxes.lock().remove(&public_key);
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
    /// An instance has sent a request on an interface implemented natively. The host is
    /// expected to call [`Executor::respond_native`] later. The instance continues its
    /// execution in the meanwhile.
    NativeRequest {
        /// Interface the request has been sent on.
        interface: [u8; 32],
        /// Public key of the instance that has sent the request.
        sender: [u8; 32],
        /// Identifier of the request chosen by the sender. Must be passed back to
        /// [`Executor::respond_native`].
        id: u32,
        /// The request.
        message: Vec<u8>,
    },
    /// An instance has sent a notification on an interface implemented natively. The instance
    /// continues its execution in the meanwhile.
    NativeNotification {
        /// Interface the notification has been sent on.
        interface: [u8; 32],
        /// Public key of the instance that has sent the notification.
        sender: [u8; 32],
        /// The notification.
        message: Vec<u8>,
    },
    /// An instance that uses an interface implemented natively has been created. If
    /// [`Executor::run`] isn't called by multiple threads at the same time, this is reported
    /// before any request or notification that this instance sends on this interface.
    NativeUserConnected {
        /// Interface used by the instance.
        interface: [u8; 32],
        /// Public key of the instance.
        user: [u8; 32],
    },
    /// An instance that uses an interface implemented natively has been destroyed. If
    /// [`Executor::run`] isn't called by multiple threads at the same time, this is reported
    /// after all the requests and notifications that this instance has sent on this interface.
    /// Calling [`Executor::respond_native`] with this instance as the requester does nothing.
    NativeUserTerminated {
        /// Interface used by the instance.
        interface: [u8; 32],
        /// Public key of the instance.
        user: [u8; 32],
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
    /// module named `interface` and be named `wait_for_message` or `respond`.
    ///
    /// The `wait_for_message` function must have the signature `(i32, i32) -> i32`, the
    /// `request` function `(i32, i32, i32) -> ()`, the `notification` function
    /// `(i32, i32) -> ()`, and the `respond` function `(i32, i32, i32, i32) -> ()`.
    ///
    /// The parameters of `notification` are a pointer and a length of a buffer containing the
    /// message. The parameters of `request` are the same, preceded with an identifier of the
    /// request, whose meaning is decided by the caller and is opaque to everyone else.
    ///
    /// The parameters of `respond` are a pointer to the 32 bytes public key of the sender of a
    /// request, the identifier of that request, and a pointer and a length of a buffer
    /// containing the response. Only requests that have been received with `wait_for_message`
    /// and that haven't been answered yet can be answered, otherwise the instance is destroyed.
    ///
    /// The parameters of `wait_for_message` are a pointer and a length of a buffer. When a
    /// message is received, it is written to this buffer as a CBOR sequence of the public key
    /// of the sender as a `bstr`, then the kind of message as a `uint` (`0` for a
    /// notification, `1` for a request, `2` for a response, `3` for a new user, `4` for a
    /// terminated user, `5` for a request whose handler has terminated, `6` for a request whose
    /// handler is overloaded), then the identifier of the request as a `uint` (with the same
    /// bits as the `i32` passed by the requester), or `nil` for kinds `0`, `3` and `4`, then the
    /// message itself as a `bstr`. The function returns the length in bytes of this CBOR
    /// sequence, interpreted as a `u32`. If this length is greater than the size of the buffer,
    /// nothing is written, and the same message will be returned at the next call.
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
    /// Messages of kind `5` and `6` are generated by the executor, and are delivered in place of
    /// the response to a request. Each request leads to exactly one message of kind `2`, `5`, or
    /// `6`, unless its handler never answers it. The public key of the sender is the public key
    /// of the handler, and the message is empty. Kind `5` means that the handler has terminated
    /// without answering the request, in which case all future requests to this handler will
    /// fail as well. Kind `6` means that too many messages were waiting to be delivered to the
    /// handler (see [`InstanceBuilder::set_max_incoming_messages`]), in which case the handler
    /// never receives the request. Notifications are silently discarded in both situations.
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
    /// nor `notification`. Imported functions named `wait_for_message` or `respond` in the Wasm
    /// module named `interface` are an exception and are allowed.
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
    /// See [`InstanceBuilder::set_max_incoming_messages`].
    max_incoming_messages: usize,
    /// See [`InstanceBuilder::set_max_unanswered_requests`].
    max_unanswered_requests: usize,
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
            max_incoming_messages: 128,
            max_unanswered_requests: 1024,
        }
    }

    /// Sets the maximum number of requests and notifications that can be waiting to be delivered
    /// to the instance. Past this limit, requests sent to the instance fail, and notifications
    /// are silently discarded. The default value is 128.
    ///
    /// The responses to the requests sent by the instance don't count towards this limit. See
    /// [`InstanceBuilder::set_max_unanswered_requests`].
    #[inline]
    pub fn set_max_incoming_messages(&mut self, max_incoming_messages: usize) {
        self.max_incoming_messages = max_incoming_messages;
    }

    /// Sets the maximum number of requests sent by the instance and whose response hasn't been
    /// received by the instance yet. The instance is destroyed if it sends a request past this
    /// limit. The default value is 1024.
    ///
    /// Space for the response is reserved when a request is sent. As such, the total number of
    /// messages waiting to be delivered to the instance never exceeds the sum of this limit and
    /// of [`InstanceBuilder::set_max_incoming_messages`], excluding the ones indicating that a
    /// user has connected or terminated.
    #[inline]
    pub fn set_max_unanswered_requests(&mut self, max_unanswered_requests: usize) {
        self.max_unanswered_requests = max_unanswered_requests;
    }

    /// Registers the program whose public key is `handler_public_key` as the handler of the
    /// messages that the instance sends on `interface`.
    ///
    /// Each interface must be registered at most once, must not be implemented natively by the
    /// executor, and the handler must have already been instantiated in the executor. This is
    /// checked by [`InstanceBuilder::build`]. Registering an interface
    /// that the module doesn't use is allowed.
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
    /// [`InstanceBuilder::register_interface_handler`], or if it has been registered while
    /// being implemented natively by the executor (see
    /// [`ExecutorBuilder::register_native_interface`]), or if an interface used by the module
    /// is neither implemented natively nor registered, or if the handler of an interface hasn't
    /// been instantiated in the executor, or if an instance with the same public key has
    /// already been instantiated in the executor or is the public key of the handler of an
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
            if executor.native_interfaces.contains_key(&interface) {
                return Err(InstanceBuilderError::NativeInterfaceHandler { interface });
            }
            let Some(mailbox) = mailboxes.get(&handler_public_key) else {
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
            num_incoming_messages: AtomicUsize::new(0),
            max_incoming_messages: self.max_incoming_messages,
            owner: spin::Mutex::new(MailboxOwner::Running),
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
                None => executor
                    .native_events
                    .push(RunOutcome::NativeUserConnected {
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
                oversized_delivery: None,
                pending_responses: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
                num_unanswered_requests: 0,
                max_unanswered_requests: self.max_unanswered_requests,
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
    /// The interface has been registered with [`InstanceBuilder::register_interface_handler`],
    /// but is implemented natively by the executor.
    NativeInterfaceHandler {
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
    /// handler of the interface hasn't been instantiated in the executor.
    UnknownInterfaceHandler {
        /// The offending interface.
        interface: [u8; 32],
        /// Public key of the handler that hasn't been instantiated.
        handler_public_key: [u8; 32],
    },
    /// An instance with the same public key has already been instantiated in the executor, or
    /// the public key is the one of the handler of an interface implemented natively.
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
            InstanceBuilderError::NativeInterfaceHandler { interface } => (
                "interface handler registered for a native interface",
                interface,
            ),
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

/// Appends to `out` the head of a CBOR data item of the given major type and argument, using
/// the shortest possible encoding.
///
/// # Panic
///
/// Panics if `major_type` isn't between 0 and 7, or if `out` doesn't have enough capacity left.
fn push_cbor_head<const N: usize>(
    out: &mut arrayvec::ArrayVec<u8, N>,
    major_type: u8,
    argument: u32,
) {
    assert!(major_type < 8);
    let major_type = major_type << 5;
    if let Ok(argument @ 0..24) = u8::try_from(argument) {
        out.push(major_type | argument);
    } else if let Ok(argument) = u8::try_from(argument) {
        out.push(major_type | 24);
        out.push(argument);
    } else if let Ok(argument) = u16::try_from(argument) {
        out.push(major_type | 25);
        let Ok(()) = out.try_extend_from_slice(&argument.to_be_bytes()) else {
            panic!()
        };
    } else {
        out.push(major_type | 26);
        let Ok(()) = out.try_extend_from_slice(&argument.to_be_bytes()) else {
            panic!()
        };
    }
}
