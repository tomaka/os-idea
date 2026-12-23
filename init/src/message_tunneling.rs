//! Native implementation of the `message-tunneling` interface.
//!
//! The external programs are registered in the executor, which stores the messages delivered to
//! them. The [`MessageTunneling`] struct keeps track of which user has registered each external
//! program, and of the requests that are waiting for a message.
//!
//! The user is expected to pass to it the events of the `message-tunneling` interface, to send
//! the responses that it returns, and to call [`MessageTunneling::on_message_ready`] when the
//! executor generates [`executor::RunOutcome::ExternalMessageReady`].

use crate::alloc_mmap::Mmap;
use alloc::{collections::VecDeque, vec::Vec};

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!(
        "../interfaces/message-tunneling.cddl"
    );
}

use bindings::message_tunneling;

/// State of the native implementation of the `message-tunneling` interface.
pub struct MessageTunneling {
    /// External programs that are currently registered in the executor, indexed by public key.
    programs: hashbrown::HashMap<[u8; 32], Program, fnv::FnvBuildHasher>,
}

/// External program that is currently registered.
struct Program {
    /// Public key of the user that has registered this program.
    owner: [u8; 32],
    /// Identifiers of the `next-message-request`s sent by the owner for this program and that
    /// haven't been answered yet, from the oldest to the newest.
    pending_requests: VecDeque<u32>,
}

/// Response to send to a user of the interface, as returned by the functions of
/// [`MessageTunneling`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `message-tunneling` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

impl MessageTunneling {
    /// Initializes a new [`MessageTunneling`] with no external program.
    #[inline]
    pub fn new() -> Self {
        MessageTunneling {
            programs: hashbrown::HashMap::default(),
        }
    }

    /// Must be called when a user of the interface is destroyed. Unregisters all the external
    /// programs of this user and forgets about its requests.
    pub fn user_terminated(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        user: &[u8; 32],
    ) {
        self.programs.retain(|public_key, program| {
            if program.owner != *user {
                return true;
            }
            executor.unregister_external_program(public_key);
            false
        });
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// Returns the responses to all the requests that can now be answered, in the order in which
    /// they must be sent. This doesn't necessarily include a response to this request, in which
    /// case it will be returned later.
    pub fn request(
        &mut self,
        executor: &executor::Executor<Mmap, Mmap, Mmap>,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
    ) -> Result<Vec<Response>, InvalidMessage> {
        let mut responses = Vec::new();
        let mut response = Vec::new();

        if let Ok(message_tunneling::NewProgramRequest {
            tag: (),
            program,
            interfaces: message_tunneling::Interfaces(interfaces),
        }) = message_tunneling::NewProgramRequest::decode(message)
        {
            let success = executor
                .register_external_program(program, interfaces)
                .is_ok();
            if success {
                self.programs.insert(
                    program,
                    Program {
                        owner: sender,
                        pending_requests: VecDeque::new(),
                    },
                );
            }
            message_tunneling::NewProgramResponse { tag: (), success }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(message_tunneling::ProgramTerminatedRequest { tag: (), program }) =
            message_tunneling::ProgramTerminatedRequest::decode(message)
        {
            if let hashbrown::hash_map::Entry::Occupied(entry) = self.programs.entry(program)
                && entry.get().owner == sender
            {
                executor.unregister_external_program(&program);
                for id in entry.remove().pending_requests {
                    let mut response = Vec::new();
                    message_tunneling::ProgramNotRegistered { tag: () }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    responses.push(Response {
                        requester: sender,
                        id,
                        message: response,
                    });
                }
            }
            message_tunneling::ProgramTerminatedResponse { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(message_tunneling::NextMessageRequest { tag: (), program }) =
            message_tunneling::NextMessageRequest::decode(message)
        {
            match self.programs.get_mut(&program) {
                Some(entry) if entry.owner == sender => {
                    entry.pending_requests.push_back(id);
                    return Ok(self.on_message_ready(executor, &program));
                }
                _ => message_tunneling::ProgramNotRegistered { tag: () }
                    .encode_into(|bytes| response.extend_from_slice(bytes)),
            }
        } else if let Ok(message_tunneling::SendMessageRequest {
            tag: (),
            message,
            requester,
        }) = message_tunneling::SendMessageRequest::decode(message)
        {
            let message = program_mailbox::decode(message).map_err(|_| InvalidMessage)?;
            let success = self
                .programs
                .get(message.sender_public_key)
                .is_some_and(|program| program.owner == sender)
                && executor
                    .send_external_message(requester.as_ref(), message)
                    .is_ok();
            message_tunneling::SendMessageResponse { tag: (), success }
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
        let Some(program) = self.programs.get_mut(public_key) else {
            return responses;
        };
        while let Some(id) = program.pending_requests.front().copied()
            && let Some(message) = executor.next_external_message(public_key)
        {
            program.pending_requests.pop_front();
            let mut response = Vec::new();
            message_tunneling::NextMessage {
                tag: (),
                message: &message,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            responses.push(Response {
                requester: program.owner,
                id,
                message: response,
            });
        }
        responses
    }
}

impl Default for MessageTunneling {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::bindings::message_tunneling;
    use alloc::{
        collections::{BTreeMap, VecDeque},
        vec::Vec,
    };
    use program_mailbox::{Delivery, DeliveryKind};

    /// Performs random operations on a [`super::MessageTunneling`], with external programs that
    /// exchange messages with each other, and compares the outcome with a model of what is
    /// expected.
    #[test]
    fn fuzz() {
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
        let mut tunneling = super::MessageTunneling::new();

        // Every program that has ever existed.
        let mut models = Vec::<Model>::new();
        // Events of the native interface that the executor must report, in the same format as
        // `Model::queue`.
        let mut native_queue = VecDeque::<(u32, usize, DeliveryKind, Vec<u8>)>::new();
        let mut num_native_responses = 0usize;
        // Number of times each kind of message has been received, to make sure that they are all
        // covered.
        let mut num_received = [0usize; 6];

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
            // Most of the time, the user is the owner of the target.
            let user = match target {
                Some(target) if pick[1] >= 16 => models[target].owner,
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
                        interfaces.insert(NATIVE, [0xff; 32]);
                    }
                    let mut success = !alive.iter().any(|i| models[*i].public_key == public_key);
                    for (interface, pick) in (0u8..).zip(pick).take(pick[3] % 5) {
                        match alive.get(pick % alive.len().max(1)) {
                            Some(handler) if pick >= 8 => {
                                interfaces.insert([interface; 32], models[*handler].public_key);
                                handlers.insert([interface; 32], *handler);
                            }
                            Some(handler) if pick >= 4 => {
                                // Not the native implementation, but nevertheless valid.
                                interfaces.insert(OTHER_NATIVE, models[*handler].public_key);
                                handlers.insert(OTHER_NATIVE, *handler);
                            }
                            _ => {
                                interfaces.insert([interface; 32], [0x99; 32]);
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
                    message_tunneling::NewProgramRequest {
                        tag: (),
                        program: public_key,
                        interfaces: message_tunneling::Interfaces(interfaces),
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                }
                2 if pick[4] < 64 => {
                    tunneling.user_terminated(&executor, &user);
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
                    message_tunneling::ProgramTerminatedRequest {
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
                    message_tunneling::NextMessageRequest {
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
                    message_tunneling::SendMessageRequest {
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
                let Ok(new_responses) = tunneling.request(&executor, user, id, &request) else {
                    panic!()
                };
                responses.extend(new_responses);
                assert_eq!(
                    tunneling.request(&executor, user, id, &request[1..]),
                    Err(super::InvalidMessage)
                );
            }
            // The events of the executor are often processed late.
            if pick[5] < 128 {
                loop {
                    let (interface, public_key, kind, content) = match executor.run() {
                        executor::RunOutcome::ExternalMessageReady { program } => {
                            responses.extend(tunneling.on_message_ready(&executor, &program));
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
                if let Ok(message_tunneling::NextMessageResponse::NextMessage(
                    message_tunneling::NextMessage { tag: (), message },
                )) = message_tunneling::NextMessageResponse::decode(&response.message)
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
                } else if message_tunneling::ProgramNotRegistered::decode(&response.message).is_ok()
                {
                    assert_eq!(response.requester, user);
                    let position = expect_not_registered.iter().position(|i| *i == response.id);
                    let Some(position) = position else { panic!() };
                    expect_not_registered.remove(position);
                } else if message_tunneling::ProgramTerminatedResponse::decode(&response.message)
                    .is_ok()
                {
                    assert_eq!((response.requester, response.id), (user, id));
                } else {
                    let success = message_tunneling::NewProgramResponse::decode(&response.message)
                        .map(|response| response.success)
                        .or_else(|_| {
                            message_tunneling::SendMessageResponse::decode(&response.message)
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
        assert!(
            num_received.iter().all(|num| *num >= 100),
            "{num_received:?}"
        );
    }
}
