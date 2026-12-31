// Copyright 2026  Pierre Krieger

//! Connects the users of the `user-login` interface with the ones of `personal-data-access`.
//!
//! Every client sees the vaults of all the users that are logged in, no matter which login program
//! has logged them in. Every user has the same list of vaults. The access to a vault is controlled by the login program, which knows which
//! client asks for each signature and can refuse it.
//!
//! Each challenge to sign is assigned to one login program that has logged in the user. If this
//! login program logs out the user, the challenge is assigned to another one, or is answered with an
//! error if there is none.

// TODO: all the clients see the public keys of all the users and the messages of all their vaults,
// even if the user would refuse to let them open these vaults

use crate::{personal_data_access, user_login};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use kernel_bindings::{DeliveryKind, Message};

mod tests;

/// Users and requests of all the programs.
pub struct Granting {
    /// Messages of the vaults that each user has.
    vault_messages: &'static [&'static [u8]],
    /// All the users that are logged in. Contains the public key of the login program and the public
    /// key of the user.
    logins: BTreeSet<([u8; 32], [u8; 32])>,
    /// Vaults of all the users of [`Granting::logins`]. This is what the clients see.
    vaults: BTreeSet<Vault>,
    /// Incremented every time that [`Granting::vaults`] changes.
    vaults_version: u64,
    /// Public key of the sender and identifier of each `list-vaults-request` that hasn't been answered.
    /// They all have [`Granting::vaults_version`] as their `known-version`.
    pending_lists: Vec<([u8; 32], u32)>,
    /// Public key of the sender and identifier of each `next-challenge-request` that hasn't been
    /// answered. None of these login programs has a challenge that hasn't been delivered.
    pending_next_challenges: Vec<([u8; 32], u32)>,
    /// Challenges that are waiting to be signed. The user is always logged in by the login program
    /// that the challenge is assigned to.
    challenges: BTreeMap<u64, Challenge>,
    /// Key of the next entry to insert in [`Granting::challenges`].
    next_challenge_id: u64,
}

/// See [`Granting::vaults`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Vault {
    public_key: [u8; 32],
    message: &'static [u8],
}

/// See [`Granting::challenges`].
struct Challenge {
    /// Public key of the client that has sent the `sign-challenge-request`.
    client: [u8; 32],
    /// Identifier of the `sign-challenge-request`.
    request_id: u32,
    vault: Vault,
    challenge: [u8; 32],
    /// Public key of the login program that must sign the challenge.
    login_program: [u8; 32],
    /// Whether the challenge has been sent to the login program.
    delivered: bool,
}

impl Granting {
    /// Initializes the state, without any program.
    ///
    /// `vault_messages` contains the messages of the vaults that each user has. Duplicates are
    /// ignored.
    pub fn new(vault_messages: &'static [&'static [u8]]) -> Self {
        Granting {
            vault_messages,
            logins: BTreeSet::new(),
            vaults: BTreeSet::new(),
            vaults_version: 0,
            pending_lists: Vec::new(),
            pending_next_challenges: Vec::new(),
            challenges: BTreeMap::new(),
            next_challenge_id: 0,
        }
    }

    /// Processes a message received by the program.
    ///
    /// `respond` is called for each request that must be answered, with the public key of the sender
    /// of the request, the identifier of the request, and the encoded response.
    ///
    /// # Panic
    ///
    /// Panics if the message is about a request sent by this program, as it never sends any.
    pub fn handle_message(
        &mut self,
        message: &Message,
        mut respond: impl FnMut(&[u8; 32], u32, &[u8]),
    ) {
        let sender = message.sender_public_key;
        match message.kind {
            DeliveryKind::Request { id, interface } if interface == user_login::HASH => {
                // Invalid messages are never answered, as the interfaces don't have any error.
                if user_login::NextChallengeRequest::decode(&message.content).is_ok() {
                    self.pending_next_challenges.push((sender, id));
                    self.deliver_challenges(&mut respond);
                }
            }
            DeliveryKind::Request { id, .. } => {
                if let Ok(request) =
                    personal_data_access::ListVaultsRequest::decode(&message.content)
                {
                    if request.known_version == Some(self.vaults_version) {
                        self.pending_lists.push((sender, id));
                    } else {
                        respond(&sender, id, &self.encode_vaults());
                    }
                } else if let Ok(request) =
                    personal_data_access::SignChallengeRequest::decode(&message.content)
                {
                    let vault = self.vaults.iter().find(|vault| {
                        vault.public_key == request.vault.public_key
                            && vault.message == request.vault.message
                    });
                    match vault.cloned() {
                        Some(vault) => self.assign_challenge(
                            sender,
                            id,
                            vault,
                            request.challenge,
                            &mut respond,
                        ),
                        None => {
                            let mut response = Vec::new();
                            personal_data_access::VaultNotFound { tag: () }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            respond(&sender, id, &response);
                        }
                    }
                    self.deliver_challenges(&mut respond);
                }
            }
            DeliveryKind::Notification { .. } => {
                if let Ok(login) = user_login::UserLoggedInNotification::decode(&message.content) {
                    self.logins.insert((sender, login.public_key));
                    self.logins_changed(&mut respond);
                } else if let Ok(logout) =
                    user_login::UserLoggedOutNotification::decode(&message.content)
                {
                    // FIXME: the clients can continue to use the vaults of this user that they have
                    // already opened. The user must not be logged out until all of these vaults are
                    // closed, but this program doesn't know which vaults are open.
                    self.logins.remove(&(sender, logout.public_key));
                    self.logins_changed(&mut respond);
                } else if let Ok(signed) =
                    user_login::ChallengeSignedNotification::decode(&message.content)
                {
                    self.finish_challenge(
                        &sender,
                        signed.challenge_id,
                        personal_data_access::SignChallengeResponse::ChallengeSigned(
                            personal_data_access::ChallengeSigned {
                                tag: (),
                                signature: signed.signature,
                            },
                        ),
                        &mut respond,
                    );
                } else if let Ok(refused) =
                    user_login::ChallengeRefusedNotification::decode(&message.content)
                {
                    self.finish_challenge(
                        &sender,
                        refused.challenge_id,
                        personal_data_access::SignChallengeResponse::SignatureRefused(
                            personal_data_access::SignatureRefused { tag: () },
                        ),
                        &mut respond,
                    );
                }
            }
            DeliveryKind::UserConnected => {}
            // The content is the interface that the program was using. A program that uses both
            // interfaces is notified twice.
            DeliveryKind::UserTerminated if message.content == user_login::HASH => {
                self.pending_next_challenges
                    .retain(|(login_program, _)| *login_program != sender);
                self.logins
                    .retain(|(login_program, _)| *login_program != sender);
                self.logins_changed(&mut respond);
            }
            DeliveryKind::UserTerminated => {
                self.pending_lists.retain(|(client, _)| *client != sender);
                self.challenges
                    .retain(|_, challenge| challenge.client != sender);
            }
            DeliveryKind::Response { .. } | DeliveryKind::HandlerTerminated { .. } => {
                panic!("no request has been sent")
            }
        }
    }

    /// Must be called after [`Granting::logins`] has been modified. Updates everything else.
    fn logins_changed(&mut self, respond: &mut impl FnMut(&[u8; 32], u32, &[u8])) {
        let vaults = self
            .logins
            .iter()
            .flat_map(|(_, public_key)| {
                self.vault_messages.iter().map(|message| Vault {
                    public_key: *public_key,
                    message,
                })
            })
            .collect::<BTreeSet<_>>();
        if vaults != self.vaults {
            self.vaults = vaults;
            self.vaults_version += 1;
            let response = self.encode_vaults();
            for (client, id) in self.pending_lists.drain(..) {
                respond(&client, id, &response);
            }
        }

        let logins = &self.logins;
        let to_reassign = self
            .challenges
            .extract_if(.., |_, challenge| {
                !logins.contains(&(challenge.login_program, challenge.vault.public_key))
            })
            .collect::<Vec<_>>();
        for (_, challenge) in to_reassign {
            self.assign_challenge(
                challenge.client,
                challenge.request_id,
                challenge.vault,
                challenge.challenge,
                respond,
            );
        }
        self.deliver_challenges(respond);
    }

    /// Inserts a challenge in [`Granting::challenges`], or answers the request if no login program
    /// has logged in the user. [`Granting::deliver_challenges`] must be called afterwards.
    fn assign_challenge(
        &mut self,
        client: [u8; 32],
        request_id: u32,
        vault: Vault,
        challenge: [u8; 32],
        respond: &mut impl FnMut(&[u8; 32], u32, &[u8]),
    ) {
        let Some((login_program, _)) = self
            .logins
            .iter()
            .find(|(_, public_key)| *public_key == vault.public_key)
            .copied()
        else {
            let mut response = Vec::new();
            personal_data_access::VaultNotFound { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
            respond(&client, request_id, &response);
            return;
        };
        self.challenges.insert(
            self.next_challenge_id,
            Challenge {
                client,
                request_id,
                vault,
                challenge,
                login_program,
                delivered: false,
            },
        );
        self.next_challenge_id += 1;
    }

    /// Answers the `next-challenge-request`s of the login programs that have a challenge that hasn't
    /// been delivered. The oldest challenges are delivered first.
    fn deliver_challenges(&mut self, respond: &mut impl FnMut(&[u8; 32], u32, &[u8])) {
        for (challenge_id, challenge) in &mut self.challenges {
            if challenge.delivered {
                continue;
            }
            let Some(index) = self
                .pending_next_challenges
                .iter()
                .position(|(login_program, _)| *login_program == challenge.login_program)
            else {
                continue;
            };
            let (login_program, id) = self.pending_next_challenges.remove(index);
            challenge.delivered = true;
            let mut response = Vec::new();
            user_login::NextChallengeResponse {
                tag: (),
                challenge_id: *challenge_id,
                program: challenge.client,
                public_key: challenge.vault.public_key,
                vault_message: challenge.vault.message,
                challenge: challenge.challenge,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            respond(&login_program, id, &response);
        }
    }

    /// Answers the `sign-challenge-request` that corresponds to a challenge. Has no effect if
    /// `login_program` hasn't received any challenge with this identifier, or if it is no longer
    /// needed.
    fn finish_challenge(
        &mut self,
        login_program: &[u8; 32],
        challenge_id: u64,
        outcome: personal_data_access::SignChallengeResponse,
        respond: &mut impl FnMut(&[u8; 32], u32, &[u8]),
    ) {
        if !self.challenges.get(&challenge_id).is_some_and(|challenge| {
            challenge.delivered && challenge.login_program == *login_program
        }) {
            return;
        }
        let Some(challenge) = self.challenges.remove(&challenge_id) else {
            unreachable!()
        };
        let mut response = Vec::new();
        outcome.encode_into(|bytes| response.extend_from_slice(bytes));
        respond(&challenge.client, challenge.request_id, &response);
    }

    /// Returns the encoded `list-vaults-response`.
    fn encode_vaults(&self) -> Vec<u8> {
        let mut response = Vec::new();
        personal_data_access::ListVaultsResponse {
            tag: (),
            version: self.vaults_version,
            vaults: self
                .vaults
                .iter()
                .map(|vault| personal_data_access::Vault {
                    public_key: vault.public_key,
                    message: vault.message,
                })
                .collect::<Vec<_>>(),
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
        response
    }
}
