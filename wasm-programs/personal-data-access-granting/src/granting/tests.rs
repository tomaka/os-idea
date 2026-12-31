// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::Granting;
use crate::{personal_data_access, user_login};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use kernel_bindings::{DeliveryKind, Message};

/// Sends random messages from a few programs that use both interfaces and that randomly terminate,
/// and compares the responses with a simple model.
#[test]
fn fuzz() {
    /// Request that hasn't been answered yet.
    enum Pending {
        List {
            known_version: Option<u64>,
        },
        Sign {
            vault: ([u8; 32], Vec<u8>),
            challenge: [u8; 32],
        },
        NextChallenge,
    }

    /// Challenge that has been received by a login program.
    struct Received {
        login_program: [u8; 32],
        client: [u8; 32],
        vault: ([u8; 32], Vec<u8>),
        challenge: [u8; 32],
    }

    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    // Number of times that each kind of response has been received, to make sure that the test covers
    // everything.
    let mut num_lists = 0;
    let mut num_signed = 0;
    let mut num_refused = 0;
    let mut num_not_found = 0;
    let mut num_reassigned = 0;

    for _ in 0..200 {
        let mut granting = Granting::default();
        let mut logins = BTreeMap::<([u8; 32], [u8; 32]), BTreeSet<Vec<u8>>>::new();
        let mut pending = BTreeMap::<([u8; 32], u32), Pending>::new();
        let mut received = BTreeMap::<u64, Received>::new();
        // Lists that have been sent, by version.
        let mut versions = BTreeMap::<u64, BTreeSet<([u8; 32], Vec<u8>)>>::new();
        let mut next_request_id = 0u32;
        let mut next_challenge = 0u64;

        for _ in 0..300 {
            let mut random = |max: u64| {
                // Xorshift.
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng >> 8) % max
            };
            let sender = [u8::try_from(random(4)).unwrap(); 32];
            let public_key = [0x80 + u8::try_from(random(3)).unwrap(); 32];
            let vault_message = vec![b'a'; usize::try_from(random(3)).unwrap()];
            let mut content = Vec::new();
            // Request that the message finishes, and whether it is signed.
            let mut finished = None;

            let kind = match random(12) {
                0 | 1 => {
                    let messages = (0..random(4))
                        .map(|_| vec![b'a'; usize::try_from(random(3)).unwrap()])
                        .collect::<Vec<_>>();
                    user_login::UserLoggedInNotification {
                        tag: (),
                        public_key,
                        vault_messages: messages.iter().map(|m| &**m).collect::<Vec<_>>(),
                    }
                    .encode_into(|bytes| content.extend_from_slice(bytes));
                    logins.insert(
                        (sender, public_key),
                        messages.into_iter().collect::<BTreeSet<_>>(),
                    );
                    DeliveryKind::Notification {
                        interface: user_login::HASH,
                    }
                }
                2 => {
                    user_login::UserLoggedOutNotification {
                        tag: (),
                        public_key,
                    }
                    .encode_into(|bytes| content.extend_from_slice(bytes));
                    logins.remove(&(sender, public_key));
                    DeliveryKind::Notification {
                        interface: user_login::HASH,
                    }
                }
                3 | 4 => {
                    user_login::NextChallengeRequest { tag: () }
                        .encode_into(|bytes| content.extend_from_slice(bytes));
                    next_request_id += 1;
                    pending.insert((sender, next_request_id), Pending::NextChallenge);
                    DeliveryKind::Request {
                        interface: user_login::HASH,
                        id: next_request_id,
                    }
                }
                5 | 6 => {
                    // Often about a challenge that doesn't exist, is finished, or belongs to a
                    // different login program.
                    let challenge_id = random(next_challenge + 1);
                    let signed = random(2) == 0;
                    if signed {
                        user_login::ChallengeSignedNotification {
                            tag: (),
                            challenge_id,
                            signature: [u8::try_from(challenge_id % 256).unwrap(); 64],
                        }
                        .encode_into(|bytes| content.extend_from_slice(bytes));
                    } else {
                        user_login::ChallengeRefusedNotification {
                            tag: (),
                            challenge_id,
                        }
                        .encode_into(|bytes| content.extend_from_slice(bytes));
                    }
                    if received
                        .get(&challenge_id)
                        .is_some_and(|received| received.login_program == sender)
                    {
                        let received = received.remove(&challenge_id).unwrap();
                        finished =
                            Some((received.client, received.challenge, challenge_id, signed));
                    }
                    DeliveryKind::Notification {
                        interface: user_login::HASH,
                    }
                }
                7 | 8 => {
                    let known_version = match random(3) {
                        0 => None,
                        _ => versions.keys().next_back().copied(),
                    };
                    personal_data_access::ListVaultsRequest {
                        tag: (),
                        known_version,
                    }
                    .encode_into(|bytes| content.extend_from_slice(bytes));
                    next_request_id += 1;
                    pending.insert((sender, next_request_id), Pending::List { known_version });
                    DeliveryKind::Request {
                        interface: personal_data_access::HASH,
                        id: next_request_id,
                    }
                }
                9 | 10 => {
                    // Unique, in order to identify the request.
                    let mut challenge = [0; 32];
                    challenge[..4].copy_from_slice(&next_request_id.to_le_bytes());
                    personal_data_access::SignChallengeRequest {
                        tag: (),
                        vault: personal_data_access::Vault {
                            public_key,
                            message: &vault_message,
                        },
                        challenge,
                    }
                    .encode_into(|bytes| content.extend_from_slice(bytes));
                    next_request_id += 1;
                    pending.insert(
                        (sender, next_request_id),
                        Pending::Sign {
                            vault: (public_key, vault_message),
                            challenge,
                        },
                    );
                    DeliveryKind::Request {
                        interface: personal_data_access::HASH,
                        id: next_request_id,
                    }
                }
                _ if random(3) == 0 => {
                    if random(2) == 0 {
                        content.extend_from_slice(&user_login::HASH);
                        logins.retain(|(login_program, _), _| *login_program != sender);
                        pending.retain(|(program, _), request| {
                            *program != sender || !matches!(request, Pending::NextChallenge)
                        });
                    } else {
                        content.extend_from_slice(&personal_data_access::HASH);
                        pending.retain(|(program, _), request| {
                            *program != sender || matches!(request, Pending::NextChallenge)
                        });
                        received.retain(|_, received| received.client != sender);
                    }
                    DeliveryKind::UserTerminated
                }
                _ => {
                    // Invalid message.
                    content.push(0xff);
                    let interface = if random(2) == 0 {
                        user_login::HASH
                    } else {
                        personal_data_access::HASH
                    };
                    next_request_id += 1;
                    DeliveryKind::Request {
                        interface,
                        id: next_request_id,
                    }
                }
            };

            // The vaults that a login program no longer lists can't be signed by it anymore.
            let mut abandoned = BTreeSet::new();
            received.retain(|_, received| {
                let keep = logins
                    .get(&(received.login_program, received.vault.0))
                    .is_some_and(|messages| messages.contains(&received.vault.1));
                if !keep {
                    abandoned.insert(received.challenge);
                }
                keep
            });
            let vaults = logins
                .iter()
                .flat_map(|((_, public_key), messages)| {
                    messages
                        .iter()
                        .map(|message| (*public_key, message.clone()))
                })
                .collect::<BTreeSet<_>>();

            let mut responses = Vec::new();
            granting.handle_message(
                &Message {
                    sender_public_key: sender,
                    kind,
                    content,
                },
                |program, id, response| responses.push((*program, id, response.to_vec())),
            );

            for (program, id, response) in responses {
                // Panics if the request doesn't exist or has already been answered.
                match pending.remove(&(program, id)).unwrap() {
                    Pending::List { known_version } => {
                        let response =
                            personal_data_access::ListVaultsResponse::decode(&response).unwrap();
                        assert_ne!(known_version, Some(response.version));
                        let list = response
                            .vaults
                            .iter()
                            .map(|vault| (vault.public_key, vault.message.to_vec()))
                            .collect::<BTreeSet<_>>();
                        assert_eq!(list.len(), response.vaults.len());
                        assert_eq!(list, vaults);
                        // Two different lists never have the same version.
                        assert_eq!(*versions.entry(response.version).or_insert(list), vaults);
                        num_lists += 1;
                    }
                    Pending::Sign { vault, challenge } => {
                        match personal_data_access::SignChallengeResponse::decode(&response)
                            .unwrap()
                        {
                            personal_data_access::SignChallengeResponse::VaultNotFound(_) => {
                                assert!(!vaults.contains(&vault));
                                num_not_found += 1;
                            }
                            personal_data_access::SignChallengeResponse::ChallengeSigned(
                                response,
                            ) => {
                                let (client, expected, challenge_id, signed) =
                                    finished.take().unwrap();
                                assert!(signed);
                                assert_eq!((client, expected), (program, challenge));
                                assert_eq!(
                                    response.signature,
                                    [u8::try_from(challenge_id % 256).unwrap(); 64]
                                );
                                num_signed += 1;
                            }
                            personal_data_access::SignChallengeResponse::SignatureRefused(_) => {
                                let (client, expected, _, signed) = finished.take().unwrap();
                                assert!(!signed);
                                assert_eq!((client, expected), (program, challenge));
                                num_refused += 1;
                            }
                        }
                    }
                    Pending::NextChallenge => {
                        let response =
                            user_login::NextChallengeResponse::decode(&response).unwrap();
                        let vault = (response.public_key, response.vault_message.to_vec());
                        assert!(logins[&(program, vault.0)].contains(&vault.1));
                        assert!(pending.iter().any(|((client, _), request)| {
                            *client == response.program
                                && matches!(request, Pending::Sign { vault: v, challenge }
                                    if *v == vault && *challenge == response.challenge)
                        }));
                        // Not already being signed by a login program.
                        assert!(
                            received
                                .values()
                                .all(|received| received.challenge != response.challenge)
                        );
                        if abandoned.contains(&response.challenge) {
                            num_reassigned += 1;
                        }
                        next_challenge = next_challenge.max(response.challenge_id + 1);
                        let previous = received.insert(
                            response.challenge_id,
                            Received {
                                login_program: program,
                                client: response.program,
                                vault,
                                challenge: response.challenge,
                            },
                        );
                        assert!(previous.is_none());
                    }
                }
            }

            // Everything that can be answered has been answered.
            assert!(finished.is_none());
            for request in pending.values() {
                match request {
                    Pending::List { known_version } => {
                        assert_eq!(versions[&known_version.unwrap()], vaults);
                    }
                    Pending::Sign { vault, challenge } => {
                        assert!(vaults.contains(vault));
                        // Either being signed, or one of the login programs that have the vault isn't
                        // waiting for a challenge.
                        assert!(
                            received
                                .values()
                                .any(|received| received.challenge == *challenge)
                                || logins
                                    .iter()
                                    .any(|((login_program, public_key), messages)| {
                                        *public_key == vault.0
                                            && messages.contains(&vault.1)
                                            && !pending.iter().any(|((program, _), request)| {
                                                program == login_program
                                                    && matches!(request, Pending::NextChallenge)
                                            })
                                    })
                        );
                    }
                    Pending::NextChallenge => {}
                }
            }
        }
    }

    assert!(num_lists > 100);
    assert!(num_signed > 100);
    assert!(num_refused > 100);
    assert!(num_not_found > 100);
    assert!(num_reassigned > 10);
}
