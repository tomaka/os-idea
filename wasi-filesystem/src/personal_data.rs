// Copyright 2026  Pierre Krieger

//! Usage of the `personal-data-access` interface.

use crate::Errno;
use alloc::{format, string::String, vec::Vec};

interface_bindings::interface_bindings!("../interfaces/personal-data-access.cddl");

/// Vault that the program can open.
pub struct AvailableVault {
    pub public_key: [u8; 32],
    pub message: Vec<u8>,
}

impl AvailableVault {
    /// Name of the directory of `/persistent-storage` that contains the vaults that have the same
    /// public key. Consists in the public key in hexadecimal.
    pub fn user_directory_name(&self) -> String {
        self.public_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    }

    /// Name of the directory that corresponds to the vault within the one of its public key.
    /// Different for every message, and always a valid name.
    ///
    /// Consists in the message, where every byte that is `%`, `/`, a control character, or that isn't
    /// part of valid UTF-8 is replaced with `%` followed with its value in hexadecimal. A message
    /// that is `.` or `..` has its first byte replaced as well. An empty message becomes `%`.
    pub fn directory_name(&self) -> String {
        if self.message.is_empty() {
            return String::from("%");
        }
        let mut name = String::with_capacity(self.message.len());
        for chunk in self.message.utf8_chunks() {
            for character in chunk.valid().chars() {
                let is_dots = matches!(&self.message[..], b"." | b"..") && name.is_empty();
                if matches!(character, '%' | '/') || character.is_control() || is_dots {
                    let mut buffer = [0; 4];
                    for byte in character.encode_utf8(&mut buffer).bytes() {
                        name.push_str(&format!("%{byte:02x}"));
                    }
                } else {
                    name.push(character);
                }
            }
            for byte in chunk.invalid() {
                name.push_str(&format!("%{byte:02x}"));
            }
        }
        name
    }
}

/// Returns the vaults that the program can currently open, in no particular order.
///
/// # Panic
///
/// Panics on targets other than Wasm.
pub fn list_vaults_unordered() -> Result<Vec<AvailableVault>, Errno> {
    // The list is asked for every time that it is needed, rather than being kept and updated when it
    // changes, as there is no way to check whether a response has arrived without waiting for it.
    personal_data_access::emit_list_vaults_request_with_id(
        0,
        &personal_data_access::ListVaultsRequest {
            tag: (),
            known_version: None,
        },
    );
    let response = kernel_bindings::next_response(0).map_err(|_| Errno::IO)?;
    let response =
        personal_data_access::ListVaultsResponse::decode(&response).map_err(|_| Errno::IO)?;
    Ok(response
        .vaults
        .into_iter()
        .map(|vault| AvailableVault {
            public_key: vault.public_key,
            message: vault.message.to_vec(),
        })
        .collect::<Vec<_>>())
}

/// Asks for the signature that unlocks a vault. This can wait for the user to make a decision.
///
/// # Panic
///
/// Panics on targets other than Wasm.
pub fn sign_challenge(vault: &AvailableVault, challenge: [u8; 32]) -> Result<[u8; 64], Errno> {
    personal_data_access::emit_sign_challenge_request_with_id(
        0,
        &personal_data_access::SignChallengeRequest {
            tag: (),
            vault: personal_data_access::Vault {
                public_key: vault.public_key,
                message: &vault.message,
            },
            challenge,
        },
    );
    let response = kernel_bindings::next_response(0).map_err(|_| Errno::IO)?;
    match personal_data_access::SignChallengeResponse::decode(&response) {
        Ok(personal_data_access::SignChallengeResponse::ChallengeSigned(response)) => {
            Ok(response.signature)
        }
        Ok(personal_data_access::SignChallengeResponse::VaultNotFound(_)) => Err(Errno::NOENT),
        Ok(personal_data_access::SignChallengeResponse::SignatureRefused(_)) => Err(Errno::ACCES),
        Err(_) => Err(Errno::IO),
    }
}
