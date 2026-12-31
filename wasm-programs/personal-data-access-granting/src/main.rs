// Copyright 2026  Pierre Krieger

//! Gives programs access to the personal data of the users that are logged in. Never terminates.
//!
//! Handles two interfaces, and connects the two:
//!
//! - `user-login`, used by the programs that let users log in, called the login programs. They
//!   indicate which users are logged in and which vaults these users have, and hold the private keys.
//! - `personal-data-access`, used by the programs that access the personal data of the users, called
//!   the clients. They obtain the list of vaults, and ask for signatures.
//!
//! This program never has access to any private key. The signatures that the clients ask for are
//! made by the login programs. See the [`granting`] module.

extern crate alloc;

mod granting;

interface_bindings::interface_bindings_definitions_only!(
    "../../interfaces/personal-data-access.cddl"
);
interface_bindings::interface_bindings_definitions_only!("../../interfaces/user-login.cddl");

fn main() {
    let mut granting = granting::Granting::default();
    loop {
        granting.handle_message(&kernel_bindings::next_message(), kernel_bindings::respond);
    }
}
