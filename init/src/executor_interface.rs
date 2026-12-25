//! Native implementation of the `executor` interface.
//!
//! The programs are read from the disk and run in the same [`executor::Executor`] as the program
//! that has requested to start them.

use crate::alloc_mmap::Mmap;
use alloc::{collections::BTreeMap, vec::Vec};
use core::fmt;
use std::path::Path;

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");
}

/// Reads the Wasm program at the given path, compiles it, and adds an instance of it to the given
/// executor. Returns the public key of the instance, which is randomly generated.
///
/// `interfaces` contains, for each interface that the program has access to, the public key of the
/// program that handles it. `native_public_key` designates the native implementation, and must be
/// the public key that all the native interfaces have been registered with in `executor`.
///
/// Returns an error if the program uses an interface that isn't in `interfaces`, even if this
/// interface is implemented natively. Interfaces that the program doesn't use are allowed.
pub fn start_program(
    executor: &executor::Executor<Mmap, Mmap, Mmap>,
    native_public_key: [u8; 32],
    path: &Path,
    interfaces: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<[u8; 32], StartProgramError> {
    let wasm = std::fs::read(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::OutOfMemory => StartProgramError::OutOfMemory,
        _ => StartProgramError::Unavailable(err),
    })?;
    let module = executor::ModuleBuilder::new(&wasm, Mmap::read_write_exec())
        .build()
        .map_err(StartProgramError::Compile)?;

    // The executor gives access to the native interfaces to all the instances, so this must be
    // checked here.
    if let Some(interface) = module
        .used_interfaces_unordered()
        .find(|interface| !interfaces.contains_key(*interface))
    {
        return Err(StartProgramError::MissingInterface {
            interface: *interface,
        });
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
    .map_err(StartProgramError::GeneratePrivateKey)?;
    let public_key =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key)).to_bytes();

    // Wasm stack of 1 MiB.
    let mut stack = Vec::new_in(Mmap::read_write());
    stack
        .try_reserve_exact(131_072)
        .map_err(|_| StartProgramError::OutOfMemory)?;
    stack.resize(131_072, 0u64);
    let mut instance = executor::InstanceBuilder::new(
        &module,
        public_key,
        stack.into_boxed_slice(),
        Mmap::read_write(),
    );
    for (interface, handler) in interfaces {
        // Native interfaces must not be registered. If the interface isn't actually implemented
        // natively, building the instance fails because of the missing handler.
        if *handler != native_public_key {
            instance.register_interface_handler(*interface, *handler);
        }
    }
    instance
        .build(executor)
        .map_err(StartProgramError::Instantiate)?;
    Ok(public_key)
}

/// Error returned by [`start_program`].
#[derive(Debug)]
pub enum StartProgramError {
    /// The program doesn't exist on the disk or can't be read.
    Unavailable(std::io::Error),
    /// Not enough memory to load the program or to allocate its stack.
    OutOfMemory,
    /// Failed to compile the program.
    Compile(executor::ModuleBuilderError),
    /// The program uses an interface that it hasn't been given access to.
    MissingInterface {
        /// The offending interface.
        interface: [u8; 32],
    },
    /// Failed to generate the private key of the instance.
    GeneratePrivateKey(syscalls::Errno),
    /// Failed to instantiate the program.
    Instantiate(executor::InstanceBuilderError),
}

impl fmt::Display for StartProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartProgramError::Unavailable(err) => write!(f, "failed to read: {err}"),
            StartProgramError::OutOfMemory => write!(f, "not enough memory"),
            StartProgramError::Compile(err) => write!(f, "failed to compile: {err}"),
            StartProgramError::MissingInterface { interface } => {
                write!(f, "no handler provided for interface: ")?;
                for byte in interface {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            StartProgramError::GeneratePrivateKey(err) => {
                write!(f, "failed to generate private key: {err}")
            }
            StartProgramError::Instantiate(err) => write!(f, "failed to instantiate: {err}"),
        }
    }
}

impl core::error::Error for StartProgramError {}

#[cfg(test)]
mod tests {
    use super::{StartProgramError, start_program};
    use alloc::{
        collections::{BTreeMap, BTreeSet},
        vec::Vec,
    };
    use executor::InstanceBuilderError;

    /// Starts programs that use random interfaces, with random handlers, and checks the outcome.
    #[test]
    fn fuzz() {
        const NATIVE_PUBLIC_KEY: [u8; 32] = [0xff; 32];

        // The interfaces `[0; 32]` and `[1; 32]` are native, and the ones up to `[4; 32]` aren't.
        let mut executor_builder = executor::ExecutorBuilder::new();
        for interface in 0..2 {
            assert!(
                executor_builder
                    .register_native_interface([interface; 32], NATIVE_PUBLIC_KEY)
                    .is_ok()
            );
        }
        let executor = executor_builder.build();

        let path = std::env::temp_dir().join(format!("init-start-program-{}", std::process::id()));
        // The file doesn't exist yet.
        assert!(matches!(
            start_program(&executor, NATIVE_PUBLIC_KEY, &path, &BTreeMap::new()),
            Err(StartProgramError::Unavailable(_))
        ));

        // Public keys of the programs that have been started.
        let mut started = Vec::<[u8; 32]>::new();
        // Native interfaces used by the programs that have been started.
        let mut expected_connections = BTreeSet::new();
        // Number of times each outcome has happened.
        let mut num_outcomes = [0usize; 6];
        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        for _ in 0..400 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng.to_le_bytes();

            let mut used = Vec::new();
            let mut interfaces = BTreeMap::new();
            for (interface, pick) in (0u8..5).zip(random) {
                if pick % 3 == 0 {
                    used.push(interface);
                }
                let native = interface < 2;
                let handler = match pick / 3 {
                    0..5 => continue,
                    5..8 => [0xee; 32],
                    8..11 if !native => NATIVE_PUBLIC_KEY,
                    8..11 => [0xee; 32],
                    _ if native => NATIVE_PUBLIC_KEY,
                    pick => match started.get(usize::from(pick) % started.len().max(1)) {
                        Some(handler) => *handler,
                        None => continue,
                    },
                };
                interfaces.insert([interface; 32], handler);
            }

            // Module with one imported function per interface, and an empty `main` function.
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            // Types: `(i32, i32, i32) -> ()` and `() -> ()`.
            wasm.extend([1, 10, 2, 0x60, 3, 0x7f, 0x7f, 0x7f, 0, 0x60, 0, 0]);
            let num_imports = u8::try_from(used.len()).unwrap_or_else(|_| panic!());
            let mut imports = Vec::from([num_imports]);
            for interface in &used {
                imports.push(74);
                imports.extend(b"interface-");
                imports.extend(format!("{interface:02x}").repeat(32).bytes());
                imports.push(7);
                imports.extend(b"request");
                imports.extend([0, 0]);
            }
            // The length is encoded in LEB128. It is always less than 2^14.
            wasm.push(2);
            wasm.push(u8::try_from(imports.len() % 128).unwrap_or_else(|_| panic!()) | 0x80);
            wasm.push(u8::try_from(imports.len() / 128).unwrap_or_else(|_| panic!()));
            wasm.extend(imports);
            wasm.extend([3, 2, 1, 1]);
            wasm.extend([7, 8, 1, 4]);
            wasm.extend(b"main");
            wasm.extend([0, num_imports]);
            wasm.extend([10, 4, 1, 2, 0, 0x0b]);
            let truncated = random[7] < 16;
            if truncated {
                wasm.pop();
            }
            std::fs::write(&path, &wasm).unwrap_or_else(|err| panic!("{err}"));

            let unbound = used
                .iter()
                .any(|interface| !interfaces.contains_key(&[*interface; 32]));
            let invalid_handler = interfaces.values().any(|handler| *handler == [0xee; 32]);
            let not_native = used.iter().any(|interface| {
                *interface >= 2 && interfaces.get(&[*interface; 32]) == Some(&NATIVE_PUBLIC_KEY)
            });

            let outcome = start_program(&executor, NATIVE_PUBLIC_KEY, &path, &interfaces);
            let outcome_index = match outcome {
                Err(StartProgramError::Compile(_)) => {
                    assert!(truncated);
                    0
                }
                Err(StartProgramError::MissingInterface { interface }) => {
                    assert!(!truncated);
                    assert!(used.contains(&interface[0]));
                    assert!(!interfaces.contains_key(&interface));
                    1
                }
                Err(StartProgramError::Instantiate(
                    InstanceBuilderError::NativeInterfaceHandler { interface }
                    | InstanceBuilderError::UnknownInterfaceHandler { interface, .. },
                )) => {
                    assert!(!truncated && !unbound);
                    assert_eq!(interfaces[&interface], [0xee; 32]);
                    2
                }
                Err(StartProgramError::Instantiate(
                    InstanceBuilderError::MissingInterfaceHandler { interface },
                )) => {
                    assert!(!truncated && !unbound && !invalid_handler);
                    assert!(interface[0] >= 2);
                    assert_eq!(interfaces[&interface], NATIVE_PUBLIC_KEY);
                    3
                }
                Err(err) => panic!("{err}"),
                Ok(public_key) => {
                    assert!(!truncated && !unbound && !invalid_handler && !not_native);
                    assert!(!started.contains(&public_key));
                    started.push(public_key);
                    let native = used.iter().filter(|interface| **interface < 2);
                    expected_connections
                        .extend(native.map(|interface| ([*interface; 32], public_key)));
                    if used.is_empty() { 4 } else { 5 }
                }
            };
            num_outcomes[outcome_index] += 1;
        }
        std::fs::remove_file(&path).unwrap_or_else(|err| panic!("{err}"));

        // Only the programs that have been started exist in the executor.
        let mut connections = BTreeSet::new();
        let mut num_ran = 0;
        loop {
            match executor.run() {
                executor::RunOutcome::Idle => break,
                executor::RunOutcome::Ran => num_ran += 1,
                executor::RunOutcome::NativeUserConnected { interface, user } => {
                    assert!(connections.insert((interface, user)));
                }
                executor::RunOutcome::NativeUserTerminated { .. } => {}
                _ => panic!(),
            }
        }
        assert_eq!(num_ran, started.len());
        assert_eq!(connections, expected_connections);
        assert!(num_outcomes.iter().all(|n| *n != 0), "{num_outcomes:?}");
    }
}
