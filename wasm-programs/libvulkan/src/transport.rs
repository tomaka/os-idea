// Copyright 2027  Pierre Krieger

//! Sending messages on the `vulkan` interface.
//!
//! In tests, the messages are instead sent to an `init-gpu-helper` process, which executes them
//! with a Vulkan driver of the machine. See [`connect_to_helper`].

use crate::bindings::vulkan;
use alloc::vec::Vec;
use ash::vk;
use core::sync::atomic::{AtomicU32, Ordering};

/// Used to generate the identifiers of the requests.
static NEXT_REQUEST_ID: AtomicU32 = AtomicU32::new(0);

/// Sends a request whose CBOR encoding is `message`, waits for its response, and returns it.
///
/// Returns `VK_ERROR_DEVICE_LOST` if the program that handles the interface has terminated.
pub fn send_request(message: &[u8]) -> Result<Vec<u8>, vk::Result> {
    // The identifier 0 is used by the standard library, and the identifiers starting from 65536
    // are reserved for the programs whose memory is shared. An identifier is only reused after
    // 65535 other requests, at which point the previous request with the same identifier has been
    // answered, as every request is waited for.
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed) % 65535 + 1;

    #[cfg(not(test))]
    {
        vulkan::emit_encoded_request_with_id(id, message);
        kernel_bindings::next_response(id).map_err(|_| vk::Result::ERROR_DEVICE_LOST)
    }

    #[cfg(test)]
    {
        helper::request(id, message)
    }
}

/// Sends a notification whose CBOR encoding is `message`.
pub fn send_notification(message: &[u8]) {
    #[cfg(not(test))]
    vulkan::emit_encoded_notification(message);

    #[cfg(test)]
    helper::notify(message);
}

/// Encodes a request, sends it, waits for its response, and evaluates to a
/// `Result<_, vk::Result>`.
///
/// The response is decoded as the type `$response`. If it's the variant `$variant`, the result is
/// `$then`, where `$value` designates the content of the variant. If it's an error, the result is
/// this error. Any other response is considered as `VK_ERROR_DEVICE_LOST`.
macro_rules! request {
    ($request:expr, $response:ident :: $variant:ident, |$value:ident| $then:expr) => {{
        let mut encoded = alloc::vec::Vec::new();
        $request.encode_into(|bytes| encoded.extend_from_slice(bytes));
        match crate::transport::send_request(&encoded) {
            Ok(response) => match crate::bindings::vulkan::$response::decode(&response) {
                Ok(crate::bindings::vulkan::$response::$variant($value)) => Ok($then),
                Ok(crate::bindings::vulkan::$response::Error(error)) => {
                    Err(crate::util::vk_result(error.result))
                }
                // TODO: this indicates a bug in the handler of the interface; panic instead?
                _ => Err(ash::vk::Result::ERROR_DEVICE_LOST),
            },
            Err(err) => Err(err),
        }
    }};
}

/// Encodes a notification and sends it.
macro_rules! notify {
    ($notification:expr) => {{
        let mut encoded = alloc::vec::Vec::new();
        $notification.encode_into(|bytes| encoded.extend_from_slice(bytes));
        crate::transport::send_notification(&encoded);
    }};
}

/// Sends a notification that destroys the given object.
pub fn destroy(object: u64) {
    notify!(vulkan::DestroyNotification { tag: (), object });
}

pub(crate) use request;

#[cfg(test)]
pub use helper::connect_to_helper;

/// Communication with an `init-gpu-helper` process, in tests.
#[cfg(test)]
mod helper {
    use alloc::vec::Vec;
    use ash::vk;
    use std::{
        io::{Read as _, Write as _},
        os::unix::net::UnixStream,
        process,
        sync::Mutex,
    };

    mod protocol {
        interface_bindings::interface_bindings_definitions_only!(
            "../../init-gpu-helper/protocol.cddl"
        );
    }

    /// Socket connected to the helper, or `None` if [`connect_to_helper`] hasn't been called.
    static HELPER: Mutex<Option<UnixStream>> = Mutex::new(None);

    /// Compiles `init-gpu-helper`, starts it with the given Vulkan driver, and sends the messages
    /// of the tests to it. Does nothing if the helper is already started.
    ///
    /// # Panic
    ///
    /// Panics if `init-gpu-helper` can't be compiled or started.
    pub fn connect_to_helper(driver: &std::ffi::OsStr) {
        let mut helper = HELPER.lock().unwrap_or_else(|err| err.into_inner());
        if helper.is_some() {
            return;
        }

        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../init-gpu-helper/Cargo.toml");
        let output = process::Command::new(env!("CARGO"))
            .args([
                "build",
                "--quiet",
                "--message-format=json",
                "--manifest-path",
            ])
            .arg(&manifest)
            // The `wasm-programs` directory sets a default target that the helper can't use.
            .current_dir(manifest.parent().unwrap_or_else(|| unreachable!()))
            .stderr(process::Stdio::inherit())
            .output()
            .unwrap_or_else(|err| panic!("failed to run cargo: {err}"));
        assert!(output.status.success(), "failed to compile init-gpu-helper");
        // Cargo prints the path of the executable, as JSON, on a line that looks like
        // `{..., "executable":"/path/to/init-gpu-helper", ...}`.
        let Some(executable) = String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| {
                let (_, rest) = line.split_once("\"executable\":\"")?;
                let (path, _) = rest.split_once('"')?;
                Some(String::from(path))
            })
        else {
            panic!("cargo didn't report the path of init-gpu-helper")
        };

        let (socket, helper_socket) =
            UnixStream::pair().unwrap_or_else(|err| panic!("failed to create a socket: {err}"));
        // The helper expects the socket as its file descriptor 3, which the shell can set up.
        // The helper stops by itself once the socket is closed, when the tests end.
        #[expect(clippy::zombie_processes)]
        process::Command::new("sh")
            .arg("-c")
            .arg("exec \"$0\" --generation 0 --gpu \"$1\" 3<&0")
            .arg(executable)
            .arg(driver)
            .stdin(std::os::fd::OwnedFd::from(helper_socket))
            .spawn()
            .unwrap_or_else(|err| panic!("failed to start init-gpu-helper: {err}"));

        let mut message = Vec::new();
        protocol::protocol::Displays {
            tag: (),
            displays: Vec::new(),
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        send(&socket, &message);
        *helper = Some(socket);
    }

    /// See [`crate::transport::request`].
    pub fn request(id: u32, message: &[u8]) -> Result<Vec<u8>, vk::Result> {
        let helper = HELPER.lock().unwrap_or_else(|err| err.into_inner());
        let Some(socket) = &*helper else {
            panic!("connect_to_helper hasn't been called")
        };

        let mut encoded = Vec::new();
        protocol::protocol::Request {
            tag: (),
            id,
            message,
        }
        .encode_into(|bytes| encoded.extend_from_slice(bytes));
        send(socket, &encoded);

        // The requests of the tests are sent one at a time, so any response is the expected one.
        loop {
            let mut length = [0; 8];
            (&*socket)
                .read_exact(&mut length)
                .unwrap_or_else(|err| panic!("failed to receive from init-gpu-helper: {err}"));
            let Ok(length) = usize::try_from(u64::from_le_bytes(length)) else {
                panic!("invalid message from init-gpu-helper")
            };
            let mut received = vec![0; length];
            (&*socket)
                .read_exact(&mut received)
                .unwrap_or_else(|err| panic!("failed to receive from init-gpu-helper: {err}"));
            if let Ok(response) = protocol::protocol::Response::decode(&received) {
                assert_eq!(response.id, id);
                return Ok(Vec::from(response.message));
            }
        }
    }

    /// See [`crate::transport::notify`].
    pub fn notify(message: &[u8]) {
        let helper = HELPER.lock().unwrap_or_else(|err| err.into_inner());
        let Some(socket) = &*helper else {
            panic!("connect_to_helper hasn't been called")
        };
        let mut encoded = Vec::new();
        protocol::protocol::Notification { tag: (), message }
            .encode_into(|bytes| encoded.extend_from_slice(bytes));
        send(socket, &encoded);
    }

    /// Sends a message, preceded with its length.
    fn send(mut socket: &UnixStream, message: &[u8]) {
        let Ok(length) = u64::try_from(message.len()) else {
            unreachable!()
        };
        socket
            .write_all(&length.to_le_bytes())
            .and_then(|()| socket.write_all(message))
            .unwrap_or_else(|err| panic!("failed to send to init-gpu-helper: {err}"));
    }
}
