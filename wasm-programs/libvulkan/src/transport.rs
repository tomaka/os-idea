// Copyright 2027  Pierre Krieger

//! Sending messages on the `vulkan` interface.
//!
//! In tests, the messages are instead sent to an `init-gpu-helper` process, which executes them
//! with a Vulkan driver of the machine. See [`connect_to_helper`].

use crate::bindings::vulkan;
use alloc::vec::Vec;
use ash::vk;

/// Sends a request whose CBOR encoding is `message`, waits for its response, and returns it.
///
/// Returns `VK_ERROR_DEVICE_LOST` if the program that handles the interface has terminated.
pub fn send_request(message: &[u8]) -> Result<Vec<u8>, vk::Result> {
    // The identifier is shared with the other parts of the program that send requests, such as
    // the network code of a browser.
    let id = kernel_bindings::RequestId::allocate();

    #[cfg(not(test))]
    {
        vulkan::emit_encoded_request_with_id(id.get(), message);
        kernel_bindings::next_response(id.get()).map_err(|_| vk::Result::ERROR_DEVICE_LOST)
    }

    #[cfg(test)]
    {
        helper::request(id.get(), message)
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
pub use helper::{TEST_DISPLAY_SIZE, connect_to_helper, take_presented_frames};

/// Communication with an `init-gpu-helper` process, in tests.
#[cfg(test)]
mod helper {
    use alloc::vec::Vec;
    use ash::vk;
    use std::{
        fs::File,
        io::{Read as _, Write as _},
        os::unix::{fs::FileExt as _, net::UnixStream},
        process,
        sync::Mutex,
    };

    mod protocol {
        interface_bindings::interface_bindings_definitions_only!(
            "../../init-gpu-helper/protocol.cddl"
        );
    }

    /// Width and height of the only display that the helper has.
    pub const TEST_DISPLAY_SIZE: (u32, u32) = (40, 24);

    /// Socket connected to the helper, or `None` if [`connect_to_helper`] hasn't been called.
    static HELPER: Mutex<Option<UnixStream>> = Mutex::new(None);

    /// Windows that the helper has created: identifier, and buffers shared with the helper.
    static WINDOWS: Mutex<Vec<(u32, Vec<File>)>> = Mutex::new(Vec::new());

    /// Content of the buffers that the helper has presented, in the `DRM_FORMAT_XRGB8888` format,
    /// without padding between the rows, that [`take_presented_frames`] hasn't returned yet.
    static PRESENTED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

    /// Returns the images that the helper has presented since the last call, in order.
    pub fn take_presented_frames() -> Vec<Vec<u8>> {
        core::mem::take(&mut *PRESENTED.lock().unwrap_or_else(|err| err.into_inner()))
    }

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
            displays: vec![protocol::protocol::Display {
                name: "test",
                physical_width: 0,
                physical_height: 0,
                width: TEST_DISPLAY_SIZE.0,
                height: TEST_DISPLAY_SIZE.1,
                refresh_rate: 60_000,
            }],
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
            } else if let Ok(protocol::protocol::CreateWindow {
                tag: (),
                window,
                display,
                buffer_count,
            }) = protocol::protocol::CreateWindow::decode(&received)
            {
                assert_eq!(display, 0);
                let (width, height) = TEST_DISPLAY_SIZE;
                let buffers = (0..buffer_count)
                    .map(|_| {
                        let fd =
                            rustix::fs::memfd_create("buffer", rustix::fs::MemfdFlags::CLOEXEC)
                                .unwrap_or_else(|err| panic!("memfd_create failed: {err}"));
                        rustix::fs::ftruncate(&fd, u64::from(width * 4 * height))
                            .unwrap_or_else(|err| panic!("ftruncate failed: {err}"));
                        File::from(fd)
                    })
                    .collect::<Vec<_>>();
                let mut encoded = Vec::new();
                protocol::protocol::WindowCreated {
                    tag: (),
                    window,
                    pitch: width * 4,
                }
                .encode_into(|bytes| encoded.extend_from_slice(bytes));
                // The file descriptors must be sent at the same time as the start of the message.
                let Ok(length) = u64::try_from(encoded.len()) else {
                    unreachable!()
                };
                let mut bytes = Vec::from(length.to_le_bytes());
                bytes.extend_from_slice(&encoded);
                let fds = buffers
                    .iter()
                    .map(std::os::fd::AsFd::as_fd)
                    .collect::<Vec<_>>();
                let mut space =
                    vec![core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
                let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
                assert!(control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
                let sent = rustix::net::sendmsg(
                    socket,
                    &[std::io::IoSlice::new(&bytes)],
                    &mut control,
                    rustix::net::SendFlags::empty(),
                )
                .unwrap_or_else(|err| panic!("failed to send to init-gpu-helper: {err}"));
                (&*socket)
                    .write_all(&bytes[sent..])
                    .unwrap_or_else(|err| panic!("failed to send to init-gpu-helper: {err}"));
                WINDOWS
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push((window, buffers));
            } else if let Ok(protocol::protocol::Present {
                tag: (),
                window,
                buffer,
            }) = protocol::protocol::Present::decode(&received)
            {
                let windows = WINDOWS.lock().unwrap_or_else(|err| err.into_inner());
                let Some((_, buffers)) = windows.iter().find(|(id, _)| *id == window) else {
                    panic!("present on an unknown window")
                };
                let (width, height) = TEST_DISPLAY_SIZE;
                let mut frame = vec![0; crate::util::usize_from_u32(width * 4 * height)];
                buffers[crate::util::usize_from_u32(buffer)]
                    .read_exact_at(&mut frame, 0)
                    .unwrap_or_else(|err| panic!("failed to read a buffer: {err}"));
                PRESENTED
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(frame);
                // The buffer is considered as no longer shown immediately, so that the helper
                // can reuse it.
                let mut encoded = Vec::new();
                protocol::protocol::BufferReleased {
                    tag: (),
                    window,
                    buffer,
                }
                .encode_into(|bytes| encoded.extend_from_slice(bytes));
                send(socket, &encoded);
            } else if let Ok(protocol::protocol::DestroyWindow { tag: (), window }) =
                protocol::protocol::DestroyWindow::decode(&received)
            {
                WINDOWS
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .retain(|(id, _)| *id != window);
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
