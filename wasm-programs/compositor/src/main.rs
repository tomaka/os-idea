// Copyright 2026  Pierre Krieger

//! Shows other programs in windows. Handles the `vulkan` and `input` interfaces for them, on top of
//! the ones of the system. Never terminates.
//!
//! The programs that use this one, called the clients, aren't aware of it. Each client sees a
//! single display, which is its window. The window is open for as long as the client has something
//! to show on this display.
//!
//! - The [`clients`] module executes the `vulkan` requests of the clients. Nearly all of them are
//!   sent to the system after checking that the client only uses its own objects. Swapchains are
//!   replaced with regular images.
//! - The [`windows`] module contains the positions of the windows, and determines which client
//!   receives which events of the `input` interface.
//! - The [`renderer`] module draws the windows and the images of the clients on the screen.
//! - The [`launcher`] module starts the programs that the user chooses in the menu. It takes the list
//!   of these programs from the arguments of the compositor.
//!
//! The GPU can't share an image between two devices. For this reason, there is a single device,
//! that the compositor and all the clients use.

extern crate alloc;

mod clients;
mod gpu;
mod launcher;
mod renderer;
mod text;
mod windows;

interface_bindings::interface_bindings!("../../interfaces/content-address-fetch.cddl");
interface_bindings::interface_bindings!("../../interfaces/executor.cddl");
interface_bindings::interface_bindings!("../../interfaces/input.cddl");
interface_bindings::interface_bindings!("../../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings_definitions_only!("../../interfaces/random.cddl");
interface_bindings::interface_bindings!("../../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings_definitions_only!("../../interfaces/tcp.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings_definitions_only!("../../interfaces/udp.cddl");
interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use kernel_bindings::DeliveryKind;

/// Request sent by this program and whose response is received by the main loop.
enum PendingRequest {
    /// Request for the next events of the `input` interface.
    InputEvents,
    /// Request for the next image of the swapchain of the compositor.
    AcquireImage,
    /// Answered when the GPU has finished drawing the frame with this number.
    FrameFinished(u64),
    /// Request sent by the [`renderer`] module that must not fail.
    Draw,
    /// Request sent by the [`clients`] module.
    Client(clients::PendingRequest),
    /// Request for the current time.
    CurrentTime,
    /// Answered when the clock must be updated.
    ClockTimer,
    /// Request of the [`launcher`] module whose response is sent by the system.
    SystemPublicKey,
    /// Request of the [`launcher`] module whose response is sent by the handler of `machine-id-public`.
    MachineIdHandlerPublicKey,
    /// Request of the [`launcher`] module whose response is sent by the handler of
    /// `content-address-fetch`.
    ContentFetchHandlerPublicKey,
    /// Starts the program that has this index in the menu.
    StartProgram(usize),
}

/// List of all the requests that are waiting for a response.
///
/// The identifier 0 is never in this list. It is used by the requests whose response is received
/// immediately with [`next_response`].
struct PendingRequests {
    next_id: u32,
    requests: BTreeMap<u32, PendingRequest>,
}

impl PendingRequests {
    /// Adds a request to the list, and returns the identifier that it must be sent with.
    fn insert(&mut self, request: PendingRequest) -> u32 {
        while self.next_id == 0 || self.requests.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.requests.insert(id, request);
        id
    }
}

/// Sends a request on the `vulkan` interface, waits for its response, and evaluates to a `Result`
/// that contains either the content of the given variant of the response, or the `VkResult`.
macro_rules! request {
    ($emit:ident, $response:ident :: $variant:ident, $request:expr) => {{
        $crate::vulkan::$emit(0, &$request);
        match $crate::vulkan::$response::decode(&$crate::next_response()) {
            Ok($crate::vulkan::$response::$variant(response)) => Ok(response),
            Ok($crate::vulkan::$response::Error(error)) => Err(error.result),
            // The system always sends valid responses, and never a timeout as these requests don't
            // wait for anything.
            #[allow(unreachable_patterns)]
            Ok(_) | Err(_) => unreachable!(),
        }
    }};
}
use request;

fn main() {
    let gpu = gpu::Gpu::new();
    let mut requests = PendingRequests {
        next_id: 1,
        requests: BTreeMap::new(),
    };
    let mut renderer = renderer::Renderer::new(&gpu, &mut requests);
    let mut launcher = launcher::Launcher::new(&mut requests);
    let program_names = launcher.program_names_by_index();
    let mut windows = windows::Windows::new(gpu.screen_size, program_names.clone());
    let mut clients = clients::Clients::new(gpu, renderer.content_layout());
    let mut pointer_locked = false;

    input::emit_next_events_request_with_id(
        requests.insert(PendingRequest::InputEvents),
        &input::NextEventsRequest { tag: () },
    );
    realtime_clock::emit_realtime_now_request_with_id(
        requests.insert(PendingRequest::CurrentTime),
        &realtime_clock::RealtimeNowRequest { tag: () },
    );

    loop {
        let message = kernel_bindings::next_message();
        match message.kind {
            DeliveryKind::Request { interface, id } if interface == vulkan::HASH => {
                clients.on_request(
                    message.sender_public_key,
                    id,
                    &message.content,
                    &mut requests,
                );
            }
            DeliveryKind::Notification { interface } if interface == vulkan::HASH => {
                clients.on_notification(&message.sender_public_key, &message.content);
            }
            DeliveryKind::Request { id, .. } => {
                // There is only one type of request. Invalid messages are never answered, as
                // the interface doesn't have any error.
                if input::NextEventsRequest::decode(&message.content).is_ok() {
                    windows.next_events_request(message.sender_public_key, id);
                }
            }
            DeliveryKind::Notification { .. } => {
                if let Ok(notification) =
                    input::SetPointerLockNotification::decode(&message.content)
                {
                    windows.set_pointer_lock(&message.sender_public_key, notification.locked);
                }
            }
            DeliveryKind::UserConnected => {}
            DeliveryKind::UserTerminated => {
                if message.content == vulkan::HASH {
                    clients.client_terminated(&message.sender_public_key);
                    windows.set_name(message.sender_public_key, None);
                } else {
                    windows.user_terminated(&message.sender_public_key);
                }
            }
            DeliveryKind::Response { id } => match requests.requests.remove(&id) {
                Some(PendingRequest::InputEvents) => {
                    input::emit_next_events_request_with_id(
                        requests.insert(PendingRequest::InputEvents),
                        &input::NextEventsRequest { tag: () },
                    );
                    let Ok(response) = input::NextEventsResponse::decode(&message.content) else {
                        // The system always sends valid responses.
                        unreachable!()
                    };
                    for event in response.events {
                        // The pointer is automatically unlocked.
                        if matches!(event.details, input::EventDetails::PointerLost(_)) {
                            pointer_locked = false;
                        }
                        windows.on_event(event);
                    }
                }
                Some(PendingRequest::AcquireImage) => renderer.on_image_acquired(&message.content),
                Some(PendingRequest::FrameFinished(frame)) => {
                    if !matches!(
                        vulkan::WaitSemaphoresResponse::decode(&message.content),
                        Ok(vulkan::WaitSemaphoresResponse::Success(_))
                    ) {
                        // TODO: create everything again if the device is lost
                        fatal_error("the GPU has failed")
                    }
                    clients.on_frame_finished(frame, &mut requests);
                    launcher.on_frame_finished(frame, &mut requests);
                }
                Some(PendingRequest::Draw) => {
                    if let Ok(error) = vulkan::Error::decode(&message.content) {
                        fatal_error(&format!("failed to draw: {error:?}"))
                    }
                }
                Some(PendingRequest::Client(request)) => {
                    clients.on_response(request, &message.content);
                }
                Some(PendingRequest::CurrentTime) => {
                    let Ok(realtime_clock::RealtimeNowResponse { nanoseconds, .. }) =
                        realtime_clock::RealtimeNowResponse::decode(&message.content)
                    else {
                        // The system always sends valid responses.
                        unreachable!()
                    };
                    // Difference between TAI and UTC.
                    // TODO: this value changes whenever there is a leap second
                    let seconds = (nanoseconds / 1_000_000_000).saturating_sub(37);
                    // TODO: use the time zone of the user
                    windows.set_clock(format!(
                        "{:02}:{:02} UTC",
                        seconds / 3600 % 24,
                        seconds / 60 % 60
                    ));
                    // Wait for the next minute, but not for too long, as the system can adjust its
                    // clock at any time.
                    timer::emit_wake_up_in_request_with_id(
                        requests.insert(PendingRequest::ClockTimer),
                        &timer::WakeUpInRequest {
                            tag: (),
                            nanoseconds: (60 - seconds % 60).min(10) * 1_000_000_000,
                        },
                    );
                }
                Some(PendingRequest::ClockTimer) => {
                    realtime_clock::emit_realtime_now_request_with_id(
                        requests.insert(PendingRequest::CurrentTime),
                        &realtime_clock::RealtimeNowRequest { tag: () },
                    );
                }
                Some(PendingRequest::SystemPublicKey) => {
                    launcher.on_system_public_key(message.sender_public_key);
                }
                Some(PendingRequest::MachineIdHandlerPublicKey) => {
                    launcher.on_machine_id_handler_public_key(message.sender_public_key);
                }
                Some(PendingRequest::ContentFetchHandlerPublicKey) => {
                    launcher.on_content_fetch_handler_response(
                        message.sender_public_key,
                        &message.content,
                    );
                }
                Some(PendingRequest::StartProgram(program)) => {
                    match launcher.on_program_started(program, &message.content) {
                        Ok(client) => {
                            windows.set_name(client, Some(program_names[program].clone()));
                            windows.set_notice(String::new());
                        }
                        Err(error) => windows.set_notice(error),
                    }
                }
                // The system only answers requests that have been sent.
                None => unreachable!(),
            },
            DeliveryKind::HandlerTerminated { id } => match requests.requests.remove(&id) {
                // The programs that are started don't have access to the interface.
                Some(
                    PendingRequest::MachineIdHandlerPublicKey
                    | PendingRequest::ContentFetchHandlerPublicKey,
                ) => {}
                // The system never terminates.
                _ => unreachable!(),
            },
        }

        if let Some(program) = windows.take_program_to_start() {
            windows.set_notice(format!("Starting {}...", program_names[program]));
            launcher.start_after_frame(program, renderer.next_frame_visible_after());
        }

        for response in clients.take_responses() {
            kernel_bindings::respond(&response.requester, response.id, &response.message);
        }

        // It isn't possible to draw while all the images are being shown. Drawing as late as
        // possible also avoids drawing things that are never visible.
        if renderer.can_draw()
            && (clients.has_changed() || windows.has_changed() || launcher.is_waiting())
        {
            let contents = clients.next_contents(renderer.next_frame());
            for client in windows
                .windows_from_lowest()
                .iter()
                .map(|window| window.client)
                .filter(|client| !contents.contains_key(client))
                .collect::<BTreeSet<_>>()
            {
                windows.set_window_size(client, None);
            }
            for (client, content) in &contents {
                windows.set_window_size(*client, Some(content.size));
            }
            windows.reset_changed();
            renderer.draw(&windows, &contents, &mut requests);
        }

        if pointer_locked != windows.is_pointer_locked() {
            pointer_locked = !pointer_locked;
            input::emit_set_pointer_lock_notification(&input::SetPointerLockNotification {
                tag: (),
                locked: pointer_locked,
            });
        }
        for response in windows.take_responses_unordered() {
            let mut encoded = Vec::new();
            response
                .to_message()
                .encode_into(|bytes| encoded.extend_from_slice(bytes));
            kernel_bindings::respond(&response.requester, response.id, &encoded);
        }
    }
}

/// Waits for the response to the only request that has the identifier 0.
fn next_response() -> Vec<u8> {
    let Ok(response) = kernel_bindings::next_response(0) else {
        // The system never terminates.
        unreachable!()
    };
    response
}

/// Prints the message, and stops the program.
fn fatal_error(message: &str) -> ! {
    test::emit_hello_request_with_id(0, &test::HelloRequest(&format!("compositor: {message}")));
    next_response();
    std::process::exit(1)
}
