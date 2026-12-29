// Copyright 2026  Pierre Krieger

//! Runs applications whose user interface is made with `libcosmic`, the toolkit of the COSMIC
//! desktop environment.
//!
//! `libcosmic` computes the layout of the widgets, updates them, and draws them. This library does
//! what depends on the operating system, in place of the `winit` feature of `libcosmic`:
//!
//! - The [`screen`] module shows the application on a display, with the `vulkan` interface. The
//!   widgets are drawn by the CPU.
//! - The [`events`] module converts the events of the `input` interface.
//! - [`run`] connects everything together, and waits with the `timer` interface when there is
//!   nothing to do.
//!
//! The `Application` trait of `libcosmic` only exists when its `winit` feature is enabled. For this
//! reason, applications implement the [`Application`] trait of this library instead. The widgets
//! are the same.

// TODO: support the tasks and the subscriptions of `libcosmic`
// TODO: share the clipboard with the other programs

extern crate alloc;

mod events;
mod screen;
mod util;

interface_bindings::interface_bindings!("../../interfaces/input.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");

use alloc::{borrow::Cow, collections::VecDeque, string::String, vec::Vec};
use core::time::Duration;
use cosmic::iced::{
    self,
    advanced::{clipboard, graphics::text::font_system, renderer},
    mouse,
    runtime::user_interface,
    window,
};
use kernel_bindings::DeliveryKind;
use std::time::Instant;

/// Identifier of the requests for the next events. The requests whose response is received
/// immediately use 0.
const EVENTS_REQUEST_ID: u32 = 1;

/// Identifier of the requests that wait for some time to elapse.
const WAKE_UP_REQUEST_ID: u32 = 2;

/// Application that has a user interface.
pub trait Application {
    /// Something that the user has done with a widget.
    type Message;

    /// Called when the user has done something with a widget. [`Application::view`] is then called
    /// again.
    fn update(&mut self, message: Self::Message);

    /// Returns the widgets to show.
    fn view(&self) -> cosmic::Element<'_, Self::Message>;
}

/// Shows the application on the preferred display, and never returns.
///
/// The program must have access to the `input`, `test`, `timer`, and `vulkan` interfaces, and must
/// not use the identifiers of requests 0, 1, and 2.
///
/// # Panic
///
/// Panics if there is no display, or if the GPU doesn't work.
pub fn run(mut application: impl Application) -> ! {
    // The standard library can't print anything.
    std::panic::set_hook(Box::new(|info| {
        test::emit_hello_request_with_id(0, &test::HelloRequest(&info.to_string()));
        next_response();
    }));

    // There is no file system to load fonts from. This is the default font of `libcosmic`.
    {
        let Ok(mut font_system) = font_system().write() else {
            // The program has a single thread, which never panics while holding the lock.
            unreachable!()
        };
        for font in [
            include_bytes!("../fonts/OpenSans-Regular.ttf").as_slice(),
            include_bytes!("../fonts/OpenSans-Semibold.ttf").as_slice(),
            include_bytes!("../fonts/OpenSans-Bold.ttf").as_slice(),
        ] {
            font_system.load_font(Cow::Borrowed(font));
        }
    }

    let theme = cosmic::theme::active();
    let text_color = iced::Color::from(theme.cosmic().on_bg_color());
    let background_color = iced::Color::from(theme.cosmic().bg_color());
    let mut renderer = cosmic::Renderer::new(cosmic::font::default(), iced::Pixels(14.0));
    let mut screen = screen::Screen::new();
    let mut clipboard = Clipboard { content: None };
    let mut inputs = events::Inputs::new();
    input::emit_next_events_request_with_id(
        EVENTS_REQUEST_ID,
        &input::NextEventsRequest { tag: () },
    );

    // Events that the widgets don't know about yet, and where the pointer is at that moment.
    let mut events = VecDeque::from([(
        mouse::Cursor::Unavailable,
        iced::Event::Window(window::Event::Opened {
            position: None,
            size: screen.size(),
        }),
    )]);
    // When the first of the requests that wait for some time to elapse is answered.
    let mut next_wake_up = None::<Instant>;
    let mut cache = user_interface::Cache::new();
    // Number of successive times that drawing the widgets has generated messages.
    let mut num_consecutive_updates = 0u32;

    loop {
        let mut interface = user_interface::UserInterface::build(
            application.view(),
            screen.size(),
            cache,
            &mut renderer,
        );
        let mut messages = Vec::new();

        // Leaving this loop calls `Application::update` then creates the widgets again.
        loop {
            if let Some((cursor, event)) = events.pop_front() {
                let (state, _) = interface.update(
                    &[event],
                    cursor,
                    &mut renderer,
                    &mut clipboard,
                    &mut messages,
                );
                if !messages.is_empty() || matches!(state, user_interface::State::Outdated) {
                    break;
                }
                continue;
            }

            let frame_start = Instant::now();
            let (state, _) = interface.update(
                &[iced::Event::Window(window::Event::RedrawRequested(
                    frame_start,
                ))],
                inputs.cursor(),
                &mut renderer,
                &mut clipboard,
                &mut messages,
            );
            // The limit guarantees that something is drawn even if the application always generates
            // messages.
            if !messages.is_empty() && num_consecutive_updates < 3 {
                num_consecutive_updates += 1;
                break;
            }
            num_consecutive_updates = 0;

            interface.draw(
                &mut renderer,
                &theme,
                &renderer::Style {
                    icon_color: text_color,
                    text_color,
                    scale_factor: 1.0,
                },
                inputs.cursor(),
            );
            screen.present(&mut renderer, background_color, inputs.cursor().position());
            if !messages.is_empty() {
                break;
            }

            // Wait until there is something to do.
            let deadline = match state {
                user_interface::State::Outdated => break,
                user_interface::State::Updated { redraw_request, .. } => match redraw_request {
                    window::RedrawRequest::NextFrame => {
                        Some(frame_start + Duration::from_millis(16))
                    }
                    window::RedrawRequest::At(instant) => Some(instant),
                    window::RedrawRequest::Wait => None,
                },
            };
            if let Some(deadline) = deadline
                && next_wake_up.is_none_or(|next_wake_up| deadline < next_wake_up)
            {
                next_wake_up = Some(deadline);
                let delay = deadline.saturating_duration_since(Instant::now());
                timer::emit_wake_up_in_request_with_id(
                    WAKE_UP_REQUEST_ID,
                    &timer::WakeUpInRequest {
                        tag: (),
                        nanoseconds: u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX),
                    },
                );
            }
            let message = kernel_bindings::next_message();
            match message.kind {
                DeliveryKind::Response {
                    id: EVENTS_REQUEST_ID,
                } => {
                    input::emit_next_events_request_with_id(
                        EVENTS_REQUEST_ID,
                        &input::NextEventsRequest { tag: () },
                    );
                    let Ok(response) = input::NextEventsResponse::decode(&message.content) else {
                        panic!("invalid response from the handler of `input`")
                    };
                    for event in response.events {
                        inputs.convert(event.details, |cursor, event| {
                            events.push_back((cursor, event));
                        });
                    }
                }
                DeliveryKind::Response {
                    id: WAKE_UP_REQUEST_ID,
                } => {
                    // This can also be the response to a request that isn't the first one to be
                    // answered. The widgets are then drawn for nothing.
                    let now = Instant::now();
                    next_wake_up = next_wake_up.filter(|next_wake_up| *next_wake_up > now);
                }
                DeliveryKind::HandlerTerminated { .. } => {
                    panic!("the handler of an interface has terminated")
                }
                // The program doesn't handle any interface, and there is no other request in
                // progress.
                _ => unreachable!(),
            }
        }

        cache = interface.into_cache();
        for message in messages {
            application.update(message);
        }
    }
}

/// Waits for the response to the only request in progress that has the identifier 0.
fn next_response() -> Vec<u8> {
    let Ok(response) = kernel_bindings::next_response(0) else {
        panic!("the handler of an interface has terminated")
    };
    response
}

/// Clipboard that only this program has access to.
struct Clipboard {
    content: Option<String>,
}

impl clipboard::Clipboard for Clipboard {
    fn read(&self, kind: clipboard::Kind) -> Option<String> {
        match kind {
            clipboard::Kind::Standard => self.content.clone(),
            clipboard::Kind::Primary => None,
        }
    }

    fn write(&mut self, kind: clipboard::Kind, contents: String) {
        match kind {
            clipboard::Kind::Standard => self.content = Some(contents),
            clipboard::Kind::Primary => {}
        }
    }
}
