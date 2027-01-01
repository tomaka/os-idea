// Copyright 2026  Pierre Krieger

//! Web browser. Never terminates.
//!
//! The HTML and CSS are handled by [Blitz](https://github.com/DioxusLabs/blitz). JavaScript isn't
//! supported.
//!
//! - The [`network`] module downloads the pages and their resources.
//! - The [`view`] module draws HTML documents. There are two of them: the page, and the toolbar that
//!   is above it.
//! - The [`screen`] module shows the outcome on the display.
//! - The [`inputs`] module converts the events of the keyboard and the pointer.
//!
//! The program never waits for a specific event, except when it draws. It sends its requests with
//! the `emit_*_with_id` functions, and the main loop receives all the responses.

extern crate alloc;

mod inputs;
mod network;
mod screen;
mod util;
mod view;

interface_bindings::interface_bindings!("../../interfaces/input.cddl");
interface_bindings::interface_bindings!("../../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings!("../../interfaces/tcp.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");
interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");

use alloc::{
    borrow::ToOwned as _, boxed::Box, collections::BTreeMap, format, string::String, vec::Vec,
};
use blitz_dom::FontContext;
use blitz_traits::{
    events::{MouseEventButton, UiEventData},
    net::{Body, Bytes, Method, NetHandler, Url},
    time::Timestamp,
};
use core::{mem, sync::atomic::Ordering, time::Duration};
use kernel_bindings::DeliveryKind;
use keyboard_types::{Key, Modifiers, NamedKey};
use std::time::Instant;

/// Identifier of the request for the next events of the `input` interface.
const EVENTS_REQUEST_ID: u32 = 1;
/// Identifier of the requests that wake up the program when something must be drawn.
const WAKE_UP_REQUEST_ID: u32 = 2;
/// Number of rows of pixels of the toolbar. Must be the same as in `toolbar.html`.
const TOOLBAR_HEIGHT: u32 = 44;

fn main() {
    std::panic::set_hook(Box::new(|info| {
        // The response is never received.
        test::emit_hello_request_with_id(
            u32::MAX,
            &test::HelloRequest(&format!("blitz-browser: {info}")),
        );
    }));

    let mut screen = screen::Screen::new();
    let [width, height] = screen.size();
    let mut inputs = inputs::Inputs::new();
    let start = Instant::now();

    let mut fonts = FontContext::new();
    // TODO: use the fonts of the system once an interface gives access to them
    for (generic_families, files) in [
        (
            &[
                parley::GenericFamily::SansSerif,
                parley::GenericFamily::SystemUi,
                parley::GenericFamily::UiSansSerif,
            ][..],
            &[
                &include_bytes!("../fonts/LiberationSans-Regular.ttf")[..],
                &include_bytes!("../fonts/LiberationSans-Bold.ttf")[..],
            ][..],
        ),
        (
            &[parley::GenericFamily::Serif, parley::GenericFamily::UiSerif][..],
            &[
                &include_bytes!("../fonts/LiberationSerif-Regular.ttf")[..],
                &include_bytes!("../fonts/LiberationSerif-Bold.ttf")[..],
            ][..],
        ),
        (
            &[
                parley::GenericFamily::Monospace,
                parley::GenericFamily::UiMonospace,
            ][..],
            &[&include_bytes!("../fonts/LiberationMono-Regular.ttf")[..]][..],
        ),
    ] {
        let mut families = Vec::new();
        for file in files {
            for (family, _) in fonts.collection.register_fonts(file.to_vec().into(), None) {
                if !families.contains(&family) {
                    families.push(family);
                }
            }
        }
        for generic_family in generic_families {
            fonts
                .collection
                .set_generic_families(*generic_family, families.iter().copied());
        }
    }

    let mut browser = Browser {
        toolbar: view::View::new(
            include_str!("toolbar.html"),
            "http://toolbar.invalid/",
            fonts.clone(),
            0,
            [width, TOOLBAR_HEIGHT],
            Timestamp::ZERO,
        ),
        page: view::View::new(
            include_str!("start.html"),
            "about:home",
            fonts.clone(),
            TOOLBAR_HEIGHT,
            [width, height.saturating_sub(TOOLBAR_HEIGHT).max(1)],
            Timestamp::ZERO,
        ),
        fonts,
        page_size: [width, height.saturating_sub(TOOLBAR_HEIGHT).max(1)],
        network: network::Network::new(16),
        history: Vec::from([HistoryEntry {
            url: Url::parse("about:home").unwrap_or_else(|_| unreachable!()),
            scroll: 0.0,
        }]),
        history_index: 0,
        navigation: None,
        resources: BTreeMap::new(),
        scroll_to: None,
        keyboard_on_toolbar: true,
        pointer_on_toolbar: false,
        select_address_on_release: false,
        clipboard: None,
        status: "Ready",
    };
    browser.toolbar.lay_out(Timestamp::ZERO);
    browser.focus_address_bar();

    input::emit_next_events_request_with_id(
        EVENTS_REQUEST_ID,
        &input::NextEventsRequest { tag: () },
    );

    // Drawing the page takes time. In order to not use the processor constantly, changes that aren't
    // caused by the user, for example an image that has been downloaded, are drawn only after this
    // moment.
    let mut next_background_draw = Instant::now();
    // `true` if the user has done something since the page has been drawn.
    let mut user_waiting = true;
    // When the next response to a request with the identifier `WAKE_UP_REQUEST_ID` arrives.
    let mut next_wake_up = None::<Instant>;

    loop {
        browser.process_requests(Timestamp::ZERO + start.elapsed());

        // Draw what has changed.
        if browser
            .toolbar
            .requests
            .redraw
            .swap(false, Ordering::Relaxed)
            && browser.toolbar.lay_out(Timestamp::ZERO + start.elapsed())
        {
            let (first_row, pixels) = browser.toolbar.draw();
            screen.set_rows(first_row, &pixels);
        }
        let draw_start = Instant::now();
        let mut deadline = None;
        if browser.page.requests.redraw.load(Ordering::Relaxed) {
            if user_waiting || draw_start >= next_background_draw {
                browser.page.requests.redraw.store(false, Ordering::Relaxed);
                if browser.lay_out_page(Timestamp::ZERO + start.elapsed()) {
                    let (first_row, pixels) = browser.page.draw();
                    screen.set_rows(first_row, &pixels);
                    if browser.page.document.is_animating() {
                        browser.page.requests.redraw.store(true, Ordering::Relaxed);
                    }
                }
                user_waiting = false;
                next_background_draw =
                    Instant::now() + draw_start.elapsed().max(Duration::from_millis(16));
            }
            if browser.page.requests.redraw.load(Ordering::Relaxed) {
                deadline = Some(next_background_draw);
            }
        }
        screen.present(inputs.pointer);

        // Calculating the layout might have started downloads, which must happen before waiting.
        browser.process_requests(Timestamp::ZERO + start.elapsed());

        if let Some(deadline) = deadline
            && next_wake_up.is_none_or(|next_wake_up| deadline < next_wake_up)
        {
            next_wake_up = Some(deadline);
            timer::emit_wake_up_in_request_with_id(
                WAKE_UP_REQUEST_ID,
                &timer::WakeUpInRequest {
                    tag: (),
                    nanoseconds: u64::try_from(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .as_nanos(),
                    )
                    .unwrap_or(u64::MAX),
                },
            );
        }

        let message = kernel_bindings::next_message();
        let now = Timestamp::ZERO + start.elapsed();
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
                    if let Some(event) = inputs.convert(event.details) {
                        browser.on_event(event, &inputs, now);
                    }
                }
                user_waiting = true;
            }
            DeliveryKind::Response {
                id: WAKE_UP_REQUEST_ID,
            } => {
                // This can also be the response to a request that isn't the first one to be
                // answered, in which case nothing happens.
                let now = Instant::now();
                next_wake_up = next_wake_up.filter(|next_wake_up| *next_wake_up > now);
            }
            DeliveryKind::Response { id } => browser.network.on_response(id, &message.content),
            DeliveryKind::HandlerTerminated { .. } => {
                panic!("the handler of an interface has terminated")
            }
            // The program doesn't handle any interface.
            _ => unreachable!(),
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

/// State of the browser, without what is specific to the display.
struct Browser {
    /// Document at the top of the display. Its links have special meanings: for example,
    /// `http://toolbar.invalid/back` goes to the previous page.
    toolbar: view::View,
    /// Page that is currently visible.
    page: view::View,
    /// Fonts available to the pages.
    fonts: FontContext,
    /// Size of the pages in pixels.
    page_size: [u32; 2],
    network: network::Network,
    /// Pages that have been visited. Never empty.
    history: Vec<HistoryEntry>,
    /// Index within [`Browser::history`] of the current page.
    history_index: usize,
    /// Download of the page that will replace the current one, if any, alongside with the index
    /// within [`Browser::history`] that it will have. If `None`, the new page is added after the
    /// current one.
    navigation: Option<(network::FetchId, Option<usize>)>,
    /// Resources of the current page that are being downloaded.
    resources: BTreeMap<network::FetchId, Box<dyn NetHandler>>,
    /// Where the page must be scrolled once its layout is known.
    scroll_to: Option<ScrollTo>,
    /// `true` if the keyboard is used by the toolbar, or `false` if it is used by the page.
    keyboard_on_toolbar: bool,
    /// `true` if the last event of the pointer was sent to the toolbar, or `false` if it was sent to
    /// the page.
    pointer_on_toolbar: bool,
    /// `true` if the text of the address bar must be selected when the button of the pointer is
    /// released.
    select_address_on_release: bool,
    /// Text that has been copied.
    // TODO: share it with the other programs once there is an interface for this
    clipboard: Option<String>,
    /// Text on the right of the toolbar.
    status: &'static str,
}

/// See [`Browser::history`].
struct HistoryEntry {
    url: Url,
    /// Number of pixels above the visible part of the page. Only up to date for the pages that
    /// aren't the current one.
    scroll: f64,
}

/// See [`Browser::scroll_to`].
enum ScrollTo {
    Pixels(f64),
    /// Element with this identifier.
    Fragment(String),
}

impl Browser {
    /// Must be called when the user has done something.
    fn on_event(&mut self, event: inputs::Event, inputs: &inputs::Inputs, now: Timestamp) {
        match event {
            inputs::Event::Key(key) => self.on_key(key, inputs, now),
            inputs::Event::Focus(focused) => {
                let view = if self.keyboard_on_toolbar {
                    &mut self.toolbar
                } else {
                    &mut self.page
                };
                view.on_event(
                    if focused {
                        UiEventData::WindowFocus
                    } else {
                        UiEventData::WindowBlur
                    },
                    now,
                );
                view.requests.redraw.store(true, Ordering::Relaxed);
            }
            inputs::Event::PointerLost => {
                for view in [&mut self.toolbar, &mut self.page] {
                    let event = view.pointer_event([-1.0, -1.0], MouseEventButton::Main, inputs);
                    view.on_event(UiEventData::PointerLeave(event), now);
                }
            }
            inputs::Event::Wheel(delta) => {
                if let Some(position) = inputs.pointer
                    && !self.pointer_on_toolbar
                {
                    self.page.on_wheel(position, delta, inputs, now);
                }
            }
            inputs::Event::PointerMoved => {
                let Some(position) = inputs.pointer else {
                    // The event is only generated if the program has the pointer.
                    unreachable!()
                };
                // While a button is pressed, the document where it has been pressed receives all the
                // events.
                let on_toolbar = if inputs.pressed_buttons.is_empty() {
                    position[1] < util::u32_to_f32(TOOLBAR_HEIGHT)
                } else {
                    self.pointer_on_toolbar
                };
                if on_toolbar != self.pointer_on_toolbar {
                    let view = if self.pointer_on_toolbar {
                        &mut self.toolbar
                    } else {
                        &mut self.page
                    };
                    let event = view.pointer_event(position, MouseEventButton::Main, inputs);
                    view.on_event(UiEventData::PointerLeave(event), now);
                    self.pointer_on_toolbar = on_toolbar;
                }
                let view = if on_toolbar {
                    &mut self.toolbar
                } else {
                    &mut self.page
                };
                let event = view.pointer_event(position, MouseEventButton::Main, inputs);
                view.on_event(UiEventData::PointerMove(event), now);
            }
            inputs::Event::ButtonPressed(MouseEventButton::Fourth) => self.go_back(),
            inputs::Event::ButtonPressed(MouseEventButton::Fifth) => self.go_forward(),
            inputs::Event::ButtonPressed(button) => {
                let Some(position) = inputs.pointer else {
                    return;
                };
                if self.pointer_on_toolbar && !self.keyboard_on_toolbar {
                    self.select_address_on_release = true;
                } else if !self.pointer_on_toolbar && self.keyboard_on_toolbar {
                    self.toolbar.document.clear_focus();
                    self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
                }
                self.keyboard_on_toolbar = self.pointer_on_toolbar;
                let view = if self.pointer_on_toolbar {
                    &mut self.toolbar
                } else {
                    &mut self.page
                };
                let event = view.pointer_event(position, button, inputs);
                view.on_event(UiEventData::PointerDown(event), now);
                view.requests.redraw.store(true, Ordering::Relaxed);
            }
            inputs::Event::ButtonReleased(button) => {
                let Some(position) = inputs.pointer else {
                    return;
                };
                let view = if self.pointer_on_toolbar {
                    &mut self.toolbar
                } else {
                    &mut self.page
                };
                let event = view.pointer_event(position, button, inputs);
                view.on_event(UiEventData::PointerUp(event), now);
                view.requests.redraw.store(true, Ordering::Relaxed);
                if mem::replace(&mut self.select_address_on_release, false)
                    && self.toolbar.document.get_focussed_node_id()
                        == self.toolbar.document.get_element_by_id("address")
                {
                    self.focus_address_bar();
                }
            }
        }
    }

    /// Must be called when the user has pressed a key.
    fn on_key(&mut self, key: Key, inputs: &inputs::Inputs, now: Timestamp) {
        let modifiers = inputs.modifiers();
        match &key {
            Key::Character(text) if modifiers == Modifiers::CONTROL && text == "l" => {
                self.focus_address_bar();
                return;
            }
            Key::Named(NamedKey::F6) => {
                self.focus_address_bar();
                return;
            }
            Key::Character(text) if modifiers == Modifiers::CONTROL && text == "r" => {
                self.reload();
                return;
            }
            Key::Named(NamedKey::F5) => {
                self.reload();
                return;
            }
            Key::Named(NamedKey::ArrowLeft) if modifiers == Modifiers::ALT => {
                self.go_back();
                return;
            }
            Key::Named(NamedKey::ArrowRight) if modifiers == Modifiers::ALT => {
                self.go_forward();
                return;
            }
            _ => {}
        }

        if self.keyboard_on_toolbar {
            self.toolbar.on_key(key, inputs, now);
            self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
            return;
        }

        let in_text_input = self
            .page
            .document
            .get_focussed_node_id()
            .and_then(|node| self.page.document.get_node(node))
            .and_then(|node| node.element_data())
            .is_some_and(|element| element.text_input_data().is_some());
        // Number of pixels to scroll towards the bottom.
        let page_height = f64::from(self.page_size[1]) * 0.9;
        let scroll = match &key {
            _ if in_text_input => None,
            Key::Named(NamedKey::ArrowDown) => Some(60.0),
            Key::Named(NamedKey::ArrowUp) => Some(-60.0),
            Key::Named(NamedKey::PageDown) => Some(page_height),
            Key::Named(NamedKey::PageUp) => Some(-page_height),
            Key::Character(text) if text == " " => Some(if modifiers.contains(Modifiers::SHIFT) {
                -page_height
            } else {
                page_height
            }),
            // The position is limited to the size of the page.
            Key::Named(NamedKey::Home) => Some(-1e9),
            Key::Named(NamedKey::End) => Some(1e9),
            _ => None,
        };
        if let Some(scroll) = scroll {
            // The parameters are the movement of the content.
            self.page.document.scroll_viewport_by(0.0, -scroll);
        } else {
            self.page.on_key(key, inputs, now);
        }
        self.page.requests.redraw.store(true, Ordering::Relaxed);
    }

    /// Does everything that the documents have asked for, and handles the downloads that are
    /// finished.
    fn process_requests(&mut self, now: Timestamp) {
        // Clipboard.
        for view in [&mut self.toolbar, &mut self.page] {
            if let Some(copied) = view
                .requests
                .copied
                .lock()
                .unwrap_or_else(|_| unreachable!())
                .take()
            {
                self.clipboard = Some(copied);
            }
            if view.requests.paste.swap(false, Ordering::Relaxed)
                && let Some(text) = &self.clipboard
            {
                view.on_event(UiEventData::Paste(text.clone()), now);
            }
        }

        // Links and forms.
        for navigation in self.toolbar.take_navigations() {
            match navigation.url.path() {
                "/back" => self.go_back(),
                "/forward" => self.go_forward(),
                "/reload" => self.reload(),
                _ => {
                    let address = navigation
                        .url
                        .query_pairs()
                        .find(|(name, _)| name == "address")
                        .map(|(_, address)| address.into_owned())
                        .unwrap_or_default();
                    if let Some(url) = parse_address(&address) {
                        self.toolbar.document.clear_focus();
                        self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
                        self.keyboard_on_toolbar = false;
                        self.navigate(html_request(url), None);
                    }
                }
            }
        }
        for navigation in self.page.take_navigations() {
            // TODO: open the links that ask for it in a new window
            let request = navigation.into_request();
            self.navigate(
                network::Request {
                    method: request.method.clone(),
                    body: encode_body(&request.body),
                    content_type: (request.method == Method::POST)
                        .then(|| "application/x-www-form-urlencoded".to_owned()),
                    ..html_request(request.url)
                },
                None,
            );
        }

        // Handling a download can start others, for example if a style sheet includes another one.
        loop {
            let resources = mem::take(
                &mut *self
                    .page
                    .requests
                    .resources
                    .lock()
                    .unwrap_or_else(|_| unreachable!()),
            );
            let finished = self.network.next_finished();
            if resources.is_empty() && finished.is_none() {
                break;
            }

            for (request, handler) in resources {
                if request.url.scheme() == "data" {
                    let url = String::from(request.url);
                    match data_url::DataUrl::process(&url)
                        .ok()
                        .and_then(|url| url.decode_to_vec().ok())
                    {
                        Some((data, _)) => handler.bytes(url, Bytes::from(data)),
                        None => handler.error(url, String::from("invalid `data` URL")),
                    }
                    continue;
                }
                let id = self.network.fetch(network::Request {
                    url: request.url,
                    accept: request
                        .headers
                        .get("accept")
                        .and_then(|accept| accept.to_str().ok())
                        .unwrap_or("*/*")
                        .to_owned(),
                    method: request.method,
                    content_type: request.content_type,
                    body: encode_body(&request.body),
                });
                self.resources.insert(id, handler);
            }

            let Some((id, outcome)) = finished else {
                continue;
            };
            if let Some(handler) = self.resources.remove(&id) {
                match outcome {
                    Ok(fetched) if (200..300).contains(&fetched.response.status) => {
                        handler.bytes(
                            String::from(fetched.url),
                            Bytes::from(fetched.response.body),
                        );
                    }
                    Ok(fetched) => handler.error(
                        String::from(fetched.url),
                        format!("status code {}", fetched.response.status),
                    ),
                    Err(error) => handler.error(String::new(), format!("{error}")),
                }
                self.page.requests.redraw.store(true, Ordering::Relaxed);
            } else if let Some((_, history_index)) =
                self.navigation.take_if(|(navigation, _)| *navigation == id)
            {
                match outcome {
                    Ok(fetched) => {
                        let url = &fetched.url;
                        self.history[self.history_index].scroll =
                            self.page.document.viewport_scroll().y;
                        self.show_page_content(url.as_str(), &page_html(&fetched), now);
                        self.set_address(url.as_str());

                        if let Some(index) = history_index {
                            self.scroll_to = Some(ScrollTo::Pixels(self.history[index].scroll));
                            self.history[index].url = fetched.url;
                            self.history_index = index;
                        } else {
                            self.scroll_to = url
                                .fragment()
                                .map(|fragment| ScrollTo::Fragment(fragment.to_owned()));
                            self.history.truncate(self.history_index + 1);
                            self.history.push(HistoryEntry {
                                url: fetched.url,
                                scroll: 0.0,
                            });
                            self.history_index += 1;
                        }
                    }
                    Err(error) => {
                        // The address that the user has asked for is still in the address bar.
                        let html =
                            message_html("This page can't be displayed", &format!("{error}"));
                        self.show_page_content("about:blank", &html, now);
                    }
                }
            }
        }

        let status = if self.navigation.is_some() || !self.resources.is_empty() {
            "Loading…"
        } else {
            "Ready"
        };
        if status != self.status {
            self.status = status;
            let document = &mut self.toolbar.document;
            if let Some(text) = document
                .get_element_by_id("status")
                .and_then(|element| document.get_node(element))
                .and_then(|element| element.children.first().copied())
            {
                document.mutate().set_node_text(text, status);
            }
            self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
        }
    }

    /// Starts downloading a page that will replace the current one. See [`Browser::navigation`] for
    /// the meaning of `history_index`.
    fn navigate(&mut self, request: network::Request, history_index: Option<usize>) {
        if let Some((id, _)) = self.navigation.take() {
            self.network.cancel(id);
        }
        self.set_address(request.url.as_str());
        self.navigation = Some((self.network.fetch(request), history_index));
    }

    /// Replaces the current page without updating the history.
    fn show_page_content(&mut self, url: &str, html: &str, now: Timestamp) {
        while let Some((id, _)) = self.resources.pop_first() {
            self.network.cancel(id);
        }
        self.scroll_to = None;
        self.page = view::View::new(
            html,
            url,
            self.fonts.clone(),
            TOOLBAR_HEIGHT,
            self.page_size,
            now,
        );
    }

    /// Calculates the positions of the elements of the page.
    ///
    /// Returns `false` if this isn't possible yet, because a style sheet is being downloaded.
    fn lay_out_page(&mut self, now: Timestamp) -> bool {
        if !self.page.lay_out(now) {
            return false;
        }
        match self.scroll_to.take() {
            None => return true,
            Some(ScrollTo::Pixels(scroll)) => {
                self.page.document.scroll_viewport_by(0.0, -scroll);
            }
            Some(ScrollTo::Fragment(fragment)) => {
                self.page.document.scroll_to_fragment(&fragment);
            }
        }
        self.page.lay_out(now)
    }

    /// Goes to the previous page of the history. Does nothing if there isn't any.
    fn go_back(&mut self) {
        if let Some(index) = self.history_index.checked_sub(1) {
            self.go_to_history(index);
        }
    }

    /// Goes to the next page of the history. Does nothing if there isn't any.
    fn go_forward(&mut self) {
        if self.history_index + 1 < self.history.len() {
            self.go_to_history(self.history_index + 1);
        }
    }

    /// Downloads the current page again.
    fn reload(&mut self) {
        self.go_to_history(self.history_index);
    }

    /// Goes to a page of the history, whose index must be valid.
    fn go_to_history(&mut self, index: usize) {
        let url = self.history[index].url.clone();
        self.navigate(html_request(url), Some(index));
    }

    /// Gives the keyboard to the address bar, and selects its content.
    fn focus_address_bar(&mut self) {
        self.page.document.clear_focus();
        self.page.requests.redraw.store(true, Ordering::Relaxed);
        self.keyboard_on_toolbar = true;
        let document = &mut self.toolbar.document;
        let Some(address_bar) = document.get_element_by_id("address") else {
            // Always present in `toolbar.html`.
            unreachable!()
        };
        document.set_focus_to(address_bar);
        document.with_text_input(address_bar, |mut editor| editor.select_all());
        self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
    }

    /// Changes the content of the address bar.
    fn set_address(&mut self, address: &str) {
        let document = &mut self.toolbar.document;
        let Some(address_bar) = document.get_element_by_id("address") else {
            // Always present in `toolbar.html`.
            unreachable!()
        };
        document.with_text_input(address_bar, |mut editor| {
            editor.select_all();
            editor.insert_or_replace_selection(address);
        });
        self.toolbar.requests.redraw.store(true, Ordering::Relaxed);
    }
}

/// Builds a request for a web page.
fn html_request(url: Url) -> network::Request {
    network::Request {
        url,
        method: Method::GET,
        accept: String::from("text/html,application/xhtml+xml,*/*;q=0.8"),
        content_type: None,
        body: Vec::new(),
    }
}

/// Encodes the body of a request as `application/x-www-form-urlencoded`.
fn encode_body(body: &Body) -> Vec<u8> {
    match body {
        Body::Empty => Vec::new(),
        Body::Bytes(bytes) => bytes.to_vec(),
        // TODO: support the other encodings, which are necessary in order to send files
        Body::Form(form) => url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter().map(|entry| (&entry.name, entry.value.as_ref())))
            .finish()
            .into_bytes(),
    }
}

/// Converts what the user has entered in the address bar to a URL. If it isn't an address, returns
/// the URL of a search engine. Returns `None` if there is nothing.
fn parse_address(address: &str) -> Option<Url> {
    let address = address.trim();
    if address.is_empty() {
        return None;
    }
    if ["http://", "https://", "about:"]
        .iter()
        .any(|scheme| address.starts_with(scheme))
        && let Ok(url) = Url::parse(address)
    {
        return Some(url);
    }
    let host = address.split(['/', '?', '#']).next().unwrap_or_default();
    if !address.contains(char::is_whitespace)
        && (host.contains('.') || host.contains(':') || host == "localhost")
        && let Ok(url) = Url::parse(&format!("https://{address}"))
    {
        return Some(url);
    }
    // This version of the search engine doesn't require JavaScript.
    Url::parse_with_params("https://html.duckduckgo.com/html/", [("q", address)]).ok()
}

/// Builds the document that shows what has been downloaded.
fn page_html(fetched: &network::Fetched) -> String {
    let content_type = fetched
        .response
        .header("content-type")
        .unwrap_or("text/html");
    let mut parameters = content_type.split(';').map(str::trim);
    let mime_type = parameters.next().unwrap_or_default().to_ascii_lowercase();
    if mime_type.starts_with("image/") {
        return format!(
            "<!DOCTYPE html><style>body {{ margin: 0; }}</style><img src=\"{}\">",
            html_escape::encode_double_quoted_attribute(fetched.url.as_str())
        );
    }

    let is_html = matches!(&*mime_type, "text/html" | "application/xhtml+xml");
    let is_text = mime_type.starts_with("text/")
        || matches!(
            &*mime_type,
            "application/json" | "application/javascript" | "application/xml"
        );
    if !is_html && !is_text {
        return message_html(
            "This file can't be displayed",
            &format!("Its type is {mime_type}."),
        );
    }

    let body = &*fetched.response.body;
    // The encoding is indicated either by the server or near the start of the document.
    let encoding = parameters
        .find_map(|parameter| {
            let (name, value) = parameter.split_once('=')?;
            name.eq_ignore_ascii_case("charset")
                .then(|| value.trim_matches('"').as_bytes().to_vec())
        })
        .or_else(|| {
            let start = body[..body.len().min(1024)].to_ascii_lowercase();
            let position = start
                .windows(8)
                .position(|window| is_html && window == b"charset=")?;
            Some(
                start[position + 8..]
                    .iter()
                    .copied()
                    .skip_while(|byte| matches!(byte, b'"' | b'\'' | b' '))
                    .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    .collect::<Vec<_>>(),
            )
        })
        .and_then(|label| encoding_rs::Encoding::for_label(&label))
        .unwrap_or(encoding_rs::UTF_8);
    let (text, _, _) = encoding.decode(body);
    if is_html {
        text.into_owned()
    } else {
        format!(
            "<!DOCTYPE html><pre>{}</pre>",
            html_escape::encode_text(&text)
        )
    }
}

/// Builds a document that shows a message to the user.
fn message_html(title: &str, message: &str) -> String {
    format!(
        "<!DOCTYPE html><style>body {{ max-width: 640px; margin: 80px auto; padding: 0 24px; \
        font: 17px/1.6 sans-serif; color: #202124; }}</style><h1>{}</h1><p>{}</p>",
        html_escape::encode_text(title),
        html_escape::encode_text(message)
    )
}
