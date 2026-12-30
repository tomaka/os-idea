// Copyright 2026  Pierre Krieger

//! HTML document that is drawn on a part of the display.

use crate::{inputs::Inputs, util};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use anyrender::{ImageRenderer as _, PaintScene as _};
use anyrender_vello_cpu::VelloCpuImageRenderer;
use blitz_dom::{Document as _, DocumentConfig, FontContext};
use blitz_html::{HtmlDocument, HtmlProvider};
use blitz_traits::{
    events::{
        BlitzKeyEvent, BlitzPointerEvent, BlitzPointerId, BlitzWheelDelta, BlitzWheelEvent,
        BlitzWheelPhase, BlitzWheelSource, KeyState, MouseEventButton, Point, PointerCoords,
        PointerDetails, UiEvent, UiEventData,
    },
    navigation::{NavigationOptions, NavigationProvider},
    net::{NetHandler, NetProvider, Request},
    shell::{ClipboardError, ColorScheme, ShellProvider, Viewport},
    time::Timestamp,
};
use core::{
    mem,
    sync::atomic::{AtomicBool, Ordering},
};
use keyboard_types::{Code, Key, Location};
use std::sync::Mutex;

/// HTML document that is drawn on some rows of the display.
pub struct View {
    pub document: HtmlDocument,
    /// What the document asks for.
    pub requests: Arc<Requests>,
    /// First row of the display that the document is drawn on.
    first_row: u32,
    /// Size of the document in pixels.
    size: [u32; 2],
    renderer: VelloCpuImageRenderer,
}

/// List of things that a document has asked for. The document adds elements to these lists, and the
/// owner of the [`View`] removes them.
#[derive(Default)]
pub struct Requests {
    /// Resources to download, for example images.
    pub resources: Mutex<Vec<(Request, Box<dyn NetHandler>)>>,
    /// Links that have been clicked and forms that have been submitted.
    pub navigations: Mutex<Vec<NavigationOptions>>,
    /// Text that has been copied.
    pub copied: Mutex<Option<String>>,
    /// `true` if the content of the clipboard must be sent to the document.
    pub paste: AtomicBool,
    /// `true` if the document must be drawn again.
    pub redraw: AtomicBool,
}

impl NetProvider for Requests {
    fn fetch(&self, _: usize, request: Request, handler: Box<dyn NetHandler>) {
        self.resources
            .lock()
            .unwrap_or_else(|_| unreachable!())
            .push((request, handler));
    }
}

impl NavigationProvider for Requests {
    fn navigate_to(&self, options: NavigationOptions) {
        self.navigations
            .lock()
            .unwrap_or_else(|_| unreachable!())
            .push(options);
    }
}

impl ShellProvider for Requests {
    fn request_redraw(&self) {
        self.redraw.store(true, Ordering::Relaxed);
    }

    fn request_clipboard_text(&self) -> Result<(), ClipboardError> {
        self.paste.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn set_clipboard_text(&self, text: String) -> Result<(), ClipboardError> {
        *self.copied.lock().unwrap_or_else(|_| unreachable!()) = Some(text);
        Ok(())
    }
}

impl View {
    /// Parses a document. `url` is what the relative URLs are resolved against.
    pub fn new(
        html: &str,
        url: &str,
        fonts: FontContext,
        first_row: u32,
        size: [u32; 2],
        now: Timestamp,
    ) -> Self {
        let requests = Arc::new(Requests::default());
        requests.redraw.store(true, Ordering::Relaxed);
        let document = HtmlDocument::from_html(
            html,
            DocumentConfig {
                viewport: Some(Viewport::new(size[0], size[1], 1.0, ColorScheme::Light)),
                base_url: Some(String::from(url)),
                net_provider: Some(requests.clone()),
                navigation_provider: Some(requests.clone()),
                shell_provider: Some(requests.clone()),
                html_parser_provider: Some(Arc::new(HtmlProvider)),
                font_ctx: Some(fonts),
                time_origin: now,
                ..DocumentConfig::default()
            },
        );
        View {
            document,
            requests,
            first_row,
            size,
            renderer: VelloCpuImageRenderer::new(size[0], size[1]),
        }
    }

    /// Calculates the positions of the elements of the document.
    ///
    /// Returns `false` if this isn't possible yet, because a style sheet is being downloaded.
    pub fn lay_out(&mut self, now: Timestamp) -> bool {
        self.document.resolve_and_settle(now, None);
        !self.document.has_pending_critical_resources()
    }

    /// Draws the document. [`View::lay_out`] must have been called before.
    ///
    /// Returns the first row of the display that must be modified, and the new pixels, each made of
    /// four bytes: red, green, blue, and alpha.
    pub fn draw(&mut self) -> (u32, Vec<u8>) {
        let [width, height] = self.size;
        let mut pixels = Vec::new();
        self.renderer.reset();
        self.renderer.render_to_vec(
            |scene| {
                // The background of documents is transparent by default.
                scene.fill(
                    peniko::Fill::NonZero,
                    peniko::kurbo::Affine::IDENTITY,
                    peniko::Color::WHITE,
                    None,
                    &peniko::kurbo::Rect::new(0.0, 0.0, f64::from(width), f64::from(height)),
                    anyrender::AntiAliasing::Enabled,
                );
                blitz_paint::paint_scene(scene, &mut self.document, 1.0, width, height, 0, 0);
            },
            &mut pixels,
        );
        (self.first_row, pixels)
    }

    /// Sends an event to the document.
    #[inline]
    pub fn on_event(&mut self, event: UiEventData, now: Timestamp) {
        self.document.handle_ui_event(UiEvent::new(event, now));
    }

    /// Sends a key to the document.
    pub fn on_key(&mut self, key: Key, inputs: &Inputs, now: Timestamp) {
        let text = match &key {
            Key::Character(text) => Some(text.into()),
            Key::Named(_) => None,
        };
        self.on_event(
            UiEventData::KeyDown(BlitzKeyEvent {
                key,
                code: Code::Unidentified,
                modifiers: inputs.modifiers(),
                location: Location::Standard,
                is_auto_repeating: false,
                is_composing: false,
                state: KeyState::Pressed,
                text,
            }),
            now,
        );
    }

    /// Builds an event of the pointer, which is at `position` on the display. `button` is the button
    /// that the event is about, if any.
    pub fn pointer_event(
        &self,
        position: [f32; 2],
        button: MouseEventButton,
        inputs: &Inputs,
    ) -> BlitzPointerEvent {
        BlitzPointerEvent {
            id: BlitzPointerId::MOUSE,
            is_primary: true,
            coords: self.pointer_coords(position),
            button,
            buttons: inputs.pressed_buttons,
            mods: inputs.modifiers(),
            details: PointerDetails::default(),
            element: Point::default(),
            active_pointers: Arc::default(),
        }
    }

    /// Sends an event to the document that indicates that the wheel has been turned by the given
    /// number of notches, while the pointer was at `position` on the display.
    pub fn on_wheel(
        &mut self,
        position: [f32; 2],
        [delta_x, delta_y]: [f32; 2],
        inputs: &Inputs,
        now: Timestamp,
    ) {
        // `blitz` uses the movement of the content rather than the one of the visible region. Each
        // notch corresponds to three lines.
        let event = BlitzWheelEvent {
            delta: BlitzWheelDelta::Lines(f64::from(delta_x) * -3.0, f64::from(delta_y) * -3.0),
            phase: BlitzWheelPhase::Moved,
            source: BlitzWheelSource::Wheel,
            coords: self.pointer_coords(position),
            buttons: inputs.pressed_buttons,
            mods: inputs.modifiers(),
            element: Point::default(),
        };
        self.on_event(UiEventData::Wheel(event), now);
    }

    /// Removes and returns the links that have been clicked and the forms that have been submitted.
    #[inline]
    pub fn take_navigations(&self) -> Vec<NavigationOptions> {
        mem::take(
            &mut *self
                .requests
                .navigations
                .lock()
                .unwrap_or_else(|_| unreachable!()),
        )
    }

    /// Converts a position on the display.
    fn pointer_coords(&self, [x, y]: [f32; 2]) -> PointerCoords {
        let y = y - util::u32_to_f32(self.first_row);
        let scroll = self.document.viewport_scroll();
        PointerCoords {
            page_x: x + util::f64_to_f32(scroll.x),
            page_y: y + util::f64_to_f32(scroll.y),
            screen_x: x,
            screen_y: y,
            client_x: x,
            client_y: y,
        }
    }
}
