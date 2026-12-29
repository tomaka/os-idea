// Copyright 2026  Pierre Krieger

//! Converts the events of the `input` interface to the ones of `libcosmic`.

mod tests;

use crate::input;
use alloc::collections::{BTreeMap, BTreeSet};
use cosmic::iced::{
    Event, Point,
    keyboard::{
        self, Key, Location, Modifiers,
        key::{Named, NativeCode, Physical},
    },
    mouse, window,
};

/// State of the keyboard and of the pointer.
pub struct Inputs {
    /// Keys that are pressed. Must be remembered, as [`keyboard::Event::KeyReleased`] contains
    /// more information than the events of the `input` interface.
    pressed_keys: BTreeMap<u32, Key>,
    /// Buttons of the pointer that are pressed.
    pressed_buttons: BTreeSet<u64>,
    /// Position of the pointer. `None` if the program doesn't have it.
    pointer: Option<Point>,
}

impl Inputs {
    /// Initially, the program has neither the keyboard nor the pointer.
    pub fn new() -> Self {
        Inputs {
            pressed_keys: BTreeMap::new(),
            pressed_buttons: BTreeSet::new(),
            pointer: None,
        }
    }

    /// Returns the current position of the pointer.
    pub fn cursor(&self) -> mouse::Cursor {
        self.pointer
            .map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available)
    }

    /// Updates the state, and calls `out` with zero or more equivalent events, from the oldest to
    /// the most recent, alongside with where the pointer is at that moment.
    pub fn convert(
        &mut self,
        event: input::EventDetails<'_>,
        mut out: impl FnMut(mouse::Cursor, Event),
    ) {
        match event {
            input::EventDetails::KeyboardGained(event) => {
                self.pressed_keys = event
                    .pressed_keys
                    .into_iter()
                    .map(|key| (key.0, convert_key(key.0, "")))
                    .collect::<BTreeMap<_, _>>();
                out(self.cursor(), Event::Window(window::Event::Focused));
                out(
                    self.cursor(),
                    Event::Keyboard(keyboard::Event::ModifiersChanged(self.modifiers())),
                );
            }
            input::EventDetails::KeyboardLost(_) => {
                while let Some((id, key)) = self.pressed_keys.pop_first() {
                    out(
                        self.cursor(),
                        Event::Keyboard(keyboard::Event::KeyReleased {
                            key: key.clone(),
                            modified_key: key,
                            physical_key: Physical::Unidentified(NativeCode::Unidentified),
                            location: location(id),
                            modifiers: self.modifiers(),
                        }),
                    );
                }
                out(
                    self.cursor(),
                    Event::Keyboard(keyboard::Event::ModifiersChanged(Modifiers::empty())),
                );
                out(self.cursor(), Event::Window(window::Event::Unfocused));
            }
            input::EventDetails::KeyPressed(input::KeyPressed { key, symbol, .. }) => {
                let previous_modifiers = self.modifiers();
                let converted = convert_key(key.0, symbol);
                self.pressed_keys.insert(key.0, converted.clone());
                let modifiers = self.modifiers();
                if modifiers != previous_modifiers {
                    out(
                        self.cursor(),
                        Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)),
                    );
                }
                out(
                    self.cursor(),
                    Event::Keyboard(keyboard::Event::KeyPressed {
                        key: converted.clone(),
                        modified_key: converted,
                        physical_key: Physical::Unidentified(NativeCode::Unidentified),
                        location: location(key.0),
                        modifiers,
                        text: None,
                        repeat: false,
                    }),
                );
            }
            input::EventDetails::KeyRepeated(input::KeyRepeated { key, symbol, .. }) => {
                let converted = convert_key(key.0, symbol);
                out(
                    self.cursor(),
                    Event::Keyboard(keyboard::Event::KeyPressed {
                        key: converted.clone(),
                        modified_key: converted,
                        physical_key: Physical::Unidentified(NativeCode::Unidentified),
                        location: location(key.0),
                        modifiers: self.modifiers(),
                        text: None,
                        repeat: true,
                    }),
                );
            }
            input::EventDetails::KeyReleased(event) => {
                let previous_modifiers = self.modifiers();
                let Some(converted) = self.pressed_keys.remove(&event.key.0) else {
                    return;
                };
                let modifiers = self.modifiers();
                if modifiers != previous_modifiers {
                    out(
                        self.cursor(),
                        Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)),
                    );
                }
                out(
                    self.cursor(),
                    Event::Keyboard(keyboard::Event::KeyReleased {
                        key: converted.clone(),
                        modified_key: converted,
                        physical_key: Physical::Unidentified(NativeCode::Unidentified),
                        location: location(event.key.0),
                        modifiers,
                    }),
                );
            }
            input::EventDetails::TextEntered(event) => {
                // The widgets only read the first character of the text. The key is left
                // unidentified, as there has already been an event for it, which might have
                // triggered a shortcut.
                for character in event.text.chars() {
                    out(
                        self.cursor(),
                        Event::Keyboard(keyboard::Event::KeyPressed {
                            key: Key::Unidentified,
                            modified_key: Key::Unidentified,
                            physical_key: Physical::Unidentified(NativeCode::Unidentified),
                            location: Location::Standard,
                            modifiers: self.modifiers(),
                            text: Some(character.encode_utf8(&mut [0; 4]).into()),
                            repeat: false,
                        }),
                    );
                }
            }
            input::EventDetails::PointerGained(event) => {
                // There is a single display, thus `event.display` isn't useful.
                self.pointer = Some(Point::new(event.position.x, event.position.y));
                self.pressed_buttons = event
                    .pressed_buttons
                    .into_iter()
                    .map(|button| button.0)
                    .collect::<BTreeSet<_>>();
                out(self.cursor(), Event::Mouse(mouse::Event::CursorEntered));
                out(
                    self.cursor(),
                    Event::Mouse(mouse::Event::CursorMoved {
                        position: Point::new(event.position.x, event.position.y),
                    }),
                );
            }
            input::EventDetails::PointerLost(_) => {
                while let Some(button) = self.pressed_buttons.pop_first() {
                    out(
                        self.cursor(),
                        Event::Mouse(mouse::Event::ButtonReleased(convert_button(button))),
                    );
                }
                self.pointer = None;
                out(self.cursor(), Event::Mouse(mouse::Event::CursorLeft));
            }
            input::EventDetails::PointerMoved(event) => {
                let position = Point::new(event.position.x, event.position.y);
                self.pointer = Some(position);
                out(
                    self.cursor(),
                    Event::Mouse(mouse::Event::CursorMoved { position }),
                );
            }
            input::EventDetails::PointerButtonPressed(event) => {
                self.pressed_buttons.insert(event.button.0);
                out(
                    self.cursor(),
                    Event::Mouse(mouse::Event::ButtonPressed(convert_button(event.button.0))),
                );
            }
            input::EventDetails::PointerButtonReleased(event) => {
                if self.pressed_buttons.remove(&event.button.0) {
                    out(
                        self.cursor(),
                        Event::Mouse(mouse::Event::ButtonReleased(convert_button(event.button.0))),
                    );
                }
            }
            input::EventDetails::WheelScrolled(event) => {
                // `libcosmic` uses the movement of the content rather than the one of the visible
                // region.
                out(
                    self.cursor(),
                    Event::Mouse(mouse::Event::WheelScrolled {
                        delta: mouse::ScrollDelta::Lines {
                            x: -event.delta_x,
                            y: -event.delta_y,
                        },
                    }),
                );
            }
        }
    }

    /// Returns which modifier keys are pressed.
    fn modifiers(&self) -> Modifiers {
        self.pressed_keys
            .keys()
            .map(|key| match key {
                0x700e0 | 0x700e4 => Modifiers::CTRL,
                0x700e1 | 0x700e5 => Modifiers::SHIFT,
                0x700e2 | 0x700e6 => Modifiers::ALT,
                0x700e3 | 0x700e7 => Modifiers::LOGO,
                _ => Modifiers::empty(),
            })
            .collect::<Modifiers>()
    }
}

/// Converts a key of the `input` interface. `symbol` is the text that it produces.
fn convert_key(key: u32, symbol: &str) -> Key {
    Key::Named(match key {
        0x70028 | 0x70058 => Named::Enter,
        0x70029 => Named::Escape,
        0x7002a => Named::Backspace,
        0x7002b => Named::Tab,
        0x70039 => Named::CapsLock,
        0x7003a => Named::F1,
        0x7003b => Named::F2,
        0x7003c => Named::F3,
        0x7003d => Named::F4,
        0x7003e => Named::F5,
        0x7003f => Named::F6,
        0x70040 => Named::F7,
        0x70041 => Named::F8,
        0x70042 => Named::F9,
        0x70043 => Named::F10,
        0x70044 => Named::F11,
        0x70045 => Named::F12,
        0x70046 => Named::PrintScreen,
        0x70047 => Named::ScrollLock,
        0x70048 => Named::Pause,
        0x70049 => Named::Insert,
        0x7004a => Named::Home,
        0x7004b => Named::PageUp,
        0x7004c => Named::Delete,
        0x7004d => Named::End,
        0x7004e => Named::PageDown,
        0x7004f => Named::ArrowRight,
        0x70050 => Named::ArrowLeft,
        0x70051 => Named::ArrowDown,
        0x70052 => Named::ArrowUp,
        0x70053 => Named::NumLock,
        0x70065 => Named::ContextMenu,
        0x700e0 | 0x700e4 => Named::Control,
        0x700e1 | 0x700e5 => Named::Shift,
        0x700e2 | 0x700e6 => Named::Alt,
        0x700e3 | 0x700e7 => Named::Super,
        _ if !symbol.is_empty() => return Key::Character(symbol.into()),
        _ => return Key::Unidentified,
    })
}

/// Returns where a key is, for the keys that exist multiple times on a keyboard.
fn location(key: u32) -> Location {
    match key {
        0x700e0..=0x700e3 => Location::Left,
        0x700e4..=0x700e7 => Location::Right,
        0x70053..=0x70063 => Location::Numpad,
        _ => Location::Standard,
    }
}

/// Converts a button of the pointer.
fn convert_button(button: u64) -> mouse::Button {
    match button {
        1 => mouse::Button::Left,
        2 => mouse::Button::Right,
        3 => mouse::Button::Middle,
        4 => mouse::Button::Back,
        5 => mouse::Button::Forward,
        other => mouse::Button::Other(u16::try_from(other).unwrap_or(u16::MAX)),
    }
}
