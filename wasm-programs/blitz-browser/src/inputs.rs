// Copyright 2026  Pierre Krieger

//! Converts the events of the `input` interface to a form that is suitable for `blitz`.

use crate::input;
use alloc::{collections::BTreeSet, string::String};
use blitz_traits::events::{MouseEventButton, MouseEventButtons};
use keyboard_types::{Key, Modifiers, NamedKey};

/// State of the keyboard and of the pointer.
pub struct Inputs {
    /// Keys that are pressed.
    pressed_keys: BTreeSet<u32>,
    /// Buttons of the pointer that are pressed.
    pub pressed_buttons: MouseEventButtons,
    /// Position of the pointer, in pixels. `None` if the program doesn't have it.
    pub pointer: Option<[f32; 2]>,
}

/// Something that the user has done. See [`Inputs::convert`].
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A key has been pressed, or is maintained pressed.
    ///
    /// For the keys that produce some text, there is one event for the text, without any modifier
    /// except possibly Shift, or one event for the key if it is a shortcut.
    Key(Key),
    /// [`Inputs::pointer`] has changed.
    PointerMoved,
    /// The program no longer has the pointer.
    PointerLost,
    ButtonPressed(MouseEventButton),
    ButtonReleased(MouseEventButton),
    /// The wheel has been turned by this number of notches, towards the right and the bottom of the
    /// content.
    Wheel([f32; 2]),
    /// The program now has (`true`) or no longer has (`false`) the keyboard.
    Focus(bool),
}

impl Inputs {
    /// Initially, the program has neither the keyboard nor the pointer.
    #[inline]
    pub fn new() -> Self {
        Inputs {
            pressed_keys: BTreeSet::new(),
            pressed_buttons: MouseEventButtons::None,
            pointer: None,
        }
    }

    /// Updates the state, and returns the equivalent event. Returns `None` if there isn't any.
    pub fn convert(&mut self, event: input::EventDetails<'_>) -> Option<Event> {
        match event {
            input::EventDetails::KeyboardGained(event) => {
                self.pressed_keys = event
                    .pressed_keys
                    .into_iter()
                    .map(|key| key.0)
                    .collect::<BTreeSet<_>>();
                Some(Event::Focus(true))
            }
            input::EventDetails::KeyboardLost(_) => {
                self.pressed_keys.clear();
                Some(Event::Focus(false))
            }
            input::EventDetails::KeyPressed(input::KeyPressed { key, symbol, .. }) => {
                self.pressed_keys.insert(key.0);
                self.convert_key(key.0, symbol)
            }
            input::EventDetails::KeyRepeated(input::KeyRepeated { key, symbol, .. }) => {
                self.convert_key(key.0, symbol)
            }
            input::EventDetails::KeyReleased(event) => {
                self.pressed_keys.remove(&event.key.0);
                None
            }
            input::EventDetails::TextEntered(event) => {
                Some(Event::Key(Key::Character(String::from(event.text))))
            }
            input::EventDetails::PointerGained(event) => {
                // There is a single display, thus `event.display` isn't useful.
                self.pointer = Some([event.position.x, event.position.y]);
                self.pressed_buttons = event
                    .pressed_buttons
                    .into_iter()
                    .filter_map(|button| convert_button(button.0))
                    .map(MouseEventButtons::from)
                    .fold(MouseEventButtons::None, |buttons, button| buttons | button);
                Some(Event::PointerMoved)
            }
            input::EventDetails::PointerLost(_) => {
                self.pointer = None;
                self.pressed_buttons = MouseEventButtons::None;
                Some(Event::PointerLost)
            }
            input::EventDetails::PointerMoved(event) => {
                self.pointer = Some([event.position.x, event.position.y]);
                Some(Event::PointerMoved)
            }
            input::EventDetails::PointerButtonPressed(event) => {
                let button = convert_button(event.button.0)?;
                self.pressed_buttons |= MouseEventButtons::from(button);
                Some(Event::ButtonPressed(button))
            }
            input::EventDetails::PointerButtonReleased(event) => {
                let button = convert_button(event.button.0)?;
                self.pressed_buttons &= !MouseEventButtons::from(button);
                Some(Event::ButtonReleased(button))
            }
            input::EventDetails::WheelScrolled(event) => {
                Some(Event::Wheel([event.delta_x, event.delta_y]))
            }
        }
    }

    /// Returns which modifier keys are pressed.
    pub fn modifiers(&self) -> Modifiers {
        self.pressed_keys
            .iter()
            .map(|key| match key {
                0x700e0 | 0x700e4 => Modifiers::CONTROL,
                0x700e1 | 0x700e5 => Modifiers::SHIFT,
                0x700e2 | 0x700e6 => Modifiers::ALT,
                0x700e3 | 0x700e7 => Modifiers::META,
                _ => Modifiers::empty(),
            })
            .fold(Modifiers::empty(), |modifiers, modifier| {
                modifiers | modifier
            })
    }

    /// Returns the event for a key that has been pressed. `symbol` is the text that it produces.
    fn convert_key(&self, key: u32, symbol: &str) -> Option<Event> {
        Some(Event::Key(Key::Named(match key {
            0x70028 | 0x70058 => NamedKey::Enter,
            0x70029 => NamedKey::Escape,
            0x7002a => NamedKey::Backspace,
            0x7002b => NamedKey::Tab,
            0x7003e => NamedKey::F5,
            0x7003f => NamedKey::F6,
            0x7004a => NamedKey::Home,
            0x7004b => NamedKey::PageUp,
            0x7004c => NamedKey::Delete,
            0x7004d => NamedKey::End,
            0x7004e => NamedKey::PageDown,
            0x7004f => NamedKey::ArrowRight,
            0x70050 => NamedKey::ArrowLeft,
            0x70051 => NamedKey::ArrowDown,
            0x70052 => NamedKey::ArrowUp,
            // If it isn't a shortcut, there is a separate event for the text.
            _ if !symbol.is_empty() && self.modifiers().contains(Modifiers::CONTROL) => {
                return Some(Event::Key(Key::Character(String::from(symbol))));
            }
            _ => return None,
        })))
    }
}

/// Converts a button of the pointer. Returns `None` for the ones that aren't useful.
fn convert_button(button: u64) -> Option<MouseEventButton> {
    match button {
        1 => Some(MouseEventButton::Main),
        2 => Some(MouseEventButton::Secondary),
        3 => Some(MouseEventButton::Auxiliary),
        4 => Some(MouseEventButton::Fourth),
        5 => Some(MouseEventButton::Fifth),
        _ => None,
    }
}
