// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::Inputs;
use crate::input;
use cosmic::iced::{Event, keyboard, mouse, window};

/// Converts random events, and checks that the outcome is coherent.
#[test]
fn fuzz() {
    let mut inputs = Inputs::new();
    let mut has_keyboard = false;
    let mut has_pointer = false;
    let mut entered_text = String::new();

    // What the widgets know.
    let mut focused = false;
    let mut buttons = Vec::<mouse::Button>::new();
    let mut modifiers = keyboard::Modifiers::empty();
    let mut received_text = String::new();
    let mut num_presses = 0u32;

    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..200_000 {
        // Xorshift.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let parameter = (seed >> 8) % 7;
        // The Ctrl and Shift keys, and a few others.
        let key = input::Key(
            [
                0x700e0, 0x700e4, 0x700e1, 0x70004, 0x70028, 0x7004f, 0xc00e2,
            ][usize::try_from(parameter).unwrap()],
        );
        let symbol = if key.0 == 0x70004 { "a" } else { "" };
        let button = input::PointerButton(parameter + 1);
        let position = input::Position {
            x: f32::from(u16::try_from((seed >> 16) % 1280).unwrap()),
            y: f32::from(u16::try_from((seed >> 32) % 800).unwrap()),
        };

        let event = match (seed >> 48) % 32 {
            0 if !has_keyboard => {
                has_keyboard = true;
                input::EventDetails::KeyboardGained(input::KeyboardGained {
                    tag: (),
                    pressed_keys: vec![key],
                })
            }
            0 => {
                has_keyboard = false;
                input::EventDetails::KeyboardLost(input::KeyboardLost { tag: () })
            }
            1 if !has_pointer => {
                has_pointer = true;
                // The widgets don't know about the buttons that are already pressed.
                buttons.clear();
                input::EventDetails::PointerGained(input::PointerGained {
                    tag: (),
                    display: 0,
                    position,
                    pressed_buttons: vec![],
                })
            }
            1 => {
                has_pointer = false;
                input::EventDetails::PointerLost(input::PointerLost { tag: () })
            }
            2..=6 if has_keyboard && !inputs.pressed_keys.contains_key(&key.0) => {
                input::EventDetails::KeyPressed(input::KeyPressed {
                    tag: (),
                    key,
                    symbol,
                })
            }
            7..=9 if inputs.pressed_keys.contains_key(&key.0) => {
                input::EventDetails::KeyRepeated(input::KeyRepeated {
                    tag: (),
                    key,
                    symbol,
                })
            }
            10..=15 if inputs.pressed_keys.contains_key(&key.0) => {
                input::EventDetails::KeyReleased(input::KeyReleased { tag: (), key })
            }
            16..=18 if has_keyboard => {
                let text =
                    ["a", "é", "ab", " ", "日本", "~", "Z"][usize::try_from(parameter).unwrap()];
                entered_text.push_str(text);
                input::EventDetails::TextEntered(input::TextEntered { tag: (), text })
            }
            19..=22 if has_pointer && !inputs.pressed_buttons.contains(&button.0) => {
                input::EventDetails::PointerButtonPressed(input::PointerButtonPressed {
                    tag: (),
                    button,
                })
            }
            23..=26 if inputs.pressed_buttons.contains(&button.0) => {
                input::EventDetails::PointerButtonReleased(input::PointerButtonReleased {
                    tag: (),
                    button,
                })
            }
            27..=30 if has_pointer => input::EventDetails::PointerMoved(input::PointerMoved {
                tag: (),
                position,
                delta_x: 1.0,
                delta_y: 1.0,
            }),
            31 if has_pointer => input::EventDetails::WheelScrolled(input::WheelScrolled {
                tag: (),
                delta_x: 0.0,
                delta_y: 1.0,
            }),
            _ => continue,
        };

        inputs.convert(event, |cursor, event| match event {
            Event::Window(window::Event::Focused) => {
                assert!(!focused);
                focused = true;
            }
            Event::Window(window::Event::Unfocused) => {
                assert!(focused);
                focused = false;
            }
            Event::Keyboard(keyboard::Event::ModifiersChanged(new)) => modifiers = new,
            Event::Keyboard(keyboard::Event::KeyPressed {
                modifiers: current,
                text,
                ..
            }) => {
                assert!(focused);
                assert_eq!(current, modifiers);
                received_text.push_str(text.as_deref().unwrap_or(""));
                num_presses += 1;
            }
            Event::Keyboard(keyboard::Event::KeyReleased { .. }) => assert!(focused),
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                assert!(cursor.position().is_some());
                assert!(!buttons.contains(&button));
                buttons.push(button);
            }
            Event::Mouse(mouse::Event::ButtonReleased(button)) => {
                assert!(cursor.position().is_some());
                assert!(buttons.contains(&button));
                buttons.retain(|b| *b != button);
            }
            Event::Mouse(mouse::Event::CursorMoved { position }) => {
                assert_eq!(cursor.position(), Some(position));
            }
            Event::Mouse(mouse::Event::WheelScrolled {
                delta: mouse::ScrollDelta::Lines { y, .. },
            }) => assert!(y < 0.0),
            Event::Mouse(mouse::Event::CursorEntered) => {}
            Event::Mouse(mouse::Event::CursorLeft) => assert!(buttons.is_empty()),
            event => panic!("{event:?}"),
        });

        // The outcome matches the state of the devices.
        assert_eq!(focused, has_keyboard);
        assert_eq!(inputs.cursor().position().is_some(), has_pointer);
        assert_eq!(received_text, entered_text);
        entered_text.clear();
        received_text.clear();
        assert_eq!(modifiers, inputs.modifiers());
        assert_eq!(
            modifiers.control(),
            inputs.pressed_keys.contains_key(&0x700e0)
                || inputs.pressed_keys.contains_key(&0x700e4)
        );
        assert_eq!(buttons.len(), inputs.pressed_buttons.len());
    }

    // Make sure that the test tests something.
    assert!(num_presses > 1_000);
}
