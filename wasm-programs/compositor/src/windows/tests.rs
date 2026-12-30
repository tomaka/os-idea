// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::{BAR_HEIGHT, BarElementKind, Event, EventDetails, Windows};
use crate::input;
use alloc::collections::{BTreeMap, BTreeSet};

/// Sends random events to a few clients whose windows are randomly opened and closed, and checks
/// that what each client receives and what the bar shows are coherent.
#[test]
fn fuzz() {
    /// What a client knows.
    #[derive(Default)]
    struct Client {
        size: Option<[f32; 2]>,
        next_request: u32,
        /// `None` if the client doesn't have the keyboard.
        keys: Option<BTreeSet<u32>>,
        /// `None` if the client doesn't have the pointer.
        buttons: Option<BTreeSet<u64>>,
        position: [f32; 2],
    }

    let mut windows = Windows::new([1280.0, 800.0], vec!["a".to_owned(), "b".to_owned()]);
    let mut clients = BTreeMap::<[u8; 32], Client>::new();
    let mut keyboard = None::<BTreeSet<u32>>;
    let mut pointer = None::<BTreeSet<u64>>;
    let mut num_locked = 0u32;
    let mut num_moves = 0u32;
    let mut num_started = 0u32;
    let mut num_raised = 0u32;

    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for time in 0..400_000u64 {
        // Xorshift.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let client = [u8::try_from(seed % 4).unwrap(); 32];
        let parameter = (seed >> 8) % 7;
        // The pointer is often above the bar or the menu.
        let (min_y, max_x) = if windows.menu_open {
            (680, 230)
        } else if (seed >> 12).is_multiple_of(4) {
            (760, 500)
        } else {
            (0, 1280)
        };
        let position = input::Position {
            x: f32::from(u16::try_from((seed >> 16) % max_x).unwrap()),
            y: f32::from(u16::try_from((seed >> 32) % (800 - min_y) + min_y).unwrap()),
        };
        // The Super keys, Tab, and a few others.
        let key = [
            0x700e3, 0x700e7, 0x7002b, 0x70004, 0x70005, 0x70006, 0x70007,
        ][usize::try_from(parameter).unwrap()];
        let button = parameter % 3 + 1;

        let details = match (seed >> 48) % 24 {
            0 => {
                let size = [None, Some([640.0, 480.0]), Some([800.0, 600.0])]
                    [usize::try_from(parameter % 3).unwrap()];
                clients.entry(client).or_default().size = size;
                windows.set_window_size(client, size);
                None
            }
            1 if parameter == 0 => {
                clients.remove(&client);
                windows.set_window_size(client, None);
                windows.user_terminated(&client);
                None
            }
            1..=6 => {
                let state = clients.entry(client).or_default();
                state.next_request += 1;
                windows.next_events_request(client, state.next_request);
                None
            }
            7 | 8 => {
                windows.set_pointer_lock(&client, parameter != 0);
                None
            }
            9 if parameter == 0 => Some(if keyboard.take().is_some() {
                input::EventDetails::KeyboardLost(input::KeyboardLost { tag: () })
            } else {
                keyboard = Some(BTreeSet::from([key]));
                input::EventDetails::KeyboardGained(input::KeyboardGained {
                    tag: (),
                    pressed_keys: vec![input::Key(key)],
                })
            }),
            10 if parameter == 0 => Some(if pointer.take().is_some() {
                input::EventDetails::PointerLost(input::PointerLost { tag: () })
            } else {
                pointer = Some(BTreeSet::from([button]));
                input::EventDetails::PointerGained(input::PointerGained {
                    tag: (),
                    display: 0,
                    position,
                    pressed_buttons: vec![input::PointerButton(button)],
                })
            }),
            11..=14 => keyboard.as_mut().map(|keys| {
                let key = input::Key(key);
                if keys.remove(&key.0) {
                    input::EventDetails::KeyReleased(input::KeyReleased { tag: (), key })
                } else {
                    keys.insert(key.0);
                    input::EventDetails::KeyPressed(input::KeyPressed {
                        tag: (),
                        key,
                        symbol: "a",
                    })
                }
            }),
            15 => keyboard.as_ref().and_then(|keys| keys.first()).map(|key| {
                input::EventDetails::KeyRepeated(input::KeyRepeated {
                    tag: (),
                    key: input::Key(*key),
                    symbol: "a",
                })
            }),
            16 => keyboard
                .is_some()
                .then_some(input::EventDetails::TextEntered(input::TextEntered {
                    tag: (),
                    text: "a",
                })),
            17..=19 => pointer.as_mut().map(|buttons| {
                if buttons.remove(&button) {
                    input::EventDetails::PointerButtonReleased(input::PointerButtonReleased {
                        tag: (),
                        button: input::PointerButton(button),
                    })
                } else {
                    buttons.insert(button);
                    input::EventDetails::PointerButtonPressed(input::PointerButtonPressed {
                        tag: (),
                        button: input::PointerButton(button),
                    })
                }
            }),
            20 => pointer
                .is_some()
                .then_some(input::EventDetails::WheelScrolled(input::WheelScrolled {
                    tag: (),
                    delta_x: 0.0,
                    delta_y: 1.0,
                })),
            // The position doesn't change while the pointer is locked.
            _ => pointer
                .as_ref()
                .filter(|_| !windows.is_pointer_locked())
                .map(|_| {
                    input::EventDetails::PointerMoved(input::PointerMoved {
                        tag: (),
                        position,
                        delta_x: 1.0,
                        delta_y: 2.0,
                    })
                }),
        };
        if let Some(details) = details {
            // What the user is about to click on, unless the click is for a client.
            let clicked = match &details {
                input::EventDetails::PointerButtonPressed(_)
                    if pointer.as_ref().is_some_and(|buttons| buttons.len() == 1)
                        && windows.pointer_owner.is_none() =>
                {
                    windows
                        .bar_elements_from_lowest()
                        .into_iter()
                        .rfind(|element| element.hovered)
                }
                _ => None,
            };
            windows.on_event(input::Event { time, details });
            let program = windows.take_program_to_start();
            match clicked.map(|element| element.kind) {
                Some(BarElementKind::Program(index)) => {
                    assert_eq!(program, Some(index));
                    assert!(!windows.menu_open);
                    num_started += 1;
                }
                Some(BarElementKind::Window(client)) => {
                    assert_eq!(windows.windows_from_lowest().last().unwrap().client, client);
                    num_raised += 1;
                }
                _ => assert!(program.is_none()),
            }
        }

        // Each window has a button. The pointer never belongs to a client while it is above the bar
        // or the menu, except if a button was already pressed or if the pointer is locked.
        let elements = windows.bar_elements_from_lowest();
        assert_eq!(
            elements
                .iter()
                .filter_map(|element| match element.kind {
                    BarElementKind::Window(client) => Some(client),
                    _ => None,
                })
                .collect::<BTreeSet<_>>(),
            windows
                .windows_from_lowest()
                .iter()
                .map(|window| window.client)
                .collect::<BTreeSet<_>>(),
        );
        assert!(elements.iter().filter(|element| element.hovered).count() <= 1);
        if let Some(position) = windows.pointer
            && windows.bar_element_at(position).is_some()
            && windows.pressed_buttons.is_empty()
            && !windows.is_pointer_locked()
        {
            assert!(windows.pointer_owner.is_none());
        }

        for response in windows.take_responses_unordered() {
            assert!(!response.events.is_empty());
            let client = clients.get_mut(&response.requester).unwrap();
            assert!(response.id <= client.next_request);
            for Event { time: at, details } in response.events {
                assert!(at <= time);
                match details {
                    EventDetails::KeyboardGained { pressed_keys } => {
                        assert!(client.keys.is_none());
                        client.keys = Some(pressed_keys.into_iter().collect::<BTreeSet<_>>());
                    }
                    EventDetails::KeyboardLost => client.keys = None,
                    EventDetails::KeyPressed { key, .. } => {
                        assert!(!matches!(key, 0x700e3 | 0x700e7));
                        assert!(client.keys.as_mut().unwrap().insert(key));
                    }
                    EventDetails::KeyRepeated { key, .. } => {
                        assert!(client.keys.as_ref().unwrap().contains(&key));
                    }
                    EventDetails::KeyReleased { key } => {
                        assert!(client.keys.as_mut().unwrap().remove(&key));
                    }
                    EventDetails::TextEntered { .. } => assert!(client.keys.is_some()),
                    EventDetails::PointerGained {
                        position,
                        pressed_buttons,
                    } => {
                        assert!(client.buttons.is_none());
                        client.position = position;
                        client.buttons = Some(pressed_buttons.into_iter().collect::<BTreeSet<_>>());
                    }
                    EventDetails::PointerLost => client.buttons = None,
                    EventDetails::PointerMoved { position, .. } => {
                        assert!(client.buttons.is_some());
                        client.position = position;
                        num_moves += 1;
                    }
                    EventDetails::PointerButtonPressed { button } => {
                        assert!(client.buttons.as_mut().unwrap().insert(button));
                    }
                    EventDetails::PointerButtonReleased { button } => {
                        assert!(client.buttons.as_mut().unwrap().remove(&button));
                    }
                    EventDetails::WheelScrolled { .. } => assert!(client.buttons.is_some()),
                }
            }
        }

        // The windows are the ones that have been opened.
        assert_eq!(
            windows
                .windows_from_lowest()
                .iter()
                .map(|window| (window.client, window.size))
                .collect::<BTreeMap<_, _>>(),
            clients
                .iter()
                .filter_map(|(key, client)| Some((*key, client.size?)))
                .collect::<BTreeMap<_, _>>(),
        );
        for window in windows.windows_from_lowest() {
            assert!(window.position[1] >= super::TITLE_BAR_HEIGHT);
            assert!(window.position[1] <= 800.0 - BAR_HEIGHT);
        }

        if windows.is_pointer_locked() {
            assert!(pointer.is_some());
            num_locked += 1;
        }
        // Pressing the Super key always unlocks the pointer.
        if keyboard
            .as_ref()
            .is_some_and(|keys| keys.contains(&0x700e3))
            && matches!((seed >> 48) % 24, 11..=14)
            && parameter == 0
        {
            assert!(!windows.is_pointer_locked());
        }

        // Clients that have received everything must know the actual state.
        let highest = windows.windows_from_lowest().last().map(|w| w.client);
        for (key, client) in &clients {
            let Some(user) = windows.users.get(key) else {
                continue;
            };
            if !user.events.is_empty() {
                continue;
            }
            assert_eq!(
                client.keys.is_some(),
                keyboard.is_some() && highest == Some(*key)
            );
            assert!(
                client
                    .keys
                    .iter()
                    .flatten()
                    .all(|key| keyboard.as_ref().unwrap().contains(key))
            );
            assert_eq!(
                client.buttons.is_some(),
                windows.pointer_owner == Some(*key)
            );
            if let Some(buttons) = &client.buttons {
                assert_eq!(Some(buttons), pointer.as_ref());
                let size = client.size.unwrap();
                assert!(
                    !buttons.is_empty()
                        || windows.is_pointer_locked()
                        || windows.lock_requested
                        || (0..2).all(|axis| (0.0..size[axis]).contains(&client.position[axis]))
                );
            }
        }
    }

    // Makes sure that the test actually tests something.
    assert!(num_locked > 1000);
    assert!(num_moves > 1000);
    assert!(num_started > 20);
    assert!(num_raised > 100);
}
