// Copyright 2026  Pierre Krieger

//! Gives the inputs of the player to the game. Replaces the part of the `i_video.c` file of the
//! original source code that does this.
//!
//! There is always one request waiting for the next events of the `input` interface. Contrary to all
//! the other requests of the program, its response is only received by [`I_StartTic`].

use crate::{input, timer};
use alloc::{collections::BTreeMap, vec::Vec};
use core::ffi::c_int;
use kernel_bindings::DeliveryKind;
use std::sync::Mutex;

/// Identifier of the requests for the next events. All the other requests use 0.
const EVENTS_REQUEST_ID: u32 = 1;

/// State of the module. `None` if the game hasn't asked for the inputs yet.
static INPUT: Mutex<Option<Input>> = Mutex::new(None);

/// See [`INPUT`].
struct Input {
    /// Keys that are pressed, and what they correspond to in the game. This must be remembered, as
    /// multiple keys can correspond to the same one in the game.
    pressed_keys: BTreeMap<u32, c_int>,
    /// Bitfield of the buttons of the mouse that are pressed, in the format of the game.
    buttons: c_int,
    /// Last value of [`Input::buttons`] that the game knows about.
    reported_buttons: c_int,
    /// Movement of the mouse that the game doesn't know about yet.
    movement: [f32; 2],
}

/// Mirror of the `event_t` structure of the game.
#[repr(C)]
struct Event {
    /// Type of event: 0 when a key is pressed, 1 when a key is released, 2 for the mouse.
    ty: c_int,
    /// The key, or the bitfield of the buttons of the mouse that are pressed.
    data1: c_int,
    /// Movement of the mouse towards the right.
    data2: c_int,
    /// Movement of the mouse towards the top.
    data3: c_int,
}

unsafe extern "C" {
    /// Adds an event to the queue of the game. The event is copied.
    fn D_PostEvent(event: *const Event);
}

/// Called by the game in order to receive the inputs of the player.
#[unsafe(no_mangle)]
extern "C" fn I_StartTic() {
    let Ok(mut state) = INPUT.lock() else {
        // The program has a single thread, which never panics while holding the lock.
        unreachable!()
    };
    let state = state.get_or_insert_with(|| {
        input::emit_next_events_request_with_id(
            EVENTS_REQUEST_ID,
            &input::NextEventsRequest { tag: () },
        );
        Input {
            pressed_keys: BTreeMap::new(),
            buttons: 0,
            reported_buttons: 0,
            movement: [0.0, 0.0],
        }
    });

    // It is only possible to wait for messages, and not to check whether there is one. In order to
    // never wait for the player, also send a request that is answered immediately. Messages are
    // received in order, so all the events that have been received before are found first.
    timer::emit_monotonic_now_request_with_id(0, &timer::MonotonicNowRequest { tag: () });
    let mut events = Vec::new();
    // Buttons that have been pressed since the last call, even if they aren't pressed anymore.
    let mut clicked_buttons = 0;
    loop {
        let message = kernel_bindings::next_message();
        match message.kind {
            DeliveryKind::Response {
                id: EVENTS_REQUEST_ID,
            } => {}
            DeliveryKind::Response { id: 0 } => break,
            // `init` never terminates, and there is no other request in progress.
            _ => unreachable!(),
        }
        input::emit_next_events_request_with_id(
            EVENTS_REQUEST_ID,
            &input::NextEventsRequest { tag: () },
        );
        let Ok(response) = input::NextEventsResponse::decode(&message.content) else {
            // `init` always sends valid responses.
            unreachable!()
        };

        for event in response.events {
            match event.details {
                input::EventDetails::KeyPressed(event) => {
                    if let Some(key) = game_key(event.key.0, event.symbol) {
                        state.pressed_keys.insert(event.key.0, key);
                        events.push(Event {
                            ty: 0,
                            data1: key,
                            data2: 0,
                            data3: 0,
                        });
                    }
                }
                input::EventDetails::KeyReleased(event) => {
                    if let Some(key) = state.pressed_keys.remove(&event.key.0)
                        && !state.pressed_keys.values().any(|k| *k == key)
                    {
                        events.push(Event {
                            ty: 1,
                            data1: key,
                            data2: 0,
                            data3: 0,
                        });
                    }
                }
                input::EventDetails::KeyboardLost(_) => {
                    events.extend(core::mem::take(&mut state.pressed_keys).into_values().map(
                        |key| Event {
                            ty: 1,
                            data1: key,
                            data2: 0,
                            data3: 0,
                        },
                    ));
                }
                input::EventDetails::PointerGained(_) => {
                    // The game never shows the pointer, and only uses the movements of the mouse.
                    input::emit_set_pointer_lock_notification(&input::SetPointerLockNotification {
                        tag: (),
                        locked: true,
                    });
                }
                input::EventDetails::PointerLost(_) => state.buttons = 0,
                input::EventDetails::PointerButtonPressed(event) => {
                    let button = game_button(&event.button);
                    state.buttons |= button;
                    clicked_buttons |= button;
                }
                input::EventDetails::PointerButtonReleased(event) => {
                    state.buttons &= !game_button(&event.button);
                }
                input::EventDetails::PointerMoved(event) => {
                    state.movement[0] += event.delta_x;
                    state.movement[1] += event.delta_y;
                }
                input::EventDetails::KeyboardGained(_)
                | input::EventDetails::KeyRepeated(_)
                | input::EventDetails::TextEntered(_)
                | input::EventDetails::WheelScrolled(_) => {}
            }
        }
    }

    // The game only takes into account the last event of the mouse, so there must be at most one. A
    // button that has been pressed then released is reported as released the next time.
    let buttons = state.buttons | clicked_buttons;
    // The original code multiplies the movements by 4.
    let movement = state
        .movement
        .map(|delta| crate::util::truncate_to_int(delta * 4.0));
    if buttons != state.reported_buttons || movement != [0, 0] {
        state.reported_buttons = buttons;
        state.movement = [0.0, 0.0];
        events.push(Event {
            ty: 2,
            data1: buttons,
            data2: movement[0],
            data3: movement[1].saturating_neg(),
        });
    }

    for event in events {
        // SAFETY: the event is valid, and the game has a single thread.
        unsafe { D_PostEvent(&event) }
    }
}

/// Converts a key of the `input` interface to a key of the game. `symbol` is the character that the
/// key produces. Returns `None` if the game has no equivalent.
fn game_key(key: u32, symbol: &str) -> Option<c_int> {
    // See `doomdef.h`.
    Some(match key {
        // Enter, and the one of the numeric keypad.
        0x70028 | 0x70058 => 13,
        // Escape
        0x70029 => 27,
        // Backspace
        0x7002a => 127,
        // Tab
        0x7002b => 9,
        // From F1 to F10
        0x7003a..=0x70043 => 0x80 + 0x3b + c_int::try_from(key - 0x7003a).ok()?,
        // F11 and F12
        0x70044 | 0x70045 => 0x80 + 0x57 + c_int::try_from(key - 0x70044).ok()?,
        // Pause
        0x70048 => 0xff,
        // Right, left, down, and up arrows.
        0x7004f => 0xae,
        0x70050 => 0xac,
        0x70051 => 0xaf,
        0x70052 => 0xad,
        // The game doesn't differentiate between left and right for the Ctrl, Shift, and Alt keys.
        0x700e0 | 0x700e4 => 0x80 + 0x1d,
        0x700e1 | 0x700e5 => 0x80 + 0x36,
        0x700e2 | 0x700e6 => 0x80 + 0x38,
        // The other keys of the game are the ASCII characters, in lowercase.
        _ => match *symbol.as_bytes() {
            [character @ 0x20..=0x7e] => c_int::from(character.to_ascii_lowercase()),
            _ => return None,
        },
    })
}

/// Converts a button of the mouse to the bitfield that the game uses. Returns 0 if the game has no
/// equivalent.
fn game_button(button: &input::PointerButton) -> c_int {
    match button.0 {
        1 => 0x1,
        2 => 0x2,
        3 => 0x4,
        _ => 0,
    }
}
