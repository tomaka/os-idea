//! Native implementation of the `input` interface.
//!
//! The program that has created the most recent of the visible windows has the keyboard, and the
//! program whose window is under the pointer has the pointer. The monitors are considered as being
//! next to each other, from the left to the right.
//!
//! The [`Input`] struct doesn't interact with the executor nor with the devices. The user is expected
//! to pass to it the events of the `input` interface, the events of the [`devices`] module, and the
//! visible windows, and to send the responses that it returns.
// TODO: turn on and off the LEDs of the keyboards
// TODO: let the user switch between programs

use alloc::{
    collections::{BTreeSet, VecDeque},
    vec::Vec,
};
use core::num::NonZero;
use devices::EventKind;

pub mod devices;
mod keyboard;

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/input.cddl");
}

use bindings::input;

/// State of the native implementation of the `input` interface.
pub struct Input {
    /// Resolutions of the monitors, from the left to the right.
    resolutions: Vec<[f32; 2]>,
    /// For each monitor, the program whose window is visible, if any.
    visible_programs: Vec<Option<[u8; 32]>>,
    /// Programs that have sent at least one request.
    users: hashbrown::HashMap<[u8; 32], User, fnv::FnvBuildHasher>,

    /// Program that has the keyboard, if any.
    keyboard_owner: Option<[u8; 32]>,
    /// Keys that are pressed, alongside with the device that they belong to. The keys are the ones
    /// of the `input` interface.
    pressed_keys: BTreeSet<(u32, u64)>,
    /// Last key that was pressed since [`Input::keyboard_owner`] has the keyboard. It is the only
    /// one that can be repeated.
    last_key: Option<u32>,
    /// `true` if Caps Lock is enabled.
    caps_lock: bool,
    /// `true` if Num Lock is enabled.
    num_lock: bool,

    /// Program that has the pointer, if any.
    pointer_owner: Option<[u8; 32]>,
    /// Index of the monitor that the pointer is on. Irrelevant if there is no monitor.
    pointer_display: usize,
    /// Position of the pointer on its monitor, in pixels.
    pointer_position: [f32; 2],
    /// `true` if [`Input::pointer_owner`] has locked the pointer.
    pointer_locked: bool,
    /// Last position indicated by a device that reports positions rather than movements, between 0
    /// and 1.
    last_absolute: Option<[f32; 2]>,
    /// Buttons that are pressed, alongside with the device that they belong to. The buttons are the
    /// ones of the `input` interface.
    pressed_buttons: BTreeSet<(u16, u64)>,
}

/// See [`Input::users`].
struct User {
    /// Identifiers of the requests that haven't been answered yet, from the oldest to the newest.
    pending_requests: VecDeque<u32>,
    /// Events that haven't been sent yet, from the oldest to the newest.
    events: Vec<input::Event<'static>>,
}

/// Response to send to a user of the interface, as returned by the functions of [`Input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `input` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

impl Input {
    /// Initializes a new [`Input`] with no user and no visible window.
    ///
    /// `resolutions` contains the size in pixels of each monitor.
    pub fn new(resolutions: Vec<(NonZero<u32>, NonZero<u32>)>) -> Self {
        let resolutions = resolutions
            .into_iter()
            .map(|(width, height)| {
                // The kernel doesn't support larger resolutions.
                [width, height].map(|size| f32::from(u16::try_from(size.get()).unwrap_or(u16::MAX)))
            })
            .collect::<Vec<_>>();
        Input {
            visible_programs: resolutions.iter().map(|_| None).collect::<Vec<_>>(),
            users: hashbrown::HashMap::default(),
            keyboard_owner: None,
            pressed_keys: BTreeSet::new(),
            last_key: None,
            caps_lock: false,
            num_lock: true,
            pointer_owner: None,
            pointer_display: 0,
            pointer_position: resolutions
                .first()
                .map_or([0.0, 0.0], |size| size.map(|size| (size / 2.0).floor())),
            pointer_locked: false,
            last_absolute: None,
            pressed_buttons: BTreeSet::new(),
            resolutions,
        }
    }

    /// Must be called when a user of the interface is destroyed. Forgets about its requests.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        self.users.remove(user);
    }

    /// Must be called when a user sends a request on the interface. `now` is the current time, on
    /// the same clock as the events.
    ///
    /// Returns the response to the oldest request of this user, if it can be answered. Otherwise,
    /// the response will later be returned by one of the other functions.
    pub fn request(
        &mut self,
        now: u64,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
    ) -> Result<Option<Response>, InvalidMessage> {
        let Ok(input::NextEventsRequest { tag: () }) = input::NextEventsRequest::decode(message)
        else {
            return Err(InvalidMessage);
        };

        if !self.users.contains_key(&sender) {
            let events = self.state_events(&sender, now);
            self.users.insert(
                sender,
                User {
                    pending_requests: VecDeque::new(),
                    events,
                },
            );
        }
        let Some(user) = self.users.get_mut(&sender) else {
            unreachable!()
        };
        user.pending_requests.push_back(id);
        Ok(self.responses().pop())
    }

    /// Must be called when a user sends a notification on the interface.
    pub fn notification(
        &mut self,
        sender: &[u8; 32],
        message: &[u8],
    ) -> Result<(), InvalidMessage> {
        let Ok(input::SetPointerLockNotification { tag: (), locked }) =
            input::SetPointerLockNotification::decode(message)
        else {
            return Err(InvalidMessage);
        };
        if self.pointer_owner.as_ref() == Some(sender) {
            self.pointer_locked = locked;
        }
        Ok(())
    }

    /// Must be called when the visible windows might have changed. `now` is the current time, on the
    /// same clock as the events.
    ///
    /// `programs` contains, for each monitor, the program whose window is visible, and a number that
    /// is greater for the windows that must have the keyboard in priority.
    ///
    /// Returns the responses to send.
    pub fn set_visible_programs(
        &mut self,
        now: u64,
        programs: impl Iterator<Item = Option<([u8; 32], u64)>>,
    ) -> Vec<Response> {
        let mut keyboard_owner = None;
        for (visible, program) in self.visible_programs.iter_mut().zip(programs) {
            *visible = program.map(|(program, _)| program);
            keyboard_owner =
                core::cmp::max_by_key(keyboard_owner, program, |p| p.map(|(_, priority)| priority));
        }
        let keyboard_owner = keyboard_owner.map(|(program, _)| program);

        if self.keyboard_owner != keyboard_owner {
            self.last_key = None;
            if let Some(previous) = core::mem::replace(&mut self.keyboard_owner, keyboard_owner) {
                self.push(
                    previous,
                    now,
                    input::EventDetails::KeyboardLost(input::KeyboardLost { tag: () }),
                );
            }
            if let Some(owner) = keyboard_owner {
                let details = self.keyboard_gained();
                self.push(owner, now, details);
            }
        }
        self.update_pointer_owner(now, false);

        self.responses()
    }

    /// Must be called when something has happened on some devices.
    ///
    /// Returns the responses to send.
    pub fn on_device_events(&mut self, events: Vec<devices::Event>) -> Vec<Response> {
        for devices::Event { device, time, kind } in events {
            match kind {
                EventKind::Pressed(code) => self.set_pressed(time, device, code, true),
                EventKind::Released(code) => self.set_pressed(time, device, code, false),
                EventKind::PressedList(codes) => {
                    // The events that have been lost are replaced with the ones that lead to the same
                    // state. The keys that aren't known to be pressed are ignored, as it is
                    // impossible to know when they were pressed.
                    let released = (0..0x300)
                        .filter(|code| !codes.contains(code))
                        .collect::<Vec<_>>();
                    for code in released {
                        self.set_pressed(time, device, code, false);
                    }
                }
                EventKind::Repeated(code) => {
                    if let Some(key) = keyboard::key_from_linux(code)
                        && self.last_key == Some(key)
                        // Modifiers, Caps Lock, and Num Lock.
                        && !matches!(key, 0x700e0..=0x700e7 | 0x70039 | 0x70053)
                        && let Some(owner) = self.keyboard_owner
                    {
                        self.push(
                            owner,
                            time,
                            input::EventDetails::KeyRepeated(input::KeyRepeated {
                                tag: (),
                                key: input::Key(key),
                                symbol: keyboard::us_layout(key).map_or("", |(symbol, _)| symbol),
                            }),
                        );
                        self.push_text(owner, time, key);
                    }
                }
                EventKind::Moved(delta) => {
                    let position = [
                        self.pointer_position[0] + delta[0],
                        self.pointer_position[1] + delta[1],
                    ];
                    self.move_pointer(time, position, delta);
                }
                EventKind::MovedTo(absolute) => {
                    let Some(resolution) = self.resolutions.get(self.pointer_display).copied()
                    else {
                        continue;
                    };
                    let position = [
                        absolute[0] * (resolution[0] - 1.0),
                        absolute[1] * (resolution[1] - 1.0),
                    ];
                    let previous = self.last_absolute.replace(absolute).unwrap_or(absolute);
                    self.move_pointer(
                        time,
                        position,
                        [
                            (absolute[0] - previous[0]) * (resolution[0] - 1.0),
                            (absolute[1] - previous[1]) * (resolution[1] - 1.0),
                        ],
                    );
                }
                EventKind::Scrolled([delta_x, delta_y]) => {
                    let Some(owner) = self.pointer_owner else {
                        continue;
                    };
                    self.push(
                        owner,
                        time,
                        input::EventDetails::WheelScrolled(input::WheelScrolled {
                            tag: (),
                            delta_x,
                            delta_y,
                        }),
                    );
                }
            }
        }
        self.responses()
    }

    /// Updates the state of a key or a button, identified by a constant of the kernel. Has no effect
    /// if it already has this state, or if it has no equivalent in the `input` interface.
    ///
    /// If the same key is pressed on multiple devices, it is only considered as released once it
    /// is released on all of them.
    fn set_pressed(&mut self, time: u64, device: u64, code: u16, pressed: bool) {
        // From `BTN_MOUSE` to `BTN_TASK`.
        if let 0x110..=0x117 = code {
            let button = code - 0x10f;
            let was_pressed = self.pressed_buttons.iter().any(|(b, _)| *b == button);
            if pressed {
                self.pressed_buttons.insert((button, device));
            } else {
                self.pressed_buttons.remove(&(button, device));
            }
            let is_pressed = self.pressed_buttons.iter().any(|(b, _)| *b == button);
            if was_pressed != is_pressed
                && let Some(owner) = self.pointer_owner
            {
                let button = input::PointerButton(u64::from(button));
                self.push(
                    owner,
                    time,
                    if pressed {
                        input::EventDetails::PointerButtonPressed(input::PointerButtonPressed {
                            tag: (),
                            button,
                        })
                    } else {
                        input::EventDetails::PointerButtonReleased(input::PointerButtonReleased {
                            tag: (),
                            button,
                        })
                    },
                );
            }
            return;
        }

        let Some(key) = keyboard::key_from_linux(code) else {
            return;
        };
        let was_pressed = self.pressed_keys.iter().any(|(k, _)| *k == key);
        if pressed {
            self.pressed_keys.insert((key, device));
        } else {
            self.pressed_keys.remove(&(key, device));
        }
        let is_pressed = self.pressed_keys.iter().any(|(k, _)| *k == key);
        if was_pressed == is_pressed {
            return;
        }

        if pressed {
            self.last_key = Some(key);
            match key {
                0x70039 => self.caps_lock = !self.caps_lock,
                0x70053 => self.num_lock = !self.num_lock,
                _ => {}
            }
        } else if self.last_key == Some(key) {
            self.last_key = None;
        }

        let Some(owner) = self.keyboard_owner else {
            return;
        };
        if pressed {
            self.push(
                owner,
                time,
                input::EventDetails::KeyPressed(input::KeyPressed {
                    tag: (),
                    key: input::Key(key),
                    symbol: keyboard::us_layout(key).map_or("", |(symbol, _)| symbol),
                }),
            );
            self.push_text(owner, time, key);
        } else {
            self.push(
                owner,
                time,
                input::EventDetails::KeyReleased(input::KeyReleased {
                    tag: (),
                    key: input::Key(key),
                }),
            );
        }
    }

    /// Adds the event corresponding to the text that a key produces, if any.
    fn push_text(&mut self, owner: [u8; 32], time: u64, key: u32) {
        // The Ctrl, Alt, and Super keys perform an action when combined with another key.
        if self
            .pressed_keys
            .iter()
            .any(|(key, _)| matches!(key, 0x700e0 | 0x700e2..=0x700e4 | 0x700e6 | 0x700e7))
        {
            return;
        }
        let Some((text, text_with_shift)) = keyboard::us_layout(key) else {
            return;
        };
        let shift = self
            .pressed_keys
            .iter()
            .any(|(key, _)| matches!(key, 0x700e1 | 0x700e5));
        let text = match key {
            // Letters.
            0x70004..=0x7001d if shift != self.caps_lock => text_with_shift,
            0x70004..=0x7001d => text,
            // Digits and separator of the numeric keypad.
            0x70059..=0x70063 if !self.num_lock => "",
            _ if shift => text_with_shift,
            _ => text,
        };
        if !text.is_empty() {
            self.push(
                owner,
                time,
                input::EventDetails::TextEntered(input::TextEntered { tag: (), text }),
            );
        }
    }

    /// Moves the pointer to the given position on its current monitor, unless it is locked.
    ///
    /// If the position is outside of the monitor, the pointer moves to the next one, or stops at the
    /// border.
    fn move_pointer(&mut self, time: u64, [mut x, mut y]: [f32; 2], delta: [f32; 2]) {
        if self.resolutions.is_empty() {
            return;
        }
        if !self.pointer_locked {
            let previous_display = self.pointer_display;
            // While a button is pressed, the pointer stays with the same program.
            if self.pressed_buttons.is_empty() {
                if x < 0.0 && self.pointer_display > 0 {
                    self.pointer_display -= 1;
                    x += self.resolutions[self.pointer_display][0];
                } else if x >= self.resolutions[self.pointer_display][0]
                    && self.pointer_display + 1 < self.resolutions.len()
                {
                    x -= self.resolutions[self.pointer_display][0];
                    self.pointer_display += 1;
                }
            }
            let [width, height] = self.resolutions[self.pointer_display];
            x = x.clamp(0.0, width - 1.0);
            y = y.clamp(0.0, height - 1.0);
            self.pointer_position = [x, y];
            if previous_display != self.pointer_display {
                self.update_pointer_owner(time, true);
            }
        }

        if let Some(owner) = self.pointer_owner {
            let [x, y] = self.pointer_position;
            self.push(
                owner,
                time,
                input::EventDetails::PointerMoved(input::PointerMoved {
                    tag: (),
                    position: input::Position { x, y },
                    delta_x: delta[0],
                    delta_y: delta[1],
                }),
            );
        }
    }

    /// Gives the pointer to the program that is visible under it. `display_changed` indicates whether
    /// the pointer has moved to a different monitor.
    fn update_pointer_owner(&mut self, time: u64, display_changed: bool) {
        let owner = self
            .visible_programs
            .get(self.pointer_display)
            .copied()
            .flatten();
        if self.pointer_owner == owner && !display_changed {
            return;
        }
        self.pointer_locked = false;
        if let Some(previous) = core::mem::replace(&mut self.pointer_owner, owner) {
            self.push(
                previous,
                time,
                input::EventDetails::PointerLost(input::PointerLost { tag: () }),
            );
        }
        if let Some(owner) = owner {
            let details = self.pointer_gained();
            self.push(owner, time, details);
        }
    }

    /// Builds a `keyboard-gained` event that contains the current state.
    fn keyboard_gained(&self) -> input::EventDetails<'static> {
        let mut pressed_keys = self
            .pressed_keys
            .iter()
            .map(|(key, _)| input::Key(*key))
            .collect::<Vec<_>>();
        // The same key can be pressed on multiple devices.
        pressed_keys.dedup_by_key(|key| key.0);
        input::EventDetails::KeyboardGained(input::KeyboardGained {
            tag: (),
            pressed_keys,
        })
    }

    /// Builds a `pointer-gained` event that contains the current state.
    fn pointer_gained(&self) -> input::EventDetails<'static> {
        let mut pressed_buttons = self
            .pressed_buttons
            .iter()
            .map(|(button, _)| input::PointerButton(u64::from(*button)))
            .collect::<Vec<_>>();
        // The same button can be pressed on multiple devices.
        pressed_buttons.dedup_by_key(|button| button.0);
        let [x, y] = self.pointer_position;
        input::EventDetails::PointerGained(input::PointerGained {
            tag: (),
            // There are never that many monitors.
            display: u32::try_from(self.pointer_display).unwrap_or_else(|_| unreachable!()),
            position: input::Position { x, y },
            pressed_buttons,
        })
    }

    /// Returns the events that inform a program of the current state, from the point of view of a
    /// program that has neither the keyboard nor the pointer.
    fn state_events(&self, program: &[u8; 32], time: u64) -> Vec<input::Event<'static>> {
        let mut events = Vec::new();
        if self.keyboard_owner.as_ref() == Some(program) {
            events.push(input::Event {
                time,
                details: self.keyboard_gained(),
            });
        }
        if self.pointer_owner.as_ref() == Some(program) {
            events.push(input::Event {
                time,
                details: self.pointer_gained(),
            });
        }
        events
    }

    /// Adds an event to the ones that the given program must receive. The state of `self` must
    /// already take this event into account.
    fn push(&mut self, program: [u8; 32], time: u64, details: input::EventDetails<'static>) {
        // Nothing is kept for the programs that haven't sent any request.
        let Some(user) = self.users.get_mut(&program) else {
            return;
        };

        let num_events = user.events.len();
        match (user.events.last_mut(), &details) {
            (
                Some(input::Event {
                    time: previous_time,
                    details: input::EventDetails::PointerMoved(previous),
                }),
                input::EventDetails::PointerMoved(details),
            ) => {
                *previous_time = time;
                previous.position = details.position.clone();
                previous.delta_x += details.delta_x;
                previous.delta_y += details.delta_y;
            }
            (
                Some(input::Event {
                    time: previous_time,
                    details: input::EventDetails::WheelScrolled(previous),
                }),
                input::EventDetails::WheelScrolled(details),
            ) => {
                *previous_time = time;
                previous.delta_x += details.delta_x;
                previous.delta_y += details.delta_y;
            }
            // The number is arbitrary. The program is considered as being too slow.
            _ if num_events >= 1024 => {
                let mut events = Vec::from([
                    input::Event {
                        time,
                        details: input::EventDetails::KeyboardLost(input::KeyboardLost { tag: () }),
                    },
                    input::Event {
                        time,
                        details: input::EventDetails::PointerLost(input::PointerLost { tag: () }),
                    },
                ]);
                events.extend(self.state_events(&program, time));
                let Some(user) = self.users.get_mut(&program) else {
                    unreachable!()
                };
                user.events = events;
            }
            _ => user.events.push(input::Event { time, details }),
        }
    }

    /// Answers the requests of the programs that have events waiting.
    fn responses(&mut self) -> Vec<Response> {
        let mut responses = Vec::new();
        for (requester, user) in &mut self.users {
            if user.events.is_empty() {
                continue;
            }
            let Some(id) = user.pending_requests.pop_front() else {
                continue;
            };
            let mut message = Vec::new();
            input::NextEventsResponse {
                tag: (),
                events: core::mem::take(&mut user.events),
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            responses.push(Response {
                requester: *requester,
                id,
                message,
            });
        }
        responses
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bindings::input,
        devices::{Event, EventKind},
        keyboard,
    };
    use alloc::{
        collections::{BTreeMap, BTreeSet},
        vec::Vec,
    };
    use core::num::NonZero;

    /// Performs random operations, and verifies that the events that the programs receive always
    /// lead to the actual state of the devices, and that nothing else is received.
    #[test]
    fn fuzz() {
        let resolutions = [(100u32, 80u32), (60, 90), (30, 20)];
        let mut input = super::Input::new(
            resolutions
                .iter()
                .map(|(w, h)| (NonZero::new(*w).unwrap(), NonZero::new(*h).unwrap()))
                .collect::<Vec<_>>(),
        );

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        // What the devices and the monitors are doing.
        let mut pressed = BTreeSet::<(u16, u64)>::new();
        let mut visible = [None::<([u8; 32], u64)>; 3];

        // State of a program, according to the events that it has received.
        #[derive(Default)]
        struct Client {
            keys: Option<BTreeSet<u32>>,
            pointer: Option<(u32, [f32; 2], BTreeSet<u64>)>,
            pending_request: Option<u32>,
            subscribed: bool,
            // Expected movement since the last response.
            movement: [f32; 2],
            // Maximum number of events since the last response.
            max_events: usize,
        }
        let mut clients = BTreeMap::<[u8; 32], Client>::new();
        let (mut num_overflows, mut num_texts, mut num_repeats) = (0, 0, 0);

        for step in 0..300_000u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng;
            let time = u64::from(step);

            let program = [u8::try_from((random >> 8) % 3).unwrap(); 32];
            let device = (random >> 16) % 2;
            // Often the same keys, and sometimes codes that don't have any equivalent.
            let code = match (random >> 20) % 8 {
                0 => u16::try_from((random >> 32) % 0x300).unwrap(),
                1 | 2 => 0x110 + u16::try_from((random >> 32) % 3).unwrap(),
                3 => [29, 42, 58, 69][usize::try_from((random >> 32) % 4).unwrap()],
                _ => 16 + u16::try_from((random >> 32) % 60).unwrap(),
            };
            // Integers, in order for the additions to be exact.
            let delta = [random >> 40, random >> 48]
                .map(|value| f32::from(i16::try_from(value % 41).unwrap() - 20));

            // The visible programs rarely change, so that a program can have many events waiting.
            let kind = match random % 100 {
                0..30 => {
                    pressed.insert((code, device));
                    Some(EventKind::Pressed(code))
                }
                30..60 => {
                    pressed.remove(&(code, device));
                    Some(EventKind::Released(code))
                }
                60..65 => Some(EventKind::Repeated(code)),
                65..80 => Some(EventKind::Moved(delta)),
                80 => {
                    pressed.retain(|(c, d)| *d != device || *c % 2 == 0);
                    Some(EventKind::PressedList(
                        pressed
                            .iter()
                            .filter(|(_, d)| *d == device)
                            .map(|(c, _)| *c)
                            .collect::<BTreeSet<_>>(),
                    ))
                }
                81..85 => Some(EventKind::Scrolled([1.0, -0.5])),
                _ => None,
            };

            let mut responses = Vec::new();
            if let Some(kind) = kind {
                let is_movement = matches!(kind, EventKind::Moved(_));
                responses = input.on_device_events(Vec::from([Event { device, time, kind }]));
                for (program, client) in &mut clients {
                    if !client.subscribed {
                        continue;
                    }
                    // A key can generate two events, and moving to another monitor three events.
                    // Multiple events are generated by `PressedList`.
                    client.max_events += if random % 100 == 80 { 1024 } else { 3 };
                    if is_movement && input.pointer_owner == Some(*program) {
                        client.movement[0] += delta[0];
                        client.movement[1] += delta[1];
                    }
                }
            } else if random % 100 == 85 && (random >> 56) % 16 == 0 {
                let monitor = usize::try_from((random >> 32) % 3).unwrap();
                visible[monitor] = ((random >> 40) % 4 != 0).then_some((program, time));
                responses = input.set_visible_programs(time, visible.into_iter());
                for client in clients.values_mut() {
                    client.max_events += 4;
                }
            } else if random % 100 == 86 && (random >> 56) % 64 == 0 {
                input.user_terminated(&program);
                clients.remove(&program);
            } else if random % 100 == 87 {
                let mut message = Vec::new();
                input::SetPointerLockNotification {
                    tag: (),
                    locked: (random >> 32) % 2 == 0,
                }
                .encode_into(|bytes| message.extend_from_slice(bytes));
                input.notification(&program, &message).unwrap();
            } else if clients
                .get(&program)
                .is_none_or(|client| client.pending_request.is_none())
                // One of the programs is slow.
                && (program[0] != 0 || (random >> 48) % 512 == 0)
            {
                let mut message = Vec::new();
                input::NextEventsRequest { tag: () }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                let client = clients.entry(program).or_default();
                client.subscribed = true;
                client.pending_request = Some(step);
                responses.extend(input.request(time, program, step, &message).unwrap());
            }

            for response in responses {
                let requester = response.requester;
                let client = clients.get_mut(&requester).unwrap();
                assert_eq!(client.pending_request.take(), Some(response.id));
                let response = input::NextEventsResponse::decode(&response.message).unwrap();
                assert!(!response.events.is_empty());
                assert!(response.events.is_sorted_by_key(|event| event.time));
                let mut movement = [0.0, 0.0];
                let mut overflow = false;
                for (index, event) in response.events.iter().enumerate() {
                    match &event.details {
                        input::EventDetails::KeyboardGained(event) => {
                            assert!(client.keys.is_none());
                            client.keys = Some(
                                event
                                    .pressed_keys
                                    .iter()
                                    .map(|k| k.0)
                                    .collect::<BTreeSet<_>>(),
                            );
                        }
                        input::EventDetails::KeyboardLost(_) => {
                            // When the program is too slow, this event is sent in all cases.
                            overflow |= client.keys.take().is_none()
                                || matches!(
                                    response.events.get(index + 1).map(|event| &event.details),
                                    Some(input::EventDetails::PointerLost(_))
                                );
                        }
                        input::EventDetails::KeyPressed(event) => {
                            assert!(client.keys.as_mut().unwrap().insert(event.key.0));
                        }
                        input::EventDetails::KeyRepeated(event) => {
                            assert!(client.keys.as_ref().unwrap().contains(&event.key.0));
                            num_repeats += 1;
                        }
                        input::EventDetails::KeyReleased(event) => {
                            assert!(client.keys.as_mut().unwrap().remove(&event.key.0));
                        }
                        input::EventDetails::TextEntered(event) => {
                            assert!(client.keys.is_some());
                            assert!(!event.text.is_empty());
                            assert!(!event.text.contains(char::is_control));
                            num_texts += 1;
                        }
                        input::EventDetails::PointerGained(event) => {
                            assert!(client.pointer.is_none());
                            client.pointer = Some((
                                event.display,
                                [event.position.x, event.position.y],
                                event
                                    .pressed_buttons
                                    .iter()
                                    .map(|b| b.0)
                                    .collect::<BTreeSet<_>>(),
                            ));
                        }
                        input::EventDetails::PointerLost(_) => {
                            client.pointer = None;
                        }
                        input::EventDetails::PointerMoved(event) => {
                            client.pointer.as_mut().unwrap().1 =
                                [event.position.x, event.position.y];
                            movement[0] += event.delta_x;
                            movement[1] += event.delta_y;
                        }
                        input::EventDetails::PointerButtonPressed(event) => {
                            assert!(client.pointer.as_mut().unwrap().2.insert(event.button.0));
                        }
                        input::EventDetails::PointerButtonReleased(event) => {
                            assert!(client.pointer.as_mut().unwrap().2.remove(&event.button.0));
                        }
                        input::EventDetails::WheelScrolled(_) => {
                            assert!(client.pointer.is_some());
                        }
                    }
                }
                if client.max_events < 1024 {
                    assert_eq!(movement, client.movement);
                }
                num_overflows += u32::from(overflow);
                client.movement = [0.0, 0.0];
                client.max_events = 0;

                // All the events have been received, and the state must thus be up to date.
                let keyboard_owner = visible
                    .iter()
                    .flatten()
                    .max_by_key(|(_, priority)| *priority)
                    .map(|(owner, _)| *owner);
                assert_eq!(
                    client.keys,
                    (keyboard_owner == Some(requester)).then(|| {
                        pressed
                            .iter()
                            .filter_map(|(code, _)| keyboard::key_from_linux(*code))
                            .collect::<BTreeSet<_>>()
                    })
                );
                let display = input.pointer_display;
                let pointer_owner = visible[display].map(|(owner, _)| owner);
                assert_eq!(
                    client.pointer,
                    (pointer_owner == Some(requester)).then(|| {
                        (
                            u32::try_from(display).unwrap(),
                            input.pointer_position,
                            pressed
                                .iter()
                                .filter(|(code, _)| (0x110..=0x117).contains(code))
                                .map(|(code, _)| u64::from(*code) - 0x10f)
                                .collect::<BTreeSet<_>>(),
                        )
                    })
                );
                let (width, height) = resolutions[display];
                let [x, y] = input.pointer_position;
                assert!((0.0..f32::from(u16::try_from(width).unwrap())).contains(&x));
                assert!((0.0..f32::from(u16::try_from(height).unwrap())).contains(&y));
            }
        }

        assert!(num_overflows > 0 && num_texts > 0 && num_repeats > 0);
    }
}
