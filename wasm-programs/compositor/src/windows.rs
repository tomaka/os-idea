// Copyright 2026  Pierre Krieger

//! Positions of the windows, and distribution of the keyboard and the mouse between them.
//!
//! The [`Windows`] struct doesn't send nor receive any message. The user is expected to pass to it
//! the events received from the `input` interface and the messages of the clients, and to send the
//! responses that it returns.
//!
//! The highest window always has the keyboard. The pointer belongs to the window that is below it,
//! or, while a button is pressed, to the window where the button was pressed.
//!
//! The Super key is never sent to the clients. Pressing it takes the pointer back from a client
//! that has locked it, and pressing Tab at the same time switches between the windows.
//!
//! A bar at the bottom of the screen is always above the windows. It contains a button for each
//! window, and a button that opens the menu of the programs that the user can start.

use crate::input;
use alloc::{
    borrow::ToOwned as _,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec,
    vec::Vec,
};

mod tests;

/// Height in pixels of the title bar, which is above the content of the window.
pub const TITLE_BAR_HEIGHT: f32 = 32.0;

/// Height in pixels of the bar at the bottom of the screen.
pub const BAR_HEIGHT: f32 = 36.0;

/// State of all the windows.
pub struct Windows {
    /// Size in pixels of the screen.
    screen: [f32; 2],
    /// Windows, from the lowest to the highest.
    windows: Vec<Window>,
    /// Number of windows that have been opened since the start.
    num_opened: u32,
    /// Names of the clients, for the ones whose name is known.
    names: BTreeMap<[u8; 32], String>,
    /// Names of the programs of the menu.
    programs: Vec<String>,
    /// `true` if the menu is visible.
    menu_open: bool,
    /// See [`Windows::take_program_to_start`].
    program_to_start: Option<usize>,
    /// Text on the right of the bar. Empty until the time is known.
    clock: String,
    /// Message shown in the bar. Empty if there is none.
    notice: String,
    /// Clients that have sent at least one request on the `input` interface.
    users: BTreeMap<[u8; 32], User>,
    /// `true` if what is on the screen is no longer up to date.
    changed: bool,
    /// Time of the last event received.
    now: u64,

    /// `true` if the compositor has the keyboard.
    has_keyboard: bool,
    /// Keys that are pressed and that the clients know about.
    pressed_keys: BTreeSet<u32>,
    /// `true` if one of the two Super keys is pressed.
    super_pressed: bool,

    /// Position of the pointer on the screen, or `None` if the compositor doesn't have it.
    pointer: Option<[f32; 2]>,
    /// Buttons that are pressed.
    pressed_buttons: BTreeSet<u64>,
    /// What the pressed buttons act on. Irrelevant if [`Windows::pressed_buttons`] is empty.
    grab: Grab,
    /// Client that has the pointer. It always has a window.
    pointer_owner: Option<[u8; 32]>,
    /// `true` if [`Windows::pointer_owner`] has asked for the pointer to be locked.
    lock_requested: bool,
    /// `true` if the user has clicked on the content of the highest window since it is the highest
    /// one, and hasn't pressed the Super key afterwards. The pointer is never locked otherwise, as
    /// moving it above a window must not be enough to lose it.
    lock_allowed: bool,
}

/// Window that belongs to a client. Each client has at most one.
#[derive(Debug, Clone)]
pub struct Window {
    /// Public key of the client.
    pub client: [u8; 32],
    /// Position in pixels on the screen of the top left corner of the content.
    pub position: [f32; 2],
    /// Size in pixels of the content.
    pub size: [f32; 2],
    /// The first window that has been opened since the start is number 1, the second one number 2,
    /// and so on.
    number: u32,
}

/// Rectangle of the bar or of the menu, that contains some text.
#[derive(Debug, Clone)]
pub struct BarElement {
    /// Position in pixels on the screen of the top left corner, then size.
    pub rectangle: [f32; 4],
    /// Text to show. Can be empty.
    pub label: String,
    /// What the element is.
    pub kind: BarElementKind,
    /// `true` if the element must stand out, because it corresponds to the highest window or to the
    /// menu being open.
    pub active: bool,
    /// `true` if the pointer is above the element.
    pub hovered: bool,
}

/// See [`BarElement::kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarElementKind {
    /// Background of the bar or of the menu. Clicking on it does nothing.
    Panel,
    /// Text on which clicking does nothing.
    Label,
    /// Opens or closes the menu.
    MenuButton,
    /// Starts a program. Contains its index in the list passed to [`Windows::new`].
    Program(usize),
    /// Raises the window of this client.
    Window([u8; 32]),
}

/// See [`Windows::grab`].
enum Grab {
    /// Content of the window of this client.
    Content([u8; 32]),
    /// The window of this client is being moved. Contains the position of the window relative to
    /// the pointer.
    Move([u8; 32], [f32; 2]),
    /// Nothing.
    Nothing,
}

/// See [`Windows::users`].
struct User {
    /// Identifiers of the requests that haven't been answered yet, from the oldest to the newest.
    requests: VecDeque<u32>,
    /// Events that the client hasn't received yet, from the oldest to the newest.
    events: VecDeque<Event>,
}

/// Response to a request of a client.
pub struct Response {
    /// Public key of the client that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// Events to put in the response. Never empty.
    pub events: Vec<Event>,
}

/// Event sent to a client.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// See the `input` interface.
    pub time: u64,
    pub details: EventDetails,
}

/// Equivalent to the type of the same name of the `input` interface, but that doesn't borrow
/// anything.
#[derive(Debug, Clone, PartialEq)]
pub enum EventDetails {
    KeyboardGained {
        pressed_keys: Vec<u32>,
    },
    KeyboardLost,
    KeyPressed {
        key: u32,
        symbol: String,
    },
    KeyRepeated {
        key: u32,
        symbol: String,
    },
    KeyReleased {
        key: u32,
    },
    TextEntered {
        text: String,
    },
    PointerGained {
        position: [f32; 2],
        pressed_buttons: Vec<u64>,
    },
    PointerLost,
    PointerMoved {
        position: [f32; 2],
        delta: [f32; 2],
    },
    PointerButtonPressed {
        button: u64,
    },
    PointerButtonReleased {
        button: u64,
    },
    WheelScrolled {
        delta: [f32; 2],
    },
}

impl Response {
    /// Converts the events to the format of the `input` interface.
    pub fn to_message(&self) -> input::NextEventsResponse<'_> {
        input::NextEventsResponse {
            tag: (),
            events: self
                .events
                .iter()
                .map(|event| input::Event {
                    time: event.time,
                    details: match &event.details {
                        EventDetails::KeyboardGained { pressed_keys } => {
                            input::EventDetails::KeyboardGained(input::KeyboardGained {
                                tag: (),
                                pressed_keys: pressed_keys
                                    .iter()
                                    .copied()
                                    .map(input::Key)
                                    .collect::<Vec<_>>(),
                            })
                        }
                        EventDetails::KeyboardLost => {
                            input::EventDetails::KeyboardLost(input::KeyboardLost { tag: () })
                        }
                        EventDetails::KeyPressed { key, symbol } => {
                            input::EventDetails::KeyPressed(input::KeyPressed {
                                tag: (),
                                key: input::Key(*key),
                                symbol,
                            })
                        }
                        EventDetails::KeyRepeated { key, symbol } => {
                            input::EventDetails::KeyRepeated(input::KeyRepeated {
                                tag: (),
                                key: input::Key(*key),
                                symbol,
                            })
                        }
                        EventDetails::KeyReleased { key } => {
                            input::EventDetails::KeyReleased(input::KeyReleased {
                                tag: (),
                                key: input::Key(*key),
                            })
                        }
                        EventDetails::TextEntered { text } => {
                            input::EventDetails::TextEntered(input::TextEntered { tag: (), text })
                        }
                        EventDetails::PointerGained {
                            position: [x, y],
                            pressed_buttons,
                        } => input::EventDetails::PointerGained(input::PointerGained {
                            tag: (),
                            // Each client has a single display.
                            display: 0,
                            position: input::Position { x: *x, y: *y },
                            pressed_buttons: pressed_buttons
                                .iter()
                                .copied()
                                .map(input::PointerButton)
                                .collect::<Vec<_>>(),
                        }),
                        EventDetails::PointerLost => {
                            input::EventDetails::PointerLost(input::PointerLost { tag: () })
                        }
                        EventDetails::PointerMoved {
                            position: [x, y],
                            delta: [delta_x, delta_y],
                        } => input::EventDetails::PointerMoved(input::PointerMoved {
                            tag: (),
                            position: input::Position { x: *x, y: *y },
                            delta_x: *delta_x,
                            delta_y: *delta_y,
                        }),
                        EventDetails::PointerButtonPressed { button } => {
                            input::EventDetails::PointerButtonPressed(input::PointerButtonPressed {
                                tag: (),
                                button: input::PointerButton(*button),
                            })
                        }
                        EventDetails::PointerButtonReleased { button } => {
                            input::EventDetails::PointerButtonReleased(
                                input::PointerButtonReleased {
                                    tag: (),
                                    button: input::PointerButton(*button),
                                },
                            )
                        }
                        EventDetails::WheelScrolled {
                            delta: [delta_x, delta_y],
                        } => input::EventDetails::WheelScrolled(input::WheelScrolled {
                            tag: (),
                            delta_x: *delta_x,
                            delta_y: *delta_y,
                        }),
                    },
                })
                .collect::<Vec<_>>(),
        }
    }
}

impl Windows {
    /// Initializes a new [`Windows`] without any window. `screen` is the size in pixels of the
    /// screen, and `programs` the names of the programs to show in the menu.
    pub fn new(screen: [f32; 2], programs: Vec<String>) -> Self {
        Windows {
            screen,
            windows: Vec::new(),
            num_opened: 0,
            names: BTreeMap::new(),
            programs,
            menu_open: false,
            program_to_start: None,
            clock: String::new(),
            notice: String::new(),
            users: BTreeMap::new(),
            changed: true,
            now: 0,
            has_keyboard: false,
            pressed_keys: BTreeSet::new(),
            super_pressed: false,
            pointer: None,
            pressed_buttons: BTreeSet::new(),
            grab: Grab::Nothing,
            pointer_owner: None,
            lock_requested: false,
            lock_allowed: false,
        }
    }

    /// Returns the windows, from the lowest to the highest.
    #[inline]
    pub fn windows_from_lowest(&self) -> &[Window] {
        &self.windows
    }

    /// Returns the name to show for a window.
    pub fn window_label(&self, window: &Window) -> String {
        // TODO: find a way to know the names of the programs that the compositor hasn't started
        self.names
            .get(&window.client)
            .cloned()
            .unwrap_or_else(|| format!("Window {}", window.number))
    }

    /// Returns everything that the bar and the menu consist of, from the lowest to the highest. They
    /// are above all the windows.
    pub fn bar_elements_from_lowest(&self) -> Vec<BarElement> {
        let [screen_width, screen_height] = self.screen;
        let bar_top = screen_height - BAR_HEIGHT;
        let button_top = bar_top + 4.0;
        let button_height = BAR_HEIGHT - 8.0;

        let mut elements = vec![(
            [0.0, bar_top, screen_width, BAR_HEIGHT],
            String::new(),
            BarElementKind::Panel,
            false,
        )];
        let mut left = 4.0;
        if !self.programs.is_empty() {
            elements.push((
                [left, button_top, 92.0, button_height],
                "Programs".to_owned(),
                BarElementKind::MenuButton,
                self.menu_open,
            ));
            left += 100.0;
        }
        let mut right = screen_width - 4.0;
        if !self.clock.is_empty() {
            right -= 92.0;
            elements.push((
                [right, button_top, 92.0, button_height],
                self.clock.clone(),
                BarElementKind::Label,
                false,
            ));
        }
        if !self.notice.is_empty() {
            right -= 320.0;
            elements.push((
                [right, button_top, 320.0, button_height],
                self.notice.clone(),
                BarElementKind::Label,
                false,
            ));
        }

        // The buttons don't move when a window is raised.
        let mut windows = self.windows.iter().collect::<Vec<_>>();
        windows.sort_unstable_by_key(|window| window.number);
        // The buttons are narrower if there isn't enough space.
        // TODO: with dozens of windows, the buttons are too narrow to be usable
        let num_windows = f32::from(u16::try_from(windows.len()).unwrap_or(u16::MAX).max(1));
        let button_width = ((right - left) / num_windows).floor().clamp(5.0, 180.0);
        for window in windows {
            elements.push((
                [left, button_top, button_width - 4.0, button_height],
                self.window_label(window),
                BarElementKind::Window(window.client),
                self.windows.last().map(|highest| highest.client) == Some(window.client),
            ));
            left += button_width;
        }

        if self.menu_open {
            let num_programs = f32::from(u16::try_from(self.programs.len()).unwrap_or(u16::MAX));
            let height = num_programs * 32.0 + 8.0;
            let mut top = bar_top - height - 4.0;
            elements.push((
                [4.0, top, 220.0, height],
                String::new(),
                BarElementKind::Panel,
                false,
            ));
            top += 4.0;
            for (index, name) in self.programs.iter().enumerate() {
                elements.push((
                    [8.0, top, 212.0, 32.0],
                    name.clone(),
                    BarElementKind::Program(index),
                    false,
                ));
                top += 32.0;
            }
        }

        let mut elements = elements
            .into_iter()
            .map(|(rectangle, label, kind, active)| BarElement {
                rectangle,
                label,
                kind,
                active,
                hovered: false,
            })
            .collect::<Vec<_>>();
        if self.pointer_owner.is_none()
            && let Some([x, y]) = self.pointer
            && let Some(hovered) = elements.iter_mut().rfind(|element| {
                let [left, top, width, height] = element.rectangle;
                x >= left && x < left + width && y >= top && y < top + height
            })
        {
            hovered.hovered = true;
        }
        elements
    }

    /// If the user has chosen a program in the menu since the last call, returns its index in the
    /// list passed to [`Windows::new`].
    #[inline]
    pub fn take_program_to_start(&mut self) -> Option<usize> {
        self.program_to_start.take()
    }

    /// Changes the text on the right of the bar.
    pub fn set_clock(&mut self, clock: String) {
        if self.clock != clock {
            self.clock = clock;
            self.changed = true;
        }
    }

    /// Changes the message shown in the bar. Empty if there is nothing to show.
    pub fn set_notice(&mut self, notice: String) {
        if self.notice != notice {
            self.notice = notice;
            self.changed = true;
        }
    }

    /// Changes the name of a client, or forgets it if `name` is `None`.
    pub fn set_name(&mut self, client: [u8; 32], name: Option<String>) {
        match name {
            Some(name) => self.names.insert(client, name),
            None => self.names.remove(&client),
        };
        self.changed = true;
    }

    /// Returns the position on the screen where the compositor must draw the pointer. Returns
    /// `None` if there is no pointer, or if it is the responsibility of a client.
    pub fn pointer_to_draw(&self) -> Option<[f32; 2]> {
        // A client that wants to lock the pointer normally doesn't draw it, and a client that
        // doesn't use the `input` interface doesn't know where it is.
        self.pointer.filter(|_| {
            !self
                .pointer_owner
                .is_some_and(|owner| self.users.contains_key(&owner))
                || (self.lock_requested && !self.is_pointer_locked())
        })
    }

    /// Returns `true` if the pointer must be locked.
    #[inline]
    pub fn is_pointer_locked(&self) -> bool {
        self.lock_requested
            && self.lock_allowed
            && self.windows.last().map(|window| window.client) == self.pointer_owner
    }

    /// Returns `true` if something has changed on the screen since the last call to
    /// [`Windows::reset_changed`].
    #[inline]
    pub fn has_changed(&self) -> bool {
        self.changed
    }

    /// Must be called when the screen is drawn.
    #[inline]
    pub fn reset_changed(&mut self) {
        self.changed = false;
    }

    /// Opens, resizes, or closes the window of a client. `size` is the size in pixels of its
    /// content, or `None` if it has nothing to show. Has no effect if the size is already this one.
    pub fn set_window_size(&mut self, client: [u8; 32], size: Option<[f32; 2]>) {
        let index = self.windows.iter().position(|w| w.client == client);
        match (index, size) {
            (None, None) => return,
            (Some(index), Some(size)) => {
                if self.windows[index].size == size {
                    return;
                }
                self.windows[index].size = size;
            }
            (Some(index), None) => {
                // The window must still exist while its client loses the keyboard and the pointer.
                if index + 1 == self.windows.len() {
                    if self.has_keyboard {
                        self.deliver(client, EventDetails::KeyboardLost);
                    }
                    self.lock_allowed = false;
                }
                self.windows.remove(index);
                match self.grab {
                    Grab::Content(grabbed) | Grab::Move(grabbed, _) if grabbed == client => {
                        self.grab = Grab::Nothing;
                    }
                    _ => {}
                }
                if index == self.windows.len()
                    && let Some(highest) = self.windows.last().map(|window| window.client)
                {
                    self.deliver_keyboard_gained(highest);
                }
            }
            (None, Some(size)) => {
                // Windows are opened at the center, with an offset so that they don't completely
                // hide each other.
                let offset =
                    f32::from(u8::try_from(self.num_opened % 8).unwrap_or_else(|_| unreachable!()))
                        * TITLE_BAR_HEIGHT;
                self.num_opened = self.num_opened.wrapping_add(1);
                self.windows.insert(
                    0,
                    Window {
                        client,
                        position: [
                            ((self.screen[0] - size[0]) / 2.0 + offset).floor().max(0.0),
                            ((self.screen[1] - BAR_HEIGHT - size[1] + TITLE_BAR_HEIGHT) / 2.0
                                + offset)
                                .floor()
                                .max(TITLE_BAR_HEIGHT),
                        ],
                        size,
                        number: self.num_opened,
                    },
                );
                if self.windows.len() == 1 {
                    self.deliver_keyboard_gained(client);
                } else {
                    self.raise(client);
                }
            }
        }
        self.changed = true;
        self.update_pointer_owner();
    }

    /// Must be called when a client sends a request for the next events.
    pub fn next_events_request(&mut self, client: [u8; 32], id: u32) {
        if let Some(user) = self.users.get_mut(&client) {
            user.requests.push_back(id);
            return;
        }
        self.users.insert(
            client,
            User {
                requests: VecDeque::from([id]),
                events: VecDeque::new(),
            },
        );
        if self.windows.last().is_some_and(|w| w.client == client) {
            self.deliver_keyboard_gained(client);
        }
        if self.pointer_owner == Some(client) {
            self.deliver_pointer_gained(client);
        }
    }

    /// Must be called when a client asks to lock or unlock the pointer.
    pub fn set_pointer_lock(&mut self, client: &[u8; 32], locked: bool) {
        if self.pointer_owner != Some(*client) || self.lock_requested == locked {
            return;
        }
        self.lock_requested = locked;
        self.changed = true;
        self.update_pointer_owner();
        // While the lock was requested but not allowed, the client wasn't told about the movements.
        if !locked
            && self.pointer_owner == Some(*client)
            && let Some(position) = self.pointer_within_window(client)
        {
            self.deliver(
                *client,
                EventDetails::PointerMoved {
                    position,
                    delta: [0.0, 0.0],
                },
            );
        }
    }

    /// Must be called when a client that uses the `input` interface has terminated.
    #[inline]
    pub fn user_terminated(&mut self, client: &[u8; 32]) {
        self.users.remove(client);
    }

    /// Returns the responses that are ready, in no particular order.
    pub fn take_responses_unordered(&mut self) -> Vec<Response> {
        self.users
            .iter_mut()
            .filter(|(_, user)| !user.events.is_empty())
            .filter_map(|(client, user)| {
                Some(Response {
                    requester: *client,
                    id: user.requests.pop_front()?,
                    events: user.events.drain(..).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>()
    }

    /// Must be called when the compositor receives an event.
    pub fn on_event(&mut self, event: input::Event<'_>) {
        self.now = event.time;
        let highest = self.windows.last().map(|window| window.client);
        match event.details {
            input::EventDetails::KeyboardGained(input::KeyboardGained { pressed_keys, .. }) => {
                self.has_keyboard = true;
                self.super_pressed = false;
                self.pressed_keys.clear();
                for input::Key(key) in pressed_keys {
                    // Left and right Super keys.
                    if matches!(key, 0x0007_00e3 | 0x0007_00e7) {
                        self.super_pressed = true;
                    } else {
                        self.pressed_keys.insert(key);
                    }
                }
                if let Some(highest) = highest {
                    self.deliver_keyboard_gained(highest);
                }
            }
            input::EventDetails::KeyboardLost(_) => {
                self.has_keyboard = false;
                self.super_pressed = false;
                self.pressed_keys.clear();
                if let Some(highest) = highest {
                    self.deliver(highest, EventDetails::KeyboardLost);
                }
            }
            input::EventDetails::KeyPressed(input::KeyPressed {
                key: input::Key(0x0007_00e3 | 0x0007_00e7),
                ..
            }) => {
                self.super_pressed = true;
                if self.is_pointer_locked() {
                    // The client must be told that the pointer is no longer locked.
                    self.set_pointer_owner(None);
                    self.changed = true;
                }
                self.lock_allowed = false;
                self.update_pointer_owner();
            }
            input::EventDetails::KeyReleased(input::KeyReleased {
                key: input::Key(0x0007_00e3 | 0x0007_00e7),
                ..
            }) => self.super_pressed = false,
            input::EventDetails::KeyPressed(input::KeyPressed { key, symbol, .. }) => {
                if self.super_pressed {
                    // Tab key.
                    if key.0 == 0x0007_002b
                        && self.windows.len() >= 2
                        && let Some(lowest) = self.windows.first().map(|window| window.client)
                    {
                        self.raise(lowest);
                        self.update_pointer_owner();
                    }
                } else {
                    self.pressed_keys.insert(key.0);
                    if let Some(highest) = highest {
                        self.deliver(
                            highest,
                            EventDetails::KeyPressed {
                                key: key.0,
                                symbol: symbol.to_owned(),
                            },
                        );
                    }
                }
            }
            input::EventDetails::KeyRepeated(input::KeyRepeated { key, symbol, .. }) => {
                if self.pressed_keys.contains(&key.0)
                    && let Some(highest) = highest
                {
                    self.deliver(
                        highest,
                        EventDetails::KeyRepeated {
                            key: key.0,
                            symbol: symbol.to_owned(),
                        },
                    );
                }
            }
            input::EventDetails::KeyReleased(input::KeyReleased { key, .. }) => {
                if self.pressed_keys.remove(&key.0)
                    && let Some(highest) = highest
                {
                    self.deliver(highest, EventDetails::KeyReleased { key: key.0 });
                }
            }
            input::EventDetails::TextEntered(input::TextEntered { text, .. }) => {
                if !self.super_pressed
                    && let Some(highest) = highest
                {
                    self.deliver(
                        highest,
                        EventDetails::TextEntered {
                            text: text.to_owned(),
                        },
                    );
                }
            }

            input::EventDetails::PointerGained(input::PointerGained {
                position,
                pressed_buttons,
                ..
            }) => {
                // The compositor only uses one display.
                self.set_pointer_owner(None);
                self.pointer = Some([position.x, position.y]);
                self.pressed_buttons = pressed_buttons
                    .into_iter()
                    .map(|input::PointerButton(button)| button)
                    .collect::<BTreeSet<_>>();
                self.grab = Grab::Nothing;
                self.changed = true;
                self.update_pointer_owner();
            }
            input::EventDetails::PointerLost(_) => {
                self.set_pointer_owner(None);
                self.pointer = None;
                self.pressed_buttons.clear();
                self.lock_allowed = false;
                self.changed = true;
            }
            input::EventDetails::PointerMoved(input::PointerMoved {
                position,
                delta_x,
                delta_y,
                ..
            }) => {
                self.pointer = Some([position.x, position.y]);
                if self.pointer_to_draw().is_some() {
                    self.changed = true;
                }
                if !self.pressed_buttons.is_empty()
                    && let Grab::Move(client, offset) = self.grab
                    && let Some(window) = self.windows.iter_mut().find(|w| w.client == client)
                {
                    // Part of the title bar always stays on the screen, as the window could
                    // otherwise not be moved anymore.
                    window.position = [
                        (position.x + offset[0])
                            .min(self.screen[0] - TITLE_BAR_HEIGHT)
                            .max(TITLE_BAR_HEIGHT - window.size[0])
                            .floor(),
                        (position.y + offset[1])
                            .min(self.screen[1] - BAR_HEIGHT)
                            .max(TITLE_BAR_HEIGHT)
                            .floor(),
                    ];
                }
                let previous_owner = self.pointer_owner;
                self.update_pointer_owner();
                if let Some(owner) = self.pointer_owner
                    && previous_owner == Some(owner)
                    // A client that wants to lock the pointer only expects to receive movements
                    // that are intended for it.
                    && (!self.lock_requested || self.is_pointer_locked())
                    && let Some(position) = self.pointer_within_window(&owner)
                {
                    self.deliver(
                        owner,
                        EventDetails::PointerMoved {
                            position,
                            delta: [delta_x, delta_y],
                        },
                    );
                }
            }
            input::EventDetails::PointerButtonPressed(input::PointerButtonPressed {
                button: input::PointerButton(button),
                ..
            }) => {
                let Some(pointer) = self.pointer else {
                    // The compositor only receives this event if it has the pointer.
                    unreachable!()
                };
                if self.pressed_buttons.is_empty() {
                    self.grab = Grab::Nothing;
                    if self.is_pointer_locked()
                        && let Some(owner) = self.pointer_owner
                    {
                        self.grab = Grab::Content(owner);
                    } else if let Some(element) = self.bar_element_at(pointer) {
                        let was_open = self.menu_open;
                        self.menu_open = false;
                        match element.kind {
                            BarElementKind::Panel | BarElementKind::Label => {}
                            BarElementKind::MenuButton => self.menu_open = !was_open,
                            BarElementKind::Program(index) => self.program_to_start = Some(index),
                            BarElementKind::Window(client) => self.raise(client),
                        }
                        self.changed = true;
                    } else if let Some((window, is_content)) = self.window_at(pointer) {
                        let client = window.client;
                        self.grab = if is_content {
                            Grab::Content(client)
                        } else {
                            Grab::Move(
                                client,
                                [
                                    window.position[0] - pointer[0],
                                    window.position[1] - pointer[1],
                                ],
                            )
                        };
                        self.raise(client);
                        self.lock_allowed = is_content;
                        self.menu_open = false;
                        // The pointer is no longer drawn if it is now locked.
                        self.changed = true;
                    } else if self.menu_open {
                        self.menu_open = false;
                        self.changed = true;
                    }
                }
                // The button isn't in the list yet, as the client would otherwise be told twice
                // about it if it gains the pointer.
                self.update_pointer_owner();
                self.pressed_buttons.insert(button);
                if let Some(owner) = self.pointer_owner {
                    self.deliver(owner, EventDetails::PointerButtonPressed { button });
                }
            }
            input::EventDetails::PointerButtonReleased(input::PointerButtonReleased {
                button: input::PointerButton(button),
                ..
            }) => {
                if self.pressed_buttons.remove(&button)
                    && let Some(owner) = self.pointer_owner
                {
                    self.deliver(owner, EventDetails::PointerButtonReleased { button });
                }
                self.update_pointer_owner();
            }
            input::EventDetails::WheelScrolled(input::WheelScrolled {
                delta_x, delta_y, ..
            }) => {
                if let Some(owner) = self.pointer_owner {
                    self.deliver(
                        owner,
                        EventDetails::WheelScrolled {
                            delta: [delta_x, delta_y],
                        },
                    );
                }
            }
        }
    }

    /// Returns the highest element of the bar or of the menu at the given position on the screen.
    fn bar_element_at(&self, [x, y]: [f32; 2]) -> Option<BarElement> {
        self.bar_elements_from_lowest()
            .into_iter()
            .rfind(|element| {
                let [left, top, width, height] = element.rectangle;
                x >= left && x < left + width && y >= top && y < top + height
            })
    }

    /// Returns the highest window at the given position on the screen. The boolean is `true` if the
    /// position is within its content, or `false` if it is within its title bar. Returns `None` if
    /// the position is within the bar or the menu.
    fn window_at(&self, [x, y]: [f32; 2]) -> Option<(&Window, bool)> {
        if self.bar_element_at([x, y]).is_some() {
            return None;
        }
        self.windows
            .iter()
            .rev()
            .find(|window| {
                x >= window.position[0]
                    && x < window.position[0] + window.size[0]
                    && y >= window.position[1] - TITLE_BAR_HEIGHT
                    && y < window.position[1] + window.size[1]
            })
            .map(|window| (window, y >= window.position[1]))
    }

    /// Returns the position of the pointer relative to the content of the window of a client.
    /// Returns `None` if there is no pointer or no such window.
    fn pointer_within_window(&self, client: &[u8; 32]) -> Option<[f32; 2]> {
        let window = self.windows.iter().find(|w| w.client == *client)?;
        let [x, y] = self.pointer?;
        Some([x - window.position[0], y - window.position[1]])
    }

    /// Puts the window of a client above all the others, and gives it the keyboard. Has no effect
    /// if there is no such window or if it is already the highest one.
    ///
    /// [`Windows::update_pointer_owner`] must be called afterwards.
    fn raise(&mut self, client: [u8; 32]) {
        let Some(index) = self.windows.iter().position(|w| w.client == client) else {
            return;
        };
        if index + 1 == self.windows.len() {
            return;
        }
        if self.is_pointer_locked() {
            // The client must be told that the pointer is no longer locked.
            self.set_pointer_owner(None);
        }
        if self.has_keyboard
            && let Some(previous) = self.windows.last().map(|window| window.client)
        {
            self.deliver(previous, EventDetails::KeyboardLost);
        }
        let window = self.windows.remove(index);
        self.windows.push(window);
        self.deliver_keyboard_gained(client);
        self.lock_allowed = false;
        self.changed = true;
    }

    /// Gives the pointer to the client that must have it.
    fn update_pointer_owner(&mut self) {
        // While the pointer is locked, it doesn't move, even if a window is opened below it.
        if self.is_pointer_locked()
            && let Some(owner) = self.pointer_owner
            && self.windows.iter().any(|window| window.client == owner)
        {
            return;
        }
        let owner = match self.grab {
            _ if self.pressed_buttons.is_empty() => self
                .pointer
                .and_then(|pointer| self.window_at(pointer))
                .filter(|(_, is_content)| *is_content)
                .map(|(window, _)| window.client),
            Grab::Content(client) => Some(client),
            Grab::Move(..) | Grab::Nothing => None,
        };
        self.set_pointer_owner(owner);
    }

    /// Gives the pointer to the given client, if it doesn't already have it.
    fn set_pointer_owner(&mut self, owner: Option<[u8; 32]>) {
        if self.pointer_owner == owner {
            return;
        }
        if let Some(previous) = self.pointer_owner.take() {
            self.deliver(previous, EventDetails::PointerLost);
        }
        self.pointer_owner = owner;
        self.lock_requested = false;
        self.changed = true;
        if let Some(owner) = owner {
            self.deliver_pointer_gained(owner);
        }
    }

    /// Tells a client that it now has the keyboard, if the compositor has it.
    fn deliver_keyboard_gained(&mut self, client: [u8; 32]) {
        if self.has_keyboard {
            let pressed_keys = self.pressed_keys.iter().copied().collect::<Vec<_>>();
            self.deliver(client, EventDetails::KeyboardGained { pressed_keys });
        }
    }

    /// Tells a client that it now has the pointer.
    fn deliver_pointer_gained(&mut self, client: [u8; 32]) {
        if let Some(position) = self.pointer_within_window(&client) {
            let pressed_buttons = self.pressed_buttons.iter().copied().collect::<Vec<_>>();
            self.deliver(
                client,
                EventDetails::PointerGained {
                    position,
                    pressed_buttons,
                },
            );
        }
    }

    /// Adds an event to the queue of a client. Has no effect if the client doesn't use the `input`
    /// interface.
    fn deliver(&mut self, client: [u8; 32], details: EventDetails) {
        let now = self.now;
        let Some(user) = self.users.get_mut(&client) else {
            return;
        };
        match (user.events.back_mut(), &details) {
            (
                Some(Event {
                    time,
                    details: EventDetails::PointerMoved { position, delta },
                }),
                EventDetails::PointerMoved {
                    position: new_position,
                    delta: new_delta,
                },
            ) => {
                *time = now;
                *position = *new_position;
                *delta = [delta[0] + new_delta[0], delta[1] + new_delta[1]];
                return;
            }
            (
                Some(Event {
                    time,
                    details: EventDetails::WheelScrolled { delta },
                }),
                EventDetails::WheelScrolled { delta: new_delta },
            ) => {
                *time = now;
                *delta = [delta[0] + new_delta[0], delta[1] + new_delta[1]];
                return;
            }
            _ => {}
        }
        user.events.push_back(Event { time: now, details });

        // The client isn't processing its events. The state of the keyboard and the pointer after
        // all the events is the only thing that matters.
        if user.events.len() > 1024 {
            user.events.clear();
            user.events.extend(
                [EventDetails::KeyboardLost, EventDetails::PointerLost]
                    .map(|details| Event { time: now, details }),
            );
            if self.windows.last().is_some_and(|w| w.client == client) {
                self.deliver_keyboard_gained(client);
            }
            if self.pointer_owner == Some(client) {
                self.deliver_pointer_gained(client);
            }
        }
    }
}
