//! Control of the monitors.
//!
//! The monitors are controlled through the "kernel mode setting" (KMS) interface of the DRM drivers
//! of the kernel. The first process that opens the "primary node" of a graphics card becomes the
//! only one that can choose what its monitors show. `init` opens them all, and never gives access to
//! them to anything else.
//!
//! What is shown on a monitor is organized in windows. A window always covers an entire monitor, and
//! only the most recent window that has something to show is visible.
//!
//! Each window has a fixed list of buffers, which are allocated here and then written by the owner of
//! the window. The monitor directly reads from the buffers, and nothing is ever copied. The owner of
//! a window can't access the buffers of the other windows.
// TODO: detect monitors that are connected or disconnected after the startup

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::num::NonZero;
use drm::control::Device as _;
use std::{
    io,
    os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd},
};

/// All the monitors of the machine, and their windows.
pub struct Displays {
    /// Graphics cards that have at least one monitor.
    cards: Vec<Card>,
    /// Monitors, from the most to the least preferred.
    displays: Vec<Display>,
    /// Value of [`Window::key`] of the next window to create.
    next_window_key: u64,
}

/// Primary node of a graphics card.
struct Card(std::fs::File);

impl AsFd for Card {
    #[inline]
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl drm::control::Device for Card {}

/// Monitor.
struct Display {
    /// Index in [`Displays::cards`] of the graphics card that the monitor is connected to.
    card: usize,
    /// See [`Displays::infos_by_preference`].
    info: DisplayInfo,
    /// Connector that the monitor is plugged to.
    connector: drm::control::connector::Handle,
    /// Part of the graphics card that sends images to the connector.
    crtc: drm::control::crtc::Handle,
    /// Resolution and timings that the monitor uses.
    mode: drm::control::Mode,
    /// Windows of the monitor. The most recent ones are at the end.
    windows: Vec<Window>,
    /// Buffer that the monitor is showing, or `None` if the monitor is turned off or shows something
    /// that doesn't come from here.
    visible: Option<VisibleBuffer>,
    /// Buffer that will replace [`Display::visible`] at the next refresh of the monitor.
    next_visible: Option<VisibleBuffer>,
}

/// Buffer that a monitor is showing or is about to show.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct VisibleBuffer {
    /// Value of [`Window::key`] of the window that the buffer belongs to.
    window: u64,
    /// Index of the buffer.
    buffer: usize,
}

/// Window on a monitor.
struct Window {
    /// Identifier passed to [`Displays::create_window`].
    id: WindowId,
    /// Number that uniquely identifies the window. Contrary to [`Window::id`], it is never reused.
    key: u64,
    /// Buffers of the window.
    buffers: Vec<Buffer>,
    /// Indices of the buffers that must be shown, in order.
    queue: VecDeque<usize>,
    /// Index of the last buffer that was shown. It is shown again when the window becomes visible
    /// again.
    last_shown: Option<usize>,
    /// `true` if the owner has destroyed the window. The window is removed once the monitor is no
    /// longer reading from its buffers.
    destroyed: bool,
}

/// Buffer of a [`Window`].
struct Buffer {
    /// The memory of the buffer.
    memory: drm::control::dumbbuffer::DumbBuffer,
    /// Makes it possible for a monitor to show the buffer.
    framebuffer: drm::control::framebuffer::Handle,
    /// `true` if the buffer has been presented and hasn't been released since then.
    presented: bool,
}

/// Identifies a window.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WindowId {
    /// Public key of the program that the window belongs to.
    pub owner: [u8; 32],
    /// Number chosen by the owner.
    pub id: u32,
}

/// Description of a monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayInfo {
    /// Human-readable name, for example `HDMI-A-1`.
    pub name: String,
    /// Size in millimeters, or 0 if unknown.
    pub physical_dimensions: (u32, u32),
    /// Size in pixels.
    pub resolution: (NonZero<u32>, NonZero<u32>),
    /// Refresh rate in thousandths of a hertz.
    pub refresh_rate: u32,
}

/// Window that has just been created.
#[derive(Debug)]
pub struct NewWindow {
    /// DMA-BUFs that contain the buffers of the window. Each one has the resolution of the monitor
    /// and is in the `DRM_FORMAT_XRGB8888` format.
    pub buffers: Vec<OwnedFd>,
    /// Number of bytes between the start of two consecutive rows of a buffer.
    pub pitch: u32,
}

/// Buffer that was presented but is no longer on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedBuffer {
    /// Window that the buffer belongs to.
    pub window: WindowId,
    /// Index of the buffer.
    pub buffer: u32,
}

/// Error returned by [`Displays::present`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBuffer;

impl Displays {
    /// Finds the graphics cards and the monitors that are connected to them.
    ///
    /// Requires `/dev` to be mounted. Must be called after the kernel modules of the GPU drivers
    /// have been loaded.
    pub fn open() -> Self {
        let mut card_paths = std::fs::read_dir("/dev/dri")
            .into_iter()
            .flatten()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"card"))
            })
            .collect::<Vec<_>>();
        card_paths.sort();

        let mut cards = Vec::new();
        let mut displays = Vec::new();
        for path in card_paths {
            // `O_NONBLOCK` is necessary in order for `Displays::on_ready` to never block.
            let card = match std::os::unix::fs::OpenOptionsExt::custom_flags(
                std::fs::OpenOptions::new().read(true).write(true),
                0o4000, // O_NONBLOCK
            )
            .open(&path)
            {
                Ok(file) => Card(file),
                Err(err) => {
                    println!("Failed to open {}: {err}", path.display());
                    continue;
                }
            };
            // An error is expected if the graphics card can only be used for rendering.
            let Ok(resources) = card.resource_handles() else {
                continue;
            };

            let num_displays_before = displays.len();
            let mut used_crtcs = Vec::new();
            for connector in resources.connectors() {
                // This detects the monitor, which can take some time.
                let connector = match card.get_connector(*connector, true) {
                    Ok(connector) => connector,
                    Err(err) => {
                        println!("Failed to query a connector of {}: {err}", path.display());
                        continue;
                    }
                };
                if connector.state() != drm::control::connector::State::Connected {
                    continue;
                }
                // The preferred mode is the native resolution of the monitor.
                let Some(mode) = connector
                    .modes()
                    .iter()
                    .find(|mode| {
                        mode.mode_type()
                            .contains(drm::control::ModeTypeFlags::PREFERRED)
                    })
                    .or_else(|| connector.modes().first())
                else {
                    continue;
                };
                let (width, height) = mode.size();
                let (Some(width), Some(height)) = (
                    NonZero::new(u32::from(width)),
                    NonZero::new(u32::from(height)),
                ) else {
                    continue;
                };
                let Some(crtc) = connector
                    .encoders()
                    .iter()
                    .filter_map(|encoder| card.get_encoder(*encoder).ok())
                    .flat_map(|encoder| resources.filter_crtcs(encoder.possible_crtcs()))
                    .find(|crtc| !used_crtcs.contains(crtc))
                else {
                    println!("{connector} can't be used at the same time as the other monitors");
                    continue;
                };
                used_crtcs.push(crtc);

                // The clock is in kilohertz.
                let pixels_per_refresh = u64::from(mode.hsync().2) * u64::from(mode.vsync().2);
                let refresh_rate = (u64::from(mode.clock()) * 1_000_000)
                    .checked_div(pixels_per_refresh)
                    .and_then(|refresh_rate| u32::try_from(refresh_rate).ok())
                    .unwrap_or(0);
                displays.push(Display {
                    card: cards.len(),
                    info: DisplayInfo {
                        name: format!("{connector}"),
                        physical_dimensions: connector.size().unwrap_or((0, 0)),
                        resolution: (width, height),
                        refresh_rate,
                    },
                    connector: connector.handle(),
                    crtc,
                    mode: *mode,
                    windows: Vec::new(),
                    visible: None,
                    next_visible: None,
                });
            }

            if displays.len() != num_displays_before {
                cards.push(card);
            }
        }

        Displays {
            cards,
            displays,
            next_window_key: 0,
        }
    }

    /// Returns the list of monitors, from the most to the least preferred. Never changes.
    #[inline]
    pub fn infos_by_preference(&self) -> impl ExactSizeIterator<Item = &DisplayInfo> {
        self.displays.iter().map(|display| &display.info)
    }

    /// For each monitor, in the same order as [`Displays::infos_by_preference`], returns the program
    /// whose window is visible, or `None` if there isn't any. The number is greater for windows that
    /// have been created more recently, and is different for each window.
    pub fn visible_programs_by_preference(
        &self,
    ) -> impl ExactSizeIterator<Item = Option<([u8; 32], u64)>> {
        self.displays.iter().map(|display| {
            display
                .visible_window()
                .map(|window| (window.id.owner, window.key))
        })
    }

    /// Creates a window above all the others, on the monitor with the given index in
    /// [`Displays::infos_by_preference`].
    ///
    /// Returns an error if there is already a window with this identifier, if there is no such
    /// monitor, or if the memory can't be allocated.
    pub fn create_window(
        &mut self,
        id: WindowId,
        display_index: u32,
        buffer_count: NonZero<usize>,
    ) -> Result<NewWindow, io::Error> {
        if self
            .displays
            .iter()
            .flat_map(|display| &display.windows)
            .any(|window| window.id == id && !window.destroyed)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let display = usize::try_from(display_index)
            .ok()
            .and_then(|index| self.displays.get_mut(index))
            .ok_or(io::ErrorKind::NotFound)?;
        let card = &self.cards[display.card];

        let mut buffers = Vec::<Buffer>::with_capacity(buffer_count.get());
        let mut fds = Vec::with_capacity(buffer_count.get());
        let result = (0..buffer_count.get()).try_for_each(|_| {
            let (width, height) = display.info.resolution;
            let memory = card.create_dumb_buffer(
                (width.get(), height.get()),
                drm::buffer::DrmFourcc::Xrgb8888,
                32,
            )?;
            // 24 bits of color out of 32 bits per pixel, which means `DRM_FORMAT_XRGB8888`.
            let framebuffer = match card.add_framebuffer(&memory, 24, 32) {
                Ok(framebuffer) => framebuffer,
                Err(err) => {
                    let _ = card.destroy_dumb_buffer(memory);
                    return Err(err);
                }
            };
            let handle = drm::buffer::Buffer::handle(&memory);
            buffers.push(Buffer {
                memory,
                framebuffer,
                presented: false,
            });
            fds.push(card.buffer_to_prime_fd(handle, drm::CLOEXEC | drm::RDWR)?);
            Ok(())
        });
        if let Err(err) = result {
            for buffer in buffers {
                let _ = card.destroy_framebuffer(buffer.framebuffer);
                let _ = card.destroy_dumb_buffer(buffer.memory);
            }
            return Err(err);
        }

        // All the buffers have the same size, and thus the same pitch.
        let pitch = drm::buffer::Buffer::pitch(&buffers[0].memory);
        display.windows.push(Window {
            id,
            key: self.next_window_key,
            buffers,
            queue: VecDeque::new(),
            last_shown: None,
            destroyed: false,
        });
        self.next_window_key += 1;
        Ok(NewWindow {
            buffers: fds,
            pitch,
        })
    }

    /// Shows the content of a buffer, after the ones of the same window that were presented earlier.
    ///
    /// Returns the buffers that can be written again. Returns an error if the window or the buffer
    /// doesn't exist, or if the buffer has already been presented and hasn't been released yet.
    pub fn present(
        &mut self,
        id: &WindowId,
        buffer_index: u32,
    ) -> Result<Vec<ReleasedBuffer>, InvalidBuffer> {
        let buffer_index = usize::try_from(buffer_index).map_err(|_| InvalidBuffer)?;
        let (display, window) = self
            .displays
            .iter_mut()
            .enumerate()
            .find_map(|(index, display)| {
                display
                    .windows
                    .iter_mut()
                    .find(|window| window.id == *id && !window.destroyed)
                    .map(|window| (index, window))
            })
            .ok_or(InvalidBuffer)?;
        let buffer = window
            .buffers
            .get_mut(buffer_index)
            .filter(|buffer| !buffer.presented)
            .ok_or(InvalidBuffer)?;
        buffer.presented = true;
        window.queue.push_back(buffer_index);
        Ok(self.displays[display].update(&self.cards))
    }

    /// Destroys all the windows for which `filter` returns `true`.
    ///
    /// Returns the buffers of the other windows that can be written again.
    pub fn destroy_windows(
        &mut self,
        mut filter: impl FnMut(&WindowId) -> bool,
    ) -> Vec<ReleasedBuffer> {
        let mut released = Vec::new();
        for display in &mut self.displays {
            for window in &mut display.windows {
                window.destroyed |= filter(&window.id);
            }
            released.extend(display.update(&self.cards));
        }
        released
    }

    /// Returns the file descriptors to watch for reading, in no particular order, alongside with the
    /// value to pass to [`Displays::on_ready`] when they are ready.
    pub fn fds_to_poll_unordered(&self) -> impl Iterator<Item = (usize, i32)> {
        self.cards
            .iter()
            .enumerate()
            .map(|(index, card)| (index, card.0.as_raw_fd()))
    }

    /// Must be called when a file descriptor returned by [`Displays::fds_to_poll_unordered`] is
    /// ready. Never blocks.
    ///
    /// Returns the buffers that can be written again.
    ///
    /// # Panic
    ///
    /// Panics if `card` wasn't returned by [`Displays::fds_to_poll_unordered`].
    pub fn on_ready(&mut self, card: usize) -> Vec<ReleasedBuffer> {
        // An error happens if there is actually nothing to read.
        let Ok(events) = self.cards[card].receive_events() else {
            return Vec::new();
        };
        let mut released = Vec::new();
        for event in events {
            let drm::control::Event::PageFlip(event) = event else {
                continue;
            };
            if let Some(display) = self
                .displays
                .iter_mut()
                .find(|display| display.card == card && display.crtc == event.crtc)
                && let Some(visible) = display.next_visible.take()
            {
                released.extend(display.buffer_shown(visible));
                released.extend(display.update(&self.cards));
            }
        }
        released
    }
}

impl Display {
    /// Returns the window that must be visible, which is the most recent one that has something to
    /// show.
    fn visible_window(&self) -> Option<&Window> {
        self.windows.iter().rev().find(|window| {
            !window.destroyed && (window.last_shown.is_some() || !window.queue.is_empty())
        })
    }

    /// Shows what must be shown on the monitor if it isn't the case yet, and removes the windows that
    /// are destroyed.
    ///
    /// Returns the buffers that can be written again.
    fn update(&mut self, cards: &[Card]) -> Vec<ReleasedBuffer> {
        let card = &cards[self.card];
        let mut released = Vec::new();

        // A graphics card only accepts one change per refresh of the monitor.
        while self.next_visible.is_none() {
            let Some(window) = self.visible_window() else {
                if self.visible.take().is_some()
                    && let Err(err) = card.set_crtc(self.crtc, None, (0, 0), &[], None)
                {
                    println!("Failed to turn off {}: {err}", self.info.name);
                }
                break;
            };

            let buffer = if let Some(buffer) = window.queue.front() {
                *buffer
            } else if let Some(buffer) = window.last_shown
                && self
                    .visible
                    .is_none_or(|visible| visible.window != window.key)
            {
                buffer
            } else {
                break;
            };
            let framebuffer = window.buffers[buffer].framebuffer;
            let next_visible = VisibleBuffer {
                window: window.key,
                buffer,
            };

            if self.visible.is_some()
                && card
                    .page_flip(
                        self.crtc,
                        framebuffer,
                        drm::control::PageFlipFlags::EVENT,
                        None,
                    )
                    .is_ok()
            {
                self.next_visible = Some(next_visible);
            } else {
                // This also turns the monitor on, and takes effect immediately.
                if let Err(err) = card.set_crtc(
                    self.crtc,
                    Some(framebuffer),
                    (0, 0),
                    &[self.connector],
                    Some(self.mode),
                ) {
                    println!("Failed to show an image on {}: {err}", self.info.name);
                }
                released.extend(self.buffer_shown(next_visible));
            }
        }

        for window in self.windows.extract_if(.., |window| {
            window.destroyed
                && [self.visible, self.next_visible]
                    .into_iter()
                    .flatten()
                    .all(|visible| visible.window != window.key)
        }) {
            // An error can't be handled in any way, and only leads to a leak.
            for buffer in window.buffers {
                let _ = card.destroy_framebuffer(buffer.framebuffer);
                let _ = card.destroy_dumb_buffer(buffer.memory);
            }
        }

        released
    }

    /// Must be called when the monitor has started showing the given buffer.
    ///
    /// Returns the buffer of the same window that was shown before it, if any, unless the window is
    /// destroyed.
    fn buffer_shown(&mut self, visible: VisibleBuffer) -> Option<ReleasedBuffer> {
        self.visible = Some(visible);
        // Windows aren't removed as long as one of their buffers is about to be shown.
        let window = self
            .windows
            .iter_mut()
            .find(|window| window.key == visible.window)
            .unwrap_or_else(|| unreachable!());
        window
            .queue
            .pop_front_if(|buffer| *buffer == visible.buffer);
        let previous = window
            .last_shown
            .replace(visible.buffer)
            .filter(|previous| *previous != visible.buffer)?;
        window.buffers[previous].presented = false;
        (!window.destroyed).then(|| ReleasedBuffer {
            window: window.id,
            // Buffers are designated by a `u32` when they are presented.
            buffer: u32::try_from(previous).unwrap_or_else(|_| unreachable!()),
        })
    }
}
