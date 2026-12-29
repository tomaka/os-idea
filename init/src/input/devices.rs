//! Access to the keyboards and mice through the "evdev" interface of the kernel.
//!
//! Each device is a file in `/dev/input`. Devices can be connected and disconnected at any time.
//!
//! The devices that are used here are "grabbed", so that the kernel itself doesn't react to them. It
//! would otherwise for example restart the machine when the user presses Ctrl+Alt+Delete.
// TODO: support touchpads, touchscreens, and gamepads

use alloc::{collections::BTreeSet, string::String, vec::Vec};
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd as _, OwnedFd},
};

/// All the keyboards and mice of the machine.
pub struct Devices {
    /// Devices that are currently opened.
    devices: Vec<Device>,
    /// Value of [`Device::id`] of the next device.
    next_device_id: u64,
    /// inotify instance that is readable when a file is created in `/dev/input`, or `None` if it
    /// couldn't be created.
    new_devices: Option<File>,
    /// Value of `CLOCK_MONOTONIC`, in nanoseconds, that is considered as 0.
    clock_origin: u64,
}

/// See [`Devices::devices`].
struct Device {
    /// Uniquely identifies the device. Never reused.
    id: u64,
    /// Name of the file in `/dev/input`.
    file_name: String,
    /// The file, opened in non-blocking mode.
    file: File,
    /// `true` if the wheel is reported with [`Device::wheel`] in 120ths of a notch, in which case
    /// the events in number of notches must be ignored.
    high_resolution_wheel: bool,
    /// Minimum and maximum horizontal and vertical positions, if the device reports a position rather
    /// than a movement.
    absolute_ranges: Option<[(i32, i32); 2]>,
    /// Horizontal and vertical movement since the last event that was returned.
    movement: [i32; 2],
    /// Last position reported by the device, if [`Device::absolute_ranges`] is `Some`.
    absolute: [i32; 2],
    /// `true` if [`Device::absolute`] has changed since the last event that was returned.
    absolute_changed: bool,
    /// Horizontal and vertical movement of the wheel since the last event that was returned, in
    /// 120ths of a notch.
    wheel: [i32; 2],
    /// `true` if the kernel has discarded events. Everything must be ignored until the next
    /// `SYN_REPORT`.
    events_lost: bool,
}

/// Something that has happened on a device.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Device that the event comes from.
    pub device: u64,
    /// When the event has happened, in nanoseconds since the origin passed to [`Devices::open`].
    pub time: u64,
    /// What has happened.
    pub kind: EventKind,
}

/// See [`Event::kind`].
#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    /// A key or a button is now pressed. Contains a `KEY_*` or `BTN_*` constant of the kernel.
    Pressed(u16),
    /// A key is still pressed, and must be repeated.
    Repeated(u16),
    /// A key or a button is no longer pressed.
    Released(u16),
    /// The device has moved towards the right and towards the bottom.
    Moved([f32; 2]),
    /// The device designates a position on the display. Contains the horizontal and vertical
    /// positions, between 0 and 1.
    MovedTo([f32; 2]),
    /// The wheel has moved towards the right and towards the bottom, in number of notches.
    Scrolled([f32; 2]),
    /// Keys and buttons that are pressed, when some events have been lost. Is empty if the device
    /// has been disconnected.
    PressedList(BTreeSet<u16>),
}

/// What a file descriptor returned by [`Devices::fds_to_poll_unordered`] corresponds to.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FdSource {
    /// Notifications about new devices.
    NewDevices,
    /// Device with this identifier.
    Device(u64),
}

impl Devices {
    /// Opens all the keyboards and mice of the machine.
    ///
    /// `clock_origin` is the moment that is considered as 0 by [`Event::time`].
    ///
    /// Requires `/dev` to be mounted.
    pub fn open(clock_origin: std::time::Instant) -> Self {
        // The directory only exists if there is a device. It must exist in order to be watched.
        if let Err(err) = std::fs::create_dir("/dev/input")
            && err.kind() != io::ErrorKind::AlreadyExists
        {
            println!("Failed to create /dev/input: {err}");
        }
        let new_devices = rustix::fs::inotify::init(
            rustix::fs::inotify::CreateFlags::NONBLOCK | rustix::fs::inotify::CreateFlags::CLOEXEC,
        )
        .and_then(|inotify| {
            rustix::fs::inotify::add_watch(
                &inotify,
                "/dev/input",
                rustix::fs::inotify::WatchFlags::CREATE,
            )?;
            Ok(<File as From<OwnedFd>>::from(inotify))
        })
        .inspect_err(|err| println!("Failed to watch /dev/input: {err}"))
        .ok();

        // `Instant` also uses `CLOCK_MONOTONIC`, but doesn't give access to its value.
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let now = nanoseconds(now.tv_sec, now.tv_nsec);
        let elapsed = u64::try_from(clock_origin.elapsed().as_nanos()).unwrap_or(u64::MAX);

        let mut devices = Devices {
            devices: Vec::new(),
            next_device_id: 0,
            new_devices,
            clock_origin: now.saturating_sub(elapsed),
        };
        devices.open_new_devices();
        devices
    }

    /// Returns the file descriptors to watch for reading, in no particular order, alongside with the
    /// value to pass to [`Devices::on_ready`] when they are ready.
    pub fn fds_to_poll_unordered(&self) -> impl Iterator<Item = (FdSource, i32)> {
        self.devices
            .iter()
            .map(|device| (FdSource::Device(device.id), device.file.as_raw_fd()))
            .chain(
                self.new_devices
                    .iter()
                    .map(|file| (FdSource::NewDevices, file.as_raw_fd())),
            )
    }

    /// Must be called when a file descriptor returned by [`Devices::fds_to_poll_unordered`] is
    /// ready. Never blocks.
    ///
    /// Returns what has happened, from the oldest to the most recent.
    pub fn on_ready(&mut self, source: FdSource) -> Vec<Event> {
        // Aligned to the size of the `input_event` structure, as the kernel only returns entire
        // events.
        let mut buffer = [0u8; 64 * 24];

        let id = match source {
            FdSource::Device(id) => id,
            FdSource::NewDevices => {
                // The content of the notifications is irrelevant.
                while let Some(mut file) = self.new_devices.as_ref()
                    && matches!(io::Read::read(&mut file, &mut buffer), Ok(len) if len != 0)
                {
                }
                self.open_new_devices();
                return Vec::new();
            }
        };

        let Some(index) = self.devices.iter().position(|device| device.id == id) else {
            return Vec::new();
        };
        let device = &mut self.devices[index];
        let len = match io::Read::read(&mut &device.file, &mut buffer) {
            Ok(len) => len,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Vec::new();
            }
            Err(_) => {
                // The device has been disconnected.
                self.devices.remove(index);
                // A new device might already have the same name.
                self.open_new_devices();
                let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
                return Vec::from([Event {
                    device: id,
                    time: nanoseconds(now.tv_sec, now.tv_nsec).saturating_sub(self.clock_origin),
                    kind: EventKind::PressedList(BTreeSet::new()),
                }]);
            }
        };

        let mut events = Vec::new();
        // On 64-bit platforms, an `input_event` contains the time in seconds then microseconds, the
        // type of event, its code, and its value.
        for event in buffer[..len].as_chunks::<24>().0 {
            let [
                s0,
                s1,
                s2,
                s3,
                s4,
                s5,
                s6,
                s7,
                u0,
                u1,
                u2,
                u3,
                u4,
                u5,
                u6,
                u7,
                t0,
                t1,
                c0,
                c1,
                v0,
                v1,
                v2,
                v3,
            ] = *event;
            let time = nanoseconds(
                i64::from_ne_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
                i64::from_ne_bytes([u0, u1, u2, u3, u4, u5, u6, u7]).saturating_mul(1000),
            )
            .saturating_sub(self.clock_origin);
            let code = u16::from_ne_bytes([c0, c1]);
            let value = i32::from_ne_bytes([v0, v1, v2, v3]);
            match (u16::from_ne_bytes([t0, t1]), code) {
                // `SYN_DROPPED`
                (0, 3) => device.events_lost = true,
                // `SYN_REPORT`, which indicates that all the changes that have happened at the same
                // time have been reported.
                (0, 0) => {
                    if device.events_lost {
                        device.events_lost = false;
                        // `EVIOCGKEY`
                        if let Some(pressed) = ioctl_read::<96>(&device.file, 0x18) {
                            events.push(Event {
                                device: id,
                                time,
                                kind: EventKind::PressedList(
                                    (0..0x300)
                                        .filter(|code| has_bit(&pressed, *code))
                                        .collect::<BTreeSet<_>>(),
                                ),
                            });
                        }
                    }
                    let movement = core::mem::take(&mut device.movement);
                    if movement != [0, 0] {
                        events.push(Event {
                            device: id,
                            time,
                            kind: EventKind::Moved(movement.map(to_f32)),
                        });
                    }
                    if let Some(ranges) = device.absolute_ranges
                        && core::mem::take(&mut device.absolute_changed)
                    {
                        events.push(Event {
                            device: id,
                            time,
                            kind: EventKind::MovedTo(core::array::from_fn(|axis| {
                                let (min, max) = ranges[axis];
                                let position = i64::from(device.absolute[axis].clamp(min, max));
                                // `min` is always strictly inferior to `max`.
                                let position = (position - i64::from(min)) * i64::from(u16::MAX)
                                    / (i64::from(max) - i64::from(min));
                                f32::from(
                                    u16::try_from(position).unwrap_or_else(|_| unreachable!()),
                                ) / f32::from(u16::MAX)
                            })),
                        });
                    }
                    let wheel = core::mem::take(&mut device.wheel);
                    if wheel != [0, 0] {
                        events.push(Event {
                            device: id,
                            time,
                            kind: EventKind::Scrolled(wheel.map(|delta| to_f32(delta) / 120.0)),
                        });
                    }
                }
                _ if device.events_lost => {}
                // `EV_KEY`
                (1, code) => events.push(Event {
                    device: id,
                    time,
                    kind: match value {
                        0 => EventKind::Released(code),
                        1 => EventKind::Pressed(code),
                        _ => EventKind::Repeated(code),
                    },
                }),
                // `EV_REL`, with `REL_X` and `REL_Y`
                (2, 0 | 1) => {
                    let movement = &mut device.movement[usize::from(code)];
                    *movement = movement.saturating_add(value);
                }
                // `EV_REL`, with `REL_HWHEEL`, `REL_WHEEL`, `REL_WHEEL_HI_RES`, and
                // `REL_HWHEEL_HI_RES`. Contrary to all the other axes, the vertical ones are
                // positive towards the top.
                (2, 6) if !device.high_resolution_wheel => {
                    device.wheel[0] = device.wheel[0].saturating_add(value.saturating_mul(120));
                }
                (2, 8) if !device.high_resolution_wheel => {
                    device.wheel[1] = device.wheel[1].saturating_sub(value.saturating_mul(120));
                }
                (2, 11) => device.wheel[1] = device.wheel[1].saturating_sub(value),
                (2, 12) => device.wheel[0] = device.wheel[0].saturating_add(value),
                // `EV_ABS`, with `ABS_X` and `ABS_Y`
                (3, 0 | 1) => {
                    device.absolute[usize::from(code)] = value;
                    device.absolute_changed = true;
                }
                _ => {}
            }
        }
        events
    }

    /// Opens the devices that aren't opened yet.
    fn open_new_devices(&mut self) {
        for entry in std::fs::read_dir("/dev/input")
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(file_name) = entry.file_name().into_string() else {
                continue;
            };
            if !file_name.starts_with("event")
                || self
                    .devices
                    .iter()
                    .any(|device| device.file_name == file_name)
            {
                continue;
            }
            let file = match std::os::unix::fs::OpenOptionsExt::custom_flags(
                std::fs::OpenOptions::new().read(true),
                0o4000, // O_NONBLOCK
            )
            .open(entry.path())
            {
                Ok(file) => file,
                Err(err) => {
                    // This is expected if the device has just been disconnected.
                    println!("Failed to open {}: {err}", entry.path().display());
                    continue;
                }
            };

            // `EVIOCGBIT`, which returns the keys, relative axes, and absolute axes of the device. It
            // fails if there is none.
            let keys = ioctl_read::<96>(&file, 0x21).unwrap_or([0; 96]);
            let relative_axes = ioctl_read::<2>(&file, 0x22).unwrap_or([0; 2]);
            let absolute_axes = ioctl_read::<8>(&file, 0x23).unwrap_or([0; 8]);
            let is_keyboard = (0..0x100).any(|code| {
                has_bit(&keys, code) && super::keyboard::key_from_linux(code).is_some()
            });
            let has_left_button = has_bit(&keys, 0x110); // `BTN_LEFT`
            let is_mouse =
                has_left_button && has_bit(&relative_axes, 0) && has_bit(&relative_axes, 1);
            // Virtual machines typically have such a device. The ones that have `BTN_TOOL_FINGER` or
            // `BTN_TOUCH` are touchpads, touchscreens, and drawing tablets.
            let absolute_ranges = if has_left_button
                && has_bit(&absolute_axes, 0)
                && has_bit(&absolute_axes, 1)
                && !has_bit(&keys, 0x145)
                && !has_bit(&keys, 0x14a)
            {
                // `EVIOCGABS`, which returns the current value, the minimum, the maximum, and other
                // fields.
                let axes = [0x40, 0x41].map(|number| {
                    let info = ioctl_read::<24>(&file, number)?;
                    let [value, min, max, ..] = *info.as_chunks::<4>().0 else {
                        unreachable!()
                    };
                    let (min, max) = (i32::from_ne_bytes(min), i32::from_ne_bytes(max));
                    (min < max).then_some((i32::from_ne_bytes(value), (min, max)))
                });
                if let [Some(x), Some(y)] = axes {
                    Some([x, y])
                } else {
                    None
                }
            } else {
                None
            };
            if !is_keyboard && !is_mouse && absolute_ranges.is_none() {
                continue;
            }

            // `EVIOCSCLOCKID`, in order for the times to be the ones of `CLOCK_MONOTONIC`.
            let clock_id = 1i32;
            // SAFETY: the parameter is a pointer to a valid integer.
            if let Err(err) = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::ioctl,
                    file.as_raw_fd(),
                    0x400445a0usize,
                    &raw const clock_id
                )
            } {
                println!("Failed to set the clock of {file_name}: {err}");
            }
            // `EVIOCGRAB`
            // SAFETY: the parameter is an integer.
            if let Err(err) = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::ioctl,
                    file.as_raw_fd(),
                    0x40044590usize,
                    1usize
                )
            } {
                println!("Failed to grab {file_name}: {err}");
            }

            self.devices.push(Device {
                id: self.next_device_id,
                file_name,
                file,
                high_resolution_wheel: has_bit(&relative_axes, 11),
                absolute_ranges: absolute_ranges.map(|axes| axes.map(|(_, range)| range)),
                movement: [0, 0],
                absolute: absolute_ranges.map_or([0, 0], |axes| axes.map(|(value, _)| value)),
                absolute_changed: false,
                wheel: [0, 0],
                events_lost: false,
            });
            self.next_device_id += 1;
        }
    }
}

/// Performs one of the `ioctl`s of evdev that write at most `N` bytes, and whose number is `number`.
/// Returns `None` if it fails.
fn ioctl_read<const N: usize>(file: &File, number: usize) -> Option<[u8; N]> {
    let mut out = [0; N];
    // SAFETY: the request contains the size of `out`, and the kernel doesn't write more than that.
    unsafe {
        syscalls::syscall!(
            syscalls::Sysno::ioctl,
            file.as_raw_fd(),
            (2 << 30) | (N << 16) | (0x45 << 8) | number,
            out.as_mut_ptr()
        )
    }
    .ok()?;
    Some(out)
}

/// Returns `true` if the given bit is set. The bits are ordered from the least significant one of the
/// first byte to the most significant one of the last byte.
fn has_bit(bits: &[u8], bit: u16) -> bool {
    bits.get(usize::from(bit / 8))
        .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
}

/// Converts a time to a number of nanoseconds. Negative values are considered as 0.
fn nanoseconds(seconds: i64, nanoseconds: i64) -> u64 {
    u64::try_from(seconds)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(nanoseconds).unwrap_or(0))
}

/// Converts a movement to a `f32`. Movements that are too large to be realistic are truncated.
fn to_f32(value: i32) -> f32 {
    f32::from(i16::try_from(value).unwrap_or(if value < 0 { i16::MIN } else { i16::MAX }))
}
