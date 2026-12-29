extern crate alloc;

mod alloc_mmap;
mod clock;
mod display;
mod executor_interface;
mod files_disks;
mod gpu;
mod input;
mod kernel_modules;
mod message_tunneling;
mod network;
pub mod udp;
mod vulkan;

mod random_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
}

mod realtime_clock_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/realtime-clock.cddl");
}

mod timer_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
}

/// Mirror of the `pollfd` structure of the `poll` system call.
#[repr(C)]
struct PollFd {
    /// File descriptor to watch.
    fd: i32,
    /// Events to watch for.
    events: i16,
    /// Events that have happened, written by the kernel.
    revents: i16,
}

// TODO: the `test` interface is temporary, and should eventually be removed
mod test_interface {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/test.cddl");
}

/// Mirror of the `timex` structure of the `adjtimex` system call, on 64-bit platforms.
#[repr(C)]
#[derive(Default)]
struct Timex {
    /// Which fields to apply.
    modes: u32,
    /// Fields that aren't used by this program, from `offset` to `status`.
    _unused1: [i64; 5],
    /// When `modes` contains `ADJ_TAI`, the offset in seconds between TAI and UTC.
    constant: i64,
    /// Fields that aren't used by this program, from `precision` to the end of the structure.
    _unused2: [i64; 19],
}

/// Entry point of the init program. Starts `init2.wasm`, which is found on the boot partition and is
/// expected to start all the other programs through the `executor` interface, then runs the programs
/// forever.
///
/// The public key of the init program is different every time it starts.
pub fn run() -> ! {
    // The programs are stored on the boot partition, which is mounted read-only at `/boot`.
    // In order to find it, mount `sysfs` and `devtmpfs`, then look for the block device whose
    // GPT partition name is `boot`. `/proc` is needed in order to configure the kernel.
    for directory in ["/sys", "/proc", "/boot"] {
        match std::fs::create_dir(directory) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => println!("Failed to create {directory}: {err}"),
        }
    }
    // SAFETY: all the parameters are valid NUL-terminated strings, and mounting these file
    // systems doesn't affect the memory of this program.
    if let Err(err) = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::mount,
            c"sysfs".as_ptr(),
            c"/sys".as_ptr(),
            c"sysfs".as_ptr(),
            0usize,
            0usize
        )
    } {
        println!("Failed to mount /sys: {err}");
    }
    // SAFETY: see above.
    if let Err(err) = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::mount,
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            0usize,
            0usize
        )
    } {
        println!("Failed to mount /proc: {err}");
    }
    // SAFETY: see above.
    if let Err(err) = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::mount,
            c"devtmpfs".as_ptr(),
            c"/dev".as_ptr(),
            c"devtmpfs".as_ptr(),
            0usize,
            0usize
        )
    } {
        println!("Failed to mount /dev: {err}");
    }
    // Requires `/sys` to be mounted.
    if network::configure() {
        clock::synchronize();
    }

    // Storage devices can appear a long time after the kernel has started. As nothing works without
    // the boot partition, it is waited for without any time limit.
    let mut next_message = std::time::Instant::now() + core::time::Duration::from_secs(10);
    let boot_device = loop {
        let boot_device = std::fs::read_dir("/sys/class/block")
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let uevent = std::fs::read_to_string(entry.ok()?.path().join("uevent")).ok()?;
                if !uevent.lines().any(|line| line == "PARTNAME=boot") {
                    return None;
                }
                let device_name = uevent
                    .lines()
                    .find_map(|line| line.strip_prefix("DEVNAME="))?;
                alloc::ffi::CString::new(format!("/dev/{device_name}")).ok()
            })
            .next();
        if let Some(boot_device) = boot_device {
            break boot_device;
        }
        let now = std::time::Instant::now();
        if now >= next_message {
            next_message = now + core::time::Duration::from_secs(10);
            println!("Still waiting for the boot partition");
        }
        std::thread::sleep(core::time::Duration::from_millis(100));
    };
    // SAFETY: all the parameters are valid NUL-terminated strings, and mounting a file system
    // doesn't affect the memory of this program.
    if let Err(err) = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::mount,
            boot_device.as_ptr(),
            c"/boot".as_ptr(),
            c"vfat".as_ptr(), // TODO: don't hardcode?
            1usize,           // MS_RDONLY
            0usize
        )
    } {
        println!("Failed to mount {boot_device:?} at /boot: {err}");
    }

    kernel_modules::load_gpu_modules(
        std::path::Path::new("/boot/modules"),
        std::path::Path::new("/boot/firmware"),
    );
    let gpus = gpu::gpus_by_preference();
    for gpu in &gpus {
        println!(
            "GPU {}: Vulkan drivers {:?}",
            gpu.pci_address.as_deref().unwrap_or("(no PCI address)"),
            gpu.icds
        );
    }
    let displays = display::Displays::open();
    for info in displays.infos_by_preference() {
        println!(
            "Monitor {}: {}x{}",
            info.name, info.resolution.0, info.resolution.1
        );
    }
    // The render nodes only give access to rendering, and are designed to be accessible by
    // unprivileged processes. See the `vulkan` module.
    for entry in std::fs::read_dir("/dev/dri")
        .into_iter()
        .flatten()
        .flatten()
    {
        if entry.file_name().as_encoded_bytes().starts_with(b"renderD")
            && let Err(err) = std::fs::set_permissions(
                entry.path(),
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o666),
            )
        {
            println!(
                "Failed to set the permissions of {}: {err}",
                entry.path().display()
            );
        }
    }

    // The secret key is never written anywhere, and other programs only know the public key.
    let mut secret_key = [0u8; 32];
    // SAFETY: `secret_key` is a valid writable buffer of the given length.
    unsafe {
        syscalls::syscall!(
            syscalls::Sysno::getrandom,
            secret_key.as_mut_ptr(),
            secret_key.len(),
            0
        )
    }
    .unwrap_or_else(|err| panic!("getrandom failed: {err}"));
    let secret_key = x25519_dalek::StaticSecret::from(secret_key);

    println!("Hello world");

    // The kernel considers the offset between TAI and UTC to be 0 until it is set, for example
    // by an NTP client. Set it to its current value, in order for `CLOCK_TAI` to be accurate.
    // TODO: this is only correct as long as no new leap second is announced
    let mut timex = Timex {
        modes: 0x80, // ADJ_TAI
        constant: 37,
        ..Timex::default()
    };
    // SAFETY: `timex` is a valid `timex` structure, and `adjtimex` doesn't keep the pointer.
    if let Err(err) = unsafe { syscalls::syscall!(syscalls::Sysno::adjtimex, &raw mut timex) } {
        println!("Failed to set the TAI offset: {err}");
    }

    // Moment considered as 0 by the monotonic clock of the `timer` interface.
    let monotonic_origin = std::time::Instant::now();

    // `init` itself is the handler of the interfaces implemented natively.
    let executor = {
        let mut executor_builder = executor::ExecutorBuilder::new();
        executor_builder
            .register_native_interface(
                executor_interface::bindings::executor::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                files_disks::bindings::files_disks::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                timer_interface::timer::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                realtime_clock_interface::realtime_clock::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                random_interface::random::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                udp::bindings::udp::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                message_tunneling::bindings::message_tunneling::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                vulkan::bindings::vulkan::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder
            .register_native_interface(
                input::bindings::input::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        // TODO: the `test` interface is temporary, and should eventually be removed
        executor_builder
            .register_native_interface(
                test_interface::test::HASH,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
            )
            .unwrap_or_else(|_| unreachable!());
        executor_builder.build()
    };

    // `init2.wasm` is the only program started by `init` itself. It only has access to the
    // `executor` interface.
    match std::fs::read("/boot/init2.wasm") {
        Ok(mut wasm) => {
            // `init2.wasm` indicates which programs use the interfaces implemented natively, and thus
            // contains the public key of `init`. As this public key isn't known when `init2.wasm` is
            // built, it contains a placeholder instead. The placeholder must be the same as in
            // `xtask`.
            let mut offset = 0;
            while let Some(candidate) = wasm.get_mut(offset..).and_then(|w| w.get_mut(..32)) {
                if candidate == b"<public key of the init program>" {
                    candidate
                        .copy_from_slice(x25519_dalek::PublicKey::from(&secret_key).as_bytes());
                }
                offset += 1;
            }

            if let Err(err) = executor_interface::start_program(
                &executor,
                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
                &wasm,
                &alloc::collections::BTreeMap::from([(
                    executor_interface::bindings::executor::HASH,
                    x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
                )]),
            ) {
                println!("Failed to start /boot/init2.wasm: {err}");
            }
        }
        Err(err) => println!("Failed to read /boot/init2.wasm: {err}"),
    }

    // Requests sent on the timer interface and not answered yet, indexed by the moment when
    // they must be answered. The `u64` is a counter that makes keys unique.
    let mut timers =
        alloc::collections::BTreeMap::<(std::time::Instant, u64), ([u8; 32], u32)>::new();
    let mut next_timer_key = 0u64;

    let mut udp = udp::Udp::new();
    let mut message_tunneling = message_tunneling::MessageTunneling::new();
    let mut files_disks = files_disks::FilesDisks::new();
    let mut input_devices = input::devices::Devices::open(monotonic_origin);
    let mut input = input::Input::new(
        displays
            .infos_by_preference()
            .map(|info| info.resolution)
            .collect::<Vec<_>>(),
    );
    let mut vulkan = vulkan::Vulkan::new(gpus, displays);

    // Event loop. Runs the instances that are ready, answers the requests sent on the
    // interfaces implemented natively, and sleeps when nothing is ready.
    loop {
        let now = std::time::Instant::now();
        while let Some(entry) = timers.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (requester, id) = entry.remove();
            let mut response = Vec::new();
            timer_interface::timer::WakeUpInResponse { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes));
            executor.respond_native(&timer_interface::timer::HASH, &requester, id, response);
        }

        // The visible windows might have changed during the previous iteration.
        for response in input.set_visible_programs(
            u64::try_from(monotonic_origin.elapsed().as_nanos()).unwrap_or(u64::MAX),
            vulkan.displays().visible_programs_by_preference(),
        ) {
            executor.respond_native(
                &input::bindings::input::HASH,
                &response.requester,
                response.id,
                response.message,
            );
        }

        match executor.run() {
            outcome @ (executor::RunOutcome::Ran | executor::RunOutcome::Idle) => {
                // If the executor is idle, sleep until the next timer deadline, until a UDP socket
                // that a request is waiting for has received a datagram, until a GPU helper has
                // answered a request, until a monitor shows a new image, until the user uses the
                // keyboard or the mouse, or until something has happened on a disk. Otherwise, check
                // for the same events without waiting, as the executor might never be idle.
                // Mirror of the `timespec` structure: seconds and nanoseconds.
                let timeout = if let executor::RunOutcome::Ran = outcome {
                    Some([0, 0])
                } else {
                    timers.first_key_value().map(|((deadline, _), _)| {
                        let duration = deadline.saturating_duration_since(now);
                        [
                            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
                            i64::from(duration.subsec_nanos()),
                        ]
                    })
                };
                let udp_ports = udp
                    .sockets_to_poll_unordered()
                    .map(|(port, _)| port)
                    .collect::<Vec<_>>();
                let vulkan_fds = vulkan.fds_to_poll_unordered().collect::<Vec<_>>();
                let input_fds = input_devices.fds_to_poll_unordered().collect::<Vec<_>>();
                let files_disks_fds = files_disks.fds_to_poll_unordered().collect::<Vec<_>>();
                let mut poll_fds = udp
                    .sockets_to_poll_unordered()
                    .map(|(_, fd)| PollFd {
                        fd,
                        events: 0x1, // POLLIN
                        revents: 0,
                    })
                    .chain(vulkan_fds.iter().map(|fd| PollFd {
                        fd: fd.fd,
                        events: if fd.writable { 0x5 } else { 0x1 }, // POLLIN and POLLOUT
                        revents: 0,
                    }))
                    .chain(input_fds.iter().map(|(_, fd)| PollFd {
                        fd: *fd,
                        events: 0x1, // POLLIN
                        revents: 0,
                    }))
                    .chain(files_disks_fds.iter().map(|(_, fd)| PollFd {
                        fd: *fd,
                        events: 0x1, // POLLIN
                        revents: 0,
                    }))
                    .collect::<Vec<_>>();
                if poll_fds.is_empty() && timeout == Some([0, 0]) {
                    continue;
                }
                // SAFETY: `poll_fds` is a valid array of `pollfd` structures of the given
                // length, and the timeout is either null, which means no timeout, or a valid
                // `timespec` structure. The signal mask is null, meaning that it is left
                // unchanged.
                // `ppoll` is used rather than `poll`, as `poll` doesn't exist on some
                // architectures such as AArch64.
                if let Err(err) = unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::ppoll,
                        poll_fds.as_mut_ptr(),
                        poll_fds.len(),
                        timeout
                            .as_ref()
                            .map_or(core::ptr::null(), |timeout| timeout.as_ptr()),
                        0usize,
                        8usize
                    )
                } && err != syscalls::Errno::EINTR
                {
                    println!("ppoll failed: {err}");
                }
                // The UDP sockets are at the start of `poll_fds`, in the same order as
                // `udp_ports`, and are followed with the file descriptors of the `vulkan` interface,
                // then the ones of the `input` interface, then the ones of the `files-disks` interface.
                let (udp_poll_fds, poll_fds) = poll_fds.split_at(udp_ports.len());
                let (vulkan_poll_fds, poll_fds) = poll_fds.split_at(vulkan_fds.len());
                let (input_poll_fds, files_disks_poll_fds) = poll_fds.split_at(input_fds.len());
                for (port, poll_fd) in udp_ports.into_iter().zip(udp_poll_fds) {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    if let Some(response) = udp.on_readable(port) {
                        executor.respond_native(
                            &udp::bindings::udp::HASH,
                            &response.requester,
                            response.id,
                            response.message,
                        );
                    }
                }
                for (fd, poll_fd) in vulkan_fds.into_iter().zip(vulkan_poll_fds) {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    for response in vulkan.on_ready(&fd.source) {
                        executor.respond_native(
                            &vulkan::bindings::vulkan::HASH,
                            &response.requester,
                            response.id,
                            response.message,
                        );
                    }
                }
                for ((source, _), poll_fd) in input_fds.into_iter().zip(input_poll_fds) {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    for response in input.on_device_events(input_devices.on_ready(source)) {
                        executor.respond_native(
                            &input::bindings::input::HASH,
                            &response.requester,
                            response.id,
                            response.message,
                        );
                    }
                }
                for ((source, _), poll_fd) in files_disks_fds.into_iter().zip(files_disks_poll_fds)
                {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    for response in files_disks.on_ready(source) {
                        executor.respond_native(
                            &files_disks::bindings::files_disks::HASH,
                            &response.requester,
                            response.id,
                            response.message,
                        );
                    }
                }
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == executor_interface::bindings::executor::HASH => {
                match executor_interface::bindings::executor::StartRequest::decode(&message) {
                    Ok(executor_interface::bindings::executor::StartRequest(
                        hash,
                        executor_interface::bindings::executor::Interfaces(interfaces),
                    )) => {
                        // The programs are stored at the root of the boot partition.
                        let mut path = String::from("/boot/");
                        for byte in hash {
                            path.push_str(&format!("{byte:02x}"));
                        }
                        path.push_str(".wasm");

                        // TODO: this blocks all the programs while the new one is being compiled
                        let outcome = match std::fs::read(&path) {
                            Ok(wasm) => executor_interface::start_program(
                                &executor,
                                x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
                                &wasm,
                                &interfaces,
                            ),
                            Err(err) if err.kind() == std::io::ErrorKind::OutOfMemory => {
                                Err(executor_interface::StartProgramError::OutOfMemory)
                            }
                            // The request is never answered if the program can't be found.
                            Err(err) => {
                                println!("Failed to read {path}: {err}");
                                continue;
                            }
                        };
                        if let Err(err) = &outcome {
                            println!("Failed to start {path}: {err}");
                        }
                        let mut response = Vec::new();
                        match outcome {
                            Ok(program) => {
                                executor_interface::bindings::executor::ProgramStarted {
                                    tag: (),
                                    program,
                                }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            Err(
                                executor_interface::StartProgramError::OutOfMemory
                                | executor_interface::StartProgramError::Compile(
                                    executor::ModuleBuilderError::Vm(
                                        executor::low_level_vm::Error::Allocation,
                                    ),
                                )
                                | executor_interface::StartProgramError::Instantiate(
                                    executor::InstanceBuilderError::Vm(
                                        executor::low_level_vm::Error::Allocation,
                                    ),
                                ),
                            ) => {
                                executor_interface::bindings::executor::OutOfMemory { tag: () }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            Err(
                                executor_interface::StartProgramError::Compile(_)
                                | executor_interface::StartProgramError::Instantiate(
                                    executor::InstanceBuilderError::Vm(_),
                                ),
                            ) => {
                                executor_interface::bindings::executor::InvalidProgram { tag: () }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            Err(executor_interface::StartProgramError::MissingInterface {
                                interface,
                            }) => {
                                executor_interface::bindings::executor::InterfaceNotBound {
                                    tag: (),
                                    interface,
                                }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            // `MissingInterfaceHandler` happens if the interface is bound to
                            // `init`, but `init` doesn't implement it.
                            Err(executor_interface::StartProgramError::Instantiate(
                                executor::InstanceBuilderError::UnknownInterfaceHandler {
                                    interface,
                                    ..
                                }
                                | executor::InstanceBuilderError::MissingInterfaceHandler {
                                    interface,
                                },
                            )) => {
                                executor_interface::bindings::executor::InvalidInterfaceHandler {
                                    tag: (),
                                    interface,
                                }
                                .encode_into(|bytes| response.extend_from_slice(bytes));
                            }
                            // The interfaces come from a map, and the public key is random.
                            Err(executor_interface::StartProgramError::Instantiate(
                                executor::InstanceBuilderError::DuplicateInterfaceHandler {
                                    ..
                                }
                                | executor::InstanceBuilderError::DuplicatePublicKey,
                            )) => unreachable!(),
                        }
                        executor.respond_native(
                            &executor_interface::bindings::executor::HASH,
                            &sender,
                            id,
                            response,
                        );
                    }
                    // TODO: kill the sender?
                    Err(err) => println!("Invalid executor request: {err:?}"),
                }
            }
            // The `executor` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == executor_interface::bindings::executor::HASH =>
            {
                println!("Invalid notification on the executor interface");
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == udp::bindings::udp::HASH => {
                match udp.request(sender, id, &message) {
                    Ok(Some(response)) => {
                        executor.respond_native(&udp::bindings::udp::HASH, &sender, id, response);
                    }
                    Ok(None) => {}
                    // TODO: kill the sender?
                    Err(udp::InvalidMessage) => println!("Invalid udp request"),
                }
            }
            executor::RunOutcome::NativeNotification {
                interface,
                sender,
                message,
            } if interface == udp::bindings::udp::HASH => {
                match udp.notification(sender, &message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &udp::bindings::udp::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(udp::InvalidMessage) => println!("Invalid udp notification"),
                }
            }
            executor::RunOutcome::NativeUserConnected { interface, user }
                if interface == udp::bindings::udp::HASH =>
            {
                udp.user_connected(user);
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == udp::bindings::udp::HASH =>
            {
                udp.user_terminated(&user);
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == timer_interface::timer::HASH =>
            {
                // External programs can terminate then be registered again with the same public
                // key, in which case they must not receive the responses to their old requests.
                timers.retain(|_, (requester, _)| *requester != user);
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == message_tunneling::bindings::message_tunneling::HASH => {
                match message_tunneling.request(&executor, sender, id, &message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &message_tunneling::bindings::message_tunneling::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(message_tunneling::InvalidMessage) => {
                        println!("Invalid message-tunneling request");
                    }
                }
            }
            // The `message-tunneling` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == message_tunneling::bindings::message_tunneling::HASH =>
            {
                println!("Invalid notification on the message-tunneling interface");
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == message_tunneling::bindings::message_tunneling::HASH =>
            {
                message_tunneling.user_terminated(&executor, &user);
            }
            executor::RunOutcome::ExternalMessageReady { program } => {
                for response in message_tunneling.on_message_ready(&executor, &program) {
                    executor.respond_native(
                        &message_tunneling::bindings::message_tunneling::HASH,
                        &response.requester,
                        response.id,
                        response.message,
                    );
                }
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == timer_interface::timer::HASH => {
                if let Ok(timer_interface::timer::WakeUpInRequest {
                    tag: (),
                    nanoseconds,
                }) = timer_interface::timer::WakeUpInRequest::decode(&message)
                {
                    // A deadline too far in the future to be represented is never reached, and
                    // the request is thus never answered.
                    if let Some(deadline) =
                        now.checked_add(core::time::Duration::from_nanos(nanoseconds))
                    {
                        timers.insert((deadline, next_timer_key), (sender, id));
                        next_timer_key = next_timer_key.wrapping_add(1);
                    }
                } else if let Ok(timer_interface::timer::MonotonicNowRequest { tag: () }) =
                    timer_interface::timer::MonotonicNowRequest::decode(&message)
                {
                    // Saturates after more than 500 years of uptime.
                    let nanoseconds = u64::try_from(
                        std::time::Instant::now()
                            .saturating_duration_since(monotonic_origin)
                            .as_nanos(),
                    )
                    .unwrap_or(u64::MAX);
                    let mut response = Vec::new();
                    timer_interface::timer::MonotonicNowResponse {
                        tag: (),
                        nanoseconds,
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                    executor.respond_native(&timer_interface::timer::HASH, &sender, id, response);
                } else {
                    // TODO: kill the sender?
                    println!("Invalid timer request");
                }
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == realtime_clock_interface::realtime_clock::HASH => {
                match realtime_clock_interface::realtime_clock::RealtimeNowRequest::decode(&message)
                {
                    Ok(realtime_clock_interface::realtime_clock::RealtimeNowRequest {
                        tag: (),
                    }) => {
                        // Mirror of the `timespec` structure: seconds and nanoseconds.
                        let mut timespec = [0i64; 2];
                        // SAFETY: `timespec` is a valid `timespec` structure. 11 is `CLOCK_TAI`.
                        if let Err(err) = unsafe {
                            syscalls::syscall!(
                                syscalls::Sysno::clock_gettime,
                                11usize,
                                timespec.as_mut_ptr()
                            )
                        } {
                            println!("clock_gettime failed: {err}");
                        }
                        // Times before 1970 are reported as 0.
                        let [seconds, nanoseconds] = timespec;
                        let nanoseconds = u64::try_from(seconds)
                            .unwrap_or(0)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(u64::try_from(nanoseconds).unwrap_or(0));
                        let mut response = Vec::new();
                        realtime_clock_interface::realtime_clock::RealtimeNowResponse {
                            tag: (),
                            nanoseconds,
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                        executor.respond_native(
                            &realtime_clock_interface::realtime_clock::HASH,
                            &sender,
                            id,
                            response,
                        );
                    }
                    // TODO: kill the sender?
                    Err(err) => println!("Invalid realtime-clock request: {err:?}"),
                }
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == random_interface::random::HASH => {
                match random_interface::random::GenerateRequest::decode(&message) {
                    Ok(random_interface::random::GenerateRequest { tag: (), length }) => {
                        // The length is at most 65535, as otherwise the decoding fails.
                        let mut data =
                            vec![0u8; usize::try_from(length).unwrap_or_else(|_| unreachable!())];
                        // `getrandom` can return fewer bytes than requested if it is
                        // interrupted by a signal.
                        let mut filled = 0;
                        while let Some(remaining) = data.get_mut(filled..)
                            && !remaining.is_empty()
                        {
                            // SAFETY: `remaining` is a valid writable buffer of the given
                            // length.
                            match unsafe {
                                syscalls::syscall!(
                                    syscalls::Sysno::getrandom,
                                    remaining.as_mut_ptr(),
                                    remaining.len(),
                                    0
                                )
                            } {
                                Ok(written) => filled += written,
                                Err(syscalls::Errno::EINTR) => {}
                                // Can't happen, as the parameters are valid and the kernel
                                // supports this system call.
                                Err(err) => panic!("getrandom failed: {err}"),
                            }
                        }
                        let mut response = Vec::new();
                        random_interface::random::GenerateResponse {
                            tag: (),
                            data: &data,
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                        executor.respond_native(
                            &random_interface::random::HASH,
                            &sender,
                            id,
                            response,
                        );
                    }
                    // TODO: kill the sender?
                    Err(err) => println!("Invalid random request: {err:?}"),
                }
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == vulkan::bindings::vulkan::HASH => {
                if let Some(response) = vulkan.request(sender, id, &message) {
                    executor.respond_native(&vulkan::bindings::vulkan::HASH, &sender, id, response);
                }
            }
            executor::RunOutcome::NativeNotification {
                interface,
                sender,
                message,
            } if interface == vulkan::bindings::vulkan::HASH => {
                vulkan.notification(&sender, &message);
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == vulkan::bindings::vulkan::HASH =>
            {
                vulkan.user_terminated(&user);
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == input::bindings::input::HASH => {
                let now = u64::try_from(monotonic_origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
                match input.request(now, sender, id, &message) {
                    Ok(Some(response)) => {
                        executor.respond_native(
                            &input::bindings::input::HASH,
                            &sender,
                            response.id,
                            response.message,
                        );
                    }
                    Ok(None) => {}
                    // TODO: kill the sender?
                    Err(input::InvalidMessage) => println!("Invalid input request"),
                }
            }
            executor::RunOutcome::NativeNotification {
                interface,
                sender,
                message,
            } if interface == input::bindings::input::HASH => {
                // TODO: kill the sender?
                if let Err(input::InvalidMessage) = input.notification(&sender, &message) {
                    println!("Invalid input notification");
                }
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == input::bindings::input::HASH =>
            {
                input.user_terminated(&user);
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == files_disks::bindings::files_disks::HASH => {
                match files_disks.request(sender, id, message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &files_disks::bindings::files_disks::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(files_disks::InvalidMessage) => println!("Invalid files-disks request"),
                }
            }
            executor::RunOutcome::NativeNotification {
                interface,
                sender,
                message,
            } if interface == files_disks::bindings::files_disks::HASH => {
                match files_disks.notification(&sender, &message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &files_disks::bindings::files_disks::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(files_disks::InvalidMessage) => {
                        println!("Invalid files-disks notification");
                    }
                }
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == files_disks::bindings::files_disks::HASH =>
            {
                files_disks.user_terminated(&user);
            }
            // TODO: the `test` interface is temporary, and should eventually be removed
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == test_interface::test::HASH => {
                match test_interface::test::HelloRequest::decode(&message) {
                    Ok(test_interface::test::HelloRequest(text)) => println!("{text}"),
                    // TODO: kill the sender?
                    Err(err) => println!("Invalid test request: {err:?}"),
                }
                let mut response = Vec::new();
                test_interface::test::HelloResponse {}
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                executor.respond_native(&test_interface::test::HASH, &sender, id, response);
            }
            // The `test` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == test_interface::test::HASH =>
            {
                println!("Invalid notification on the test interface");
            }
            // The `timer` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == timer_interface::timer::HASH =>
            {
                println!("Invalid notification on the timer interface");
            }
            // The `realtime-clock` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == realtime_clock_interface::realtime_clock::HASH =>
            {
                println!("Invalid notification on the realtime-clock interface");
            }
            // The `random` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == random_interface::random::HASH =>
            {
                println!("Invalid notification on the random interface");
            }
            // None of the `executor`, `test`, `realtime-clock`, and `random` interfaces needs to
            // track its users, and the `timer`, `message-tunneling`, `vulkan`, `input`, and
            // `files-disks` interfaces don't need to know when a user connects.
            executor::RunOutcome::NativeUserConnected { .. }
            | executor::RunOutcome::NativeUserTerminated { .. } => {}
            // Can't happen, as only the interfaces above are registered as native.
            executor::RunOutcome::NativeRequest { .. }
            | executor::RunOutcome::NativeNotification { .. } => unreachable!(),
        }
    }
}
