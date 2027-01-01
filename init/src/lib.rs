extern crate alloc;

use alloc::sync::Arc;
use core::num::NonZero;

mod alloc_cache;
mod alloc_mmap;
mod clock;
mod compiler;
mod display;
mod executor_interface;
mod files_disks;
mod gpu;
mod input;
mod kernel_modules;
mod network;
mod programs;
mod tcp;
pub mod udp;
mod vulkan;
mod wakers;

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
#[derive(Clone, Copy)]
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

/// Entry point of the init program. Starts the programs described in `startup-programs.toml`, which
/// is found on the boot partition, then runs the programs forever.
///
/// The programs run in parallel on all the CPU cores.
///
/// See the documentation of the `startup_programs_document` crate for the format of this file.
///
/// The public key of the init program is different every time it starts.
///
/// # Panic
///
/// Panics if `startup-programs.toml` can't be read or is invalid, or if the threads that run the
/// programs can't be created.
pub fn run() -> ! {
    // By default, a process can only open 1024 file descriptors, or 4096 if it asks for it. This isn't
    // enough, as each TCP connection of each program uses one.
    // The soft and the hard limits. This is the maximum that the kernel allows by default.
    let max_file_descriptors = [1_048_576u64; 2];
    // SAFETY: `max_file_descriptors` is a valid `rlimit64` structure.
    if let Err(err) = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::prlimit64,
            0usize, // The current process.
            7usize, // RLIMIT_NOFILE
            max_file_descriptors.as_ptr(),
            0usize
        )
    } {
        println!("Failed to increase the maximum number of file descriptors: {err}");
    }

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

    // This file only exists on machines that must always have the same address, such as servers.
    // TODO: this file isn't a good solution; find a better way for a machine to have a stable address,
    // for example by accepting all the addresses of the prefix that is routed to it, which requires
    // the `udp` interface to indicate the local address of each datagram
    let ipv6_address = match std::fs::read_to_string("/boot/ipv6-address.txt") {
        Ok(address) => match address.trim().parse::<core::net::Ipv6Addr>() {
            Ok(address) => Some(address),
            Err(err) => {
                println!("Invalid /boot/ipv6-address.txt: {err}");
                None
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            println!("Failed to read /boot/ipv6-address.txt: {err}");
            None
        }
    };
    // Requires `/sys` and `/proc` to be mounted.
    if network::configure(ipv6_address) {
        clock::synchronize();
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

    // The key pair of `init` is randomly generated every time the system starts.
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

    let threads_waker = Arc::new(wakers::ThreadsWaker::new());
    let events_waker =
        Arc::new(wakers::EventsWaker::new().unwrap_or_else(|err| panic!("eventfd2 failed: {err}")));

    // `init` itself is the handler of the interfaces implemented natively.
    let executor = {
        let mut executor_builder = executor::ExecutorBuilder::new();
        executor_builder.set_threads_waker(Arc::clone(&threads_waker).into());
        executor_builder.set_events_waker(Arc::clone(&events_waker).into());
        executor_builder.set_clock(Box::new(move || monotonic_origin.elapsed()));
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
                tcp::bindings::tcp::HASH,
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
        Arc::new(executor_builder.build())
    };

    // Nothing useful can be done without a valid document.
    let startup_programs = std::fs::read_to_string("/boot/startup-programs.toml")
        .unwrap_or_else(|err| panic!("failed to read /boot/startup-programs.toml: {err}"));
    let startup_programs = startup_programs_document::parse(&startup_programs)
        .and_then(|document| document.validate().map(|()| document))
        .unwrap_or_else(|err| {
            panic!(
                "invalid /boot/startup-programs.toml: {}",
                startup_programs_document::Diagnostic {
                    source: &startup_programs,
                    span: err.span.clone(),
                    message: &err,
                }
            )
        });
    // Keys used for the compilation cache. Never written anywhere. The first one is the secret key of a
    // second identity of `init`, and the second one authenticates the content of the cache.
    let [cache_user_secret_key, artifacts_key] = [(); 2].map(|()| {
        let mut key = [0u8; 32];
        // SAFETY: `key` is a valid writable buffer of the given length.
        unsafe { syscalls::syscall!(syscalls::Sysno::getrandom, key.as_mut_ptr(), key.len(), 0) }
            .unwrap_or_else(|err| panic!("getrandom failed: {err}"));
        key
    });
    let mut programs = programs::Programs::new(
        x25519_dalek::PublicKey::from(&secret_key).to_bytes(),
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(cache_user_secret_key))
            .to_bytes(),
        artifacts_key,
        &startup_programs,
    );

    // The programs only run on these threads. The main thread never runs any program, and thus can
    // always answer requests quickly.
    let num_cores = std::thread::available_parallelism().map_or(1, NonZero::get);
    println!("Running the programs on {num_cores} CPU cores");
    for core in 0..num_cores {
        let executor = Arc::clone(&executor);
        let threads_waker = Arc::clone(&threads_waker);
        std::thread::Builder::new()
            .name(format!("programs-{core}"))
            .spawn(move || threads_waker.run_programs(&executor))
            .unwrap_or_else(|err| panic!("failed to create a thread: {err}"));
    }

    // Requests sent on the timer interface and not answered yet, indexed by the moment when
    // they must be answered. The `u64` is a counter that makes keys unique.
    let mut timers =
        alloc::collections::BTreeMap::<(std::time::Instant, u64), ([u8; 32], u32)>::new();
    let mut next_timer_key = 0u64;

    // Arbitrary limit. The programs all share the file descriptors of this process.
    let mut tcp = tcp::Tcp::new(1024);
    let mut udp = udp::Udp::new();
    let mut files_disks = files_disks::FilesDisks::new(
        // It is built from a `String`.
        boot_device.to_str().unwrap_or_else(|_| unreachable!()),
    );
    let mut input_devices = input::devices::Devices::open(monotonic_origin);
    let mut input = input::Input::new(
        displays
            .infos_by_preference()
            .map(|info| info.resolution)
            .collect::<Vec<_>>(),
    );
    let mut vulkan = vulkan::Vulkan::new(gpus, displays);

    let compiler = compiler::Compiler::new(Arc::clone(&events_waker));
    // `true` if `programs.make_progress` must be called.
    let mut programs_changed = true;

    // Event loop. Answers the requests sent on the interfaces implemented natively, and sleeps when
    // there is nothing to do.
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

        // Moment when `wake_timed_out` must be called again, if any.
        let next_timed_out = executor
            .wake_timed_out()
            .and_then(|duration| std::time::Instant::now().checked_add(duration));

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

        // The programs are compiled in the background, as this can take a long time.
        while let Some((start_id, outcome)) = compiler.next_finished() {
            if let Some(response) = programs.prepare_finished(&executor, start_id, outcome) {
                executor.respond_native(
                    &executor_interface::bindings::executor::HASH,
                    &response.requester,
                    response.id,
                    response.message,
                );
            }
            programs_changed = true;
        }
        if core::mem::take(&mut programs_changed) {
            programs.make_progress(&executor);
            while let Some(program) = programs.next_program_to_prepare() {
                compiler.start(program, load_program_from_disk);
            }
        }

        match executor.next_event().unwrap_or(executor::RunOutcome::Idle) {
            // `Ran` is never returned by `next_event`.
            executor::RunOutcome::Ran | executor::RunOutcome::Idle => {
                // Sleep until the executor has an event, until the next timer deadline or the end of
                // the timeout of a thread of a program, until a UDP socket
                // that a request is waiting for has received a datagram, until a TCP connection that a
                // request is waiting for is ready, until a GPU helper has answered a request, until a
                // program has been compiled, until a
                // monitor shows a new image, until the user uses the keyboard or the mouse, or until
                // something has happened on a disk.
                // Mirror of the `timespec` structure: seconds and nanoseconds.
                let timeout = timers
                    .first_key_value()
                    .map(|((deadline, _), _)| *deadline)
                    .into_iter()
                    .chain(next_timed_out)
                    .min()
                    .map(|deadline| {
                        // Some time might have elapsed since `now`.
                        let duration =
                            deadline.saturating_duration_since(std::time::Instant::now());
                        [
                            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
                            i64::from(duration.subsec_nanos()),
                        ]
                    });
                let udp_ports = udp
                    .sockets_to_poll_unordered()
                    .map(|(port, _)| port)
                    .collect::<Vec<_>>();
                let tcp_sockets = tcp.sockets_to_poll_unordered().collect::<Vec<_>>();
                let vulkan_fds = vulkan.fds_to_poll_unordered().collect::<Vec<_>>();
                let input_fds = input_devices.fds_to_poll_unordered().collect::<Vec<_>>();
                let files_disks_fds = files_disks.fds_to_poll_unordered().collect::<Vec<_>>();
                let mut poll_fds = core::iter::once(events_waker.fd())
                    .chain(udp.sockets_to_poll_unordered().map(|(_, fd)| fd))
                    .map(|fd| PollFd {
                        fd,
                        events: 0x1, // POLLIN
                        revents: 0,
                    })
                    .chain(tcp_sockets.iter().map(|socket| PollFd {
                        fd: socket.fd,
                        // POLLIN and POLLOUT
                        events: if socket.readable { 0x1 } else { 0 }
                            | if socket.writable { 0x4 } else { 0 },
                        revents: 0,
                    }))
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
                // The events of the executor are at the start of `poll_fds`. They are followed with the
                // UDP sockets, in the same order as `udp_ports`, which are followed with the TCP sockets, then the file descriptors of the
                // `vulkan` interface, then the ones of the `input` interface, then the ones of the
                // `files-disks` interface.
                let [events_poll_fd, ref poll_fds @ ..] = poll_fds[..] else {
                    unreachable!()
                };
                if events_poll_fd.revents != 0 {
                    events_waker.reset();
                }
                let (udp_poll_fds, poll_fds) = poll_fds.split_at(udp_ports.len());
                let (tcp_poll_fds, poll_fds) = poll_fds.split_at(tcp_sockets.len());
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
                for (socket, poll_fd) in tcp_sockets.into_iter().zip(tcp_poll_fds) {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    for response in tcp.on_ready(&socket.source) {
                        executor.respond_native(
                            &tcp::bindings::tcp::HASH,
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
                programs_changed = true;
                match programs.request(&executor, sender, id, &message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &executor_interface::bindings::executor::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(executor_interface::InvalidMessage) => {
                        println!("Invalid executor request");
                    }
                }
            }
            // The `executor` interface doesn't have any notification.
            // TODO: kill the sender?
            executor::RunOutcome::NativeNotification { interface, .. }
                if interface == executor_interface::bindings::executor::HASH =>
            {
                println!("Invalid notification on the executor interface");
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == executor_interface::bindings::executor::HASH =>
            {
                programs.user_terminated(&executor, &user);
                programs_changed = true;
            }
            executor::RunOutcome::ExternalMessageReady { program } => {
                programs_changed = true;
                for response in programs.on_message_ready(&executor, &program) {
                    executor.respond_native(
                        &executor_interface::bindings::executor::HASH,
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
            } if interface == tcp::bindings::tcp::HASH => {
                match tcp.request(programs.machine_public_key(), sender, id, &message) {
                    Ok(Some(response)) => {
                        executor.respond_native(&tcp::bindings::tcp::HASH, &sender, id, response);
                    }
                    Ok(None) => {}
                    // TODO: kill the sender?
                    Err(tcp::InvalidMessage) => println!("Invalid tcp request"),
                }
            }
            executor::RunOutcome::NativeNotification {
                interface,
                sender,
                message,
            } if interface == tcp::bindings::tcp::HASH => {
                match tcp.notification(sender, &message) {
                    Ok(responses) => {
                        for response in responses {
                            executor.respond_native(
                                &tcp::bindings::tcp::HASH,
                                &response.requester,
                                response.id,
                                response.message,
                            );
                        }
                    }
                    // TODO: kill the sender?
                    Err(tcp::InvalidMessage) => println!("Invalid tcp notification"),
                }
            }
            executor::RunOutcome::NativeUserTerminated { interface, user }
                if interface == tcp::bindings::tcp::HASH =>
            {
                tcp.user_terminated(&user);
            }
            executor::RunOutcome::NativeRequest {
                interface,
                sender,
                id,
                message,
            } if interface == udp::bindings::udp::HASH => {
                match udp.request(programs.machine_public_key(), sender, id, &message) {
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
                match files_disks.request(programs.machine_public_key(), sender, id, message) {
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
            // None of the `test`, `realtime-clock`, and `random` interfaces needs to track its users,
            // and the `executor`, `timer`, `tcp`, `vulkan`, `input`, and `files-disks` interfaces don't
            // need to know when a user connects.
            executor::RunOutcome::NativeUserConnected { .. }
            | executor::RunOutcome::NativeUserTerminated { .. } => {}
            // Can't happen, as only the interfaces above are registered as native.
            executor::RunOutcome::NativeRequest { .. }
            | executor::RunOutcome::NativeNotification { .. } => unreachable!(),
        }
    }
}

/// Reads the Wasm code of the program with the given hash from the boot partition.
fn load_program_from_disk(hash: &[u8; 32]) -> Result<Vec<u8>, compiler::PrepareProgramError> {
    // The programs are stored at the root of the boot partition.
    let mut path = String::from("/boot/");
    for byte in hash {
        path.push_str(&format!("{byte:02x}"));
    }
    path.push_str(".wasm");
    std::fs::read(&path).map_err(|err| {
        println!("Failed to read {path}: {err}");
        if err.kind() == std::io::ErrorKind::OutOfMemory {
            compiler::PrepareProgramError::OutOfMemory
        } else {
            compiler::PrepareProgramError::NotFound
        }
    })
}
