//! Selection of the Vulkan driver of each GPU.
//!
//! The Vulkan drivers are Mesa ICDs, which are shared libraries loaded directly by
//! `init-gpu-helper` rather than through the Khronos loader. The table in
//! [`gpus_by_preference`] is the only place that decides which driver handles which GPU, which
//! makes the choice deterministic and doesn't require any configuration file.

use alloc::{string::String, vec::Vec};

/// GPU found on the system, alongside with the Vulkan drivers to try for it.
#[derive(Debug, Clone)]
pub struct Gpu {
    /// PCI address of the GPU, for example `0000:03:00.0`, used to check that the Vulkan driver
    /// reports the expected device. `None` if the Vulkan driver doesn't report the PCI address
    /// of the GPU found on the system, which is the case of the virtio-gpu driver (which
    /// reports the GPU of the host) and of the CPU fallback.
    pub pci_address: Option<String>,
    /// File names of the Vulkan drivers to try, in order. The first one that reports a matching
    /// physical device is used.
    pub icds: &'static [&'static str],
}

/// Returns the GPUs that have a DRM render node and whose kernel driver has a corresponding
/// Vulkan driver, from the most to the least preferred.
///
/// Discrete GPUs (`amdgpu` and `nouveau`) are preferred over the others, and then the GPU that
/// was used by the firmware for the boot display is preferred over the others.
///
/// If no such GPU is found, returns a single entry corresponding to lavapipe, which renders on
/// the CPU.
///
/// Requires `/sys` to be mounted. Must be called after the kernel modules of the GPU drivers
/// have been loaded, otherwise the GPUs don't have a render node yet.
pub fn gpus_by_preference() -> Vec<Gpu> {
    // Each entry is `(preference, gpu)`, where a lower preference is better.
    let mut gpus = std::fs::read_dir("/sys/class/drm")
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            if !entry.file_name().as_encoded_bytes().starts_with(b"renderD") {
                return None;
            }

            // For example `/sys/devices/pci0000:00/0000:03:00.0`, or
            // `/sys/devices/pci0000:00/0000:00:02.0/virtio0` for virtio-gpu.
            let device = std::fs::canonicalize(entry.path().join("device")).ok()?;
            let kernel_driver = std::fs::read_link(device.join("driver")).ok()?;
            let kernel_driver = kernel_driver.file_name()?.to_str()?;
            let boot_vga = std::fs::read_to_string(device.join("boot_vga"))
                .is_ok_and(|content| content.trim() == "1");
            let pci_address = device
                .file_name()
                .and_then(|name| name.to_str())
                .map(String::from);

            let (icds, discrete, pci_address): (&'static [&'static str], bool, _) =
                match kernel_driver {
                    "amdgpu" => (&["libvulkan_radeon.so"], true, pci_address),
                    "nouveau" => (&["libvulkan_nouveau.so"], true, pci_address),
                    // ANV supports Gen9 and later, and hasvk Gen7 and Gen8.
                    "i915" | "xe" => (
                        &["libvulkan_intel.so", "libvulkan_intel_hasvk.so"],
                        false,
                        pci_address,
                    ),
                    // Venus. Only works if the host exposes the Venus capability set.
                    "virtio_gpu" => (&["libvulkan_virtio.so"], false, None),
                    _ => {
                        println!(
                            "No Vulkan driver for {} (kernel driver {kernel_driver})",
                            device.display()
                        );
                        return None;
                    }
                };

            let preference = (u8::from(!discrete) << 1) | u8::from(!boot_vga);
            Some((preference, Gpu { pci_address, icds }))
        })
        .collect::<Vec<(u8, Gpu)>>();

    gpus.sort_by_key(|(preference, _)| *preference);

    if gpus.is_empty() {
        gpus.push((
            0,
            Gpu {
                pci_address: None,
                icds: &["libvulkan_lvp.so"],
            },
        ));
    }

    gpus.into_iter().map(|(_, gpu)| gpu).collect::<Vec<_>>()
}

mod helper_protocol {
    interface_bindings::interface_bindings_definitions_only!("../init-gpu-helper/protocol.cddl");
}

/// `init-gpu-helper` process responsible for one GPU. The process is restarted if it crashes.
///
/// The helper is a dynamically-linked executable stored at `/boot/gpu/init-gpu-helper`, and its
/// dynamic loader and shared libraries, including the Vulkan drivers, are in `/boot/gpu/lib`.
/// The dynamic loader is executed directly, so that the path to the dynamic loader written in
/// the executable doesn't need to exist.
pub struct GpuHelper {
    /// GPU the helper is responsible for.
    gpu: Gpu,
    /// The running process and the socket connected to it, or `None` if the helper has been
    /// given up on.
    process: Option<(std::process::Child, std::os::unix::net::UnixDatagram)>,
    /// Number of times the process has been restarted.
    num_restarts: u32,
}

impl GpuHelper {
    /// Starts the helper responsible for the given GPU.
    ///
    /// If starting the process fails, the error is printed and the returned helper is given up
    /// on.
    pub fn spawn(gpu: Gpu) -> Self {
        let mut helper = GpuHelper {
            gpu,
            process: None,
            num_restarts: 0,
        };
        helper.process = helper.start_process();
        helper
    }

    /// Returns the file descriptor of the socket connected to the process, which becomes
    /// readable when [`GpuHelper::process_events`] should be called. Returns `None` if the
    /// helper has been given up on.
    #[inline]
    pub fn socket_fd(&self) -> Option<std::os::fd::RawFd> {
        self.process
            .as_ref()
            .map(|(_, socket)| std::os::fd::AsRawFd::as_raw_fd(socket))
    }

    /// Processes the messages sent by the process, and restarts the process if it has exited.
    /// Never blocks.
    pub fn process_events(&mut self) {
        let mut buffer = alloc::vec![0u8; 65536];
        loop {
            let Some((child, socket)) = &mut self.process else {
                return;
            };

            match socket.recv(&mut buffer) {
                Ok(0) => {}
                Ok(len) => {
                    match helper_protocol::protocol::PhysicalDevicesNotification::decode(
                        &buffer[..len],
                    ) {
                        Ok(notification) => {
                            for device in notification.devices {
                                println!(
                                    "GPU {}: {} with {} (PCI ID {:04x}:{:04x})",
                                    self.gpu
                                        .pci_address
                                        .as_deref()
                                        .unwrap_or("(no PCI address)"),
                                    device.name,
                                    notification.driver,
                                    device.vendor_id,
                                    device.device_id
                                );
                            }
                        }
                        Err(err) => println!("Invalid message from init-gpu-helper: {err:?}"),
                    }
                    continue;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => println!("Failed to receive from init-gpu-helper: {err}"),
            }

            // The socket has been closed or has failed, meaning that the process has exited or
            // is about to.
            let status = child.wait();
            println!(
                "init-gpu-helper for GPU {} has exited: {status:?}",
                self.gpu
                    .pci_address
                    .as_deref()
                    .unwrap_or("(no PCI address)")
            );
            // Exit code 1 means that no driver supports the GPU, in which case restarting is
            // pointless. Also give up after too many crashes.
            // TODO: answer the pending requests with a device-lost error once requests exist
            let unsupported = status.is_ok_and(|status| status.code() == Some(1));
            if unsupported || self.num_restarts >= 5 {
                self.process = None;
                return;
            }
            self.num_restarts += 1;
            self.process = self.start_process();
        }
    }

    /// Starts the process. Returns `None` and prints the error if it fails.
    fn start_process(&self) -> Option<(std::process::Child, std::os::unix::net::UnixDatagram)> {
        // `fds[0]` is kept by `init`, and `fds[1]` is passed to the process.
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid writable buffer of two file descriptors.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::socketpair,
                1usize,               // AF_UNIX
                5usize | 0o2_000_000, // SOCK_SEQPACKET | SOCK_CLOEXEC
                0usize,
                fds.as_mut_ptr()
            )
        } {
            println!("Failed to create socket for init-gpu-helper: {err}");
            return None;
        }
        // SAFETY: the file descriptors have just been created and are owned by nothing else.
        let (ours, theirs) = unsafe {
            (
                <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fds[0]),
                <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fds[1]),
            )
        };
        let theirs_raw = std::os::fd::AsRawFd::as_raw_fd(&theirs);

        let mut command = std::process::Command::new(format!(
            // The name of the musl dynamic loader contains the name of the architecture, which
            // matches `std::env::consts::ARCH` on the architectures that we support.
            "/boot/gpu/lib/ld-musl-{}.so.1",
            std::env::consts::ARCH
        ));
        command
            .args([
                "--library-path",
                "/boot/gpu/lib",
                "/boot/gpu/init-gpu-helper",
            ])
            .env_clear()
            // There is no writable directory where the driver could store its shader cache.
            .env("MESA_SHADER_CACHE_DISABLE", "true")
            .stdin(std::process::Stdio::null());
        if let Some(pci_address) = &self.gpu.pci_address {
            command.args(["--pci-address", pci_address]);
        }
        command.args(self.gpu.icds);
        // SAFETY: the closure only performs system calls that are async-signal-safe.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                // Make the socket available as file descriptor 3, without `FD_CLOEXEC`.
                // `dup3` without flags clears `FD_CLOEXEC` on the new file descriptor, but
                // fails if both file descriptors are equal. `dup3` is used rather than `dup2`,
                // as `dup2` doesn't exist on some architectures such as AArch64.
                let result = if theirs_raw == 3 {
                    syscalls::syscall!(syscalls::Sysno::fcntl, 3usize, 2usize, 0usize) // F_SETFD
                } else {
                    syscalls::syscall!(syscalls::Sysno::dup3, theirs_raw, 3usize, 0usize)
                };
                result
                    .map(|_| ())
                    .map_err(|err| std::io::Error::from_raw_os_error(err.into_raw()))
            })
        };

        let child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                println!("Failed to start init-gpu-helper: {err}");
                return None;
            }
        };
        drop(theirs);

        let socket = std::os::unix::net::UnixDatagram::from(ours);
        if let Err(err) = socket.set_nonblocking(true) {
            println!("Failed to configure socket of init-gpu-helper: {err}");
        }
        Some((child, socket))
    }
}
