//! Process that loads Mesa Vulkan drivers and executes the messages of the `vulkan` interface on
//! behalf of `init`.
//!
//! `init` is a statically-linked binary, and can thus not load the Vulkan drivers, which are
//! shared libraries. `init` starts one helper for each program that uses the `vulkan` interface.
//! This means that a program that crashes a driver, or that manages to corrupt the memory of the
//! process by sending invalid commands, only affects itself.
//!
//! # Usage
//!
//! ```text
//! init-gpu-helper --generation <number> [--gpu [--pci-address <address>] <driver>...]...
//! ```
//!
//! Each `--gpu` corresponds to a GPU of the system, from the most to the least preferred.
//!
//! Each `<driver>` is the file name of a Vulkan driver (a Mesa ICD), such as
//! `libvulkan_radeon.so`, looked up in the library search path. The drivers are tried in order,
//! and the first one that reports at least one matching physical device is used. If
//! `--pci-address` is passed, for example `--pci-address 0000:03:00.0`, only the physical devices
//! at this PCI address match. Otherwise, all the physical devices match. If no driver reports a
//! matching physical device, the GPU is ignored.
//!
//! `--generation` is a number that must be greater than the ones passed to the helpers that were
//! previously started for the same program. It makes it possible to recognize the objects that the
//! program had created with these helpers.
//!
//! The Vulkan drivers are loaded directly rather than through the Khronos loader, following the
//! loader-driver interface documented in `LoaderDriverInterface.md` in the Vulkan-Loader
//! repository.
//!
//! The helper has no access to the monitors. When a program displays something, the helper writes the
//! images to buffers that `init` has allocated, and asks `init` to show them.
//!
//! File descriptor 3 must be a `SOCK_STREAM` socket connected to `init`. The messages sent over
//! this socket are described in `protocol.cddl`. The helper exits when `init` closes the socket.

extern crate alloc;

use alloc::{collections::VecDeque, string::String, sync::Arc, vec::Vec};
use core::mem::MaybeUninit;
use std::{
    ffi::OsString,
    io::{IoSliceMut, Write as _},
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::mpsc,
};

mod vulkan;

mod protocol {
    interface_bindings::interface_bindings_definitions_only!("protocol.cddl");
}

fn main() {
    let (generation, gpus) = {
        let mut generation = None::<u32>;
        let mut gpus = Vec::<(Option<String>, Vec<OsString>)>::new();
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            if arg == "--generation" {
                generation = args
                    .next()
                    .and_then(|generation| generation.to_str()?.parse::<u32>().ok());
            } else if arg == "--gpu" {
                gpus.push((None, Vec::new()));
            } else {
                let Some((pci_address, drivers)) = gpus.last_mut() else {
                    eprintln!("unexpected argument: {}", arg.display());
                    std::process::exit(2);
                };
                if arg == "--pci-address" {
                    let Some(address) = args.next().and_then(|address| address.into_string().ok())
                    else {
                        eprintln!("--pci-address requires a value");
                        std::process::exit(2);
                    };
                    *pci_address = Some(address.to_ascii_lowercase());
                } else {
                    drivers.push(arg);
                }
            }
        }
        let Some(generation) = generation else {
            eprintln!("--generation is missing or invalid");
            std::process::exit(2);
        };
        (generation, gpus)
    };

    // SAFETY: file descriptor 3 is, by contract with `init`, a socket that nothing else in this
    // process uses.
    let socket = unsafe { <UnixStream as std::os::fd::FromRawFd>::from_raw_fd(3) };

    // For each GPU, try each driver in order.
    let physical_devices = gpus
        .iter()
        .flat_map(|(pci_address, drivers)| {
            drivers
                .iter()
                .find_map(|driver| load_driver(driver, pci_address.as_deref()))
                .unwrap_or_default()
        })
        .collect::<Vec<_>>();

    // The messages are sent by a separate thread, as most of them come from the main thread but
    // some of them come from the threads that wait for the GPU.
    let (events_tx, events_rx) = mpsc::channel::<vulkan::Event>();
    let mut writer = match socket.try_clone() {
        Ok(writer) => writer,
        Err(err) => {
            eprintln!("Failed to clone the socket connected to init: {err}");
            std::process::exit(1);
        }
    };
    std::thread::spawn(move || {
        while let Ok(event) = events_rx.recv() {
            let mut message = Vec::from([0; 8]);
            match event {
                vulkan::Event::Response(response) => protocol::protocol::Response {
                    tag: (),
                    id: response.id,
                    message: &response.message,
                }
                .encode_into(|bytes| message.extend_from_slice(bytes)),
                vulkan::Event::CreateWindow {
                    window,
                    display,
                    buffer_count,
                } => protocol::protocol::CreateWindow {
                    tag: (),
                    window,
                    display,
                    buffer_count: u64::from(buffer_count),
                }
                .encode_into(|bytes| message.extend_from_slice(bytes)),
                vulkan::Event::Present { window, buffer } => protocol::protocol::Present {
                    tag: (),
                    window,
                    buffer,
                }
                .encode_into(|bytes| message.extend_from_slice(bytes)),
                vulkan::Event::DestroyWindow { window } => {
                    protocol::protocol::DestroyWindow { tag: (), window }
                        .encode_into(|bytes| message.extend_from_slice(bytes));
                }
            }
            // `usize` is never larger than 64 bits on supported platforms.
            let length = u64::try_from(message.len() - 8).unwrap_or_else(|_| unreachable!());
            message[..8].copy_from_slice(&length.to_le_bytes());
            if let Err(err) = writer.write_all(&message) {
                eprintln!("Failed to send message to init: {err}");
                std::process::exit(1);
            }
        }
    });

    let mut buffer = Vec::new();
    // File descriptors received from `init` and that don't belong to a message yet.
    let mut fds = VecDeque::new();

    // The first message contains the list of displays.
    receive_message(&socket, &mut buffer, &mut fds);
    let Ok(protocol::protocol::Displays { tag: (), displays }) =
        protocol::protocol::Displays::decode(&buffer)
    else {
        eprintln!("Invalid message from init");
        std::process::exit(1);
    };
    let displays = displays
        .into_iter()
        .map(|display| vulkan::Display {
            name: String::from(display.name),
            physical_dimensions: (display.physical_width, display.physical_height),
            resolution: (display.width, display.height),
            refresh_rate: display.refresh_rate,
        })
        .collect::<Vec<_>>();

    let mut vulkan = vulkan::Vulkan::new(physical_devices, displays, generation, events_tx);
    loop {
        receive_message(&socket, &mut buffer, &mut fds);

        // TODO: kill the program if its message is invalid?
        if let Ok(protocol::protocol::Request {
            tag: (),
            id,
            message,
        }) = protocol::protocol::Request::decode(&buffer)
        {
            if let Err(vulkan::InvalidMessage) = vulkan.request(id, message) {
                eprintln!("Invalid vulkan request");
            }
        } else if let Ok(protocol::protocol::Notification { tag: (), message }) =
            protocol::protocol::Notification::decode(&buffer)
        {
            if let Err(vulkan::InvalidMessage) = vulkan.notification(message) {
                eprintln!("Invalid vulkan notification");
            }
        } else if let Ok(protocol::protocol::BufferReleased {
            tag: (),
            window,
            buffer,
        }) = protocol::protocol::BufferReleased::decode(&buffer)
        {
            vulkan.buffer_released(window, buffer);
        } else if let Ok(protocol::protocol::WindowCreated {
            tag: (),
            window,
            pitch,
        }) = protocol::protocol::WindowCreated::decode(&buffer)
        {
            // The file descriptors are received at the same time as the start of the message, and no
            // other message has file descriptors. As the next message hasn't been read yet, all of
            // them belong to this message.
            vulkan.window_created(window, pitch, fds.drain(..).collect::<Vec<_>>());
        } else if let Ok(protocol::protocol::WindowCreationFailed { tag: (), window }) =
            protocol::protocol::WindowCreationFailed::decode(&buffer)
        {
            vulkan.window_creation_failed(window);
        } else {
            eprintln!("Invalid message from init");
            std::process::exit(1);
        }
    }
}

/// Waits for the next message from `init`, and writes it to `message`, whose previous content is
/// overwritten. The file descriptors that are received are added to the back of `fds`.
///
/// Exits the process if the socket is closed or if an error happens.
fn receive_message(socket: &UnixStream, message: &mut Vec<u8>, fds: &mut VecDeque<OwnedFd>) {
    // The message is preceded with its length.
    let mut length_received = false;
    message.clear();
    message.resize(8, 0);
    let mut received = 0;
    loop {
        if received == message.len() {
            if length_received {
                return;
            }
            length_received = true;
            // `init` never sends messages that don't fit in memory, as it holds them in memory
            // itself.
            let message_length = message
                .first_chunk::<8>()
                .and_then(|bytes| usize::try_from(u64::from_le_bytes(*bytes)).ok())
                .unwrap_or_else(|| unreachable!());
            message.resize(message_length, 0);
            received = 0;
            continue;
        }

        // `init` never sends more than 8 file descriptors at once.
        let mut control = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut control);
        match rustix::net::recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut message[received..])],
            &mut control,
            rustix::net::RecvFlags::CMSG_CLOEXEC,
        ) {
            // `init` has closed the socket, as the program has terminated. The kernel cleans up
            // everything.
            Ok(result) if result.bytes == 0 => std::process::exit(0),
            Ok(result) => {
                received += result.bytes;
                fds.extend(
                    control
                        .drain()
                        .filter_map(|control_message| match control_message {
                            rustix::net::RecvAncillaryMessage::ScmRights(fds) => Some(fds),
                            _ => None,
                        })
                        .flatten(),
                );
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => {
                eprintln!("Failed to receive message from init: {err}");
                std::process::exit(1);
            }
        }
    }
}

/// Loads a Vulkan driver, and returns its physical devices, or only the ones at the given PCI
/// address if any.
///
/// Returns `None` and prints the reason if the driver can't be loaded or doesn't have any matching
/// physical device.
fn load_driver(
    driver: &OsString,
    pci_address: Option<&str>,
) -> Option<Vec<vulkan::PhysicalDevice>> {
    // SAFETY: loading a Vulkan driver runs its initialization routines, which are trusted.
    let library = match unsafe { libloading::Library::new(driver) } {
        Ok(library) => library,
        Err(err) => {
            eprintln!("{}: failed to load: {err}", driver.display());
            return None;
        }
    };

    // Negotiate the version of the loader-driver interface. The value passed is the
    // highest version that we support, and the driver overwrites it with the version that
    // it uses. Versions 5 and later guarantee that the driver supports the `apiVersion`
    // passed when creating an instance.
    // SAFETY: the signature matches the one documented in `LoaderDriverInterface.md`.
    let negotiate = match unsafe {
        library.get::<unsafe extern "system" fn(*mut u32) -> ash::vk::Result>(
            b"vk_icdNegotiateLoaderICDInterfaceVersion\0",
        )
    } {
        Ok(negotiate) => negotiate,
        Err(err) => {
            eprintln!("{}: not a Vulkan driver: {err}", driver.display());
            return None;
        }
    };
    let mut interface_version = 7u32;
    // SAFETY: the pointer is valid for the duration of the call.
    let result = unsafe { negotiate(&mut interface_version) };
    if result != ash::vk::Result::SUCCESS || interface_version < 5 {
        eprintln!(
            "{}: unsupported loader-driver interface (result {result:?}, version \
             {interface_version})",
            driver.display()
        );
        return None;
    }

    // SAFETY: the signature matches the one documented in `LoaderDriverInterface.md`.
    let get_instance_proc_addr = match unsafe {
        library.get::<ash::vk::PFN_vkGetInstanceProcAddr>(b"vk_icdGetInstanceProcAddr\0")
    } {
        Ok(function) => *function,
        Err(err) => {
            eprintln!("{}: not a Vulkan driver: {err}", driver.display());
            return None;
        }
    };

    // SAFETY: `get_instance_proc_addr` is a valid `vkGetInstanceProcAddr`, and stays valid
    // as long as `library` is alive.
    let entry = unsafe {
        ash::Entry::from_static_fn(ash::StaticFn {
            get_instance_proc_addr,
        })
    };
    let application_info = ash::vk::ApplicationInfo::default()
        .application_name(c"init-gpu-helper")
        .api_version(ash::vk::API_VERSION_1_3);
    // SAFETY: the create info is valid.
    let instance = match unsafe {
        entry.create_instance(
            &ash::vk::InstanceCreateInfo::default().application_info(&application_info),
            None,
        )
    } {
        Ok(instance) => instance,
        Err(err) => {
            eprintln!("{}: failed to create instance: {err}", driver.display());
            return None;
        }
    };
    // From now on, the instance is destroyed automatically.
    let instance_owner = Arc::new(vulkan::objects::Instance {
        instance,
        _library: library,
    });
    let instance = &instance_owner.instance;

    // SAFETY: the instance is valid.
    let physical_devices = unsafe { instance.enumerate_physical_devices() }.unwrap_or_else(|err| {
        eprintln!(
            "{}: failed to enumerate physical devices: {err}",
            driver.display()
        );
        Vec::new()
    });

    let mut matching = Vec::new();
    for physical_device in physical_devices {
        // SAFETY: the physical device belongs to the instance.
        let properties = unsafe { instance.get_physical_device_properties(physical_device) };
        let name = properties
            .device_name_as_c_str()
            .map(|name| String::from(name.to_string_lossy()))
            .unwrap_or_default();

        if let Some(pci_address) = pci_address {
            // SAFETY: the physical device belongs to the instance.
            let has_pci_bus_info =
                unsafe { instance.enumerate_device_extension_properties(physical_device) }
                    .unwrap_or_default()
                    .iter()
                    .any(|extension| {
                        extension.extension_name_as_c_str() == Ok(ash::ext::pci_bus_info::NAME)
                    });
            if !has_pci_bus_info {
                eprintln!(
                    "{}: {name} doesn't report its PCI address",
                    driver.display()
                );
                continue;
            }

            let mut pci_bus_info = ash::vk::PhysicalDevicePCIBusInfoPropertiesEXT::default();
            let mut properties2 =
                ash::vk::PhysicalDeviceProperties2::default().push_next(&mut pci_bus_info);
            // SAFETY: the physical device belongs to the instance, and the structures are
            // valid.
            unsafe { instance.get_physical_device_properties2(physical_device, &mut properties2) };
            let device_pci_address = format!(
                "{:04x}:{:02x}:{:02x}.{:x}",
                pci_bus_info.pci_domain,
                pci_bus_info.pci_bus,
                pci_bus_info.pci_device,
                pci_bus_info.pci_function
            );
            if device_pci_address != pci_address {
                continue;
            }
        }

        if properties.api_version < ash::vk::API_VERSION_1_3 {
            eprintln!("{}: {name} doesn't support Vulkan 1.3", driver.display());
            continue;
        }

        println!("{}: using {name}", driver.display());
        matching.push(vulkan::PhysicalDevice {
            instance: instance_owner.clone(),
            physical_device,
        });
    }

    if matching.is_empty() {
        eprintln!("{}: no matching physical device", driver.display());
        return None;
    }

    Some(matching)
}
