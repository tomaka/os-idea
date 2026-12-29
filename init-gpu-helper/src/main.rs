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
//! File descriptor 3 must be a `SOCK_STREAM` socket connected to `init`. The messages sent over
//! this socket are described in `protocol.cddl`. The helper exits when `init` closes the socket.

extern crate alloc;

use alloc::{string::String, sync::Arc, vec::Vec};
use std::{
    ffi::OsString,
    io::{Read as _, Write as _},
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
    let mut socket =
        unsafe { <std::os::unix::net::UnixStream as std::os::fd::FromRawFd>::from_raw_fd(3) };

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

    // The responses are sent by a separate thread, as most of them come from the main thread but
    // some of them come from the threads that wait for the GPU.
    let (responses_tx, responses_rx) = mpsc::channel::<vulkan::Response>();
    let mut writer = match socket.try_clone() {
        Ok(writer) => writer,
        Err(err) => {
            eprintln!("Failed to clone the socket connected to init: {err}");
            std::process::exit(1);
        }
    };
    std::thread::spawn(move || {
        while let Ok(response) = responses_rx.recv() {
            let mut message = Vec::from([0; 8]);
            protocol::protocol::Response {
                tag: (),
                id: response.id,
                message: &response.message,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            // `usize` is never larger than 64 bits on supported platforms.
            let length = u64::try_from(message.len() - 8).unwrap_or_else(|_| unreachable!());
            message[..8].copy_from_slice(&length.to_le_bytes());
            if let Err(err) = writer.write_all(&message) {
                eprintln!("Failed to send message to init: {err}");
                std::process::exit(1);
            }
        }
    });

    let mut vulkan = vulkan::Vulkan::new(physical_devices, generation, responses_tx);
    let mut buffer = Vec::new();
    loop {
        let mut length = [0; 8];
        match socket.read_exact(&mut length) {
            Ok(()) => {}
            // `init` has closed the socket, as the program has terminated. The kernel cleans up
            // everything.
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => std::process::exit(0),
            Err(err) => {
                eprintln!("Failed to receive message from init: {err}");
                std::process::exit(1);
            }
        }
        // `init` never sends messages that don't fit in memory, as it holds them in memory itself.
        buffer.resize(
            usize::try_from(u64::from_le_bytes(length)).unwrap_or_else(|_| unreachable!()),
            0,
        );
        if let Err(err) = socket.read_exact(&mut buffer) {
            eprintln!("Failed to receive message from init: {err}");
            std::process::exit(1);
        }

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
        } else {
            eprintln!("Invalid message from init");
            std::process::exit(1);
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
