//! Process that loads a Mesa Vulkan driver and runs it on behalf of `init`.
//!
//! `init` is a statically-linked binary, and can thus not load the Vulkan drivers, which are
//! shared libraries. Running the drivers in a separate process also means that a crash of a
//! driver doesn't bring down `init`, which simply restarts the helper.
//!
//! # Usage
//!
//! ```text
//! init-gpu-helper [--pci-address <address>] <driver>...
//! ```
//!
//! Each `<driver>` is the file name of a Vulkan driver (a Mesa ICD), such as
//! `libvulkan_radeon.so`, looked up in the library search path. The drivers are tried in order,
//! and the first one that reports at least one matching physical device is used. If
//! `--pci-address` is passed, for example `--pci-address 0000:03:00.0`, only the physical devices
//! at this PCI address match. Otherwise, all the physical devices match.
//!
//! The Vulkan drivers are loaded directly rather than through the Khronos loader, following the
//! loader-driver interface documented in `LoaderDriverInterface.md` in the Vulkan-Loader
//! repository.
//!
//! File descriptor 3 must be a `SOCK_SEQPACKET` socket connected to `init`. The messages sent
//! over this socket are described in `protocol.cddl`. The helper exits when `init` closes the
//! socket.
//!
//! The process exits with a non-zero status code if no driver reports a matching physical
//! device.

extern crate alloc;

use alloc::{string::String, vec::Vec};
use std::ffi::OsString;

mod protocol {
    interface_bindings::interface_bindings_definitions_only!("protocol.cddl");
}

fn main() {
    let (pci_address, drivers) = {
        let mut pci_address = None::<String>;
        let mut drivers = Vec::<OsString>::new();
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            if arg == "--pci-address" {
                let Some(address) = args.next().and_then(|address| address.into_string().ok())
                else {
                    eprintln!("--pci-address requires a value");
                    std::process::exit(2);
                };
                pci_address = Some(address.to_ascii_lowercase());
            } else {
                drivers.push(arg);
            }
        }
        (pci_address, drivers)
    };

    // SAFETY: file descriptor 3 is, by contract with `init`, a socket that nothing else in this
    // process uses.
    let socket =
        unsafe { <std::os::unix::net::UnixDatagram as std::os::fd::FromRawFd>::from_raw_fd(3) };

    // Try each driver in order. The library and the instance of the driver that is used are
    // kept alive until the process exits.
    let selected = drivers.iter().find_map(|driver| {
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
            .api_version(ash::vk::API_VERSION_1_1);
        // SAFETY: the create info is valid.
        let instance = match unsafe {
            entry.create_instance(
                &ash::vk::InstanceCreateInfo::default().application_info(&application_info),
                None,
            )
        } {
            // SAFETY: nothing created from the instance is alive when the guard is dropped.
            Ok(instance) => core::mem::DropGuard::new(instance, |instance| unsafe {
                instance.destroy_instance(None)
            }),
            Err(err) => {
                eprintln!("{}: failed to create instance: {err}", driver.display());
                return None;
            }
        };

        // SAFETY: the instance is valid.
        let physical_devices =
            unsafe { instance.enumerate_physical_devices() }.unwrap_or_else(|err| {
                eprintln!(
                    "{}: failed to enumerate physical devices: {err}",
                    driver.display()
                );
                Vec::new()
            });

        let mut matching = Vec::<(String, u32, u32)>::new();
        for physical_device in physical_devices {
            // SAFETY: the physical device belongs to the instance.
            let properties = unsafe { instance.get_physical_device_properties(physical_device) };
            let name = properties
                .device_name_as_c_str()
                .map(|name| String::from(name.to_string_lossy()))
                .unwrap_or_default();

            if let Some(pci_address) = &pci_address {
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
                unsafe {
                    instance.get_physical_device_properties2(physical_device, &mut properties2)
                };
                let device_pci_address = format!(
                    "{:04x}:{:02x}:{:02x}.{:x}",
                    pci_bus_info.pci_domain,
                    pci_bus_info.pci_bus,
                    pci_bus_info.pci_device,
                    pci_bus_info.pci_function
                );
                if device_pci_address != *pci_address {
                    continue;
                }
            }

            matching.push((name, properties.vendor_id, properties.device_id));
        }

        if matching.is_empty() {
            eprintln!("{}: no matching physical device", driver.display());
            return None;
        }

        Some((driver, library, instance, matching))
    });

    let Some((driver, _library, _instance, matching)) = selected else {
        eprintln!("No Vulkan driver reports a matching physical device");
        std::process::exit(1);
    };

    let driver_name = driver.to_string_lossy();
    let mut message = Vec::new();
    protocol::protocol::PhysicalDevicesNotification {
        driver: &driver_name,
        devices: matching
            .iter()
            .map(
                |(name, vendor_id, device_id)| protocol::protocol::PhysicalDevice {
                    name,
                    vendor_id: u64::from(*vendor_id),
                    device_id: u64::from(*device_id),
                },
            )
            .collect::<Vec<_>>(),
    }
    .encode_into(|bytes| message.extend_from_slice(bytes));
    if let Err(err) = socket.send(&message) {
        eprintln!("Failed to send message to init: {err}");
        std::process::exit(1);
    }

    // `init` doesn't send any message yet. Wait until it closes the socket.
    // TODO: implement here
    let mut buffer = vec![0u8; 65536];
    loop {
        match socket.recv(&mut buffer) {
            Ok(0) => std::process::exit(0),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => {
                eprintln!("Failed to receive message from init: {err}");
                std::process::exit(1);
            }
        }
    }
}
