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

            // For example `/sys/devices/pci0000:00/0000:03:00.0`.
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
                    // virtio-gpu, whose device is the PCI device that contains the virtio device. No
                    // other virtio device has a render node.
                    // Venus only works if the host exposes the Venus capability set. Otherwise, the
                    // virtual GPU can only display images, which are thus rendered on the CPU.
                    "virtio-pci" => (&["libvulkan_virtio.so", "libvulkan_lvp.so"], false, None),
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
