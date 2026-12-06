//! Loading of the kernel modules of the GPU drivers.
//!
//! The GPU drivers are built as kernel modules rather than built into the kernel, so that they
//! probe their device only once the boot partition, which contains their firmware, is mounted.
//! See [`load_gpu_modules`].

use alloc::{string::String, vec::Vec};
use std::path::{Path, PathBuf};

/// Loads the kernel modules of the drivers of the display controllers found on the PCI bus,
/// waits for each of these display controllers to have a DRM render node, then forbids loading
/// any kernel module until the next reboot.
///
/// `modules_directory` must contain `modules.alias`, `modules.dep`, and the `.ko` files at the
/// paths relative to `modules_directory` listed in `modules.dep`. Before loading any module, the
/// kernel is configured to look for firmware files in `firmware_directory`.
///
/// Requires `/sys` and `/proc` to be mounted. Display controllers that no kernel module supports
/// are ignored.
///
/// # Panic
///
/// Panics if configuring the kernel, reading the list of PCI devices or the module files, or
/// loading a module fails, if a module listed in `modules.alias` is missing from `modules.dep`,
/// or if a display controller doesn't get a render node within 5 seconds after its modules have
/// been loaded.
pub fn load_gpu_modules(modules_directory: &Path, firmware_directory: &Path) {
    // From now on, the kernel looks for firmware files in this directory, including for the
    // firmware that drivers load in the background after they have probed.
    if let Err(err) = std::fs::write(
        "/sys/module/firmware_class/parameters/path",
        firmware_directory.as_os_str().as_encoded_bytes(),
    ) {
        panic!("Failed to set the firmware path: {err}");
    }

    // Each line is of the form `alias <pattern> <module name>`.
    let modules_alias = std::fs::read_to_string(modules_directory.join("modules.alias"))
        .unwrap_or_else(|err| panic!("Failed to read modules.alias: {err}"));
    // Each line is of the form `<module path>: <dependency path> <dependency path> ...`, where
    // the dependencies are all the modules that the module depends on, directly or indirectly,
    // in an order such that loading them in reverse order works.
    let modules_dep = std::fs::read_to_string(modules_directory.join("modules.dep"))
        .unwrap_or_else(|err| panic!("Failed to read modules.dep: {err}"));

    // Display controllers found on the PCI bus, with their `modalias`, for example
    // `pci:v00001002d000073BFsv00001458sd00002318bc03sc00i00`. Their `class` file contains for
    // example `0x030000`, where `0x03` designates display controllers.
    let display_controllers = std::fs::read_dir("/sys/bus/pci/devices")
        .unwrap_or_else(|err| panic!("Failed to list the PCI devices: {err}"))
        .filter_map(|entry| {
            let path = entry
                .unwrap_or_else(|err| panic!("Failed to list the PCI devices: {err}"))
                .path();
            let class = std::fs::read_to_string(path.join("class"))
                .unwrap_or_else(|err| panic!("Failed to read {}/class: {err}", path.display()));
            if !class.trim().starts_with("0x03") {
                return None;
            }
            let modalias = std::fs::read_to_string(path.join("modalias"))
                .unwrap_or_else(|err| panic!("Failed to read {}/modalias: {err}", path.display()));
            Some((path, String::from(modalias.trim())))
        })
        .collect::<Vec<(PathBuf, String)>>();

    // Paths, relative to `modules_directory`, of the modules already loaded.
    let mut loaded = hashbrown::HashSet::<&str, fnv::FnvBuildHasher>::default();

    for (device_path, modalias) in &display_controllers {
        // Find the names of the modules whose alias pattern matches the `modalias`. Patterns can
        // contain `*`, which matches any sequence of characters, and `?`, which matches any
        // single character. Several modules can match, for example both `i915` and `xe` for
        // some Intel GPUs, in which case they are all loaded and each driver decides whether it
        // binds to the device.
        let mut module_names = Vec::<&str>::new();
        for line in modules_alias.lines() {
            let mut words = line.split_whitespace();
            let (Some("alias"), Some(pattern), Some(module_name)) =
                (words.next(), words.next(), words.next())
            else {
                continue;
            };

            // Glob matching with backtracking to the last `*`.
            let pattern = pattern.as_bytes();
            let text = modalias.as_bytes();
            let (mut pattern_pos, mut text_pos) = (0, 0);
            let mut last_star: Option<(usize, usize)> = None;
            let matches = loop {
                if text_pos == text.len() {
                    break pattern[pattern_pos..].iter().all(|c| *c == b'*');
                }
                match pattern.get(pattern_pos) {
                    Some(b'*') => {
                        last_star = Some((pattern_pos, text_pos));
                        pattern_pos += 1;
                    }
                    Some(c) if *c == b'?' || *c == text[text_pos] => {
                        pattern_pos += 1;
                        text_pos += 1;
                    }
                    _ => match last_star {
                        Some((star_pattern_pos, star_text_pos)) => {
                            pattern_pos = star_pattern_pos + 1;
                            text_pos = star_text_pos + 1;
                            last_star = Some((star_pattern_pos, star_text_pos + 1));
                        }
                        None => break false,
                    },
                }
            };

            if matches && !module_names.contains(&module_name) {
                module_names.push(module_name);
            }
        }

        if module_names.is_empty() {
            println!(
                "No kernel module for display controller {}",
                device_path.display()
            );
            continue;
        }

        for module_name in module_names {
            // Module names use `_` where file names might use `-`.
            let Some((module_path, dependencies)) = modules_dep.lines().find_map(|line| {
                let (module_path, dependencies) = line.split_once(':')?;
                let file_name = module_path.rsplit('/').next()?.strip_suffix(".ko")?;
                if !file_name
                    .bytes()
                    .map(|c| if c == b'-' { b'_' } else { c })
                    .eq(module_name.bytes())
                {
                    return None;
                }
                Some((module_path, dependencies))
            }) else {
                panic!("Kernel module {module_name} not found in modules.dep");
            };

            for path in dependencies
                .split_whitespace()
                .rev()
                .chain(core::iter::once(module_path))
            {
                if !loaded.insert(path) {
                    continue;
                }

                let file = std::fs::File::open(modules_directory.join(path))
                    .unwrap_or_else(|err| panic!("Failed to open kernel module {path}: {err}"));

                // SAFETY: the file descriptor is valid for the duration of the call, the
                // parameters are a valid NUL-terminated string, and loading a module doesn't
                // affect the memory of this program.
                match unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::finit_module,
                        std::os::fd::AsRawFd::as_raw_fd(&file),
                        c"".as_ptr(),
                        0usize
                    )
                } {
                    Ok(_) | Err(syscalls::Errno::EEXIST) => {}
                    Err(err) => panic!("Failed to load kernel module {path}: {err}"),
                }
            }
        }

        // Most drivers probe their device during `finit_module`, but some do so in the
        // background. Wait for the render node to appear, which is what the rest of the system
        // needs.
        let start = std::time::Instant::now();
        loop {
            let has_render_node = std::fs::read_dir(device_path.join("drm"))
                .into_iter()
                .flatten()
                .any(|entry| {
                    entry.is_ok_and(|entry| {
                        entry.file_name().as_encoded_bytes().starts_with(b"renderD")
                    })
                });
            if has_render_node {
                break;
            }
            if start.elapsed() > core::time::Duration::from_secs(5) {
                panic!(
                    "Timeout while waiting for a render node for {}",
                    device_path.display()
                );
            }
            std::thread::sleep(core::time::Duration::from_millis(50));
        }
    }

    // Nothing can load kernel code from now on until the next reboot, which removes the attack
    // surface that loadable modules introduce.
    if let Err(err) = std::fs::write("/proc/sys/kernel/modules_disabled", "1") {
        panic!("Failed to disable kernel module loading: {err}");
    }
}
