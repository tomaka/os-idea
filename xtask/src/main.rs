extern crate alloc;

use core::{num::NonZero, time::Duration};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process,
};

mod bootstrap_nodes;
mod build;
mod build_init;
mod build_init_gpu_helper;
mod build_kernel;
mod build_wasm_programs;
mod cargo;
mod deploy;
mod disk_image;
mod filesystem_uuid;
mod p2p_private_keys;
mod qcow2;
mod scaleway;

#[derive(clap::Parser)]
#[command(about = "Build tooling for the project")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Builds the disk image at `target/image-<target>.img`, or at `target/image-<target>.qcow2`
    /// (without `-qcow2` in `<target>`) for the targets ending with `-qcow2`.
    Build {
        /// Architecture and firmware of the machine that the disk image boots on.
        #[arg(long, value_enum)]
        target: Target,
        /// Path to a file created by `generate-p2p-private-key`, which must contain only one key.
        /// This is the private key of the peer-to-peer server. If not provided, a random key is
        /// generated, and the disk image is different every time it is built.
        #[arg(long)]
        p2p_private_key_path: Option<PathBuf>,
        #[command(flatten)]
        filesystem_coordinator: Option<build_wasm_programs::FilesystemCoordinatorConfig>,
    },
    /// Builds the disk image, then boots it with QEMU. Only for the targets that boot with UEFI.
    Run {
        /// Architecture and firmware of the machine that the disk image boots on. Defaults to
        /// UEFI with the architecture of the machine running this program, if it is supported.
        #[arg(long, value_enum)]
        target: Option<Target>,
        /// Path to the UEFI firmware to use. Auto-detected if not provided.
        #[arg(long)]
        firmware: Option<PathBuf>,
        /// Name or path of the QEMU binary to use. Defaults to `qemu-system-x86_64` or
        /// `qemu-system-aarch64` depending on the target.
        #[arg(long)]
        qemu: Option<PathBuf>,
        /// GPU of the virtual machine.
        #[arg(long, value_enum, default_value_t = Gpu::Framebuffer)]
        gpu: Gpu,
        /// Path to a file created by `generate-p2p-private-key`, which must contain only one key.
        /// This is the private key of the peer-to-peer server. If not provided, a random key is
        /// generated.
        #[arg(long)]
        p2p_private_key_path: Option<PathBuf>,
        #[command(flatten)]
        filesystem_coordinator: Option<build_wasm_programs::FilesystemCoordinatorConfig>,
    },
    /// Runs the nodes listed in `bootstrap-nodes.toml` on Scaleway. Builds one disk image and creates
    /// one Instance per node. The nodes that already exist are replaced one after the other if their
    /// image has changed, and the ones that are no longer in the list are removed. Shows the changes
    /// and asks for confirmation first.
    BootnodesDeployScaleway {
        /// Path to a TOML file containing the `access_key` and `secret_key` of a Scaleway API key,
        /// and the `project_id` of the Scaleway project to use.
        #[arg(long)]
        scaleway_credentials_path: PathBuf,
        /// Path to a file created by `generate-p2p-private-key`, containing the private key of the
        /// peer-to-peer server of each node, in any order. The keys that don't correspond to any
        /// node are ignored.
        #[arg(long)]
        p2p_private_keys_path: PathBuf,
        /// Type of the Instances. If it is different from the previous deployment, all the nodes are
        /// replaced.
        #[arg(long, default_value = "DEV1-S")]
        scaleway_instance_type: String,
        /// Writes the list of changes to the given file, and exits without making them. The file is
        /// empty if there is nothing to change.
        #[arg(long)]
        save_changes_path: Option<PathBuf>,
        /// Path to a file created with `--save-changes-path`. Rather than asking for confirmation,
        /// makes the changes if they are exactly the ones in this file, and fails otherwise.
        #[arg(long, conflicts_with = "save_changes_path")]
        approved_changes_path: Option<PathBuf>,
    },
    /// Removes everything that `bootnodes-deploy-scaleway` has created on Scaleway. Asks for
    /// confirmation first.
    BootnodesDestroyScaleway {
        /// See the same option of `bootnodes-deploy-scaleway`.
        #[arg(long)]
        scaleway_credentials_path: PathBuf,
    },
    /// Generates a private key for the peer-to-peer server, adds it at the end of a file, and prints
    /// the corresponding public key.
    GenerateP2pPrivateKey {
        /// Path of the file. Created if it doesn't exist. Contains one key per line, as 64 lowercase
        /// hexadecimal digits. Lines starting with `#` are ignored.
        path: PathBuf,
    },
}

/// Architecture and firmware that the operating system is built for. See the `--target` option
/// of [`Command::Build`] and [`Command::Run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Target {
    /// x86-64 machines booting with UEFI.
    #[value(name = "x86_64-uefi")]
    X86_64Uefi,
    /// Same as `x86_64-uefi`, but the disk image is in the qcow2 format.
    #[value(name = "x86_64-uefi-qcow2")]
    X86_64UefiQcow2,
    /// AArch64 machines booting with UEFI.
    #[value(name = "aarch64-uefi")]
    Aarch64Uefi,
    /// Same as `aarch64-uefi`, but the disk image is in the qcow2 format.
    #[value(name = "aarch64-uefi-qcow2")]
    Aarch64UefiQcow2,
    /// Raspberry Pi 5 Model B, booting from an SD card or a USB drive.
    #[value(name = "raspberrypi5")]
    RaspberryPi5,
}

impl Target {
    /// Returns the name used for the directories and files that contain the build outputs of this
    /// target. The targets that only differ in the format of the disk image have the same name, so
    /// that they share everything that is built except for the disk image.
    #[inline]
    pub fn name(self) -> &'static str {
        match self {
            Target::X86_64Uefi | Target::X86_64UefiQcow2 => "x86_64-uefi",
            Target::Aarch64Uefi | Target::Aarch64UefiQcow2 => "aarch64-uefi",
            Target::RaspberryPi5 => "raspberrypi5",
        }
    }

    /// Returns the architecture of the processor of the machines.
    #[inline]
    pub fn architecture(self) -> Architecture {
        match self {
            Target::X86_64Uefi | Target::X86_64UefiQcow2 => Architecture::X86_64,
            Target::Aarch64Uefi | Target::Aarch64UefiQcow2 | Target::RaspberryPi5 => {
                Architecture::Aarch64
            }
        }
    }

    /// Returns how the machines load the kernel.
    #[inline]
    pub fn boot_method(self) -> BootMethod {
        match self {
            Target::X86_64Uefi
            | Target::X86_64UefiQcow2
            | Target::Aarch64Uefi
            | Target::Aarch64UefiQcow2 => BootMethod::Uefi,
            Target::RaspberryPi5 => BootMethod::RaspberryPi,
        }
    }

    /// Returns the format of the disk image.
    #[inline]
    pub fn image_format(self) -> ImageFormat {
        match self {
            Target::X86_64Uefi | Target::Aarch64Uefi | Target::RaspberryPi5 => ImageFormat::Raw,
            Target::X86_64UefiQcow2 | Target::Aarch64UefiQcow2 => ImageFormat::Qcow2,
        }
    }

    /// Returns the file names of the device trees that describe the hardware of the machines, as
    /// named by the Linux kernel. The firmware of the machine chooses between them. Empty if it is
    /// the firmware that provides the description of the hardware.
    pub fn device_trees_unordered(self) -> &'static [&'static str] {
        match self {
            Target::X86_64Uefi
            | Target::X86_64UefiQcow2
            | Target::Aarch64Uefi
            | Target::Aarch64UefiQcow2 => &[],
            // The second one is for the boards that have the D0 revision of the processor.
            Target::RaspberryPi5 => &["bcm2712-rpi-5-b.dtb", "bcm2712-d-rpi-5-b.dtb"],
        }
    }
}

/// Architecture of a processor. See [`Target::architecture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    /// 64-bit x86.
    X86_64,
    /// 64-bit ARM.
    Aarch64,
}

/// How a machine loads the kernel. See [`Target::boot_method`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMethod {
    /// The kernel is an EFI executable loaded by a UEFI firmware.
    Uefi,
    /// The kernel is loaded by the firmware of the Raspberry Pis, which is configured by the
    /// `config.txt` file.
    RaspberryPi,
}

/// Format of a disk image. See [`Target::image_format`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// Exact content of the disk.
    Raw,
    /// Format of the virtual disks of QEMU, which many cloud providers can import.
    Qcow2,
}

/// See the `--gpu` option of [`Command::Run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Gpu {
    /// No GPU and no monitor. The Vulkan driver falls back to lavapipe, which renders on the CPU.
    None,
    /// No GPU, but a monitor, which is a window opened by QEMU. Images are shown through the
    /// framebuffer that the UEFI firmware provides. The Vulkan driver falls back to lavapipe, which
    /// renders on the CPU.
    Framebuffer,
    /// virtio-gpu without Vulkan. The monitor is a window opened by QEMU. The Vulkan driver falls
    /// back to lavapipe, which renders on the CPU.
    Virtio,
    /// virtio-gpu with Venus, which forwards Vulkan to the GPU of the host. Requires a QEMU
    /// built with virglrenderer with Venus support, and a host with a working Vulkan driver.
    /// The monitor is a window opened by QEMU.
    /// On macOS, the QEMU of Homebrew doesn't support this, and a patched QEMU must be passed
    /// with `--qemu`.
    Venus,
}

fn main() {
    let cli = <Cli as clap::Parser>::parse();

    let project_root = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(1)
        .unwrap()
        .to_path_buf();

    let target = match cli.command {
        Command::Build { target, .. }
        | Command::Run {
            target: Some(target),
            ..
        } => target,
        Command::Run { target: None, .. } => {
            if cfg!(target_arch = "x86_64") {
                Target::X86_64Uefi
            } else if cfg!(target_arch = "aarch64") {
                Target::Aarch64Uefi
            } else {
                eprintln!(
                    "The architecture of this machine ({}) isn't supported as a target. Please \
                     pass one explicitly with `--target`.",
                    std::env::consts::ARCH
                );
                process::exit(1);
            }
        }
        Command::BootnodesDeployScaleway { .. } => Target::X86_64UefiQcow2,
        Command::BootnodesDestroyScaleway {
            ref scaleway_credentials_path,
        } => {
            let client = open_scaleway(scaleway_credentials_path);
            // The type of the Instances is irrelevant, as none is created.
            run_deployment(&client, "", &[], Confirmation::Ask);
            if let Err(err) = client.object_storage(scaleway::ObjectStorageRequest::DeleteBucket) {
                eprintln!("Error: {err}");
                process::exit(1);
            }
            return;
        }
        Command::GenerateP2pPrivateKey { ref path } => {
            let private_key = rand::random::<[u8; 32]>();
            let public_key = ed25519_dalek::SigningKey::from_bytes(&private_key).verifying_key();
            let public_key = p2p_private_keys::format_key(public_key.as_bytes());

            let mut options = fs::OpenOptions::new();
            options.read(true).append(true).create(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let result = options.open(path).and_then(|mut file| {
                // The last line of the existing content might not be terminated.
                let separator = match io::read_to_string(&file)? {
                    content if content.is_empty() || content.ends_with('\n') => "",
                    _ => "\n",
                };
                let lines = format!(
                    "{separator}# Public key: {public_key}\n{}\n",
                    p2p_private_keys::format_key(&private_key)
                );
                io::Write::write_all(&mut file, lines.as_bytes())
            });
            if let Err(err) = result {
                eprintln!("Failed to write `{}`: {err}", path.display());
                process::exit(1);
            }
            println!("{public_key}");
            return;
        }
    };

    if matches!(cli.command, Command::Run { .. }) && target.boot_method() != BootMethod::Uefi {
        eprintln!(
            "QEMU can't run the disk image of `{name}`. Please use `build --target {name}` instead, \
             then write `target/image-{name}.img` to an SD card.",
            name = target.name()
        );
        process::exit(1);
    }

    let raw_image_path = project_root
        .join("target")
        .join(format!("image-{}.img", target.name()));
    let image_path = match target.image_format() {
        ImageFormat::Raw => raw_image_path.clone(),
        ImageFormat::Qcow2 => raw_image_path.with_extension("qcow2"),
    };

    // Everything that comes from the user is checked before building anything, in order to report
    // errors early.
    let nodes_path = project_root
        .join("bootstrap-nodes")
        .join("bootstrap-nodes.toml");
    let bootstrap_nodes = fs::read_to_string(&nodes_path)
        .map_err(|err| err.to_string())
        .and_then(|source| bootstrap_nodes::parse_by_document_order(&source))
        .unwrap_or_else(|err| {
            eprintln!("Invalid `{}`: {err}", nodes_path.display());
            process::exit(1);
        });
    let scaleway = match &cli.command {
        Command::BootnodesDeployScaleway {
            scaleway_credentials_path,
            scaleway_instance_type,
            ..
        } => {
            if bootstrap_nodes.is_empty() {
                eprintln!(
                    "There is no node in `bootstrap-nodes.toml`. Please use \
                     `bootnodes-destroy-scaleway` in order to remove all the nodes."
                );
                process::exit(1);
            }
            let client = open_scaleway(scaleway_credentials_path);
            if let Err(err) = client.check_instance_type(scaleway_instance_type) {
                eprintln!("Error: {err}");
                process::exit(1);
            }
            Some(client)
        }
        _ => None,
    };

    // For each image to build, the private key of the peer-to-peer server, the UDP port that it
    // listens on, and the path where to write the image.
    let images = match &cli.command {
        Command::Build {
            p2p_private_key_path,
            ..
        }
        | Command::Run {
            p2p_private_key_path,
            ..
        } => {
            let p2p_private_key = match p2p_private_key_path {
                Some(path) => {
                    let [key] = *read_p2p_private_keys(path) else {
                        eprintln!("`{}` must contain exactly one key.", path.display());
                        process::exit(1);
                    };
                    key
                }
                None => rand::random::<[u8; 32]>(),
            };
            // Arbitrary value.
            // TODO: let the user choose the port
            let p2p_udp_port = NonZero::new(7467).unwrap_or_else(|| unreachable!());
            vec![(p2p_private_key, p2p_udp_port, image_path.clone())]
        }
        Command::BootnodesDeployScaleway {
            p2p_private_keys_path,
            ..
        } => {
            let private_keys = read_p2p_private_keys(p2p_private_keys_path);
            let deploy_dir = project_root.join("target").join("deploy");
            fs::create_dir_all(&deploy_dir)
                .unwrap_or_else(|err| panic!("failed to create {}: {err}", deploy_dir.display()));
            bootstrap_nodes
                .iter()
                .map(|node| {
                    let Some(private_key) = private_keys.iter().find(|private_key| {
                        ed25519_dalek::SigningKey::from_bytes(private_key)
                            .verifying_key()
                            .to_bytes()
                            == node.public_key
                    }) else {
                        eprintln!(
                            "None of the private keys corresponds to the public key of the node {}. \
                             The public keys of the private keys that were provided are:",
                            node.ip
                        );
                        for private_key in &private_keys {
                            let public_key =
                                ed25519_dalek::SigningKey::from_bytes(private_key).verifying_key();
                            eprintln!("{}", p2p_private_keys::format_key(public_key.as_bytes()));
                        }
                        process::exit(1);
                    };
                    (*private_key, node.port, deploy_dir.join(format!("{}.qcow2", node.ip)))
                })
                .collect::<Vec<_>>()
        }
        Command::BootnodesDestroyScaleway { .. } | Command::GenerateP2pPrivateKey { .. } => {
            unreachable!()
        }
    };

    let multi = indicatif::MultiProgress::new();

    for (p2p_private_key, p2p_udp_port, image_path) in &images {
        let build::BuildOutput {
            kernel,
            kernel_modules,
            device_trees,
            init,
            init2,
            gpu_helper,
            gpu_libraries,
            firmware: gpu_firmware,
            wasm_programs,
        } = build::build(
            &multi,
            &project_root,
            target,
            *p2p_private_key,
            *p2p_udp_port,
            &bootstrap_nodes,
            !matches!(cli.command, Command::BootnodesDeployScaleway { .. }),
            match &cli.command {
                Command::Build {
                    filesystem_coordinator,
                    ..
                }
                | Command::Run {
                    filesystem_coordinator,
                    ..
                } => filesystem_coordinator.as_ref(),
                _ => None,
            },
        );

        disk_image::build_disk_image(
            &multi,
            target,
            kernel,
            kernel_modules,
            device_trees,
            init,
            init2,
            gpu_helper,
            gpu_libraries,
            gpu_firmware,
            wasm_programs.into_iter(),
            project_root
                .join("target")
                .join("base-image")
                .join(target.name()),
            &raw_image_path,
        )
        .unwrap();

        match target.image_format() {
            ImageFormat::Raw => {}
            ImageFormat::Qcow2 => {
                qcow2::convert_to_qcow2(&multi, &raw_image_path, image_path).unwrap();
            }
        }
    }

    match cli.command {
        Command::Build { .. } => {}
        Command::BootnodesDeployScaleway {
            scaleway_instance_type,
            save_changes_path,
            approved_changes_path,
            ..
        } => {
            let Some(client) = scaleway else {
                unreachable!()
            };
            let nodes = bootstrap_nodes
                .iter()
                .zip(images)
                .map(|(node, (_, _, image_path))| deploy::Node {
                    ip: node.ip,
                    image_path,
                })
                .collect::<Vec<_>>();
            let confirmation = match (save_changes_path, approved_changes_path) {
                (Some(path), _) => Confirmation::Save(path),
                (None, Some(path)) => Confirmation::Approved(path),
                (None, None) => Confirmation::Ask,
            };
            run_deployment(&client, &scaleway_instance_type, &nodes, confirmation);
        }
        Command::BootnodesDestroyScaleway { .. } | Command::GenerateP2pPrivateKey { .. } => {
            unreachable!()
        }
        Command::Run {
            firmware,
            qemu,
            gpu,
            ..
        } => {
            let qemu = qemu.unwrap_or_else(|| match target.architecture() {
                Architecture::X86_64 => PathBuf::from("qemu-system-x86_64"),
                Architecture::Aarch64 => PathBuf::from("qemu-system-aarch64"),
            });
            let firmware = match firmware {
                Some(firmware) => firmware,
                None => {
                    let Some(firmware) = find_firmware(&qemu, target.architecture()) else {
                        eprintln!(
                            "Could not find a UEFI firmware for QEMU. Please pass one with `--firmware`."
                        );
                        process::exit(1);
                    };
                    firmware
                }
            };

            let mut command = process::Command::new(&qemu);
            command
                .arg("-m")
                .arg("1G")
                .arg("-drive")
                .arg(format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    firmware.display()
                ))
                .arg("-drive")
                .arg(format!(
                    "format={},file={}",
                    match target.image_format() {
                        ImageFormat::Raw => "raw",
                        ImageFormat::Qcow2 => "qcow2",
                    },
                    image_path.display()
                ))
                // Network card connected to a virtual network that is emulated by QEMU, which
                // contains a DHCP server and gives access to the network of the host through
                // address translation.
                .args(["-netdev", "user,id=net0"])
                .args(["-device", "virtio-net-pci,netdev=net0"]);
            // `virt` is a machine that doesn't correspond to any real hardware, which is the
            // usual choice for AArch64 virtual machines. Its default CPU is 32-bit only, so a
            // CPU must be chosen explicitly.
            let machine = match target.architecture() {
                Architecture::X86_64 => "q35",
                Architecture::Aarch64 => {
                    command.args(["-cpu", "max"]);
                    // Contrary to `q35`, this machine has no keyboard and no mouse by default.
                    command.args(["-device", "qemu-xhci"]);
                    command.args(["-device", "usb-kbd", "-device", "usb-mouse"]);
                    "virt"
                }
            };
            // By default, QEMU emulates the CPU, which is slow. On macOS, the virtual machine can
            // instead run directly on the CPU of the host if it has the same architecture. QEMU
            // tries the accelerators in order, and emulates the CPU if hardware virtualization isn't
            // available.
            // TODO: use KVM on Linux
            if cfg!(target_os = "macos")
                && match target.architecture() {
                    Architecture::X86_64 => cfg!(target_arch = "x86_64"),
                    Architecture::Aarch64 => cfg!(target_arch = "aarch64"),
                }
            {
                command.args(["-accel", "hvf", "-accel", "tcg"]);
            }
            match gpu {
                Gpu::None => {
                    command.args(["-machine", machine, "-nographic"]);
                }
                Gpu::Framebuffer => {
                    // The console stays on the serial port. QEMU chooses how to open a window.
                    command.args(["-machine", machine, "-serial", "mon:stdio"]);
                    match target.architecture() {
                        Architecture::X86_64 => command.args(["-vga", "std"]),
                        // The firmware for AArch64 doesn't support the emulated VGA cards.
                        Architecture::Aarch64 => command.args(["-device", "ramfb"]),
                    };
                }
                Gpu::Virtio => {
                    // The console stays on the serial port. QEMU chooses how to open a window.
                    command.args([
                        "-machine",
                        machine,
                        "-device",
                        "virtio-gpu-pci",
                        "-vga",
                        "none",
                        "-serial",
                        "mon:stdio",
                    ]);
                }
                Gpu::Venus => {
                    // QEMU only has this device when built with both OpenGL and virglrenderer.
                    // Failing to start QEMU is reported below.
                    if let Ok(output) = process::Command::new(&qemu)
                        .args(["-device", "help"])
                        .output()
                        && !String::from_utf8_lossy(&output.stdout).contains("\"virtio-gpu-gl")
                    {
                        eprintln!(
                            "`{}` doesn't support Venus, as it was built without OpenGL or \
                             without virglrenderer. Please pass a different QEMU with `--qemu`, \
                             or use `--gpu none`.",
                            qemu.display()
                        );
                        if cfg!(target_os = "macos") {
                            eprintln!(
                                "On macOS, the QEMU of Homebrew doesn't support Venus, and a \
                                 patched QEMU is necessary."
                            );
                        }
                        process::exit(1);
                    }

                    // On Linux, the memory of the guest is made shareable with the host, so that
                    // blob resources can be passed to the GPU without a copy. This backend doesn't
                    // exist on other platforms, where QEMU doesn't need shareable memory for Venus.
                    if cfg!(target_os = "linux") {
                        command.args([
                            "-object",
                            "memory-backend-memfd,id=mem1,size=1G",
                            "-machine",
                            &format!("{machine},memory-backend=mem1"),
                        ]);
                    } else {
                        command.args(["-machine", machine]);
                    }

                    // Venus needs blob resources, and a display with OpenGL support. On macOS,
                    // OpenGL is provided by ANGLE, which only supports OpenGL ES. The console
                    // stays on the serial port.
                    // On the other platforms, QEMU must be told how to open a window, as the
                    // default choice has no OpenGL support. SDL is preferred, as QEMU 8.2 with GTK
                    // crashes with `EGL_BAD_ACCESS` on some machines. The QEMU of Homebrew for Linux
                    // only supports GTK.
                    // TODO: verify these options against the QEMU version in use
                    command.args([
                        "-device",
                        "virtio-gpu-gl,hostmem=4G,blob=true,venus=true",
                        "-vga",
                        "none",
                        "-display",
                        if cfg!(target_os = "macos") {
                            "cocoa,gl=es"
                        } else if process::Command::new(&qemu)
                            .args(["-display", "help"])
                            .output()
                            .is_ok_and(|output| {
                                String::from_utf8_lossy(&output.stdout)
                                    .lines()
                                    .any(|line| line.trim() == "sdl")
                            })
                        {
                            "sdl,gl=on"
                        } else {
                            "gtk,gl=on"
                        },
                        "-serial",
                        "mon:stdio",
                    ]);
                }
            }
            let status = command.status();

            match status {
                Ok(status) if status.success() => {}
                Ok(status) => process::exit(status.code().unwrap_or(1)),
                Err(err) => {
                    eprintln!("Failed to start `{}`: {err}", qemu.display());
                    process::exit(1);
                }
            }
        }
    }
}

/// Reads the credentials of Scaleway, and checks that Scaleway accepts them. If something is
/// invalid, prints an error and exits the current process.
fn open_scaleway(credentials_path: &Path) -> scaleway::Client {
    let credentials = fs::read_to_string(credentials_path)
        .map_err(|err| err.to_string())
        .and_then(|source| scaleway::parse_credentials(&source))
        .unwrap_or_else(|err| {
            eprintln!("Invalid `{}`: {err}", credentials_path.display());
            process::exit(1);
        });

    scaleway::Client::new(scaleway::Config {
        credentials,
        api_url: String::from("https://api.scaleway.com"),
        object_storage_url: String::from("https://s3.fr-par.scw.cloud"),
        region: String::from("fr-par"),
        zone: String::from("fr-par-1"),
        poll_interval: Duration::from_secs(3),
    })
    .and_then(|client| {
        client.list_with_tag_unordered(scaleway::Product::Instance, "servers", "")?;
        Ok(client)
    })
    .unwrap_or_else(|err| {
        eprintln!("Failed to access Scaleway: {err}");
        process::exit(1);
    })
}

/// How to decide whether to make the changes found by [`run_deployment`].
enum Confirmation {
    /// Ask the user.
    Ask,
    /// Write the changes to the given file, and don't make them.
    Save(PathBuf),
    /// Make the changes if they are the ones in the given file.
    Approved(PathBuf),
}

/// Makes Scaleway run exactly the given nodes, if this is confirmed. If the changes aren't confirmed
/// or if an error happens, prints a message and exits the current process.
fn run_deployment(
    client: &scaleway::Client,
    instance_type: &str,
    nodes: &[deploy::Node],
    confirmation: Confirmation,
) {
    let plan = match deploy::plan(client, instance_type, nodes) {
        Ok(plan) => plan,
        Err(err) => {
            eprintln!("Error: {err}");
            process::exit(1);
        }
    };
    let changes = plan.to_string();
    if plan.is_empty() {
        println!("Everything is already up to date.");
    } else {
        println!("The following changes are necessary:\n{changes}");
    }

    match confirmation {
        Confirmation::Save(path) => {
            if let Err(err) = fs::write(&path, changes) {
                eprintln!("Failed to write `{}`: {err}", path.display());
                process::exit(1);
            }
            return;
        }
        Confirmation::Approved(path) => match fs::read_to_string(&path) {
            Ok(approved) if approved == changes => {}
            Ok(approved) => {
                eprintln!(
                    "These aren't the changes that have been approved. Nothing has been changed. \
                     The approved changes are:\n{approved}"
                );
                process::exit(1);
            }
            Err(err) => {
                eprintln!("Failed to read `{}`: {err}", path.display());
                process::exit(1);
            }
        },
        Confirmation::Ask if plan.is_empty() => {}
        Confirmation::Ask => {
            println!("Type `yes` to continue:");
            let mut answer = String::new();
            if io::stdin().read_line(&mut answer).is_err() || answer.trim() != "yes" {
                eprintln!("Nothing has been changed.");
                process::exit(1);
            }
        }
    }
    if plan.is_empty() {
        return;
    }

    if let Err(err) = deploy::apply(client, plan) {
        eprintln!("Error: {err}\nRunning the same command again resumes the deployment.");
        process::exit(1);
    }
    println!("Done.");
}

/// Reads a file containing private keys of peer-to-peer servers. If it can't be read or if its content is invalid,
/// prints an error and exits the current process.
fn read_p2p_private_keys(path: &Path) -> Vec<[u8; 32]> {
    fs::read_to_string(path)
        .map_err(|err| err.to_string())
        .and_then(|source| p2p_private_keys::parse_by_document_order(&source))
        .unwrap_or_else(|err| {
            eprintln!("Invalid `{}`: {err}", path.display());
            process::exit(1);
        })
}

/// Tries to find a UEFI firmware file for the given architecture usable by QEMU.
///
/// Looks first in the `share/qemu` directory next to the QEMU binary (which is where Homebrew
/// installs it), then in common Linux distribution locations.
fn find_firmware(qemu: &Path, architecture: Architecture) -> Option<PathBuf> {
    let qemu_path = if qemu.components().count() > 1 {
        Some(qemu.to_path_buf())
    } else {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(qemu))
                .find(|candidate| candidate.is_file())
        })
    };

    let mut candidates = Vec::new();
    if let Some(prefix) = qemu_path
        .and_then(|path| path.canonicalize().ok())
        .and_then(|path| path.ancestors().nth(2).map(Path::to_path_buf))
    {
        candidates.push(prefix.join("share").join("qemu").join(match architecture {
            Architecture::X86_64 => "edk2-x86_64-code.fd",
            Architecture::Aarch64 => "edk2-aarch64-code.fd",
        }));
    }
    // On AArch64, the files used with `-drive if=pflash` must be exactly 64 MiB, which is the
    // case of all the files below but not of for example `/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`.
    let system_candidates: &[&str] = match architecture {
        Architecture::X86_64 => &[
            "/usr/share/qemu/edk2-x86_64-code.fd",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/edk2/x64/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ],
        Architecture::Aarch64 => &[
            "/usr/share/qemu/edk2-aarch64-code.fd",
            "/usr/share/AAVMF/AAVMF_CODE.fd",
            "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
            "/usr/share/edk2/aarch64/QEMU_CODE.fd",
        ],
    };
    candidates.extend(system_candidates.iter().map(PathBuf::from));

    candidates.into_iter().find(|candidate| candidate.is_file())
}
