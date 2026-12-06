use std::{
    path::{Path, PathBuf},
    process,
};

mod build;
mod build_init;
mod build_init_gpu_helper;
mod build_kernel;
mod build_wasm_programs;
mod cargo;
mod disk_image;

#[derive(clap::Parser)]
#[command(about = "Build tooling for the project")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Builds the disk image at `target/image.img`.
    Build,
    /// Builds the disk image, then boots it with QEMU.
    Run {
        /// Path to the UEFI firmware (OVMF) to use. Auto-detected if not provided.
        #[arg(long)]
        firmware: Option<PathBuf>,
        /// Name or path of the QEMU binary to use.
        #[arg(long, default_value = "qemu-system-x86_64")]
        qemu: PathBuf,
        /// GPU of the virtual machine.
        #[arg(long, value_enum, default_value_t = Gpu::None)]
        gpu: Gpu,
    },
}

/// See the `--gpu` option of [`Command::Run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Gpu {
    /// No GPU. The Vulkan driver falls back to lavapipe, which renders on the CPU.
    None,
    /// virtio-gpu with Venus, which forwards Vulkan to the GPU of the host. Requires a QEMU
    /// built with virglrenderer with Venus support, and a host with a working Vulkan driver.
    Venus,
}

fn main() {
    let cli = <Cli as clap::Parser>::parse();

    let project_root = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(1)
        .unwrap()
        .to_path_buf();

    let image_path = project_root.join("target").join("image.img");

    let multi = indicatif::MultiProgress::new();

    let build::BuildOutput {
        bzimage,
        kernel_modules,
        init,
        gpu,
        firmware: gpu_firmware,
        wasm_programs,
    } = build::build(&multi, &project_root);

    disk_image::build_disk_image(
        &multi,
        bzimage,
        kernel_modules,
        init,
        gpu,
        gpu_firmware,
        wasm_programs.into_iter(),
        &image_path,
    )
    .unwrap();

    match cli.command {
        Command::Build => {}
        Command::Run {
            firmware,
            qemu,
            gpu,
        } => {
            let firmware = match firmware {
                Some(firmware) => firmware,
                None => {
                    let Some(firmware) = find_firmware(&qemu) else {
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
                .arg(format!("format=raw,file={}", image_path.display()));
            match gpu {
                Gpu::None => {
                    command.args(["-machine", "q35", "-nographic"]);
                }
                Gpu::Venus => {
                    // Venus needs blob resources, which need the memory of the guest to be
                    // shareable with the host, and a display with OpenGL support. The console
                    // stays on the serial port.
                    // TODO: verify these options against the QEMU version in use
                    command.args([
                        "-object",
                        "memory-backend-memfd,id=mem1,size=1G",
                        "-machine",
                        "q35,memory-backend=mem1",
                        "-device",
                        "virtio-gpu-gl,hostmem=4G,blob=true,venus=true",
                        "-vga",
                        "none",
                        "-display",
                        "egl-headless",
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

/// Tries to find an x86_64 UEFI firmware file usable by QEMU.
///
/// Looks first in the `share/qemu` directory next to the QEMU binary (which is where Homebrew
/// installs it), then in common Linux distribution locations.
fn find_firmware(qemu: &Path) -> Option<PathBuf> {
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
        candidates.push(
            prefix
                .join("share")
                .join("qemu")
                .join("edk2-x86_64-code.fd"),
        );
    }
    candidates.extend(
        [
            "/usr/share/qemu/edk2-x86_64-code.fd",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/edk2/x64/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ]
        .into_iter()
        .map(PathBuf::from),
    );

    candidates.into_iter().find(|candidate| candidate.is_file())
}
