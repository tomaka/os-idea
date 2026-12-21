use crate::Target;
use core::{fmt, iter};
use std::{fs, io, path::Path};

/// Builds the disk image, made of a single FAT32 partition named `boot` containing the kernel
/// at `EFI/BOOT/BOOTX64.EFI` or `EFI/BOOT/BOOTAA64.EFI` depending on the target, the `initramfs.cpio.gz` containing `init`, the Wasm programs at
/// the root, the kernel modules of the GPU drivers in `modules`, the content of `gpu_dir` in
/// `gpu`, and the content of `gpu_firmware_dir` in `firmware`.
///
/// `gpu_dir` and `gpu_firmware_dir` must only contain regular files and directories, as FAT32
/// doesn't support symbolic links.
///
/// Only the modules of the GPU drivers (`amdgpu`, `i915`, `xe`, and `nouveau`) and the modules
/// they depend on are copied, alongside with `modules.dep` and `modules.alias`, at the same paths
/// relative to `modules` as in `kernel_modules_dir`.
#[expect(clippy::too_many_arguments)]
pub fn build_disk_image(
    multi: &indicatif::MultiProgress,
    target: Target,
    kernel_file_path: impl AsRef<Path>,
    kernel_modules_dir: impl AsRef<Path>,
    init_program_path: impl AsRef<Path>,
    gpu_dir: impl AsRef<Path>,
    gpu_firmware_dir: impl AsRef<Path>,
    wasm_programs: impl Iterator<Item = ([u8; 32], impl AsRef<Path>)>,
    disk_image_path: impl AsRef<Path>,
) -> Result<(), io::Error> {
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Disk image");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));
    bar.set_message("creating partitions");

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(disk_image_path)?;
    file.set_len(1024 * 1024 * 1024)?; // TODO: big enough?
    file.sync_data()?;

    let (mut file, start_sector, sectors_length) = {
        gpt::mbr::ProtectiveMBR::with_lb_size(
            u32::try_from((1024 * 1024 * 1024) / 512).unwrap() - 1,
        )
        .overwrite_lba0(&mut file)
        .unwrap(); // TODO: don't panic; convert error

        let mut disk = gpt::GptConfig::new()
            .writable(true)
            .create_from_device(file, None)
            .unwrap(); // TODO: don't panic; convert error

        let (start_sector, sectors_length) = disk
            .find_free_sectors()
            .first()
            .copied()
            .ok_or_else(|| io::Error::other("No free sectors available"))?;

        // TODO: not sure whether necessary
        let sectors_length = ((sectors_length * 512) / 4096) * 4096 / 512;

        disk.add_partition(
            "boot",
            sectors_length * 512,
            gpt::partition_types::EFI,
            0,
            None,
        )
        .unwrap(); // TODO: don't panic; convert error
        let file = disk.write().unwrap(); // TODO: don't panic; convert error

        (file, start_sector, sectors_length)
    };

    {
        let mut partition_slice = fscommon::StreamSlice::new(
            &mut file,
            start_sector * 512,
            (start_sector + sectors_length) * 512,
        )?;

        bar.set_message("formatting");
        fatfs::format_volume(
            &mut partition_slice,
            fatfs::FormatVolumeOptions::new()
                .fat_type(fatfs::FatType::Fat32)
                .bytes_per_cluster(4096)
                .bytes_per_sector(512)
                .total_sectors(u32::try_from(sectors_length).unwrap())
                .volume_label(*b"BOOT       "),
        )?;

        {
            let fs = fatfs::FileSystem::new(&mut partition_slice, fatfs::FsOptions::new())?;

            {
                let root_dir = fs.root_dir();
                let efi_dir = root_dir.create_dir("EFI")?;
                let boot_dir = efi_dir.create_dir("BOOT")?;
                bar.set_message("writing kernel");
                // Path where UEFI firmwares look for a bootloader on removable media.
                let mut kernel_writer = boot_dir.create_file(match target {
                    Target::X86_64 => "BOOTX64.EFI",
                    Target::Aarch64 => "BOOTAA64.EFI",
                })?;
                io::copy(&mut fs::File::open(kernel_file_path)?, &mut kernel_writer)?;

                bar.set_message("writing initramfs");
                let mut initramfs_writer = root_dir.create_file("initramfs.cpio.gz")?;
                let init_program = fs::read(init_program_path)?;
                io::Write::write_all(&mut initramfs_writer, &initramfs(&init_program))?;

                bar.set_message("writing kernel modules");
                let kernel_modules_dir = kernel_modules_dir.as_ref();
                let modules_dep = fs::read_to_string(kernel_modules_dir.join("modules.dep"))?;
                let mut files_to_copy =
                    vec![String::from("modules.dep"), String::from("modules.alias")];
                for line in modules_dep.lines() {
                    let Some((module, dependencies)) = line.split_once(':') else {
                        continue;
                    };
                    let module_name = module
                        .rsplit('/')
                        .next()
                        .and_then(|file_name| file_name.strip_suffix(".ko"));
                    if !matches!(module_name, Some("amdgpu" | "i915" | "xe" | "nouveau")) {
                        continue;
                    }
                    for path in iter::once(module).chain(dependencies.split_whitespace()) {
                        if !files_to_copy.iter().any(|p| p == path) {
                            files_to_copy.push(String::from(path));
                        }
                    }
                }
                let modules_root = root_dir.create_dir("modules")?;
                for relative_path in &files_to_copy {
                    // `create_dir` opens the directory if it already exists.
                    let mut directory = modules_root.clone();
                    let mut components = relative_path.split('/').peekable();
                    while let Some(component) = components.next() {
                        if components.peek().is_some() {
                            directory = directory.create_dir(component)?;
                        } else {
                            let mut writer = directory.create_file(component)?;
                            writer.truncate()?;
                            io::copy(
                                &mut fs::File::open(kernel_modules_dir.join(relative_path))?,
                                &mut writer,
                            )?;
                        }
                    }
                }

                // Copy the directories recursively. Each entry of the stack is a directory on the
                // host and the corresponding directory on the boot partition.
                bar.set_message("writing GPU drivers and firmware");
                let mut stack = vec![
                    (gpu_dir.as_ref().to_path_buf(), root_dir.create_dir("gpu")?),
                    (
                        gpu_firmware_dir.as_ref().to_path_buf(),
                        root_dir.create_dir("firmware")?,
                    ),
                ];
                while let Some((host_dir, fat_dir)) = stack.pop() {
                    for entry in fs::read_dir(&host_dir)? {
                        let entry = entry?;
                        let file_type = entry.file_type()?;
                        let Some(name) = entry.file_name().to_str().map(String::from) else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("non-UTF-8 file name in {}", host_dir.display()),
                            ));
                        };
                        if file_type.is_dir() {
                            stack.push((entry.path(), fat_dir.create_dir(&name)?));
                        } else if file_type.is_file() {
                            let mut writer = fat_dir.create_file(&name)?;
                            writer.truncate()?;
                            io::copy(&mut fs::File::open(entry.path())?, &mut writer)?;
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "{} is neither a file nor a directory",
                                    entry.path().display()
                                ),
                            ));
                        }
                    }
                }

                for (hash, program_path) in wasm_programs {
                    let mut file_name = String::with_capacity(hash.len() * 2 + 5);
                    for byte in hash {
                        fmt::Write::write_fmt(&mut file_name, format_args!("{byte:02x}"))
                            .unwrap_or_else(|_| unreachable!());
                    }
                    file_name.push_str(".wasm");

                    bar.set_message(format!("writing {file_name}"));
                    let mut program_writer = root_dir.create_file(&file_name)?;
                    io::copy(&mut fs::File::open(program_path)?, &mut program_writer)?;
                }
            }

            fs.unmount()?;
        }

        io::Write::flush(&mut partition_slice)?;
    }

    io::Write::flush(&mut file)?;
    file.sync_data()?;
    bar.finish_with_message("done");
    Ok(())
}

/// Returns the `initramfs.cpio.gz`.
///
/// It contains `/dev/console`, `/dev/null`, and `init`.
fn initramfs(init_program: &[u8]) -> Vec<u8> {
    let mut final_output = Vec::new();

    let mut zip_encoder =
        flate2::write::GzEncoder::new(&mut final_output, flate2::Compression::best());

    cpio::NewcBuilder::new("dev")
        .ino(1)
        .mode(0o040755) // drwxr-xr-x
        .set_mode_file_type(cpio::newc::ModeFileType::Directory)
        .write(&mut zip_encoder, 0)
        .finish()
        .unwrap();

    cpio::NewcBuilder::new("dev/console")
        .ino(2)
        .mode(0o020622)
        .rdev_major(5)
        .rdev_minor(1)
        .set_mode_file_type(cpio::newc::ModeFileType::Char)
        .write(&mut zip_encoder, 0)
        .finish()
        .unwrap();

    cpio::NewcBuilder::new("dev/null")
        .ino(3)
        .mode(0o020666)
        .rdev_major(1)
        .rdev_minor(3)
        .set_mode_file_type(cpio::newc::ModeFileType::Char)
        .write(&mut zip_encoder, 0)
        .finish()
        .unwrap();

    let mut writer = cpio::NewcBuilder::new("init")
        .ino(4)
        .mode(0o100755)
        .write(&mut zip_encoder, u32::try_from(init_program.len()).unwrap());
    io::Write::write_all(&mut writer, init_program).unwrap();
    writer.finish().unwrap();

    zip_encoder.finish().unwrap();
    final_output
}
