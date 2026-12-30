use crate::{Architecture, BootMethod, Target};
use core::{fmt, iter, net::Ipv6Addr};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Identifier of the FAT16 file system of the `storage` partition of the disk image, which is what
/// plays the role of a UUID. Arbitrary value, but always the same, as `filesystem-coordinator` uses it
/// in order to find the partition.
pub const STORAGE_VOLUME_ID: u32 = 0x9d3f_61c7;

/// Builds the disk image, made of a FAT32 partition named `boot`, and of an empty FAT16 partition
/// named `storage` where `filesystem-coordinator` stores its files.
///
/// This is done in two steps:
///
/// - First, the base image is created. It contains everything that doesn't originate from the
///   source code of this repository: the kernel, the device trees at the root, the kernel modules
///   of the GPU drivers in `modules`, the content of `gpu_libraries_dir` in `gpu/lib`, and the
///   content of `gpu_firmware_dir` in `firmware`.
/// - Then, the base image is copied to `disk_image_path`, and the programs compiled from this
///   repository are added to the copy: the `initramfs.cpio.gz` containing `init`,
///   `startup-programs.toml`, `gpu/init-gpu-helper`, the Wasm programs at the root, and
///   `ipv6-address.txt` if `ipv6_address` is `Some`.
///
/// `ipv6_address` is the only public IPv6 address that the machine uses. If `None`, it uses the ones
/// that are configured automatically.
///
/// With UEFI, the kernel is at `EFI/BOOT/BOOTX64.EFI` or `EFI/BOOT/BOOTAA64.EFI` depending on the
/// architecture. On the Raspberry Pis, it is at `kernel8.img`, the image also contains the
/// `config.txt` that configures the firmware, and `gpu_firmware_dir` is ignored as the kernel doesn't
/// contain the corresponding drivers.
///
/// The base image is kept in `base_image_dir`, and the first step is skipped if none of the files
/// that the base image contains has changed since it was created. Files are considered as
/// identical if they have the same path on the partition, size, and modification time.
///
/// `gpu_libraries_dir` and `gpu_firmware_dir` must only contain regular files and directories, as
/// FAT32 doesn't support symbolic links.
///
/// The size of the disk image depends on the size of its content, and is at least 1 GiB.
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
    device_trees: Vec<PathBuf>,
    init_program_path: impl AsRef<Path>,
    startup_programs: String,
    ipv6_address: Option<Ipv6Addr>,
    gpu_helper_path: impl AsRef<Path>,
    gpu_libraries_dir: impl AsRef<Path>,
    gpu_firmware_dir: impl AsRef<Path>,
    wasm_programs: impl Iterator<Item = ([u8; 32], impl AsRef<Path>)>,
    base_image_dir: impl AsRef<Path>,
    disk_image_path: impl AsRef<Path>,
) -> Result<(), io::Error> {
    // In bytes. Larger than the maximum size of the cache, as what remains is for the persistent
    // storage. Must be between 17 MiB and 255 MiB, due to the limits of FAT16 with clusters of 4096
    // bytes.
    const STORAGE_PARTITION_SIZE: u64 = 240 * 1024 * 1024;

    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Base image");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));
    bar.set_message("listing files");

    // Content of the base image. See `write_to_partition`.
    let mut directories = vec![
        String::from("modules"),
        String::from("gpu/lib"),
        String::from("firmware"),
    ];
    let mut files = vec![(
        String::from(match (target.boot_method(), target.architecture()) {
            // Path where UEFI firmwares look for a bootloader on removable media.
            (BootMethod::Uefi, Architecture::X86_64) => "EFI/BOOT/BOOTX64.EFI",
            (BootMethod::Uefi, Architecture::Aarch64) => "EFI/BOOT/BOOTAA64.EFI",
            // Name of 64-bit kernels that all the models look for.
            (BootMethod::RaspberryPi, _) => "kernel8.img",
        }),
        FileContent::HostFile(kernel_file_path.as_ref().to_path_buf()),
    )];
    for host_path in device_trees {
        let Some(name) = host_path.file_name().and_then(|name| name.to_str()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid device tree path: {}", host_path.display()),
            ));
        };
        files.push((String::from(name), FileContent::HostFile(host_path)));
    }

    let kernel_modules_dir = kernel_modules_dir.as_ref();
    let modules_dep = fs::read_to_string(kernel_modules_dir.join("modules.dep"))?;
    let mut modules_to_copy = vec![String::from("modules.dep"), String::from("modules.alias")];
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
            if !modules_to_copy.iter().any(|p| p == path) {
                modules_to_copy.push(String::from(path));
            }
        }
    }
    for relative_path in modules_to_copy {
        let host_path = kernel_modules_dir.join(&relative_path);
        files.push((
            format!("modules/{relative_path}"),
            FileContent::HostFile(host_path),
        ));
    }

    // List the directories recursively. Each entry of the stack is a directory on the host and
    // the corresponding directory on the partition.
    let mut stack = vec![(
        gpu_libraries_dir.as_ref().to_path_buf(),
        String::from("gpu/lib"),
    )];
    if target.boot_method() == BootMethod::Uefi {
        stack.push((
            gpu_firmware_dir.as_ref().to_path_buf(),
            String::from("firmware"),
        ));
    }
    while let Some((host_dir, partition_dir)) = stack.pop() {
        for entry in fs::read_dir(&host_dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("non-UTF-8 file name in {}", host_dir.display()),
                ));
            };
            let partition_path = format!("{partition_dir}/{name}");
            if file_type.is_dir() {
                directories.push(partition_path.clone());
                stack.push((entry.path(), partition_path));
            } else if file_type.is_file() {
                files.push((partition_path, FileContent::HostFile(entry.path())));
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

    // The order in which the operating system lists the content of a directory is arbitrary.
    directories.sort_unstable();
    files.sort_unstable_by(|(path1, _), (path2, _)| path1.cmp(path2));

    // Programs compiled from this repository, which aren't in the base image.
    let mut programs = vec![
        (
            String::from("initramfs.cpio.gz"),
            FileContent::Memory(initramfs(&fs::read(init_program_path)?)),
        ),
        (
            String::from("startup-programs.toml"),
            FileContent::Memory(startup_programs.into_bytes()),
        ),
        (
            String::from("gpu/init-gpu-helper"),
            FileContent::HostFile(gpu_helper_path.as_ref().to_path_buf()),
        ),
    ];
    if let Some(ipv6_address) = ipv6_address {
        programs.push((
            String::from("ipv6-address.txt"),
            FileContent::Memory(ipv6_address.to_string().into_bytes()),
        ));
    }
    if target.boot_method() == BootMethod::RaspberryPi {
        // `arm_64bit` is necessary for the models that start in 32-bit mode by default.
        // `followkernel` loads the initramfs right after the kernel in memory. `upstream_kernel`
        // makes the firmware look for the device trees under the names that the Linux kernel gives
        // them, rather than the names used by the Raspberry Pi fork of the kernel.
        programs.push((
            String::from("config.txt"),
            FileContent::Memory(
                b"arm_64bit=1\ninitramfs initramfs.cpio.gz followkernel\nupstream_kernel=1\n"
                    .to_vec(),
            ),
        ));
    }
    for (hash, program_path) in wasm_programs {
        let mut file_name = String::with_capacity(hash.len() * 2 + 5);
        for byte in hash {
            fmt::Write::write_fmt(&mut file_name, format_args!("{byte:02x}"))
                .unwrap_or_else(|_| unreachable!());
        }
        file_name.push_str(".wasm");
        programs.push((
            file_name,
            FileContent::HostFile(program_path.as_ref().to_path_buf()),
        ));
    }

    // The size of the image is derived from what it contains. Each file occupies a whole number
    // of clusters of 4096 bytes, and one more cluster per file and per directory is counted for
    // the directories and their entries. One sixteenth is added for the file allocation
    // tables, which are less than that, and 64 MiB for the partition table, for the reserved
    // areas of the file system, and in order to leave some free space. The boot partition and its
    // surroundings are at least 1 GiB, which is far more than the minimum size of a FAT32 file system.
    // The size of the programs is rounded up to a multiple of 256 MiB, as the base image would
    // otherwise need to be created again with a different size every time a program changes.
    let mut programs_size = 0;
    for (_, content) in &programs {
        let size = match content {
            FileContent::HostFile(host_path) => fs::metadata(host_path)?.len(),
            FileContent::Memory(data) => {
                u64::try_from(data.len()).unwrap_or_else(|_| unreachable!())
            }
        };
        programs_size += size.next_multiple_of(4096) + 4096;
    }
    let mut content_size = programs_size.next_multiple_of(256 * 1024 * 1024)
        + 4096 * u64::try_from(directories.len()).unwrap_or_else(|_| unreachable!());

    // The key identifies the content of the base image. It also covers this source file, as it
    // determines how the image is laid out.
    let mut key = blake3::Hasher::new();
    key.update(blake3::hash(include_bytes!("disk_image.rs")).as_bytes());
    for path in &directories {
        key.update(path.as_bytes());
        key.update(b"\0");
    }
    for (path, content) in &files {
        let FileContent::HostFile(host_path) = content else {
            unreachable!()
        };
        let metadata = fs::metadata(host_path)?;
        content_size += metadata.len().next_multiple_of(4096) + 4096;
        // Modification times older than the Unix epoch are all considered as identical.
        let modified = metadata
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        key.update(path.as_bytes());
        key.update(b"\0");
        key.update(&metadata.len().to_le_bytes());
        key.update(&modified.as_nanos().to_le_bytes());
    }
    let image_size = (content_size + content_size / 16 + 64 * 1024 * 1024)
        .next_multiple_of(1024 * 1024)
        .max(1024 * 1024 * 1024)
        + STORAGE_PARTITION_SIZE;
    key.update(&image_size.to_le_bytes());
    let key = key.finalize().to_hex();

    let base_image_dir = base_image_dir.as_ref();
    let base_image_path = base_image_dir.join("base.img");
    let key_path = base_image_dir.join("base.key");
    let up_to_date = base_image_path.is_file()
        && match fs::read(&key_path) {
            Ok(existing_key) => existing_key == key.as_bytes(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
    if up_to_date {
        bar.finish_with_message("up to date");
    } else {
        bar.set_message("creating partitions");

        // The key is removed first and written last, so that an interrupted build never leaves
        // an up-to-date-looking base image.
        fs::create_dir_all(base_image_dir)?;
        match fs::remove_file(&key_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&base_image_path)?;
        file.set_len(image_size)?;

        // The protective MBR can't describe a disk of more than 2 TiB.
        let Ok(last_sector) = u32::try_from(image_size / 512 - 1) else {
            return Err(io::Error::other(
                "The content of the disk image is too large",
            ));
        };
        gpt::mbr::ProtectiveMBR::with_lb_size(last_sector)
            .overwrite_lba0(&mut file)
            .unwrap(); // TODO: don't panic; convert error

        // The GUIDs of the disk and of the partitions are arbitrary, but always the same, as the disk
        // image would otherwise be different every time it is built.
        let mut disk = gpt::GptConfig::new()
            .writable(true)
            .create_from_device(
                file,
                Some(uuid::uuid!("1b95c325-1316-4da9-87e7-ee3c4bdca0c3")),
            )
            .unwrap(); // TODO: don't panic; convert error

        let (start_sector, sectors_length) = disk
            .find_free_sectors()
            .first()
            .copied()
            .ok_or_else(|| io::Error::other("No free sectors available"))?;

        // TODO: not sure whether necessary
        let sectors_length = ((sectors_length * 512 - STORAGE_PARTITION_SIZE) / 4096) * 4096 / 512;

        let partition_id = disk
            .add_partition(
                "boot",
                sectors_length * 512,
                gpt::partition_types::EFI,
                0,
                None,
            )
            .unwrap(); // TODO: don't panic; convert error
        // The boot partition is the first one, as the firmware of the Raspberry Pis might only
        // look at the first one.
        let storage_partition_id = disk
            .add_partition(
                "storage",
                STORAGE_PARTITION_SIZE,
                gpt::partition_types::BASIC,
                0,
                None,
            )
            .unwrap(); // TODO: don't panic; convert error
        let mut partitions = disk.take_partitions();
        partitions
            .get_mut(&partition_id)
            .unwrap_or_else(|| unreachable!())
            .part_guid = uuid::uuid!("dbe182bb-c470-418f-b0cf-a7906109c73e");
        let storage_partition = partitions
            .get_mut(&storage_partition_id)
            .unwrap_or_else(|| unreachable!());
        storage_partition.part_guid = uuid::uuid!("5a0f3c7e-92d4-4b1b-8e66-0c8d2f71ab39");
        let storage_start = storage_partition.first_lba * 512;
        disk.update_partitions(partitions).unwrap(); // TODO: don't panic; convert error
        let mut file = disk.write().unwrap(); // TODO: don't panic; convert error

        bar.set_message("formatting");
        fatfs::format_volume(
            &mut fscommon::StreamSlice::new(
                &mut file,
                start_sector * 512,
                (start_sector + sectors_length) * 512,
            )?,
            fatfs::FormatVolumeOptions::new()
                .fat_type(fatfs::FatType::Fat32)
                .bytes_per_cluster(4096)
                .bytes_per_sector(512)
                .total_sectors(u32::try_from(sectors_length).unwrap())
                .volume_label(*b"BOOT       "),
        )?;
        // TODO: use a more modern file system with a journal, such as ext4; the limiting issue is
        // creating it here in `xtask`, which requires a library or a tool that is able to format it
        fatfs::format_volume(
            &mut fscommon::StreamSlice::new(
                &mut file,
                storage_start,
                storage_start + STORAGE_PARTITION_SIZE,
            )?,
            fatfs::FormatVolumeOptions::new()
                .fat_type(fatfs::FatType::Fat16)
                .bytes_per_cluster(4096)
                .bytes_per_sector(512)
                .total_sectors(
                    u32::try_from(STORAGE_PARTITION_SIZE / 512).unwrap_or_else(|_| unreachable!()),
                )
                .volume_id(STORAGE_VOLUME_ID)
                .volume_label(*b"STORAGE    "),
        )?;

        write_to_partition(&bar, &mut file, &directories, &files)?;
        file.sync_data()?;
        fs::write(&key_path, key.as_bytes())?;
        bar.finish_with_message("done");
    }

    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Disk image");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));
    bar.set_message("copying the base image");

    // Some file systems, such as the one of macOS, can copy a file instantaneously, but only if
    // the destination doesn't exist.
    let disk_image_path = disk_image_path.as_ref();
    match fs::remove_file(disk_image_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    fs::copy(&base_image_path, disk_image_path)?;

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk_image_path)?;
    write_to_partition(&bar, &mut file, &[], &programs)?;
    file.sync_data()?;
    bar.finish_with_message("done");
    Ok(())
}

/// Gives the same creation, modification, and access times to all the files and directories, as the
/// disk image would otherwise be different every time it is built.
#[derive(Debug)]
struct FixedTimeProvider;

impl fatfs::TimeProvider for FixedTimeProvider {
    fn get_current_date(&self) -> fatfs::Date {
        // Earliest date supported by FAT32.
        fatfs::Date {
            year: 1980,
            month: 1,
            day: 1,
        }
    }

    fn get_current_date_time(&self) -> fatfs::DateTime {
        fatfs::DateTime {
            date: self.get_current_date(),
            time: fatfs::Time {
                hour: 0,
                min: 0,
                sec: 0,
                millis: 0,
            },
        }
    }
}

/// Content of a file to write with [`write_to_partition`].
enum FileContent {
    /// The content is the one of the file at the given path on the host.
    HostFile(PathBuf),
    /// The content is the given bytes.
    Memory(Vec<u8>),
}

/// Creates directories and files on the partition named `boot` of the given disk image.
///
/// Paths are relative to the root of the partition and use `/` as separator. The parent
/// directories of the files and of the directories are created as well. Directories that already
/// exist are left untouched, and files that already exist are overwritten.
fn write_to_partition(
    bar: &indicatif::ProgressBar,
    mut image: &mut fs::File,
    directories: &[String],
    files: &[(String, FileContent)],
) -> Result<(), io::Error> {
    let (start, end) = {
        let disk = gpt::GptConfig::new()
            .writable(false)
            .open_from_device(&mut image)
            .map_err(io::Error::other)?;
        let Some(partition) = disk
            .partitions()
            .values()
            .find(|partition| partition.name == "boot")
        else {
            return Err(io::Error::other("no boot partition in the disk image"));
        };
        let start = partition.bytes_start(*disk.logical_block_size())?;
        (
            start,
            start + partition.bytes_len(*disk.logical_block_size())?,
        )
    };

    let fs = fatfs::FileSystem::new(
        fscommon::StreamSlice::new(image, start, end)?,
        fatfs::FsOptions::new().time_provider(&FixedTimeProvider),
    )?;

    {
        let root_dir = fs.root_dir();

        // `create_dir` opens the directory if it already exists.
        for path in directories {
            let mut directory = root_dir.clone();
            for component in path.split('/') {
                directory = directory.create_dir(component)?;
            }
        }

        for (path, content) in files {
            bar.set_message(format!("writing {path}"));
            let mut directory = root_dir.clone();
            let mut components = path.split('/').peekable();
            while let Some(component) = components.next() {
                if components.peek().is_some() {
                    directory = directory.create_dir(component)?;
                } else {
                    let mut writer = directory.create_file(component)?;
                    writer.truncate()?;
                    match content {
                        FileContent::HostFile(host_path) => {
                            io::copy(&mut fs::File::open(host_path)?, &mut writer)?;
                        }
                        FileContent::Memory(data) => io::Write::write_all(&mut writer, data)?,
                    }
                }
            }
        }
    }

    fs.unmount()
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
