#![cfg(test)]

use crate::{Target, disk_image};
use std::{collections::BTreeMap, fs, io, path::PathBuf, time::SystemTime};

/// Builds disk images one after the other, modifying random inputs in between, and checks that
/// each image contains exactly what it should, and that the base image is created again only when
/// one of the files it contains has changed.
#[test]
fn random_modifications() {
    let dir = tempfile::tempdir().unwrap();
    let base_image_dir = dir.path().join("base");
    let disk_image_path = dir.path().join("image.img");

    // Paths on the host, and the corresponding paths on the partition. The files of the base image
    // are first.
    let base_files = [
        ("kernel", "EFI/BOOT/BOOTX64.EFI"),
        ("modules/kernel/xe.ko", "modules/kernel/xe.ko"),
        ("modules/kernel/drm.ko", "modules/kernel/drm.ko"),
        ("modules/modules.alias", "modules/modules.alias"),
        ("gpu/lib/libvulkan.so", "gpu/lib/libvulkan.so"),
        ("firmware/xe/a.bin.zst", "firmware/xe/a.bin.zst"),
        ("firmware/amdgpu/b.bin.zst", "firmware/amdgpu/b.bin.zst"),
    ];
    let programs = [("gpu/init-gpu-helper", "gpu/init-gpu-helper"), ("init", "")];

    for directory in [
        "modules/kernel",
        "gpu/lib",
        "firmware/xe",
        "firmware/amdgpu",
    ] {
        fs::create_dir_all(dir.path().join(directory)).unwrap();
    }
    // `unused.ko` isn't a dependency of a GPU driver, and must not be in the image.
    let modules_dep = "kernel/xe.ko: kernel/drm.ko\nkernel/drm.ko:\nkernel/unused.ko:\n";
    fs::write(dir.path().join("modules/modules.dep"), modules_dep).unwrap();
    fs::write(dir.path().join("modules/kernel/unused.ko"), b"unused").unwrap();
    for (host_path, _) in base_files.iter().chain(&programs) {
        fs::write(dir.path().join(host_path), rand::random::<[u8; 32]>()).unwrap();
    }

    let mut previous_base = None::<SystemTime>;
    for _ in 0..12 {
        // Modify either one file of the base image, or only programs.
        let modify_base = rand::random::<bool>();
        let (host_path, _) = if modify_base {
            base_files[rand::random_range(0..base_files.len())]
        } else {
            programs[rand::random_range(0..programs.len())]
        };
        let content = (0..rand::random_range(0..20_000))
            .map(|_| rand::random::<u8>())
            .collect::<Vec<_>>();
        fs::write(dir.path().join(host_path), content).unwrap();

        // The list of Wasm programs is different every time, and programs that were in the previous
        // image must not be found in the new one.
        let wasm_programs = (0..rand::random_range(0..4))
            .map(|_| {
                let hash = rand::random::<[u8; 32]>();
                let path = dir.path().join("program.wasm");
                fs::write(&path, b"wasm").unwrap();
                (hash, path)
            })
            .collect::<Vec<(_, PathBuf)>>();

        disk_image::build_disk_image(
            &indicatif::MultiProgress::with_draw_target(indicatif::ProgressDrawTarget::hidden()),
            Target::X86_64,
            dir.path().join("kernel"),
            dir.path().join("modules"),
            dir.path().join("init"),
            dir.path().join("gpu/init-gpu-helper"),
            dir.path().join("gpu/lib"),
            dir.path().join("firmware"),
            wasm_programs.iter().map(|(hash, path)| (*hash, path)),
            &base_image_dir,
            &disk_image_path,
        )
        .unwrap();

        // The key is written every time that the base image is created.
        let base = fs::metadata(base_image_dir.join("base.key"))
            .unwrap()
            .modified()
            .unwrap();
        if let Some(previous_base) = previous_base {
            assert_eq!(base != previous_base, modify_base);
        }
        previous_base = Some(base);

        let mut expected = BTreeMap::new();
        for (host_path, partition_path) in base_files.iter().chain(&programs[..1]) {
            expected.insert(
                String::from(*partition_path),
                fs::read(dir.path().join(host_path)).unwrap(),
            );
        }
        expected.insert(
            String::from("modules/modules.dep"),
            modules_dep.as_bytes().to_vec(),
        );
        expected.insert(
            String::from("initramfs.cpio.gz"),
            disk_image::initramfs(&fs::read(dir.path().join("init")).unwrap()),
        );
        for (hash, _) in &wasm_programs {
            expected.insert(
                format!("{}.wasm", blake3::Hash::from_bytes(*hash).to_hex()),
                b"wasm".to_vec(),
            );
        }

        let disk = gpt::GptConfig::new().open(&disk_image_path).unwrap();
        let partition = disk.partitions().values().next().unwrap();
        let start = partition.first_lba * 512;
        let end = (partition.last_lba + 1) * 512;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk_image_path)
            .unwrap();
        let file_system = fatfs::FileSystem::new(
            fscommon::StreamSlice::new(file, start, end).unwrap(),
            fatfs::FsOptions::new(),
        )
        .unwrap();
        let mut found = BTreeMap::new();
        let mut stack = vec![(file_system.root_dir(), String::new())];
        while let Some((directory, prefix)) = stack.pop() {
            for entry in directory.iter() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let path = format!("{prefix}{name}");
                if entry.is_dir() {
                    stack.push((entry.to_dir(), format!("{path}/")));
                } else {
                    let mut content = Vec::new();
                    io::Read::read_to_end(&mut entry.to_file(), &mut content).unwrap();
                    found.insert(path, content);
                }
            }
        }
        assert!(found == expected);
    }
}
