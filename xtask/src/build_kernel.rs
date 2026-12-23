use crate::Target;
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Compiles the Linux kernel for the given target using Docker.
///
/// This is insane, but the Linux kernel contains multiple files with names that differ only by
/// casing, meaning that it can't be cloned and can't be built on case-sensitive file systems,
/// which MacOS and Windows use by default. The kernel people are too stubborn about this to
/// fix this.
/// While we would like to have the Linux kernel as a submodule and leave the build artifacts
/// as individual files in a cache directory, this is just not possible.
/// Instead, we just a `tar` of the kernel in the repository and untar it before building. When
/// it comes to build artifacts, we  `tar` and `untar` them at every build.
///
/// The kernel is always built within an x86-64 container, and cross-compiled when the target
/// isn't x86-64.
///
/// The build artifacts and the resulting kernel are stored in `target/kernel/<target>`. The
/// kernel is an EFI executable: the `bzImage` on x86-64, and the `Image` on AArch64. Similar to
/// `make`, the build is skipped entirely if the kernel is more recent than all the inputs (the
/// kernel source archive, the Dockerfile, and this source file which contains the kernel
/// configuration).
///
/// The build artifacts are only reused when building the same version of the kernel. `make`
/// compares modification times, and the source files of a new version can be older than the
/// artifacts of the previous version, in which case it would wrongly consider these artifacts as
/// up to date. The artifacts of the other versions are deleted.
///
/// The kernel modules are installed in `target/kernel/<target>/modules`, which contains
/// `modules.dep`, `modules.alias`, and the `.ko` files at the paths listed in `modules.dep`.
/// They can only be loaded by the kernel built alongside them.
pub fn build_kernel(
    multi: &indicatif::MultiProgress,
    project_root: impl AsRef<Path>,
    target: Target,
) -> Result<KernelBuildOutput, io::Error> {
    let project_root = project_root.as_ref();
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Linux kernel");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));
    let out_dir = project_root
        .join("target")
        .join("kernel")
        .join(target.name());
    let kernel_tar_name = "linux-7.3.10.tar.gz";
    let kernel_tar = project_root.join("xtask").join(kernel_tar_name);
    let artifacts_name = format!("build-artifacts-{kernel_tar_name}");
    let artifacts = out_dir.join(&artifacts_name);
    let kernel = out_dir.join("kernel.efi");
    let modules = out_dir.join("modules");

    let inputs = [
        kernel_tar.clone(),
        project_root.join("xtask").join("kernel-builder-Dockerfile"),
        project_root
            .join("xtask")
            .join("src")
            .join("build_kernel.rs"),
    ];
    // The modules are extracted before the kernel, so their presence doesn't need to be
    // compared with the inputs.
    if modules.is_dir() && is_up_to_date(&kernel, &inputs)? {
        bar.finish_with_message("up to date");
        return Ok(KernelBuildOutput { kernel, modules });
    }

    fs::create_dir_all(&out_dir)?;

    for entry in fs::read_dir(&out_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name != artifacts_name.as_str()
            && file_name.as_encoded_bytes().starts_with(b"build-artifacts")
        {
            fs::remove_file(entry.path())?;
        }
    }

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let docker = bollard::Docker::connect_with_local_defaults()
            .expect("Failed to connect to Docker daemon");

        // TODO: better image tag? don't use a tag at all?
        bar.set_message("building Docker image");
        build_image(
            &bar,
            &docker,
            include_bytes!("../kernel-builder-Dockerfile"),
            "kernel-builder:latest".to_string(),
            "amd64",
        )
        .await?;
        bar.set_message("building kernel");
        actually_build_kernel(
            &bar,
            &docker,
            &kernel_tar,
            &artifacts,
            target,
            "kernel-builder:latest".to_string(),
        )
        .await
    })?;

    // Extract the modules. The archive contains them under
    // `modules-install/lib/modules/<kernel release>/`, and the kernel release component is
    // removed.
    bar.set_message("extracting modules");
    let modules_tmp = out_dir.join("modules.tmp");
    if modules_tmp.exists() {
        fs::remove_dir_all(&modules_tmp)?;
    }
    fs::create_dir_all(&modules_tmp)?;
    {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(io::BufReader::new(
            fs::File::open(&artifacts)?,
        )));
        for entry in archive.entries()? {
            let mut entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path()?.into_owned();
            let Ok(relative) = path.strip_prefix("modules-install/lib/modules") else {
                continue;
            };
            // Skip the kernel release component.
            let relative = relative.components().skip(1).collect::<PathBuf>();
            if relative.as_os_str().is_empty() {
                continue;
            }
            let destination = modules_tmp.join(&relative);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&destination)?;
        }
    }
    if !modules_tmp.join("modules.dep").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "modules.dep not found in the kernel build artifacts",
        ));
    }
    if modules.exists() {
        fs::remove_dir_all(&modules)?;
    }
    fs::rename(&modules_tmp, &modules)?;

    // The kernel acts as the stamp file and is thus written last, atomically, so that an
    // interrupted build never leaves an up-to-date-looking kernel.
    bar.set_message("extracting kernel");
    let tmp = out_dir.join("kernel.efi.tmp");
    extract_specific_file(
        &artifacts,
        match target {
            Target::X86_64 => "arch/x86/boot/bzImage",
            // `Image.gz` isn't an EFI executable, contrary to `Image`.
            Target::Aarch64 => "arch/arm64/boot/Image",
        },
        &tmp,
    )?;
    fs::rename(&tmp, &kernel)?;
    bar.finish_with_message("done");

    Ok(KernelBuildOutput { kernel, modules })
}

/// Outcome of [`build_kernel`].
pub struct KernelBuildOutput {
    /// Path to the kernel, which is an EFI executable. See [`build_kernel`].
    pub kernel: PathBuf,
    /// Path to the directory containing the kernel modules. See [`build_kernel`].
    pub modules: PathBuf,
}

/// Returns `true` if `output` exists and is at least as recent as all of the `inputs`.
pub fn is_up_to_date(output: &Path, inputs: &[PathBuf]) -> Result<bool, io::Error> {
    let output_mtime = match fs::metadata(output) {
        Ok(m) => m.modified()?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut newest_input = SystemTime::UNIX_EPOCH;
    for input in inputs {
        let mtime = fs::metadata(input)
            .and_then(|m| m.modified())
            .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", input.display())))?;
        newest_input = newest_input.max(mtime);
    }

    Ok(output_mtime >= newest_input)
}

/// Builds a Docker image from the given Dockerfile for the given Docker platform (such as
/// `amd64` or `arm64`), and gives it the given image tag.
///
/// Must be called from within a tokio runtime.
///
/// The image is built with BuildKit rather than with the classic builder of Docker. When Docker
/// uses the containerd image store, the classic builder ignores the requested platform if the base
/// image is already present locally for the platform of the host, and builds an image for the
/// wrong platform. See <https://github.com/moby/moby/issues/47823>.
///
/// Each line of the output of the build is shown as the message of `bar`, or written to stderr if
/// `bar` is hidden, which is the case when stderr isn't a terminal.
pub async fn build_image(
    bar: &indicatif::ProgressBar,
    docker: &bollard::Docker,
    dockerfile_content: &[u8],
    image_tag: String,
    platform: &str,
) -> Result<(), io::Error> {
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_cksum();

    let mut header = tar::Header::new_gnu();
    header.set_size(dockerfile_content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();

    let mut tar_builder = tar::Builder::new(Vec::new());
    tar_builder
        .append_data(
            &mut header,
            "Dockerfile",
            io::Cursor::new(dockerfile_content),
        )
        .unwrap();
    let tar_data = tar_builder.into_inner()?;

    match futures_util::TryStreamExt::try_for_each(
        docker.build_image(
            bollard::query_parameters::BuildImageOptions {
                t: Some(image_tag),
                platform: platform.to_string(),
                dockerfile: "Dockerfile".to_string(),
                rm: true,
                version: bollard::query_parameters::BuilderVersion::BuilderBuildKit,
                // BuildKit requires each build to have a unique session identifier.
                session: Some(format!("{:032x}", rand::random::<u128>())),
                ..Default::default()
            },
            None,
            Some(bollard::body_full(tar_data.into())),
        ),
        |info| async move {
            let Some(bollard::models::BuildInfoAux::BuildKit(status)) = info.aux else {
                return Ok(());
            };
            // The vertexes are the steps of the build, and are reported again when they finish.
            let steps = status
                .vertexes
                .iter()
                .filter(|vertex| vertex.started.is_some() && vertex.completed.is_none())
                .map(|vertex| vertex.name.as_bytes());
            let logs = status.logs.iter().map(|log| log.msg.as_slice());
            for output in steps.chain(logs) {
                for line in String::from_utf8_lossy(output).lines() {
                    let line = line.trim_end();
                    if line.is_empty() {
                        continue;
                    }
                    if bar.is_hidden() {
                        eprintln!("{line}");
                    }
                    bar.set_message(format!("Docker image: {}", line.trim_start()));
                }
            }
            Ok(())
        },
    )
    .await
    {
        Ok(()) => {}
        Err(err) => {
            // TODO: print logs
            panic!("{err}"); // TODO: don't panic?
        }
    }

    Ok(())
}

/// Builds the Docker image used to build the Linux kernel, and gives it the given image tag.
///
/// Assumes that we are within tokio, which we are because this is a private function not
/// called from outside this module.
///
/// The `kernel_tar_path` is assumed to contain a directory that contains the actual source code.
/// This is because this is what GitHub gives you when you download a `.tar` of source code.
///
/// Each line of the output of the container is shown as the message of `bar`, or written to
/// stderr if `bar` is hidden, which is the case when stderr isn't a terminal.
async fn actually_build_kernel(
    bar: &indicatif::ProgressBar,
    docker: &bollard::Docker,
    kernel_tar_path: impl AsRef<Path>,
    build_artifacts_path: impl AsRef<Path>,
    target: Target,
    image_tag: String,
) -> Result<(), io::Error> {
    let build_artifacts_path = build_artifacts_path.as_ref();
    let build_artifacts_dir = build_artifacts_path.parent().unwrap();
    let build_artifacts_file = build_artifacts_path.file_name().unwrap();
    // Variables passed to every invocation of `make`, and name of the serial port of the
    // machines that `xtask run` uses. The container is x86-64, so building for x86-64 doesn't
    // need any variable.
    let (make_variables, console) = match target {
        Target::X86_64 => ("", "ttyS0"),
        Target::Aarch64 => ("ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-", "ttyAMA0"),
    };

    // Create the container.
    let options = bollard::query_parameters::CreateContainerOptionsBuilder::default()
        .platform("amd64")
        .build();
    let config = bollard::models::ContainerCreateBody {
        image: Some(image_tag),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        cmd: Some(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            // Pass `sysctl.debug.exception-trace=0` to the kernel because the `init`
            // program is expected to generate exceptions.
            // IPv6 is enabled explicitly, as it is a module in the AArch64 `defconfig`, while
            // `init` needs it in order to bring up the loopback interface.
            format!(
                r#"
                        mkdir -p /root/build && \
                        mkdir -p /root/src && \
                        echo "Decompressing Linux kernel" && \
                        tar -xzf /root/src-file.tar.gz -C /root/src --strip-components=1 && \
                        echo "Finished decompressing Linux kernel" && \
                        {{ [ -f /root/build-out/{build_artifacts_file} ] && {{ echo "Decompressing build artifacts" && tar -xzf /root/build-out/{build_artifacts_file} -C /root/build && echo "Finished decompressing build artifacts"; }} || true; }} && \
                        cd /root/src && \
                        make {make_variables} O=/root/build defconfig && \
                        ./scripts/config --file /root/build/.config --enable CONFIG_EFI_STUB && \
                        ./scripts/config --file /root/build/.config --enable BUILTIN_DTB && \
                        ./scripts/config --file /root/build/.config --enable CMDLINE_BOOL && \
                        ./scripts/config --file /root/build/.config --set-str CMDLINE "initrd=\initramfs.cpio.gz console={console} sysctl.debug.exception-trace=0" && \
                        ./scripts/config --file /root/build/.config --enable MODULES --disable MODULE_COMPRESS && \
                        ./scripts/config --file /root/build/.config --enable IPV6 && \
                        ./scripts/config --file /root/build/.config --enable FW_LOADER_COMPRESS --enable FW_LOADER_COMPRESS_XZ --enable FW_LOADER_COMPRESS_ZSTD && \
                        ./scripts/config --file /root/build/.config --enable DRM --enable VIRTIO_MENU --enable VIRTIO_PCI --enable DRM_VIRTIO_GPU && \
                        ./scripts/config --file /root/build/.config --module DRM_AMDGPU --module DRM_I915 --module DRM_XE --module DRM_NOUVEAU && \
                        make {make_variables} O=/root/build olddefconfig && \
                        make {make_variables} O=/root/build -j4 && \
                        rm -rf /root/build/modules-install && \
                        make {make_variables} O=/root/build INSTALL_MOD_PATH=/root/build/modules-install INSTALL_MOD_STRIP=1 modules_install && \
                        echo "Compressing build artifacts" && \
                        tar -czf /root/artifactz.tar.gz -C /root/build --transform 's|^\./||' . && \
                        mv /root/artifactz.tar.gz /root/build-out/{build_artifacts_file}"#,
                build_artifacts_file = build_artifacts_file.to_str().unwrap(), // TODO: escape the file name, or rename it temporarily or something like that, in case it has weird characters?
            ),
        ]),
        host_config: Some(bollard::config::HostConfig {
            binds: Some(vec![
                format!(
                    "{}:/root/src-file.tar.gz",
                    kernel_tar_path.as_ref().display()
                ),
                format!("{}:/root/build-out", build_artifacts_dir.display()),
            ]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let container_id = docker
        .create_container(Some(options), config)
        .await
        .unwrap()
        .id;

    match docker.start_container(&container_id, None).await {
        Ok(()) => {}
        Err(err) => {
            let _ = docker
                .remove_container(
                    &container_id,
                    Some(bollard::query_parameters::RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
            panic!("{err}"); // TODO: don't panic?
        }
    }

    // Pass through the output of the container until it finishes executing its command.
    let mut logs = docker.logs(
        &container_id,
        Some(bollard::query_parameters::LogsOptions {
            follow: true,
            stdout: true,
            stderr: true,
            ..Default::default()
        }),
    );
    let mut pending_output = Vec::new();
    while let Some(output) = futures_util::StreamExt::next(&mut logs).await {
        let Ok(output) = output else { break };
        pending_output.extend_from_slice(&output.into_bytes());
        while let Some(newline_pos) = pending_output.iter().position(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(&pending_output[..newline_pos])
                .trim_end()
                .to_owned();
            pending_output.drain(..=newline_pos);
            if bar.is_hidden() {
                eprintln!("{line}");
            }
            bar.set_message(line.trim_start().to_owned());
        }
    }

    // Wait for the container to finish executing its command.
    match futures_util::TryStreamExt::try_for_each(
        docker.wait_container(&container_id, None),
        |_| async move { Ok(()) },
    )
    .await
    {
        Ok(()) => {}
        Err(err) => {
            // TODO: restore
            /*let _ = docker
            .remove_container(
                &container_id,
                Some(bollard::query_parameters::RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;*/
            // TODO: print logs
            panic!("{err}"); // TODO: don't panic?
        }
    }

    // Destroy the container.
    let _ = docker
        .remove_container(
            &container_id,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    Ok(())
}

fn extract_specific_file(
    archive_path: impl AsRef<Path>,
    target_file: &str,
    output_file: impl AsRef<Path>,
) -> Result<(), io::Error> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(io::BufReader::new(
        fs::File::open(archive_path)?,
    )));
    // Give the extracted file the current time, as it is used for mtime comparisons.
    archive.set_preserve_mtime(false);

    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_str() == Some(target_file) {
            entry.unpack(output_file)?;
            return Ok(());
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("File `{}` not found in the archive", target_file),
    ))
}
