use std::{
    fs, io,
    path::{Path, PathBuf},
};

use crate::{Architecture, Target, build_kernel};

/// Builds `init-gpu-helper` for the given target using Docker, and gathers the files that it
/// needs at runtime and the firmware of the GPUs. See `init-gpu-helper-Dockerfile`.
///
/// The container runs on the platform of the target, as Alpine doesn't provide packages for
/// cross-compiling. When the target isn't the architecture of the host, this requires Docker to
/// be able to emulate other platforms, which is the case by default on Docker Desktop, and can
/// be enabled on Linux by registering QEMU with `binfmt_misc`.
///
/// The outputs are stored in `target/init-gpu-helper/<target>`:
///
/// - `gpu` contains the `init-gpu-helper` executable, and `gpu/lib` contains the musl dynamic
///   loader, the Mesa Vulkan drivers, and all the shared libraries that they depend on. Each
///   shared library is a regular file named after its SONAME, as the boot partition doesn't
///   support symbolic links.
/// - `firmware` contains the firmware files of the GPUs, at the paths where the kernel looks for
///   them relative to its firmware directory. Symbolic links are replaced with copies.
///
/// The shared libraries and the firmware keep the modification times that they have in the Alpine
/// packages. Consequently, modifying the source code of `init-gpu-helper` doesn't modify them,
/// which [`crate::disk_image::build_disk_image`] relies on in order to not copy them again.
///
/// Similar to `make`, the build is skipped entirely if the outputs are more recent than all the
/// inputs (the source code of `init-gpu-helper`, the Dockerfile, and this source file).
pub fn build_init_gpu_helper(
    multi: &indicatif::MultiProgress,
    project_root: impl AsRef<Path>,
    target: Target,
) -> Result<InitGpuHelperBuildOutput, io::Error> {
    let project_root = project_root.as_ref();
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("GPU helper");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));

    let out_dir = project_root
        .join("target")
        .join("init-gpu-helper")
        .join(target.name());
    // The digests are the ones of the images of `alpine:3.23` for each platform, as printed by
    // `docker buildx imagetools inspect alpine:3.23`.
    let (docker_platform, alpine_digest) = match target.architecture() {
        Architecture::X86_64 => (
            "amd64",
            "sha256:644c1ad8fc45cc581ab1b5ea7ec1bebc9b037fd4801ad697ca124deb3f9c9332",
        ),
        Architecture::Aarch64 => (
            "arm64",
            "sha256:5dda816445facf5f7282dc7689a333278834c74265ba25db2e2eb90509e3a9dd",
        ),
    };
    let image_tag = format!("init-gpu-helper-builder:{}", target.name());
    let output = InitGpuHelperBuildOutput {
        executable: out_dir.join("gpu").join("init-gpu-helper"),
        libraries: out_dir.join("gpu").join("lib"),
        firmware: out_dir.join("firmware"),
    };

    let helper_dir = project_root.join("init-gpu-helper");
    let inputs = [
        helper_dir.join("Cargo.toml"),
        helper_dir.join("Cargo.lock"),
        helper_dir.join("protocol.cddl"),
        helper_dir.join("src").join("main.rs"),
        helper_dir.join("src").join("vulkan.rs"),
        helper_dir.join("src").join("vulkan").join("commands.rs"),
        helper_dir.join("src").join("vulkan").join("convert.rs"),
        helper_dir.join("src").join("vulkan").join("objects.rs"),
        helper_dir.join("src").join("vulkan").join("swapchain.rs"),
        project_root.join("interfaces").join("vulkan.cddl"),
        project_root
            .join("xtask")
            .join("init-gpu-helper-Dockerfile"),
        project_root
            .join("xtask")
            .join("src")
            .join("build_init_gpu_helper.rs"),
    ];
    // The executable is moved into place last by the container, and thus used as the stamp file.
    if output.firmware.is_dir() && build_kernel::is_up_to_date(&output.executable, &inputs)? {
        bar.finish_with_message("up to date");
        return Ok(output);
    }

    fs::create_dir_all(&out_dir)?;

    // Runs inside of the container, with the project root mounted read-only at `/src` and
    // `out_dir` mounted at `/out`. The Cargo target directory is kept in `/out` so that
    // subsequent builds are incremental.
    // Rust links executables statically by default on musl targets, but a static executable can't
    // load the Vulkan drivers and can't be started through the dynamic loader.
    // `ldd` is the musl dynamic loader itself, and thus finds the exact same shared libraries as
    // when the helper runs. It prints one `name => path` line for each shared library that the
    // given file depends on, recursively. `-L` copies the content of symbolic links rather than
    // the links themselves, so each library ends up as a regular file named after the name under
    // which it is looked up, and `-p` preserves the modification times. The dynamic loader is copied
    // explicitly, as `init` executes it directly.
    let script = r#"
        set -e
        export CARGO_TARGET_DIR=/out/cargo-target
        export RUSTFLAGS="-C target-feature=-crt-static"
        cargo build --release --locked --manifest-path /src/init-gpu-helper/Cargo.toml

        rm -rf /out/firmware.tmp
        mkdir -p /out/firmware.tmp
        for family in amdgpu i915 xe nvidia; do
            if [ -d "/lib/firmware/$family" ]; then
                cp -rpL "/lib/firmware/$family" /out/firmware.tmp/
            fi
        done
        rm -rf /out/firmware
        mv /out/firmware.tmp /out/firmware

        rm -rf /out/gpu.tmp
        mkdir -p /out/gpu.tmp/lib
        cp -pL /lib/ld-musl-*.so.1 /usr/lib/libvulkan_*.so /out/gpu.tmp/lib/
        for file in /out/cargo-target/release/init-gpu-helper /usr/lib/libvulkan_*.so; do
            # `ldd` also fails if a symbol is missing, which isn't necessarily a problem as
            # drivers are loaded lazily. Only missing libraries are treated as errors.
            ldd "$file" > /tmp/ldd.txt 2>&1 || true
            if grep "Error loading shared library" /tmp/ldd.txt; then
                exit 1
            fi
            awk '$2 == "=>" { print $1, $3 }' /tmp/ldd.txt | while read -r name path; do
                cp -pL "$path" "/out/gpu.tmp/lib/$name"
            done
        done
        cp /out/cargo-target/release/init-gpu-helper /out/gpu.tmp/
        rm -rf /out/gpu
        mv /out/gpu.tmp /out/gpu
    "#;

    tokio::runtime::Runtime::new()?.block_on(async {
        let docker = bollard::Docker::connect_with_local_defaults().map_err(io::Error::other)?;

        bar.set_message("building Docker image");
        build_kernel::build_image(
            &bar,
            &docker,
            include_bytes!("../init-gpu-helper-Dockerfile"),
            image_tag.clone(),
            docker_platform,
            &[("ALPINE_DIGEST", alpine_digest)],
        )
        .await?;

        bar.set_message("building");
        let options = bollard::query_parameters::CreateContainerOptionsBuilder::default()
            .platform(docker_platform)
            .build();
        let config = bollard::models::ContainerCreateBody {
            image: Some(image_tag),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            cmd: Some(vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
            ]),
            host_config: Some(bollard::config::HostConfig {
                binds: Some(vec![
                    format!("{}:/src:ro", project_root.display()),
                    format!("{}:/out", out_dir.display()),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let container_id = docker
            .create_container(Some(options), config)
            .await
            .map_err(io::Error::other)?
            .id;

        let result = async {
            docker
                .start_container(&container_id, None)
                .await
                .map_err(io::Error::other)?;

            // Show the output of the container until it finishes executing its command.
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
                        .trim()
                        .to_owned();
                    pending_output.drain(..=newline_pos);
                    if bar.is_hidden() {
                        eprintln!("{line}");
                    }
                    bar.set_message(line);
                }
            }

            // Fails if the command exits with a non-zero status code.
            futures_util::TryStreamExt::try_for_each(
                docker.wait_container(&container_id, None),
                |_| async move { Ok(()) },
            )
            .await
            .map_err(io::Error::other)
        }
        .await;

        let _ = docker
            .remove_container(
                &container_id,
                Some(bollard::query_parameters::RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;

        result
    })?;

    if !output.executable.is_file() || !output.firmware.is_dir() {
        bar.abandon_with_message("failed");
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "init-gpu-helper build didn't produce its outputs",
        ));
    }

    bar.finish_with_message("done");
    Ok(output)
}

/// Outcome of [`build_init_gpu_helper`].
pub struct InitGpuHelperBuildOutput {
    /// Executable to copy to `gpu/init-gpu-helper` on the boot partition.
    pub executable: PathBuf,
    /// Directory to copy to `gpu/lib` on the boot partition.
    pub libraries: PathBuf,
    /// Directory to copy to `firmware` on the boot partition.
    pub firmware: PathBuf,
}
