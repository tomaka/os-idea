use crate::{
    Target, build_init, build_init_gpu_helper, build_init2, build_kernel, build_wasm_programs,
};
use alloc::collections::BTreeMap;
use core::iter;
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

/// Outcome of [`build`].
pub struct BuildOutput {
    /// Path to the kernel, which is an EFI executable.
    pub kernel: PathBuf,
    /// Path to the directory containing the kernel modules. See [`build_kernel::build_kernel`].
    pub kernel_modules: PathBuf,
    /// Path to the init ramdisk.
    pub init: PathBuf,
    /// Wasm program that starts the other Wasm programs. See [`build_init2::build_init2`].
    pub init2: Vec<u8>,
    /// Path to the `init-gpu-helper` executable.
    pub gpu_helper: PathBuf,
    /// Path to the directory containing the shared libraries of `init-gpu-helper`. See
    /// [`build_init_gpu_helper::build_init_gpu_helper`].
    pub gpu_libraries: PathBuf,
    /// Path to the directory containing the firmware of the GPUs.
    pub firmware: PathBuf,
    /// List of Wasm programs to include at the root.
    pub wasm_programs: Vec<([u8; 32], PathBuf)>,
}

interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/message-tunneling.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/test.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/udp.cddl");

/// Builds the kernel, the init ramdisk, `init-gpu-helper`, and the Wasm programs, for the given
/// target.
///
/// # Panic
///
/// Panics if building the kernel, `init-gpu-helper`, or the Wasm programs fails, or if the list of
/// programs to start is invalid.
pub fn build(multi: &indicatif::MultiProgress, project_root: &Path, target: Target) -> BuildOutput {
    let overall = multi.add(indicatif::ProgressBar::new(4));
    overall.set_style(
        indicatif::ProgressStyle::with_template("{prefix:>16.bold} [{bar:30}] {pos}/{len}")
            .unwrap_or_else(|_| unreachable!())
            .progress_chars("=> "),
    );
    overall.set_prefix("Building");

    let init_secret_key = x25519_dalek::StaticSecret::from(rand::random::<[u8; 32]>());
    let init_public_key = x25519_dalek::PublicKey::from(&init_secret_key);

    let build_kernel::KernelBuildOutput {
        kernel,
        modules: kernel_modules,
    } = build_kernel::build_kernel(multi, project_root, target).unwrap();
    overall.inc(1);
    let build_init_gpu_helper::InitGpuHelperBuildOutput {
        executable: gpu_helper,
        libraries: gpu_libraries,
        firmware,
    } = build_init_gpu_helper::build_init_gpu_helper(multi, project_root, target).unwrap();
    overall.inc(1);
    let wasm_programs = build_wasm_programs::build_wasm_programs_unordered(multi, project_root);
    overall.inc(1);

    // Document that describes the programs to start. It is generated, as the hashes of the programs
    // are only known after they have been built.
    // `http3-test` also uses the interfaces that WASI functions are converted to.
    let mut startup_programs = String::new();
    for (name, interfaces) in [
        (
            "http3-test",
            &[
                random::HASH,
                realtime_clock::HASH,
                test::HASH,
                timer::HASH,
                udp::HASH,
            ][..],
        ),
        ("test", &[test::HASH][..]),
        ("udp-test", &[test::HASH, udp::HASH][..]),
    ] {
        let Some((hash, _)) = wasm_programs
            .iter()
            .find(|(_, path)| path.file_stem() == Some(OsStr::new(name)))
        else {
            panic!("no Wasm program named {name}")
        };
        startup_programs.push_str(&format!(
            "[programs.{name}]\nhash = \"{}\"\n\n[programs.{name}.interfaces]\n",
            blake3::Hash::from_bytes(*hash)
        ));
        for interface in interfaces {
            startup_programs.push_str(&format!(
                "{} = {{ type = \"system\" }}\n",
                blake3::Hash::from_bytes(*interface)
            ));
        }
        startup_programs.push('\n');
    }

    // All the interfaces built in the system are implemented by `init`. This list must match the
    // interfaces that `init` registers.
    let system_programs = [
        executor::HASH,
        message_tunneling::HASH,
        random::HASH,
        realtime_clock::HASH,
        test::HASH,
        timer::HASH,
        udp::HASH,
    ]
    .into_iter()
    .map(|interface| (interface, init_public_key.to_bytes()))
    .collect::<BTreeMap<_, _>>();

    let init2 =
        build_init2::build_init2(&startup_programs, &system_programs).unwrap_or_else(|err| {
            panic!(
                "invalid list of startup programs: {}",
                startup_programs_document::Diagnostic {
                    source: &startup_programs,
                    span: err.span(),
                    message: &err,
                }
            )
        });

    let messages = iter::once(executor::StartRequest(
        [0; 32],
        executor::Interfaces(Default::default()),
    ));

    let init = build_init::build_init(
        multi,
        build_init::Config {
            target,
            secret_key: *init_secret_key.as_bytes(),
            initial_executor_messages: messages.fold(Vec::new(), |mut out_buffer, message| {
                message.encode_into(|slice| out_buffer.extend_from_slice(slice));
                out_buffer
            }),
        },
    );
    overall.inc(1);
    overall.finish_and_clear();

    BuildOutput {
        kernel,
        kernel_modules,
        init,
        init2,
        gpu_helper,
        gpu_libraries,
        firmware,
        wasm_programs,
    }
}
