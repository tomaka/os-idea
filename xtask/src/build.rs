use crate::{
    Target, bootstrap_nodes, build_init, build_init_gpu_helper, build_kernel, build_wasm_programs,
};
use alloc::collections::BTreeSet;
use core::{net::IpAddr, num::NonZero};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

/// Outcome of [`build`].
pub struct BuildOutput {
    /// Path to the kernel, which is an EFI executable.
    pub kernel: PathBuf,
    /// Path to the directory containing the kernel modules. See [`build_kernel::build_kernel`].
    pub kernel_modules: PathBuf,
    /// Paths to the device trees of the target. See [`build_kernel::build_kernel`].
    pub device_trees: Vec<PathBuf>,
    /// Path to the init ramdisk.
    pub init: PathBuf,
    /// Wasm program that starts the other Wasm programs. See
    /// [`startup_programs_document_exec::build_init2`].
    pub init2: Vec<u8>,
    /// Path to the `init-gpu-helper` executable.
    pub gpu_helper: PathBuf,
    /// Path to the directory containing the shared libraries of `init-gpu-helper`. See
    /// [`build_init_gpu_helper::build_init_gpu_helper`].
    pub gpu_libraries: PathBuf,
    /// Path to the directory containing the firmware of the GPUs.
    pub firmware: PathBuf,
    /// List of Wasm programs to include at the root, with their hashes as calculated by
    /// [`blob_hash::Tree`].
    pub wasm_programs: Vec<([u8; 32], PathBuf)>,
}

interface_bindings::interface_bindings_definitions_only!("../interfaces/files-disks.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/init-startup.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/input.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/p2p-server.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/test.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/udp.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/vulkan.cddl");

/// Builds the kernel, the init ramdisk, `init-gpu-helper`, and the Wasm programs, for the given
/// target.
///
/// `p2p_private_key` is the Ed25519 private key of the peer-to-peer server, and `p2p_udp_port` the
/// UDP port that it listens on. `bootstrap_nodes` are the nodes that the peer-to-peer server
/// contacts, and can contain the server itself. `include_graphical` indicates whether to include and
/// start the `compositor` and `doom` programs, which are useless on a server.
/// `filesystem_coordinator` is the configuration of the `filesystem-coordinator` program, or `None` to
/// not include it. Building the same code twice with the same parameters gives the same outputs.
///
/// # Panic
///
/// Panics if building the kernel, `init-gpu-helper`, or the Wasm programs fails, or if the list of
/// programs to start is invalid.
#[expect(clippy::too_many_arguments)]
pub fn build(
    multi: &indicatif::MultiProgress,
    project_root: &Path,
    target: Target,
    p2p_private_key: [u8; 32],
    p2p_udp_port: NonZero<u16>,
    bootstrap_nodes: &[bootstrap_nodes::BootstrapNode],
    include_graphical: bool,
    filesystem_coordinator: Option<&build_wasm_programs::FilesystemCoordinatorConfig>,
) -> BuildOutput {
    let overall = multi.add(indicatif::ProgressBar::new(4));
    overall.set_style(
        indicatif::ProgressStyle::with_template("{prefix:>16.bold} [{bar:30}] {pos}/{len}")
            .unwrap_or_else(|_| unreachable!())
            .progress_chars("=> "),
    );
    overall.set_prefix("Building");

    let build_kernel::KernelBuildOutput {
        kernel,
        modules: kernel_modules,
        device_trees,
    } = build_kernel::build_kernel(multi, project_root, target).unwrap();
    overall.inc(1);
    let build_init_gpu_helper::InitGpuHelperBuildOutput {
        executable: gpu_helper,
        libraries: gpu_libraries,
        firmware,
    } = build_init_gpu_helper::build_init_gpu_helper(multi, project_root, target).unwrap();
    overall.inc(1);
    let mut wasm_programs = build_wasm_programs::build_wasm_programs_unordered(
        multi,
        project_root,
        filesystem_coordinator,
    );
    if !include_graphical {
        wasm_programs.retain(|(_, path)| {
            path.file_stem() != Some(OsStr::new("compositor"))
                && path.file_stem() != Some(OsStr::new("doom"))
        });
    }
    overall.inc(1);

    let p2p_server_starter_wasm =
        p2p_server_starter::build_p2p_server_starter(&p2p_server_starter::Config {
            private_key: p2p_private_key,
            udp_listening_port: p2p_udp_port,
            bootstrap_nodes: bootstrap_nodes
                .iter()
                .map(|node| p2p_server_starter::BootstrapNode {
                    public_key: node.public_key,
                    ip: IpAddr::V4(node.ip),
                    udp_port: node.port,
                })
                .collect::<Vec<_>>(),
        });
    let p2p_server_starter_path = project_root.join("target").join("p2p-server-starter.wasm");
    fs::write(&p2p_server_starter_path, &p2p_server_starter_wasm).unwrap_or_else(|err| {
        panic!(
            "failed to write {}: {err}",
            p2p_server_starter_path.display()
        )
    });
    wasm_programs.push((
        *blob_hash::Tree::new(&p2p_server_starter_wasm).hash(),
        p2p_server_starter_path,
    ));

    // Document that describes the programs to start. It is generated, as the hashes of the programs
    // are only known after they have been built.
    // `doom`, `http3-test`, and `p2p-bin` also use the interfaces that WASI functions are converted
    // to.
    // `p2p-bin` obtains the programs that aren't on the boot disk from the peer-to-peer network, which
    // it only connects to once `p2p-server-starter` has asked it to.
    let mut startup_programs = String::from(
        "[programs-fetch-handler]\nname = \"p2p-bin\"\nafter = [\"p2p-server-starter\"]\n\n",
    );
    // For each program, its name, the interfaces that are handled by the system, and the interfaces
    // that are handled by another program alongside with the name of that program.
    for (name, system_interfaces, program_interfaces) in [
        (
            "compositor",
            &[input::HASH, test::HASH, vulkan::HASH][..],
            &[][..],
        ),
        (
            "doom",
            &[realtime_clock::HASH, test::HASH, timer::HASH][..],
            &[(input::HASH, "compositor"), (vulkan::HASH, "compositor")][..],
        ),
        (
            "filesystem-coordinator",
            &[files_disks::HASH, timer::HASH][..],
            &[][..],
        ),
        (
            "http3-test",
            &[
                random::HASH,
                realtime_clock::HASH,
                test::HASH,
                timer::HASH,
                udp::HASH,
            ][..],
            &[][..],
        ),
        (
            "p2p-bin",
            &[random::HASH, realtime_clock::HASH, timer::HASH, udp::HASH][..],
            &[][..],
        ),
        (
            "p2p-server-starter",
            &[][..],
            &[(p2p_server::HASH, "p2p-bin")][..],
        ),
        ("test", &[test::HASH][..], &[][..]),
        ("udp-test", &[test::HASH, udp::HASH][..], &[][..]),
    ] {
        if matches!(name, "compositor" | "doom") && !include_graphical {
            continue;
        }
        if name == "filesystem-coordinator" && filesystem_coordinator.is_none() {
            continue;
        }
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
        for interface in system_interfaces {
            startup_programs.push_str(&format!(
                "{} = {{ type = \"system\" }}\n",
                blake3::Hash::from_bytes(*interface)
            ));
        }
        for (interface, handler) in program_interfaces {
            startup_programs.push_str(&format!(
                "{} = {{ type = \"program\", name = \"{handler}\" }}\n",
                blake3::Hash::from_bytes(*interface)
            ));
        }
        startup_programs.push('\n');
    }

    // All the interfaces built in the system are implemented by `init`. This list must match the
    // interfaces that `init` registers.
    let system_interfaces = [
        files_disks::HASH,
        init_startup::HASH,
        input::HASH,
        random::HASH,
        realtime_clock::HASH,
        test::HASH,
        timer::HASH,
        udp::HASH,
        vulkan::HASH,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();

    let init2 = startup_programs_document_exec::build_init2(&startup_programs, &system_interfaces)
        .unwrap_or_else(|err| {
            panic!(
                "invalid list of startup programs: {}",
                startup_programs_document::Diagnostic {
                    source: &startup_programs,
                    span: err.span(),
                    message: &err,
                }
            )
        });

    let init = build_init::build_init(multi, target.architecture());
    overall.inc(1);
    overall.finish_and_clear();

    BuildOutput {
        kernel,
        kernel_modules,
        device_trees,
        init,
        init2,
        gpu_helper,
        gpu_libraries,
        firmware,
        wasm_programs,
    }
}
