use crate::{
    Target, bootstrap_nodes, build_init, build_init_gpu_helper, build_kernel, build_servo,
    build_wasm_programs,
};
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
    /// Document that describes the Wasm programs that `init` starts. See the documentation of the
    /// [`startup_programs_document`] crate for its format. Always valid.
    pub startup_programs: String,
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

interface_bindings::interface_bindings_definitions_only!("../interfaces/cache.cddl");
interface_bindings::interface_bindings_definitions_only!(
    "../interfaces/content-address-fetch.cddl"
);
interface_bindings::interface_bindings_definitions_only!("../interfaces/executor.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/files-disks.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/input.cddl");
interface_bindings::interface_bindings_definitions_only!(
    "../interfaces/machine-id-private-public.cddl"
);
interface_bindings::interface_bindings_definitions_only!("../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/p2p-server.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/random.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/test.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/udp.cddl");
interface_bindings::interface_bindings_definitions_only!("../interfaces/vulkan.cddl");

/// Graphical programs to include in the disk image. See [`build`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Graphical {
    /// None, as they are useless on a server.
    None,
    /// `blitz-browser`, `compositor`, and `doom`.
    Default,
    /// The default ones, plus Servo in the menu of `compositor`. Building Servo takes a long time
    /// and needs additional tools. See `wasm-programs/servo/README.md`.
    WithServo,
}

/// Builds the kernel, the init ramdisk, `init-gpu-helper`, and the Wasm programs, for the given
/// target.
///
/// `machine_private_key` is the Ed25519 private key that identifies the machine, notably towards the
/// peer-to-peer network, and `p2p_udp_port` the UDP port that the peer-to-peer server listens on. `bootstrap_nodes` are the nodes that the peer-to-peer server
/// contacts, and can contain the server itself. `graphical` indicates which graphical programs to
/// include.
/// Building the same code twice with the same parameters gives the same outputs.
///
/// # Panic
///
/// Panics if building the kernel, `init-gpu-helper`, Servo, or the Wasm programs fails, or if the
/// list of programs to start is invalid.
pub fn build(
    multi: &indicatif::MultiProgress,
    project_root: &Path,
    target: Target,
    machine_private_key: [u8; 32],
    p2p_udp_port: NonZero<u16>,
    bootstrap_nodes: &[bootstrap_nodes::BootstrapNode],
    graphical: Graphical,
) -> BuildOutput {
    let include_graphical = graphical != Graphical::None;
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
    let servo = (graphical == Graphical::WithServo).then(|| {
        build_servo::build_servo(multi, project_root).unwrap_or_else(|err| panic!("{err}"))
    });
    let mut wasm_programs = build_wasm_programs::build_wasm_programs_unordered(
        multi,
        project_root,
        &machine_private_key,
        servo.as_deref(),
    );
    if !include_graphical {
        wasm_programs.retain(|(_, path)| {
            path.file_stem() != Some(OsStr::new("blitz-browser"))
                && path.file_stem() != Some(OsStr::new("compositor"))
                && path.file_stem() != Some(OsStr::new("doom"))
                && path.file_stem() != Some(OsStr::new("fonts-provider"))
        });
    }
    overall.inc(1);

    let p2p_server_starter_wasm =
        p2p_server_starter::build_p2p_server_starter(&p2p_server_starter::Config {
            udp_listening_port: p2p_udp_port,
            bootstrap_nodes: bootstrap_nodes
                .iter()
                .map(|node| p2p_server_starter::BootstrapNode {
                    public_key: node.public_key,
                    ip: IpAddr::V6(node.ip),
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
    // `http3-test`, `p2p-bin`, and `threads-test` also use the interfaces that WASI functions are converted to.
    // `init` starts the programs in alphabetical order, after the ones that they depend on.
    // `blitz-browser`, `doom`, and `servo` aren't in the list, as `compositor` starts them when the
    // user asks for it. `fonts-provider` provides the fonts of `servo`.
    // `p2p-bin` obtains the programs that aren't on the boot disk from the peer-to-peer network, which
    // it only connects to once `p2p-server-starter` has asked it to.
    // `init` starts `machine-id` before all the other ones, in order to know the public key of the
    // machine. `cache-prefix-wrapper` adds a prefix to the entries that `init` stores in the cache.
    let mut startup_programs = String::from(
        "[machine-id-handler]\nname = \"machine-id\"\n\n\
         [programs-fetch-handler]\nname = \"p2p-bin\"\nafter = [\"p2p-server-starter\"]\n\n\
         [programs-compilation-cache]\nname = \"cache-prefix-wrapper\"\n\n",
    );
    // For each program, its name, the interfaces that are handled by the system, and the interfaces
    // that are handled by another program alongside with the name of that program.
    for (name, system_interfaces, program_interfaces) in [
        (
            "cache-prefix-wrapper",
            &[][..],
            &[(cache::HASH, "filesystem-coordinator")][..],
        ),
        (
            "compositor",
            &[
                executor::HASH,
                input::HASH,
                realtime_clock::HASH,
                test::HASH,
                timer::HASH,
                vulkan::HASH,
            ][..],
            // The programs that it starts use the same handlers.
            &[
                (content_address_fetch::HASH, "fonts-provider"),
                (machine_id_public::HASH, "machine-id"),
            ][..],
        ),
        (
            "filesystem-coordinator",
            &[files_disks::HASH, random::HASH, timer::HASH][..],
            &[(machine_id_public::HASH, "machine-id")][..],
        ),
        ("fonts-provider", &[][..], &[][..]),
        (
            "http3-test",
            &[
                random::HASH,
                realtime_clock::HASH,
                test::HASH,
                timer::HASH,
                udp::HASH,
            ][..],
            &[(machine_id_public::HASH, "machine-id")][..],
        ),
        ("machine-id", &[][..], &[][..]),
        (
            "p2p-bin",
            &[random::HASH, realtime_clock::HASH, timer::HASH, udp::HASH][..],
            // No other program must have access to `machine-id-private-public` rather than to
            // `machine-id-public`, as it makes it possible to impersonate the machine.
            &[(machine_id_private_public::HASH, "machine-id")][..],
        ),
        (
            "p2p-server-starter",
            &[][..],
            &[(p2p_server::HASH, "p2p-bin")][..],
        ),
        ("test", &[test::HASH][..], &[][..]),
        (
            "threads-test",
            &[realtime_clock::HASH, test::HASH, timer::HASH][..],
            &[][..],
        ),
        (
            "udp-test",
            &[test::HASH, udp::HASH][..],
            &[(machine_id_public::HASH, "machine-id")][..],
        ),
    ] {
        if (name == "compositor" || name == "fonts-provider") && !include_graphical {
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

    // `init` panics if the document is invalid.
    if let Err(err) =
        startup_programs_document::parse(&startup_programs).and_then(|document| document.validate())
    {
        panic!(
            "invalid list of startup programs: {}",
            startup_programs_document::Diagnostic {
                source: &startup_programs,
                span: err.span.clone(),
                message: &err,
            }
        );
    }

    let init = build_init::build_init(multi, target.architecture());
    overall.inc(1);
    overall.finish_and_clear();

    BuildOutput {
        kernel,
        kernel_modules,
        device_trees,
        init,
        startup_programs,
        gpu_helper,
        gpu_libraries,
        firmware,
        wasm_programs,
    }
}
