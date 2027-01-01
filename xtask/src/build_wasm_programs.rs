use crate::{cargo, disk_image, p2p_private_keys};
use std::{fs, path::Path, path::PathBuf, process};

/// Builds the Wasm programs of the `wasm-programs` workspace, and returns the hash of each
/// program, as calculated by [`blob_hash::Tree`], alongside the path to its binary, in no
/// particular order.
///
/// The programs are built for the `wasm32-wasip1` target, or `wasm32-wasip1-threads` for the ones that
/// create threads, then passed through
/// [`wasi_to_redshirt::rewrite`] so that they use Redshirt interfaces instead of WASI. The
/// returned paths and hashes are the ones of the rewritten binaries, which are written to the
/// `target/redshirt` directory of the workspace.
///
/// `machine_private_key` is the Ed25519 private key that identifies the machine. It is embedded in the
/// `machine-id` program, whose binary must thus be kept secret.
///
/// `servo` is the path to the WASI binary of the Servo program, as returned by
/// [`crate::build_servo::build_servo`], if it must be included. It is then added to the menu of the
/// compositor, and the fonts that it uses are added to the returned list.
///
/// # Panic
///
/// Panics if the build fails, if reading a resulting binary fails, if rewriting it fails, or
/// if writing the rewritten binary fails.
pub fn build_wasm_programs_unordered(
    multi: &indicatif::MultiProgress,
    project_root: &Path,
    machine_private_key: &[u8; 32],
    servo: Option<&Path>,
) -> Vec<([u8; 32], PathBuf)> {
    let workspace_dir = project_root.join("wasm-programs");
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Wasm programs");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));

    for args in [
        &[
            "--workspace",
            "--exclude",
            "threads-test",
            "--target",
            "wasm32-wasip1",
        ][..],
        &[
            "--package",
            "threads-test",
            "--target",
            "wasm32-wasip1-threads",
        ][..],
    ] {
        let status = cargo::run(
            multi,
            &bar,
            process::Command::new(env!("CARGO"))
                .current_dir(&workspace_dir)
                .args(["build", "--release"])
                .args(args),
        );
        if !status.success() {
            bar.abandon_with_message("failed");
            panic!("cargo build of the Wasm programs failed");
        }
    }

    let output_dir = workspace_dir.join("target").join("redshirt");
    fs::create_dir_all(&output_dir)
        .unwrap_or_else(|err| panic!("failed to create {}: {err}", output_dir.display()));

    let storage_volume_id = disk_image::STORAGE_VOLUME_ID
        .to_le_bytes()
        .map(|byte| format!("{byte:02x}"))
        .concat();
    let machine_private_key = p2p_private_keys::format_key(machine_private_key);
    // TODO: list the members of the workspace instead of hardcoding them?
    // `legacy-files-to-persistent-storage` isn't in the list, as its arguments contain the public key of
    // a user, which isn't known here.
    let programs = [
        "blitz-browser",
        "cache-prefix-wrapper",
        "doom",
        "filesystem-coordinator",
        "fonts-provider",
        "http3-test",
        "machine-id",
        "p2p-bin",
        "personal-data-access-granting",
        "tcp-denied",
        "test",
        "threads-test",
        "udp-denied",
        "udp-test",
        "servo",
        // Must be after all the programs that its menu contains.
        "compositor",
    ];
    let mut built = Vec::with_capacity(programs.len());
    // Arguments of `compositor`: the name of each program of the menu, and its hash.
    let mut menu = Vec::new();
    // Arguments of `servo` that indicate its fonts. See `wasm-programs/servo/README.md`.
    let mut servo_fonts = Vec::new();
    for program_name in programs {
        let wasi_path = if program_name == "servo" {
            let Some(servo) = servo else { continue };
            // Servo uses the fonts of `blitz-browser`, which `fonts-provider` provides.
            let fonts_dir = workspace_dir.join("blitz-browser").join("fonts");
            for (file, weight, family) in [
                ("LiberationSans-Regular.ttf", 400, "Liberation Sans"),
                ("LiberationSans-Bold.ttf", 700, "Liberation Sans"),
                ("LiberationSerif-Regular.ttf", 400, "Liberation Serif"),
                ("LiberationMono-Regular.ttf", 400, "Liberation Mono"),
            ] {
                let path = fonts_dir.join(file);
                let font = fs::read(&path)
                    .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
                servo_fonts.push(format!(
                    "--font={}:{weight}:0:{family}",
                    blob_hash::Tree::new(&font)
                        .hash()
                        .map(|byte| format!("{byte:02x}"))
                        .concat()
                ));
            }
            servo.to_path_buf()
        } else {
            workspace_dir
                .join("target")
                .join(if program_name == "threads-test" {
                    "wasm32-wasip1-threads"
                } else {
                    "wasm32-wasip1"
                })
                .join("release")
                .join(format!("{program_name}.wasm"))
        };
        let wasi_wasm = fs::read(&wasi_path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", wasi_path.display()));
        bar.set_message(format!("converting {program_name} from WASI"));
        let args = if program_name == "filesystem-coordinator" {
            // Uses the `/storage` directory of the `storage` partition. The cache uses at most 128 MiB.
            vec![program_name, &*storage_volume_id, "storage", "134217728"]
        } else if program_name == "cache-prefix-wrapper" {
            // `init` is its only user, and stores the programs that it has compiled.
            vec![program_name, "compilation-artifact-"]
        } else if program_name == "machine-id" {
            vec![program_name, &*machine_private_key]
        } else if program_name == "servo" {
            // TODO: let the user choose the page, once the program has an address bar
            [
                program_name,
                "data:text/html,<h1>Servo on Redshirt</h1><p><a href=\"https://servo.org\">servo.org</a></p>",
            ]
                .into_iter()
                .chain(servo_fonts.iter().map(String::as_str))
                .collect::<Vec<_>>()
        } else if program_name == "compositor" {
            core::iter::once(program_name)
                .chain(menu.iter().map(String::as_str))
                .collect::<Vec<_>>()
        } else {
            vec![program_name]
        };
        let wasm = wasi_to_redshirt::rewrite(
            &wasi_wasm,
            &args,
            &[],
            // `blitz-browser` imports functions that open files, but doesn't need any.
            wasi_to_redshirt::FilesystemAccess::None,
        )
        .unwrap_or_else(|err| panic!("failed to convert {} from WASI: {err}", wasi_path.display()));
        let path = output_dir.join(format!("{program_name}.wasm"));
        fs::write(&path, &wasm)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
        let hash = *blob_hash::Tree::new(&wasm).hash();
        let menu_name = match program_name {
            "blitz-browser" => Some("Browser"),
            "doom" => Some("DOOM"),
            "servo" => Some("Servo"),
            _ => None,
        };
        if let Some(menu_name) = menu_name {
            menu.push(format!("{menu_name}={}", blake3::Hash::from_bytes(hash)));
        }
        built.push((hash, path));
    }

    bar.finish_with_message("done");
    built
}
