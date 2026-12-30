use crate::{cargo, filesystem_uuid};
use std::{fs, path::Path, path::PathBuf, process};

/// Configuration of the `filesystem-coordinator` program, which is embedded in its binary.
///
/// The options must be either all provided or all absent. As clap would otherwise always require
/// them, they are explicitly marked as not required.
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct FilesystemCoordinatorConfig {
    /// UUID of the filesystem where to store the files of the `cache` interface, as shown by the
    /// `blkid` command of Linux. If not provided, the `filesystem-coordinator` program isn't
    /// included in the disk image.
    #[arg(long, required = false, requires_all = ["cache_directory", "cache_max_size"], value_parser = filesystem_uuid::parse)]
    pub cache_filesystem: String,
    /// Directory of the filesystem where to store the files of the `cache` interface, as names
    /// separated with `/`. Created if it doesn't exist.
    #[arg(long, required = false, requires_all = ["cache_filesystem", "cache_max_size"], value_parser = |directory: &str| {
        if directory.split('/').any(|name| matches!(name, "" | "." | "..")) {
            return Err("must be one or more names separated with `/`, without any `.` nor `..`");
        }
        Ok(String::from(directory))
    })]
    pub cache_directory: String,
    /// Maximum total size of the files of the `cache` interface, in bytes.
    #[arg(long, required = false, requires_all = ["cache_filesystem", "cache_directory"])]
    pub cache_max_size: u64,
}

/// Builds the Wasm programs of the `wasm-programs` workspace, and returns the hash of each
/// program, as calculated by [`blob_hash::Tree`], alongside the path to its binary, in no
/// particular order.
///
/// The programs are built for the `wasm32-wasip1` target, then passed through
/// [`wasi_to_redshirt::rewrite`] so that they use Redshirt interfaces instead of WASI. The
/// returned paths and hashes are the ones of the rewritten binaries, which are written to the
/// `target/redshirt` directory of the workspace.
///
/// If `filesystem_coordinator` is `None`, the `filesystem-coordinator` program isn't part of the
/// returned list, as it can't work without a configuration.
///
/// # Panic
///
/// Panics if the build fails, if reading a resulting binary fails, if rewriting it fails, or
/// if writing the rewritten binary fails.
pub fn build_wasm_programs_unordered(
    multi: &indicatif::MultiProgress,
    project_root: &Path,
    filesystem_coordinator: Option<&FilesystemCoordinatorConfig>,
) -> Vec<([u8; 32], PathBuf)> {
    let workspace_dir = project_root.join("wasm-programs");
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Wasm programs");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));

    let status = cargo::run(
        multi,
        &bar,
        process::Command::new(env!("CARGO"))
            .current_dir(&workspace_dir)
            .args(["build", "--release", "--workspace"])
            .args(["--target", "wasm32-wasip1"]),
    );
    if !status.success() {
        bar.abandon_with_message("failed");
        panic!("cargo build of the Wasm programs failed");
    }

    let output_dir = workspace_dir.join("target").join("redshirt");
    fs::create_dir_all(&output_dir)
        .unwrap_or_else(|err| panic!("failed to create {}: {err}", output_dir.display()));

    // TODO: list the members of the workspace instead of hardcoding them?
    let programs = [
        "compositor",
        "doom",
        "filesystem-coordinator",
        "http3-test",
        "p2p-bin",
        "test",
        "udp-denied",
        "udp-test",
    ]
    .into_iter()
    .filter(|name| *name != "filesystem-coordinator" || filesystem_coordinator.is_some())
    .map(|program_name| {
        let wasi_path = workspace_dir
            .join("target")
            .join("wasm32-wasip1")
            .join("release")
            .join(format!("{program_name}.wasm"));
        let wasi_wasm = fs::read(&wasi_path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", wasi_path.display()));
        bar.set_message(format!("converting {program_name} from WASI"));
        let max_cache_size;
        let mut args = Vec::from([program_name]);
        if program_name == "filesystem-coordinator"
            && let Some(config) = filesystem_coordinator
        {
            max_cache_size = config.cache_max_size.to_string();
            args.extend([
                &*config.cache_filesystem,
                &*config.cache_directory,
                &*max_cache_size,
            ]);
        }
        let wasm = wasi_to_redshirt::rewrite(&wasi_wasm, &args, &[]).unwrap_or_else(|err| {
            panic!("failed to convert {} from WASI: {err}", wasi_path.display())
        });
        let path = output_dir.join(format!("{program_name}.wasm"));
        fs::write(&path, &wasm)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
        (*blob_hash::Tree::new(&wasm).hash(), path)
    })
    .collect::<Vec<_>>();

    bar.finish_with_message("done");
    programs
}
