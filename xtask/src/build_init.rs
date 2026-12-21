use crate::{Target, cargo};
use std::{fs, path::Path, path::PathBuf, process};

/// Configuration passed to [`build_init`].
pub struct Config {
    /// Architecture to build the init program for.
    pub target: Target,
    /// Secret key embedded in the init program and passed to `init::run()`.
    pub secret_key: [u8; 32],
    /// Messages embedded in the init program and passed to `init::run()`.
    pub initial_executor_messages: Vec<u8>,
}

/// Builds the init program and returns the path to the resulting executable.
///
/// The `init` crate is a library. This function creates a temporary Cargo project that depends
/// on it and whose `main` function calls `init::run()` with the values found in `config`,
/// then builds that project.
/// The build artifacts are stored in the `target` directory at the root of the repository, so
/// that they are kept between builds even though the temporary project is deleted.
///
/// # Panic
///
/// Panics if creating the temporary project fails or if the build fails.
pub fn build_init(multi: &indicatif::MultiProgress, config: Config) -> PathBuf {
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("init");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));

    let project_root = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(1)
        .unwrap_or_else(|| unreachable!())
        .to_path_buf();
    let init_dir = project_root.join("init");
    let target_dir = project_root.join("target");
    let rust_target = match config.target {
        Target::X86_64 => "x86_64-unknown-linux-musl",
        Target::Aarch64 => "aarch64-unknown-linux-musl",
    };

    let tmp = tempfile::tempdir()
        .unwrap_or_else(|err| panic!("failed to create temporary directory: {err}"));

    // `{:?}` produces a quoted and escaped string that is also a valid TOML basic string.
    // All the dependencies, including `init` itself, are optimized even though the profile is
    // the development one, as the compilation of the Wasm programs when the system starts is
    // otherwise more than ten times slower. Debug assertions remain enabled.
    let cargo_toml = format!(
        "[package]\n\
         name = \"init-runner\"\n\
         version = \"0.1.0\"\n\
         edition = \"2024\"\n\
         \n\
         [workspace]\n\
         \n\
         [dependencies]\n\
         init = {{ path = {:?} }}\n\
         \n\
         [profile.dev.package.\"*\"]\n\
         opt-level = 3\n",
        init_dir
            .to_str()
            .unwrap_or_else(|| panic!("non-UTF-8 project path")),
    );
    fs::write(tmp.path().join("Cargo.toml"), cargo_toml)
        .unwrap_or_else(|err| panic!("failed to write Cargo.toml: {err}"));
    fs::create_dir(tmp.path().join("src"))
        .unwrap_or_else(|err| panic!("failed to create src directory: {err}"));
    fs::write(
        tmp.path().join("src").join("initial_executor_messages.bin"),
        &config.initial_executor_messages,
    )
    .unwrap_or_else(|err| panic!("failed to write initial_executor_messages.bin: {err}"));
    fs::write(
        tmp.path().join("src").join("secret_key.bin"),
        config.secret_key,
    )
    .unwrap_or_else(|err| panic!("failed to write secret_key.bin: {err}"));
    fs::write(
        tmp.path().join("src").join("main.rs"),
        "fn main() {\n    \
             init::run(init::Config {\n        \
                 secret_key: *include_bytes!(\"secret_key.bin\"),\n        \
                 initial_executor_messages: include_bytes!(\"initial_executor_messages.bin\"),\n    \
             })\n\
         }\n",
    )
    .unwrap_or_else(|err| panic!("failed to write main.rs: {err}"));
    // Reuse the lock file of `init` so that dependency versions stay pinned.
    fs::copy(init_dir.join("Cargo.lock"), tmp.path().join("Cargo.lock"))
        .unwrap_or_else(|err| panic!("failed to copy Cargo.lock: {err}"));

    let status = cargo::run(
        multi,
        &bar,
        process::Command::new(env!("CARGO"))
            .current_dir(tmp.path())
            .arg("build")
            .args(["--target", rust_target])
            .arg("--target-dir")
            .arg(&target_dir)
            // Cargo looks for configuration files starting from the current directory, which is
            // the temporary directory, so the configuration of `init` must be passed explicitly.
            .arg("--config")
            .arg(init_dir.join(".cargo").join("config.toml")),
    );
    if !status.success() {
        bar.abandon_with_message("failed");
        panic!("cargo build failed");
    }
    bar.finish_with_message("done");

    target_dir
        .join(rust_target)
        .join("debug")
        .join("init-runner")
}
