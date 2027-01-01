use crate::cargo;
use std::{env, path::Path, path::PathBuf, process};

/// Builds ANGLE and the Servo program of `wasm-programs/servo`, and returns the path to the WASI
/// binary of the latter, which uses the `wasm32-wasip1-threads` target. See
/// `wasm-programs/servo/README.md`.
///
/// ANGLE and Servo are downloaded and patched into `wasm-programs/target/angle` and
/// `wasm-programs/target/servo` the first time. Afterwards, these copies are reused as they are,
/// and must be removed in order to apply changes to the patches.
///
/// Returns an error message if the `WASI_SDK_PATH` environment variable isn't set, or if a step
/// fails.
// TODO: detect changes to the patches and to the commits instead of reusing the copies
pub fn build_servo(
    multi: &indicatif::MultiProgress,
    project_root: &Path,
) -> Result<PathBuf, String> {
    if env::var_os("WASI_SDK_PATH").is_none() {
        return Err(String::from(
            "`WASI_SDK_PATH` must point to a wasi-sdk, version 29 or more recent, in order to \
             build Servo",
        ));
    }

    let workspace_dir = project_root.join("wasm-programs");
    let bar = multi.add(indicatif::ProgressBar::new_spinner());
    bar.set_style(
        indicatif::ProgressStyle::with_template("{spinner:.green} {prefix:>14.bold} {wide_msg}")
            .unwrap_or_else(|_| unreachable!()),
    );
    bar.set_prefix("Servo");
    bar.enable_steady_tick(core::time::Duration::from_millis(100));

    // The steps are the ones of the `README.md` files of `angle` and `servo`. They are run by a
    // shell, as `servo/env.sh` must be sourced.
    // `--strip-debug` and `--threads=1` reduce the memory that the linker uses, which is otherwise
    // more than 16 GiB.
    let script = r#"
        set -euo pipefail
        if [ ! -e target/angle/src ]; then angle/prepare.sh; fi
        if [ ! -e target/angle/build/libangle.a ]; then
            cmake -S angle -B target/angle/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
                -DANGLE_DIR="$PWD/target/angle/src" \
                -DCMAKE_TOOLCHAIN_FILE="$WASI_SDK_PATH/share/cmake/wasi-sdk-pthread.cmake"
            ninja -C target/angle/build
        fi
        if [ ! -e target/servo ]; then servo/prepare.sh; fi
        source servo/env.sh
        export CARGO_TARGET_WASM32_WASIP1_THREADS_RUSTFLAGS="-L $PWD/target/angle/build \
            -l static=angle -L $WASI_SDK_PATH/share/wasi-sysroot/lib/wasm32-wasip1-threads \
            -l c++ -l c++abi -C link-arg=--max-memory=2147483648"
        cd target/servo
        cargo rustc --release -p servo-redshirt --bin servo-redshirt \
            --target wasm32-wasip1-threads \
            -- -C link-arg=--strip-debug -C link-arg=--threads=1
    "#;
    let status = cargo::run(
        multi,
        &bar,
        process::Command::new("bash")
            .current_dir(&workspace_dir)
            .args(["-c", script])
            // The variables that Cargo sets for `xtask` itself, such as the toolchain, must not
            // apply to Servo, which has its own toolchain.
            .env_remove("CARGO")
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC"),
    );
    if !status.success() {
        bar.abandon_with_message("failed");
        return Err(String::from("building Servo failed"));
    }

    bar.finish_with_message("done");
    Ok(workspace_dir
        .join("target")
        .join("servo")
        .join("target")
        .join("wasm32-wasip1-threads")
        .join("release")
        .join("servo-redshirt.wasm"))
}
