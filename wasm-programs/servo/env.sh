# Environment variables needed to compile Servo for `wasm32-wasip1-threads`.
#
# Usage, from the `wasm-programs` directory: source servo/env.sh
#
# `WASI_SDK_PATH` must point to a wasi-sdk (version 29 or more recent), whose sysroot contains
# `wasm32-wasip1-threads`, including libc++.

if [ -z "${WASI_SDK_PATH:-}" ]; then
    echo "WASI_SDK_PATH must be set" >&2
    return 1
fi

_servo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_servo_dest="${SERVO_DIR:-$_servo_dir/../target/servo}"
# FreeType includes `zlib.h` from the source of `libz-sys`, which isn't in the crate published on
# crates.io.
_zlib_dir="$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" -maxdepth 5 -type f -path '*/libz-sys-*/src/zlib/zlib.h' | sort | tail -n 1 | xargs dirname)"

export CC_wasm32_wasip1_threads="$WASI_SDK_PATH/bin/clang"
export CXX_wasm32_wasip1_threads="$WASI_SDK_PATH/bin/clang++"
export AR_wasm32_wasip1_threads="$WASI_SDK_PATH/bin/llvm-ar"
export CFLAGS_wasm32_wasip1_threads="-I$_servo_dest/third_party/redshirt/include -I$_zlib_dir --sysroot=$WASI_SDK_PATH/share/wasi-sysroot -pthread"
export CXXFLAGS_wasm32_wasip1_threads="--sysroot=$WASI_SDK_PATH/share/wasi-sysroot -pthread"

unset _servo_dir _servo_dest _zlib_dir
