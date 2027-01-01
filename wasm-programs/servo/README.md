# Servo for Redshirt

This directory contains the changes needed to compile the [Servo](https://servo.org) web engine
for the `wasm32-wasip1-threads` target, which Redshirt programs use.

Servo doesn't accept patches written with AI tools, so the changes are kept here as patch files
instead of being sent upstream:

- `COMMIT` is the commit of Servo that the patches apply to.
- `servo.patch` applies to Servo itself.
- `crates/<crate>-<version>.patch` applies to a crate from crates.io. `servo.patch` makes Servo use
  the patched copies of these crates through `[patch.crates-io]`.

## Status

`ports/redshirt` is a program that shows a page on the preferred display of the `vulkan`
interface, which is a window when the program is started by the compositor. With `--screenshot`, it
instead sends an image of the page through the `test` interface once the page has loaded. It draws
pages with text, boxes and colors correctly, and was checked in Redshirt's executor with lavapipe as
GPU, both with a virtual display and with `--screenshot`. The mouse and the keyboard work through
the `input` interface: clicking a link follows it, and pressing a key runs the `keydown` handlers of
the page. What's missing:

- **Browser interface.** There is no address bar, no back button, and no tabs. The URL can only be
  passed as an argument.
- **Files.** Programs with threads can't open files yet, so nothing that Servo stores (cookies, local
  storage, cache) is kept. Servo logs a warning each time it fails to open one.
- **`setjmp` and `longjmp`.** `third_party/redshirt/include/setjmp.h` replaces them with a version
  that aborts instead of jumping. FreeType jumps when a glyph doesn't fit in its working buffer.
  FreeType should instead be compiled for Wasm exception handling, which Redshirt now supports.
- **C++ exceptions.** OTS, which checks web fonts, throws an exception when a font is invalid. This
  aborts the program, as libc++ isn't compiled with exceptions.
- **JavaScript** runs in SpiderMonkey's interpreter, as there is no JIT for Wasm.
- WebGL, WebGPU, media, the sandbox, and multiprocess mode are turned off.

How Servo reaches the rest of the system:

- **Drawing.** Servo draws with OpenGL ES through `surfman`. The patched `surfman` has a backend
  for ANGLE (see `wasm-programs/angle`), which translates OpenGL ES into Vulkan, on top of
  `wasm-programs/libvulkan`.
- **Network.** `components/net/redshirt_tcp.rs` resolves names through the `udp` interface and
  opens connections through the `tcp` interface.
- **Fonts.** The program receives the list of fonts in its arguments, as
  `--font=<hash>:<weight>:<italic>:<family>`. The files are obtained from their hash through the
  `content-address-fetch` interface (`components/shared/fonts/redshirt.rs`), and Servo shapes and
  rasterizes them itself.

## Compiling

Requirements:

- The Rust toolchain named in Servo's `rust-toolchain.toml`, with the `wasm32-wasip1-threads`
  target.
- [wasi-sdk](https://github.com/WebAssembly/wasi-sdk) 29 or more recent. `WASI_SDK_PATH` must
  point to it. ANGLE is built with the same version, as libc++ can't be mixed.
- A clang for the host machine, version 19 or more recent, in `PATH`. SpiderMonkey's build system
  uses it to compile its tools.
- ANGLE, built as explained in `wasm-programs/angle`.
- About 16 GiB of memory, counting swap, for the linker.

From the `wasm-programs` directory:

```sh
servo/prepare.sh                   # Clones and patches Servo into `target/servo`.
source servo/env.sh                # Sets the C and C++ compilers and their flags.
export CARGO_TARGET_WASM32_WASIP1_THREADS_RUSTFLAGS="-L $PWD/target/angle/build -l static=angle \
    -L $WASI_SDK_PATH/share/wasi-sysroot/lib/wasm32-wasip1-threads -l c++ -l c++abi \
    -C link-arg=--max-memory=2147483648"
cd target/servo
cargo rustc --release -p servo-redshirt --bin servo-redshirt --target wasm32-wasip1-threads \
    -- -C link-arg=--strip-debug -C link-arg=--threads=1
```

`--strip-debug` and `--threads=1` reduce how much memory the linker uses. This creates
`target/servo/target/wasm32-wasip1-threads/release/servo-redshirt.wasm`, of about 110 MB.

## Updating the patches

Make the changes in the prepared copy of Servo, then regenerate the patch files from the
`wasm-programs` directory. For Servo:

```sh
git -C target/servo add --intent-to-add components ports/redshirt third_party/redshirt/include
git -C target/servo diff $(cat servo/COMMIT) -- . ':(exclude)Cargo.lock' \
    ':(exclude)third_party/redshirt/root' \
    $(for p in servo/crates/*.patch; do echo ":(exclude)third_party/redshirt/$(basename $p .patch | sed -E 's/-[0-9][0-9.]*(-[0-9]+)?$//')"; done) \
    > servo/servo.patch
```

For a crate, compare the copy in `target/servo/third_party/redshirt/<crate>` with the original in
the Cargo registry, with `diff -ruN a/<crate> b/<crate>`.
