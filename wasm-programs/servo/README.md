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

`cargo check` succeeds, including SpiderMonkey. Servo can't be linked or run yet. What's missing:

- **Drawing.** Servo draws with OpenGL ES through `surfman`. The patched `surfman` has a backend
  that expects ANGLE, configured to translate OpenGL ES into Vulkan, to be linked statically. ANGLE
  isn't built yet, and neither is the Vulkan library on top of the `vulkan` interface that ANGLE
  needs.
- **Network.** WASI can't open connections. `components/net/redshirt_tcp.rs` is where connections
  will be opened through the `tcp` interface. Until then, every connection fails.
- **Fonts.** The font list (`components/fonts/platform/freetype/redshirt/font_list.rs`) is empty.
  Fonts are meant to be obtained through the `content-address-fetch` interface.
- **`setjmp` and `longjmp`.** They need the Wasm exception handling proposal, which the VM doesn't
  support. `third_party/redshirt/include/setjmp.h` replaces them with a version that aborts instead
  of jumping. FreeType jumps when a glyph doesn't fit in its working buffer.
- **JavaScript** runs in SpiderMonkey's interpreter, as there is no JIT for Wasm.
- WebGL, WebGPU, media, the sandbox, and multiprocess mode are turned off.

## Compiling

Requirements:

- The Rust toolchain named in Servo's `rust-toolchain.toml`, with the `wasm32-wasip1-threads`
  target.
- [wasi-sdk](https://github.com/WebAssembly/wasi-sdk) 29 or more recent. `WASI_SDK_PATH` must
  point to it. ANGLE is built with the same version, as libc++ can't be mixed.
- A clang for the host machine, version 19 or more recent, in `PATH`. SpiderMonkey's build system
  uses it to compile its tools.

From the `wasm-programs` directory:

```sh
servo/prepare.sh                   # Clones and patches Servo into `target/servo`.
source servo/env.sh                # Sets the C and C++ compilers and their flags.
cd target/servo
cargo check -p servo --target wasm32-wasip1-threads --no-default-features --features bundled
```

## Updating the patches

Make the changes in the prepared copy of Servo, then regenerate the patch files from the
`wasm-programs` directory. For Servo:

```sh
git -C target/servo add --intent-to-add components third_party/redshirt/include
git -C target/servo diff $(cat servo/COMMIT) -- . ':(exclude)Cargo.lock' \
    ':(exclude)third_party/redshirt/root' \
    $(for p in servo/crates/*.patch; do echo ":(exclude)third_party/redshirt/$(basename $p .patch | sed -E 's/-[0-9][0-9.]*(-[0-9]+)?$//')"; done) \
    > servo/servo.patch
```

For a crate, compare the copy in `target/servo/third_party/redshirt/<crate>` with the original in
the Cargo registry, with `diff -ruN a/<crate> b/<crate>`.
