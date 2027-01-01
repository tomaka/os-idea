# ANGLE for Redshirt

This directory contains what is needed to compile [ANGLE](https://chromium.googlesource.com/angle/angle)
for the `wasm32-wasip1-threads` target, which Redshirt programs use. ANGLE translates OpenGL ES
into Vulkan. [Servo](https://servo.org) draws with OpenGL ES, while the `vulkan` interface is the only way for
a Redshirt program to use the GPU.

- `COMMIT` is the commit of ANGLE that the patch applies to.
- `angle.patch` contains the changes made to ANGLE.
- `CMakeLists.txt` compiles ANGLE. It replaces ANGLE's own build system, which depends on Chromium's
  and doesn't support WASI.

## Compiling

Requirements: CMake, Ninja, and version 29 or more recent of the
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk). `WASI_SDK_PATH` must point to the latter.

All the commands and paths below are relative to the `wasm-programs` directory.

```sh
angle/prepare.sh                   # Downloads and patches ANGLE into `target/angle/src`.
cmake -S angle -B target/angle/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DANGLE_DIR="$PWD/target/angle/src" \
    -DCMAKE_TOOLCHAIN_FILE="$WASI_SDK_PATH/share/cmake/wasi-sdk-pthread.cmake"
ninja -C target/angle/build
```

This creates `target/angle/build/libangle.a`, which contains the `egl*` and `gl*` functions. The
headers are in `target/angle/src/include`. A program that uses the library must also link to libc++
and libc++abi, and to a library that provides the `vk*` functions.

There is no window system. Programs must obtain their display by passing
`EGL_PLATFORM_ANGLE_TYPE_VULKAN_ANGLE` to `eglGetPlatformDisplay`, and draw in a pbuffer or a
framebuffer object.

## What ANGLE needs from Vulkan

ANGLE refers to the functions of Vulkan 1.0 and 1.1 directly by their name, which means that the
program doesn't link if one is missing. This includes functions of `VK_KHR_surface`,
`VK_KHR_swapchain` and `VK_KHR_get_surface_capabilities2`, which are never called. To obtain the
list:

```sh
"$WASI_SDK_PATH/bin/llvm-nm" -u target/angle/build/libangle.a | grep -oE '\bvk[A-Z]\w*' | sort -u
```

The other functions are obtained through `vkGetDeviceProcAddr` (`vkCmdBeginRenderingKHR` and
`vkCmdEndRenderingKHR`) and `vkGetInstanceProcAddr` (`vkEnumerateInstanceVersion`, with a null
instance).

OpenGL ES 3.0, the version that Servo uses, requires:

- Vulkan 1.1.
- The `VK_KHR_image_format_list` and `VK_EXT_provoking_vertex` extensions, the latter with the
  `provokingVertexLast` feature.
- The `independentBlend` and `vertexPipelineStoresAndAtomics` features.
- The `standardSampleLocations` limit, and a value of `maxPerStageDescriptorUniformBuffers` and
  `maxVertexOutputComponents` slightly above the minimums of OpenGL ES, 12 and 64, as ANGLE reserves
  some for itself.

`VK_KHR_dynamic_rendering` isn't required. When it is there, the patched ANGLE always uses it instead
of `VkRenderPass`.

Also note that:

- Memory doesn't need to be host coherent. ANGLE calls `vkFlushMappedMemoryRanges` and
  `vkInvalidateMappedMemoryRanges` when it isn't.
- ANGLE adds a `VkPipelineVertexInputDivisorStateCreateInfo` to graphics pipelines even when
  `VK_EXT_vertex_attribute_divisor` isn't supported. In that case all the divisors are 1, which is
  Vulkan's default, and the structure can be ignored.
- ANGLE starts one background thread, which checks the status of fences and destroys objects, so the
  `vk*` functions are called from several threads.

## Updating the patch

Make the changes in `target/angle/src`, then run:

```sh
git -C target/angle/src add --intent-to-add src include
git -C target/angle/src diff > angle/angle.patch
```

When changing `COMMIT`, copy the commits of the dependencies from ANGLE's `DEPS` file to
`prepare.sh`.
