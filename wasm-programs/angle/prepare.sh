#!/usr/bin/env bash
# Prepares a copy of ANGLE that compiles for the `wasm32-wasip1-threads` target, used by Redshirt.
#
# Usage: wasm-programs/angle/prepare.sh [destination]
#
# Downloads ANGLE at the commit found in `COMMIT` into the destination (by default
# `wasm-programs/target/angle/src`), together with the dependencies that the Vulkan backend needs,
# then applies `angle.patch`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${1:-$SCRIPT_DIR/../target/angle/src}"

if [ -e "$DEST" ]; then
    echo "$DEST already exists. Remove it first." >&2
    exit 1
fi

fetch() {
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "https://chromium.googlesource.com/$2" "$3"
    git -C "$1" checkout -q FETCH_HEAD
}

fetch "$DEST" angle/angle "$(cat "$SCRIPT_DIR/COMMIT")"

# The commits are the ones found in the `DEPS` file of ANGLE.
fetch "$DEST/third_party/spirv-headers/src" external/github.com/KhronosGroup/SPIRV-Headers \
    ce4f29cd5a7b810166292fcf2bb0f7fb9918c60e
fetch "$DEST/third_party/spirv-tools/src" external/github.com/KhronosGroup/SPIRV-Tools \
    4276f839c27e956aa71fe0e509b149070c3bfcfa
fetch "$DEST/third_party/vulkan-headers/src" external/github.com/KhronosGroup/Vulkan-Headers \
    b32b336a4e540ca06c830c48deee337b6f5bca20
fetch "$DEST/third_party/vulkan_memory_allocator" \
    external/github.com/GPUOpen-LibrariesAndSDKs/VulkanMemoryAllocator \
    7e55b011e16182fc349149abbd3aaf3b1db46421
fetch "$DEST/third_party/zlib" chromium/src/third_party/zlib \
    2ca6c6d74020a2b02b80741c68843ff121490186

git -C "$DEST" apply "$SCRIPT_DIR/angle.patch"

echo "ANGLE is ready in $DEST"
