#!/usr/bin/env bash
# Prepares a copy of Servo that compiles for the `wasm32-wasip1-threads` target, used by Redshirt.
#
# Usage, from the `wasm-programs` directory: servo/prepare.sh [destination]
#
# Clones Servo at the commit found in `servo/COMMIT` into the destination (by default
# `wasm-programs/target/servo`), applies `servo/servo.patch`, then copies each crate that has a
# patch in `servo/crates` from the Cargo registry into `third_party/redshirt` and applies its
# patch.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${1:-$SCRIPT_DIR/../target/servo}"
COMMIT="$(cat "$SCRIPT_DIR/COMMIT")"

if [ -e "$DEST" ]; then
    echo "$DEST already exists. Remove it first." >&2
    exit 1
fi

git init -q "$DEST"
git -C "$DEST" fetch -q --depth 1 https://github.com/servo/servo "$COMMIT"
git -C "$DEST" checkout -q FETCH_HEAD

# Download the crates before patching `Cargo.toml`, as the patched `Cargo.toml` points to the
# patched copies of the crates, which don't exist yet.
(cd "$DEST" && cargo fetch -q)

git -C "$DEST" apply "$SCRIPT_DIR/servo.patch"

# Gives the patched Servo access to the crates and interfaces of Redshirt, such as
# `kernel-bindings` and `interfaces/tcp.cddl`.
mkdir -p "$DEST/third_party/redshirt"
ln -s "$(cd "$SCRIPT_DIR/../.." && pwd)" "$DEST/third_party/redshirt/root"

REGISTRY_SRC="${CARGO_HOME:-$HOME/.cargo}/registry/src"
for crate_patch in "$SCRIPT_DIR"/crates/*.patch; do
    crate_and_version="$(basename "$crate_patch" .patch)"
    crate="$(echo "$crate_and_version" | sed -E 's/-[0-9][0-9.]*(-[0-9]+)?$//')"
    source_dir="$(find "$REGISTRY_SRC" -maxdepth 2 -type d -name "$crate_and_version" | head -n 1)"
    if [ -z "$source_dir" ]; then
        echo "$crate_and_version not found in $REGISTRY_SRC" >&2
        exit 1
    fi
    cp -r "$source_dir" "$DEST/third_party/redshirt/$crate"
    rm -f "$DEST/third_party/redshirt/$crate/.cargo_vcs_info.json"
    patch -s -p1 -d "$DEST/third_party/redshirt" < "$crate_patch"
done

echo "Servo is ready in $DEST"
