#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Run by meson.build: a release build of the two programs, copied to where meson
# expects its outputs.
#
#   meson-cargo.sh CARGO SOURCE_DIR TARGET_DIR APP_OUT PROXY_OUT [CARGO_ARG...]
set -eu

cargo=$1 source=$2 target=$3 app=$4 proxy=$5
shift 5

"$cargo" build --manifest-path "$source/Cargo.toml" --target-dir "$target" \
    --release --locked -p cipher-gtk -p cipher-proxy "$@"
cp "$target/release/cipher-gtk" "$app"
cp "$target/release/cipher-proxy" "$proxy"
