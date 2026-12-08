#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")"
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo +1.100.0 rustc --locked --offline --target x86_64-unknown-linux-gnu --target-dir "$build_dir" -- \
    -C debuginfo=2 -C codegen-units=1 -C opt-level=z --emit="obj=$build_dir/rustls.o" \
    --remap-path-prefix="$PWD=/fixture"
ld -m elf_x86_64 --unresolved-symbols=ignore-all -e 0 -o "$build_dir/rustls" "$build_dir/rustls.o"
# Inlined dependency code may leave no source paths in this crate's object.
# Preserve the pinned dependency identity alongside the compiler and debug data.
version=$(awk '/^name = "rustls"$/ { found=1; next } found && /^version = / { gsub(/"/, "", $3); print $3; exit }' Cargo.lock)
test -n "$version"
printf '/cargo/registry/src/rustls-%s/src/lib.rs\0' "$version" > "$build_dir/dependencies"
objcopy --add-section .rodata.obi.dependencies="$build_dir/dependencies" -j .comment -j '.rodata*' -j '.debug_*' --compress-debug-sections=zlib "$build_dir/rustls" "$build_dir/rustls.elf"
install -m 0644 "$build_dir/rustls.elf" rustls.elf
