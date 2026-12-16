#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
repo_root=$(git rev-parse --show-toplevel)
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
mkdir "$build_dir/src"
cp "$repo_root/configs/offsets/hyper/library.rs" "$build_dir/src/main.rs"
sed 's/version = "1"/version = "=1.10.1"/' "$repo_root/configs/offsets/hyper/Cargo.toml" > "$build_dir/Cargo.toml"
jq -r '."hyper-1.10.1-default".lock[]' "$repo_root/configs/offsets/rust_dependencies.json" > "$build_dir/Cargo.lock"
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo +1.100.1 rustc --manifest-path "$build_dir/Cargo.toml" --locked --offline --target x86_64-unknown-linux-gnu --target-dir "$build_dir/target" -- \
    -C debuginfo=2 -C codegen-units=1 -C opt-level=z --emit="obj=$build_dir/hyper.o" \
    --remap-path-prefix="$build_dir=/fixture"
ld -m elf_x86_64 --unresolved-symbols=ignore-all -e 0 -o "$build_dir/hyper" "$build_dir/hyper.o"
for library in hyper tokio; do
    version=$(awk -v library="$library" '$0 == "name = \"" library "\"" { found=1; next } found && /^version = / { gsub(/"/, "", $3); print $3; exit }' "$build_dir/Cargo.lock")
    test -n "$version"
    printf '/cargo/registry/src/%s-%s/src/lib.rs\0' "$library" "$version" >> "$build_dir/dependencies"
done
objcopy --add-section .rodata.obi.dependencies="$build_dir/dependencies" -j .comment -j '.rodata*' -j '.debug_*' --compress-debug-sections=zlib "$build_dir/hyper" hyper.elf

chmod 0644 hyper.elf
