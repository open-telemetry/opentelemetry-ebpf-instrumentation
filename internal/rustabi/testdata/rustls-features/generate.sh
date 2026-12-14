#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")"
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
printf '/cargo/registry/src/rustls-0.20.0/src/lib.rs\0' > "$build_dir/dependencies"
for variant in minimal tls12 quic tls12-quic; do
    features=()
    if [[ "$variant" != minimal ]]; then
        features=(--features "rustls/${variant//-/,rustls/}")
    fi
    cargo +1.100.0 rustc --locked --offline --target x86_64-unknown-linux-gnu \
        --target-dir "$build_dir" "${features[@]}" -- \
        -C debuginfo=2 -C codegen-units=1 -C opt-level=z --emit="obj=$build_dir/rustls.o" \
        --remap-path-prefix="$PWD=/fixture"
    ld -m elf_x86_64 --unresolved-symbols=ignore-all -e 0 -o "$build_dir/rustls" "$build_dir/rustls.o"
    objcopy --add-section .rodata.obi.dependencies="$build_dir/dependencies" \
        -j .comment -j '.rodata*' -j '.debug_*' --compress-debug-sections=zlib \
        "$build_dir/rustls" "$build_dir/$variant.elf"
    install -m 0644 "$build_dir/$variant.elf" "$variant.elf"
done
