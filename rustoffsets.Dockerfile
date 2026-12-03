# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

FROM rust:1.100.1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS rustup

FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS toolchain

ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) cross_cc=gcc-aarch64-linux-gnu; cross_libc=libc6-dev-arm64-cross ;; \
      arm64) cross_cc=gcc-x86-64-linux-gnu; cross_libc=libc6-dev-amd64-cross ;; \
      *) echo "Unsupported build architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    apt-get update && \
    apt-get install -y --no-install-recommends "$cross_cc" "$cross_libc" && \
    rm -rf /var/lib/apt/lists/*

ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:$PATH

COPY --from=rustup /usr/local/cargo/bin/ /usr/local/cargo/bin/

FROM toolchain AS updater
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/dwarfutil/ internal/dwarfutil/
COPY internal/rustabi/ internal/rustabi/
COPY scripts/rust-offsets/ scripts/rust-offsets/
COPY configs/offsets/rust/ configs/offsets/rust/
COPY configs/offsets/rust_versions.json configs/offsets/rust_versions.json
COPY configs/offsets/rust_dependencies.json configs/offsets/rust_dependencies.json
COPY configs/offsets/rust_measurements.json configs/offsets/rust_measurements.json
COPY pkg/internal/ebpf/generictracer/rust_offsets.json pkg/internal/ebpf/generictracer/rust_offsets.json

ARG TARGETARCH
# Make varies this argument to refresh release discovery without clearing cache mounts.
ARG RUST_OFFSETS_RUN
ARG RUST_OFFSETS_FLAGS
RUN --mount=type=cache,id=rust-offsets-rustup-${TARGETARCH},target=/usr/local/rustup,sharing=locked \
    --mount=type=cache,id=rust-offsets-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=rust-offsets-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=rust-offsets-go-${TARGETARCH},target=/root/.cache/go-build,sharing=locked \
    --mount=type=cache,id=rust-offsets-work-${TARGETARCH},target=/work,sharing=locked \
    rustup set auto-self-update disable && \
    go run ./scripts/rust-offsets -update -work-dir /work ${RUST_OFFSETS_FLAGS}

FROM scratch AS export
COPY --from=updater /src/configs/offsets/rust_versions.json /configs/offsets/rust_versions.json
COPY --from=updater /src/configs/offsets/rust_dependencies.json /configs/offsets/rust_dependencies.json
COPY --from=updater /src/configs/offsets/rust_measurements.json /configs/offsets/rust_measurements.json
COPY --from=updater /src/pkg/internal/ebpf/generictracer/rust_offsets.json /pkg/internal/ebpf/generictracer/rust_offsets.json
