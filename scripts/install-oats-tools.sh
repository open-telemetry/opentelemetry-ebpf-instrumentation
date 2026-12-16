#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

INSTALL_DIR=${1:-.tools/oats}
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
x86_64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*)
  echo "unsupported architecture: $ARCH" >&2
  exit 1
  ;;
esac
if [[ "$OS" != linux ]]; then
  echo "OATS integration tests require Linux (got $OS)" >&2
  exit 1
fi

case "$ARCH" in
amd64)
  # renovate: datasource=github-release-attachments depName=oats-linux-amd64 packageName=grafana/oats versioning=semver
  OATS_VERSION=v0.11.0
  OATS_SHA256=35608cc075c3c9af15559c52652096272cf7a1aaf49c455a1646d825025e7e75
  # renovate: datasource=github-release-attachments depName=gcx-linux-amd64 packageName=grafana/gcx versioning=semver
  GCX_VERSION=v1.10.0
  GCX_SHA256=6d2732e6577a12b24bddb4509365dd67039a2a767e5c5e50eb4e915e4ad193da
  ;;
arm64)
  # renovate: datasource=github-release-attachments depName=oats-linux-arm64 packageName=grafana/oats versioning=semver
  OATS_VERSION=v0.11.0
  OATS_SHA256=35b63d3b53291dc8f05f1f1981b01a5119d41d0820602a655100881ac72e05eb
  # renovate: datasource=github-release-attachments depName=gcx-linux-arm64 packageName=grafana/gcx versioning=semver
  GCX_VERSION=v1.10.0
  GCX_SHA256=7c17100897bfea9996305f71a5bcf50eace6a7b9fb3ef900b102dc4defb1e7f3
  ;;
esac

mkdir -p "$INSTALL_DIR"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

download_and_install() {
  local name=$1 version=$2 checksum=$3
  local archive="${name}_${version#v}_linux_${ARCH}.tar.gz"
  local url="https://github.com/grafana/${name}/releases/download/${version}/${archive}"
  curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors -o "$TMP_DIR/$archive" "$url"
  printf '%s  %s\n' "$checksum" "$TMP_DIR/$archive" | sha256sum --check --status
  tar -xzf "$TMP_DIR/$archive" -C "$TMP_DIR" "$name"
  install -m 0755 "$TMP_DIR/$name" "$INSTALL_DIR/$name"
}

download_and_install oats "$OATS_VERSION" "$OATS_SHA256"
download_and_install gcx "$GCX_VERSION" "$GCX_SHA256"
