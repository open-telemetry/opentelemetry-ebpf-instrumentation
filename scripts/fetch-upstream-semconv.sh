#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Pre-fetch the core and GenAI models into schemas/obi/.deps/ so Weaver can
# resolve both offline. Cloning on container startup can take 30–60 seconds
# on a cold CI runner and trip the otelcol-to-Weaver health check.
# The registry manifest is the single source of truth for both version pins.
set -euo pipefail

registry=$(cd "$(dirname "$0")/../schemas/obi" && pwd)
deps="$registry/.deps"

pinned_version() {
  sed -nE "s|^ *registry_path: \\.deps/$1-(v[0-9]+\\.[0-9]+\\.[0-9]+)/model$|\\1|p" "$registry/manifest.yaml"
}

core=$(pinned_version upstream)
genai=$(pinned_version upstream-genai)
if [[ -z "$core" || -z "$genai" ]]; then
  echo 'Missing pinned core or GenAI registry in schemas/obi/manifest.yaml' >&2
  exit 1
fi
core_path=".deps/upstream-$core/model"
if [[ -d "$deps/upstream-genai-$genai/model" ]] &&
   ! grep -Fqx "    registry_path: $core_path" "$deps/upstream-genai-$genai/model/manifest.yaml"; then
  echo "Cached GenAI registry $genai does not reference $core_path" >&2
  exit 1
fi
if [[ -d "$deps/upstream-$core/model" && -d "$deps/upstream-genai-$genai/model" ]]; then
  exit 0
fi

mkdir -p "$deps"
stage=$(mktemp -d "$deps/.fetch-XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

fetch() {
  local repo="$1" version="$2" dir="$3"
  [[ ! -d "$deps/$dir/model" ]] || return 0
  mkdir "$stage/$dir"
  echo "Fetching $repo $version"
  curl -fsSL --connect-timeout 15 --retry 5 --retry-delay 2 --retry-all-errors \
    --retry-max-time 180 -o "$stage/model.tar.gz" \
    "https://github.com/open-telemetry/$repo/archive/refs/tags/$version.tar.gz"
  tar -xzf "$stage/model.tar.gz" -C "$stage/$dir" --strip-components=1 "${repo}-${version#v}/model"

  if [[ "$repo" == semantic-conventions-genai ]]; then
    local manifest="$stage/$dir/model/manifest.yaml"
    local upstream="https://github.com/open-telemetry/semantic-conventions.git@$core[model]"
    grep -Fqx "    registry_path: $upstream" "$manifest" || {
      echo "GenAI registry requires a different core dependency than $core" >&2
      return 1
    }
    awk -v old="    registry_path: $upstream" -v new="    registry_path: $core_path" \
      '$0 == old { $0 = new } { print }' "$manifest" > "$stage/manifest.yaml"
    mv "$stage/manifest.yaml" "$manifest"
  fi
  # Concurrent fetches publish only complete directories.
  mv "$stage/$dir" "$deps/" || [[ -d "$deps/$dir/model" ]]
}

fetch semantic-conventions "$core" "upstream-$core"
fetch semantic-conventions-genai "$genai" "upstream-genai-$genai"
