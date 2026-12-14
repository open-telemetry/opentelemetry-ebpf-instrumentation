#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
collector_binary="$script_dir/otelcol-dev/otelcol-dev"
tmp_dir="$(mktemp -d)"
collector_log="$tmp_dir/collector.log"
collector_pid=""

cleanup() {
    local status="$?"
    if [[ -n "$collector_pid" ]]; then
        kill -TERM "$collector_pid" 2>/dev/null || true
        wait "$collector_pid" 2>/dev/null || true
    fi
    if (( status != 0 )) && [[ -f "$collector_log" ]]; then
        cat -- "$collector_log" >&2
    fi
    rm -rf -- "$tmp_dir"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The Collector validates and snapshots all receiver configs during startup.
# Use the OTLP pipeline so startup exercises the OBI snapshot without eBPF.
cat >"$tmp_dir/config.yaml" <<'YAML'
receivers:
  obi:
    open_port: "8080"
    ebpf:
      context_propagation: 4
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:0
exporters:
  debug:
service:
  telemetry:
    metrics:
      level: none
      readers: []
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
YAML

timeout --kill-after=5s 20s "$collector_binary" --config "$tmp_dir/config.yaml" >"$collector_log" 2>&1 &
collector_pid="$!"
while kill -0 "$collector_pid" 2>/dev/null; do
    if grep -Fq 'Everything is ready. Begin running and processing data.' "$collector_log"; then
        printf '%s\n' 'Collector started with a legacy numeric context propagation mode'
        exit 0
    fi
    sleep 0.1
done

printf '%s\n' 'Collector failed to start with the legacy OBI configuration' >&2
exit 1
