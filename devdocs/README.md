# Documentation for developers

This directory contains developer documentation and repository-hosted design
references. It also contains the operator-facing Config migration guide linked
from the repository README. General setup documentation lives on the
OpenTelemetry website.

## Configuration development policy

Config v1 is frozen for backward compatibility. Do not add fields, features,
or bug fixes to the v1 configuration model. All configuration development must
target Config v2, including its schema, validation, conversion, examples, and
documentation. Users who need configuration fixes or new features should
follow the [Config v1 to v2 migration guide](config/version-2.0/migration.md).

## Table Of Contents

- [Pipeline Map](pipeline-map.md): explanation of pipeline map.
- [Config v1 to v2 migration](config/version-2.0/migration.md): operator guide
  for migrating and validating standalone and Collector receiver
  configurations.
- [Profiling](profiling.md): how to profile OBI.
- [Features](features.md): features supported by OBI.
- [Context Propagation Architecture](context-propagation.md): how OpenTelemetry context propagation works in the eBPF instrumentation.
- [gRPC Context Propagation](grpc-context-propagation.md): HTTP/2 and gRPC context propagation via sk_msg HPACK injection (TCP options are not used).
- [Node.js manual spans](nodejs-manual-spans.md): capturing `@opentelemetry/api` spans when no Node.js SDK is registered.
- [Protocols](protocols/README.md): documentation about supported protocols.
- [Java TLS IOCTL Security Notes](java-tls-ioctl-security.md): rationale for the localized Java TLS `ioctl` hardening and why OBI keeps this fix in `java_tls.c`.
- [AI Tooling](ai-tooling.md): recommendations for configuring agent tooling for this repository.
- [BPF print format](bpf-print-format.md): it explains a uniform standard for all BPF print debug statements across the project.
- [Unused BPF maps](bpf-unused-maps.md): why a header can make an object emit a map it never uses, the lint check that catches it, and how to fix a failure.
- [Dependency Integrity Policy](dependency-integrity-policy.md): required dependency pinning and verification rules for Dockerfiles.
- [Python asyncio and uvloop Context Propagation](python-asyncio-context-propagation.md): architecture and implementation of Python async context propagation for `asyncio` workloads, including applications running on `uvloop`.
- [Go Channel Span Links](go-channel-span-links.md): receiver-side span links for supported Go channel handoffs.
- [Queue Job Traces](queue-job-traces.md): how a job taken off a Redis queue becomes one trace rooted at its fetch.
- [Trace-Profile Correlation](trace-profile-correlation.md): standard communication channel for correlating profiles to OBI traces.
- [Kubernetes Metadata Cache Service (`k8s-cache`)](k8s-cache.md): what the standalone metadata cache service is, why it exists, and how to deploy it alongside OBI.
- [Metrics](./metrics.md): how the NetO11y, AppO11y, and StatsO11y pipelines turn eBPF events into exported metrics, and where to edit when adding a new one.
- [BPF Metrics Collection](bpf-metrics-collection.md): how OBI discovers all existing supported probes and LRU hash maps on the host and reports their metrics.
- [Runtime Metrics](runtimes/README.md): developer notes for the `application_runtime` feature and per-runtime coverage.
- [Exceptions](exceptions/README.md): exception capture and export as OpenTelemetry LogRecords, with per-runtime pages.
- [Java Agent Design](java-agent-design.md): runtime boundaries, dependency discipline, compatibility, and development conventions for OBI's Java agent.
- [GPU Monitoring](gpu-monitoring.md): how OBI instruments CUDA through uprobes on `libcudart` and `libcuda`, and where to extend it.
- [Upgrading Go Version](go-version-upgrade.md): how to upgrade the repository’s Go version, including updating the toolchain references in project and CI files and checking the changes.
- [Telemetry Schema](telemetry-schema.md): how to record telemetry renames as schema transformations and publish a new schema version at release time.
- [Trace-Log Correlation](trace-log-correlation.md): how OBI enriches application log lines with the trace and span that produced them.
- [Excluding OpenTelemetry-Instrumented Services](exclude-otel-instrumented-services.md): how OBI detects services that already export OTLP and skips exporting their telemetry twice.
- [Route53 Name Resolution](route53-name-resolution.md): how OBI resolves endpoint IPs to DNS names from AWS Route53 hosted zones.
- [eBPF Reverse DNS](reverse-dns.md): how the `ebpf` reverse DNS mode names flow and stat endpoints from captured DNS answers, and its known limits.
- [Deleting `tracefs` Probes](deleting-tracefs-uprobes.md): how to find and remove stale OBI `tracefs` probes left behind after a crash.
- [eBPF C Code in VS Code](vscode.md): how to set up clangd and handle C headers when editing the eBPF sources.
