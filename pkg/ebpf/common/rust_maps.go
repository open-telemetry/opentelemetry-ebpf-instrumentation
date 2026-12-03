// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import "github.com/cilium/ebpf"

// ShrinkRustMaps avoids allocating Rust instrumentation state when it is off.
// The generic and Go tracers and the tpinjector share these internal maps, so
// all of them must call it.
func ShrinkRustMaps(spec *ebpf.CollectionSpec) {
	for _, name := range []string{
		"rust_capabilities", "rust_threads", "rust_task_context", "rust_live_spans", "rust_h2_streams",
		"rust_tls_configs", "rust_tls_flushes", "rust_tls_reads", "rust_tls_flush_storage", "rust_tls_read_connection_storage",
		"rustls_process_args", "rustls_connections", "rustls_reader_args", "rustls_read_buffers", "rustls_plain_args", "rustls_read_args", "rustls_process_storage",
	} {
		if m := spec.Maps[name]; m != nil {
			m.MaxEntries = 1
		}
	}
}
