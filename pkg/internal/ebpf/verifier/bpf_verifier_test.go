// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && bpf_verifier_tests

package bpf_verifier_test

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	generictracerbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"
	gotracerbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"
	gpueventbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/gpuevent"
	logenricherbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/logenricher"
	loggerbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/logger"
	tpinjectorbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/tpinjector"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	watcherbpf "go.opentelemetry.io/obi/pkg/internal/ebpf/watcher"
	netollybpf "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	rdnsxdpbpf "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/xdp"
	statsolly "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
)

// specCache memoises the parsed CollectionSpec per loadFn so each combo only
// pays for spec.Copy() instead of re-unmarshalling the embedded ELF.
var (
	specCache   sync.Map // map[uintptr]*ebpf.CollectionSpec keyed by loadFn pointer
	specCacheMu sync.Mutex
	btfCache    = btf.NewCache()
)

func cachedSpec(t *testing.T, loadFn func() (*ebpf.CollectionSpec, error)) *ebpf.CollectionSpec {
	t.Helper()
	key := fmt.Sprintf("%p", loadFn)
	if cached, ok := specCache.Load(key); ok {
		return cached.(*ebpf.CollectionSpec).Copy()
	}
	specCacheMu.Lock()
	defer specCacheMu.Unlock()
	if cached, ok := specCache.Load(key); ok {
		return cached.(*ebpf.CollectionSpec).Copy()
	}
	spec, err := loadFn()
	require.NoError(t, err, "failed to load collection spec")
	specCache.Store(key, spec)
	return spec.Copy()
}

// loadAndVerify loads a BPF collection spec into the kernel, triggering the BPF
// verifier, then immediately closes it. Any verifier rejection surfaces as a test failure.
// Pin types are stripped so the test works without a mounted BPF filesystem.
// An optional constants map can be provided to rewrite BPF constants before loading.
func loadAndVerify(t *testing.T, name string, loadFn func() (*ebpf.CollectionSpec, error), consts ...map[string]any) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		spec := cachedSpec(t, loadFn)

		// On kernels < 5.17, replace the programs that use bpf_loop with their
		// _legacy twins, matching what the production loader does.
		if spec.Programs["obi_protocol_http"] != nil {
			ebpfcommon.FixupSpec(spec, false)
		}
		if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
			ebpfcommon.DisableJavaHTTP1Atomics(spec)
		}
		uprobe.PrepareSpecs(spec)

		if len(consts) > 0 && consts[0] != nil {
			err := ebpfconvenience.RewriteConstants(spec, consts[0])
			require.NoError(t, err, "failed to rewrite constants")
		}

		for _, m := range spec.Maps {
			m.Pinning = ebpf.PinNone
			// Some maps have MaxEntries=0 because the Go code sets them
			// dynamically at runtime. Use a minimal value for verification.
			if m.MaxEntries == 0 {
				switch m.Type {
				case ebpf.RingBuf:
					// Ring buffers require a page-aligned non-zero size.
					m.MaxEntries = uint32(os.Getpagesize())
				case ebpf.SkStorage, ebpf.InodeStorage, ebpf.TaskStorage, ebpf.CgroupStorage:
					// Per-object local storage maps must have MaxEntries=0.
				default:
					m.MaxEntries = 1
				}
			}
		}

		coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				// Increase log buffer so verifier rejections are not truncated.
				LogSizeStart: 10 * 1024 * 1024,
			},
			Cache: btfCache,
		})
		if err != nil {
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				t.Fatalf("BPF verifier rejected program(s):\n%+v", ve)
			}
			require.NoError(t, err, "failed to load BPF collection")
		}
		coll.Close()
	})
}

// requireRejected fails unless the kernel rejects, for the given reason, programs that the runtime loader skips.
func requireRejected(t *testing.T, name string, loadFn func() (*ebpf.CollectionSpec, error), reason string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		spec := cachedSpec(t, loadFn)
		for _, m := range spec.Maps {
			m.Pinning = ebpf.PinNone
		}

		coll, err := ebpf.NewCollection(spec)
		if err == nil {
			coll.Close()
		}
		var ve *ebpf.VerifierError
		require.ErrorAs(t, err, &ve, "the kernel accepts programs that the loader skips")
		require.Contains(t, fmt.Sprintf("%+v", ve), reason)
	})
}

// constOption represents one constant and its possible values to test.
type constOption struct {
	name   string
	values []any
}

// forEachCombination generates generate every possible combination of options from all constant
// options and calls fn for each combination. The test name encodes all constant values.
// To get the next combination, it starts at the last index and increments it
// Example: we have 2 values, we start with [0, 0], then [0, 1], [1, 0], [1, 1],
// then [0, 0] stop.
func forEachCombination(t *testing.T, prefix string, loadFn func() (*ebpf.CollectionSpec, error), opts []constOption) {
	t.Helper()
	indices := make([]int, len(opts))
	for {
		consts := make(map[string]any, len(opts))
		var nameParts strings.Builder
		nameParts.WriteString(prefix)
		for i, opt := range opts {
			consts[opt.name] = opt.values[indices[i]]
			fmt.Fprintf(&nameParts, "/%s=%v", opt.name, opt.values[indices[i]])
		}
		loadAndVerify(t, nameParts.String(), loadFn, consts)

		// next combination
		carry := true
		for i := len(indices) - 1; i >= 0 && carry; i-- {
			indices[i]++
			if indices[i] < len(opts[i].values) {
				carry = false // found a valid item
			} else {
				indices[i] = 0 // finished all values for this option so reset
				// and move to the previous option
			}
		}
		if carry {
			break
		}
	}
}

// the valid_pid() paths the loader can pick (ebpfcommon.PIDFilterConstants)
var pidNamespaceModes = []any{uint32(ebpfcommon.PIDNamespaceInit), uint32(ebpfcommon.PIDNamespacePod)}

func TestBPFVerifierHTTPSampling(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot remove memlock limit (insufficient privileges?): %v", err)
	}

	forEachCombination(t, "generictracer", generictracerbpf.LoadBpf, []constOption{
		{"pid_ns_mode", pidNamespaceModes},
		{"g_bpf_debug", []any{true}},
		{"g_bpf_traceparent_enabled", []any{true}},
		{"g_bpf_header_propagation", []any{true}},
		{"g_bpf_java_http1_enabled", []any{true}},
		{"g_bpf_loop_enabled", []any{ebpfcommon.SupportsEBPFLoops(slog.Default(), false)}},
		{"filter_pids", []any{int32(1)}},
		{"capture_header_buffer", []any{int32(1)}},
		{"max_transaction_time", []any{uint64(60_000_000_000)}},
		{"http_max_captured_bytes", []any{uint32(262144)}},
	})
}

// TestBPFVerifierWithConstants verifies that BPF programs pass the kernel verifier
// across all combinations of constant values (also default ones).
// Different constant values cause the verifier to evaluate different code paths
// (e.g. debug logging, traceparent parsing, header propagation), which may trigger
// verifier rejections not caught by default tests.
// Requires CAP_SYS_ADMIN / root.
// Run with: go test -exec=sudo -tags=bpf_verifier_tests ./pkg/internal/ebpf/verifier/...
func TestBPFVerifierWithConstants(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot remove memlock limit (insufficient privileges?): %v", err)
	}

	// netolly
	netollyOpts := []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"sampling", []any{uint32(0), uint32(1), uint32(1000)}},
		{"trace_messages", []any{uint8(0), uint8(1)}},
		{"port_guessing", []any{uint8(0), uint8(1)}},
	}
	forEachCombination(t, "netolly/Net", netollybpf.LoadNet, netollyOpts)
	forEachCombination(t, "netolly/NetSk", netollybpf.LoadNetSk, netollyOpts)

	// generictracer
	forEachCombination(t, "generictracer/Bpf", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true, false}},
		{"filter_pids", []any{int32(0), int32(1)}},
		{"high_request_volume", []any{uint32(0), uint32(1)}},
		{"jvm_sampling_interval_ns", []any{uint64(0), uint64(1_000_000_000)}},
		{"max_transaction_time", []any{uint64(0), uint64(60_000_000_000)}},
		{"http_max_captured_bytes", []any{uint32(0), uint32(262144)}},
		{"tcp_max_captured_bytes", []any{uint32(0), uint32(65536)}},
		// pinned on, not paired: before the gate existed this code was live in
		// every combination below, and pairing it here would double the matrix
		{"g_traces_ctx_v1_enabled", []any{true}},
		// pinned on like g_traces_ctx_v1_enabled; the smaller matrices below leave it off
		{"g_job_traces_enabled", []any{true}},
	})
	forEachCombination(t, "generictracer/BpfRingbufMetrics", generictracerbpf.LoadBpf, []constOption{
		{"ringbuf_metrics_enabled", []any{true, false}},
	})

	forEachCombination(t, "generictracer/BpfExceptions", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_exceptions_enabled", []any{true}},
		{"g_traces_ctx_v1_enabled", []any{true}},
	})

	// nodejs_runtime_metrics_enabled only gates the decode path in nodejs.c,
	// which shares no code with the constants above except the debug and
	// traceparent machinery — a dedicated small matrix keeps the nodejs path
	// verified in both states without doubling the full generictracer
	// cross-product.
	forEachCombination(t, "generictracer/BpfNodejs", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true, false}},
		{"nodejs_runtime_metrics_enabled", []any{uint64(0), uint64(1)}},
		// the production default once a reader is present; see the matrix above
		{"g_traces_ctx_v1_enabled", []any{true}},
	})

	// The full matrices above pin g_traces_ctx_v1_enabled on, so the gated
	// obi_ctx writers stay verified against every other constant. This covers
	// the off path, where they compile away, without doubling either matrix.
	forEachCombination(t, "generictracer/BpfTracesCtxOff", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true, false}},
		{"http_max_captured_bytes", []any{uint32(262144)}},
		{"tcp_max_captured_bytes", []any{uint32(65536)}},
		{"g_traces_ctx_v1_enabled", []any{false}},
	})

	// Header capture with the loader's defaults for the other constants: large
	// buffers and the obi_ctx writers compiled away change what the verifier can prune.
	forEachCombination(t, "generictracer/BpfHeaderCapture", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true}},
		{"g_bpf_header_propagation", []any{true}},
		{"g_bpf_java_http1_enabled", []any{true}},
		{"g_bpf_loop_enabled", []any{ebpfcommon.SupportsEBPFLoops(slog.Default(), false)}},
		{"capture_header_buffer", []any{int32(1)}},
		{"filter_pids", []any{int32(1)}},
		{"max_transaction_time", []any{uint64(300_000_000_000)}},
		{"http_max_captured_bytes", []any{uint32(0)}},
		{"g_traces_ctx_v1_enabled", []any{false}},
	})

	// Each pid_ns_mode compiles a different valid_pid() path into every
	// kprobe; a dedicated matrix keeps them verified without doubling the
	// full generictracer cross-product.
	forEachCombination(t, "generictracer/BpfPidNamespace", generictracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"filter_pids", []any{int32(1)}},
		{"pid_ns_mode", pidNamespaceModes},
	})

	// gotracer
	forEachCombination(t, "gotracer/Bpf", gotracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true, false}},
		{"g_bpf_header_propagation", []any{true, false}},
		{"g_bpf_probe_write_user_enabled", []any{true}},
		{"g_bpf_loop_enabled", []any{ebpfcommon.SupportsEBPFLoops(slog.Default(), false)}},
		{"g_attach_cookies_enabled", []any{uprobe.KernelSupportsCookies()}},
		{"capture_header_buffer", []any{int32(0), int32(1)}},
		{"high_request_volume", []any{uint32(0), uint32(1)}},
		{"max_transaction_time", []any{uint64(0), uint64(60_000_000_000)}},
		{"http_max_captured_bytes", []any{uint32(0), uint32(262144)}},
		{"tcp_max_captured_bytes", []any{uint32(0), uint32(65536)}},
		// pinned on, not paired: see the generictracer matrix above
		{"g_traces_ctx_v1_enabled", []any{true}},
	})
	forEachCombination(t, "gotracer/BpfExceptions", gotracerbpf.LoadBpf, []constOption{
		{"g_exceptions_enabled", []any{true}},
		{"pid_ns_mode", pidNamespaceModes},
	})
	forEachCombination(t, "gotracer/BpfRingbufMetrics", gotracerbpf.LoadBpf, []constOption{
		{"ringbuf_metrics_enabled", []any{true, false}},
	})
	forEachCombination(t, "gotracer/BpfTracesCtxOff", gotracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true}},
		{"g_bpf_header_propagation", []any{true, false}},
		{"g_bpf_probe_write_user_enabled", []any{true}},
		{"g_bpf_loop_enabled", []any{ebpfcommon.SupportsEBPFLoops(slog.Default(), false)}},
		{"capture_header_buffer", []any{int32(1)}},
		{"http_max_captured_bytes", []any{uint32(262144)}},
		{"tcp_max_captured_bytes", []any{uint32(65536)}},
		{"g_traces_ctx_v1_enabled", []any{false}},
	})
	// see generictracer/BpfHeaderCapture
	forEachCombination(t, "gotracer/BpfHeaderCapture", gotracerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"g_bpf_traceparent_enabled", []any{true}},
		{"g_bpf_header_propagation", []any{true}},
		{"g_bpf_probe_write_user_enabled", []any{true}},
		{"g_bpf_loop_enabled", []any{ebpfcommon.SupportsEBPFLoops(slog.Default(), false)}},
		{"capture_header_buffer", []any{int32(1)}},
		{"max_transaction_time", []any{uint64(300_000_000_000)}},
		{"http_max_captured_bytes", []any{uint32(0)}},
		{"g_traces_ctx_v1_enabled", []any{false}},
	})
	loadAndVerify(t, "gotracer/Bpf/no-write-user", gotracerbpf.LoadBpf, map[string]any{
		"g_bpf_header_propagation":       true,
		"g_bpf_probe_write_user_enabled": false,
	})

	// tpinjector
	injectHeaders := uint32(tpinjectorbpf.BpfInjectFlagK_injectHttpHeaders)
	injectTCP := uint32(tpinjectorbpf.BpfInjectFlagK_injectTcpOptions)
	forEachCombination(t, "tpinjector/Bpf", tpinjectorbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"filter_pids", []any{int32(0), int32(1)}},
		{"inject_flags", []any{uint32(0), injectHeaders, injectTCP, injectHeaders | injectTCP}},
		{"max_transaction_time", []any{uint64(0), uint64(60_000_000_000)}},
		{"enroll_instrumented_only", []any{true, false}},
		// pinned on; tpinjector/BpfPidNamespace leaves it off
		{"g_job_traces_enabled", []any{true}},
	})
	forEachCombination(t, "tpinjector/BpfPidNamespace", tpinjectorbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"filter_pids", []any{int32(1)}},
		{"pid_ns_mode", pidNamespaceModes},
		{"enroll_instrumented_only", []any{true, false}},
	})
	// The tpinjector iterators need bpf_iter_tcp_get_func_proto (kernel >= 5.11)
	// for the verifier to recognize their ctx type. Runtime loader
	// has a separate >= 6.4 gate (RCU stall) enforced in tpinjector.Iters.
	if major, minor := ebpfcommon.KernelVersion(); major > 5 || (major == 5 && minor >= 11) {
		loadAndVerify(t, "tpinjector/BpfClientsIter", tpinjectorbpf.LoadBpfClientsIter)
		if tpinjectorbpf.KernelAllowsTCPIterEnrollment() {
			forEachCombination(t, "tpinjector/BpfIter", tpinjectorbpf.LoadBpfIter, []constOption{
				{"g_bpf_debug", []any{true, false}},
			})
		} else {
			requireRejected(t, "tpinjector/BpfIter/rejected", tpinjectorbpf.LoadBpfIter, "cannot update sockmap in this context")
		}
	} else {
		t.Logf("skipping the tpinjector iterators: kernel %d.%d < 5.11", major, minor)
	}

	// tpinjector/BpfFionreadFixup uses bpf_probe_write_user, rejected at load time
	// under kernel lockdown - none of the CI kernels run locked down
	forEachCombination(t, "tpinjector/BpfFionreadFixup", tpinjectorbpf.LoadBpfFionreadFixup, []constOption{
		{"g_bpf_debug", []any{true, false}},
	})

	// watcher
	forEachCombination(t, "watcher/Bpf", watcherbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
	})

	// gpuevent
	forEachCombination(t, "gpuevent/Bpf", gpueventbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"filter_pids", []any{int32(0), int32(1)}},
		{"pid_ns_mode", pidNamespaceModes},
	})
	forEachCombination(t, "gpuevent/BpfRingbufMetrics", gpueventbpf.LoadBpf, []constOption{
		{"ringbuf_metrics_enabled", []any{true, false}},
	})

	// logger
	forEachCombination(t, "logger/Bpf", loggerbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
	})

	// logenricher
	forEachCombination(t, "logenricher/Bpf", logenricherbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
	})
	forEachCombination(t, "logenricher/BpfRingbufMetrics", logenricherbpf.LoadBpf, []constOption{
		{"ringbuf_metrics_enabled", []any{true, false}},
	})

	// rdns xdp
	forEachCombination(t, "rdns/xdp/Bpf", rdnsxdpbpf.LoadBpf, []constOption{
		{"g_bpf_debug", []any{true, false}},
	})

	// statsolly
	forEachCombination(t, "statsolly/Stats", statsolly.LoadStats, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"stats_wakeup_data_bytes", []any{uint32(0), uint32(1 << 20)}},
		{"pid_ns_mode", pidNamespaceModes},
	})
	forEachCombination(t, "statsolly/StatsRoles", statsolly.LoadStats, []constOption{
		{"g_bpf_debug", []any{true, false}},
		{"stats_role_flags", statsRoleFlagCombinations()},
	})
}

// statsRoleFlagCombinations returns every combination of the role bits (1 << stat type).
func statsRoleFlagCombinations() []any {
	roleTypes := []statsolly.StatType{
		statsolly.StatTypeTCPRtt,
		statsolly.StatTypeTCPFailedConnection,
		statsolly.StatTypeTCPIo,
		statsolly.StatTypeTCPRetransmit,
	}
	combinations := make([]any, 0, 1<<len(roleTypes))
	for combination := range 1 << len(roleTypes) {
		var flags uint8
		for i, st := range roleTypes {
			if combination&(1<<i) != 0 {
				flags |= 1 << st
			}
		}
		combinations = append(combinations, flags)
	}
	return combinations
}
