// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
)

var spanSet = []request.Span{
	{Pid: request.PidInfo{UserPID: 33, HostPID: 123, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 66, HostPID: 456, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 1000, HostPID: 1234, Namespace: 44}},
}

var spanSetWithPaths = []request.Span{
	{Pid: request.PidInfo{UserPID: 33, HostPID: 123, Namespace: 33}, Path: "/something"},
	{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}, Path: "/v1/traces"},
	{Pid: request.PidInfo{UserPID: 66, HostPID: 456, Namespace: 33}, Path: "/v1/metrics"},
	{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	{Pid: request.PidInfo{UserPID: 1000, HostPID: 1234, Namespace: 44}},
}

func TestFilter_SameNS(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(456, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(789, 33, exec.New(exec.Init{}), PIDTypeGo)

	// with the same namespace, it filters by user PID, as it is the PID
	// that is seen by OBI's process discovery
	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	}, resetTraceContext(pf.Filter(spanSet)))
}

func TestFilter_DifferentNS(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 22, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(456, 22, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(666, 22, exec.New(exec.Init{}), PIDTypeGo)

	// with the same namespace, it filters by user PID, as it is the PID
	// that is seen by OBI's process discovery
	assert.Equal(t, []request.Span{}, resetTraceContext(pf.Filter(spanSet)))
}

func TestFilter_Block(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(456, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.BlockPID(123, 33)

	// spans captured after the block belong to a process we are not tracking
	postBlock := int64(now + time.Second)
	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}, End: postBlock},
	}, resetTraceContext(pf.Filter([]request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}, End: postBlock},
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}, End: postBlock},
	})))
}

func TestFilter_NewNSLater(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(456, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(789, 33, exec.New(exec.Init{}), PIDTypeGo)

	// with the same namespace, it filters by user PID, as it is the PID
	// that is seen by OBI's process discovery
	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	}, resetTraceContext(pf.Filter(spanSet)))

	pf.AllowPID(1000, 44, exec.New(exec.Init{}), PIDTypeGo)

	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 1000, HostPID: 1234, Namespace: 44}},
	}, resetTraceContext(pf.Filter(spanSet)))

	pf.BlockPID(456, 33)
	now += pidRemovalRetention + time.Second
	pf.BlockPID(456, 33) // prunes the expired entry

	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 1000, HostPID: 1234, Namespace: 44}},
	}, resetTraceContext(pf.Filter(spanSet)))

	pf.BlockPID(1000, 44)
	now += pidRemovalRetention + time.Second
	pf.BlockPID(1000, 44) // prunes the expired entry

	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	}, resetTraceContext(pf.Filter(spanSet)))
}

func TestFilter_ExportsOTelDetection(t *testing.T) {
	const defaultOtlpPort = 4317
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	fi := exec.New(exec.Init{})
	span := request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/random/server/span", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
	assert.False(t, fi.ExportsOTelMetrics())
	assert.False(t, fi.ExportsOTelTraces())

	fi = exec.New(exec.Init{})
	span = request.Span{Type: request.EventTypeHTTPClient, Method: "GET", Path: "/v1/metrics", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
	assert.True(t, fi.ExportsOTelMetrics())
	assert.False(t, fi.ExportsOTelTraces())

	fi = exec.New(exec.Init{})
	span = request.Span{Type: request.EventTypeHTTPClient, Method: "GET", Path: "/v1/traces", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
	assert.False(t, fi.ExportsOTelMetrics())
	assert.True(t, fi.ExportsOTelTraces())
}

func TestFilter_ExportsOTelDetectionUndecodedPath(t *testing.T) {
	const defaultOtlpPort = 4317
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	fi := exec.New(exec.Init{})
	// Undecoded :path on the shared OTLP gRPC port identifies no signal, so repeated
	// exports must not accumulate both flags.
	span := request.Span{
		Type: request.EventTypeGRPCClient, HostPort: defaultOtlpPort,
		Method: "GET", Path: "*", RequestStart: 100, End: 200, Status: 0,
	}

	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)
	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)

	assert.False(t, fi.ExportsOTelMetrics())
	assert.False(t, fi.ExportsOTelTraces())

	pf.checkIfExportsOTelSpanMetrics(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
}

func TestFilter_ExportsOTelDetectionUndecodedPathUsesProcessEnv(t *testing.T) {
	const defaultOtlpPort = 4317
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}

	// The process env sends the other signal elsewhere, so an undecoded export on
	// the default gRPC port can only be the remaining signal.
	tests := []struct {
		name        string
		envVar      string
		wantTraces  bool
		wantMetrics bool
	}{
		{name: "metrics elsewhere", envVar: "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", wantTraces: true},
		{name: "traces elsewhere", envVar: "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", wantMetrics: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pf := NewPIDsFilter(&services.DiscoveryConfig{
				ExcludeOTelInstrumentedServices:            true,
				ExcludeOTelInstrumentedServicesSpanMetrics: true,
				DefaultOtlpGRPCPort:                        defaultOtlpPort,
			}, slog.With("env", "testing"), &imetrics.NoopReporter{})

			fi := exec.New(exec.Init{Service: svc.Attrs{EnvVars: map[string]string{
				tt.envVar: "http://collector:4318",
			}}})
			pf.AllowPID(123, 33, fi, PIDTypeKProbes)

			span := request.Span{
				Type: request.EventTypeGRPCClient, HostPort: defaultOtlpPort,
				Method: "GET", Path: "*", RequestStart: 100, End: 200, Status: 0,
				Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33},
			}

			filtered := pf.Filter([]request.Span{span})

			require.Len(t, filtered, 1)
			assert.Equal(t, tt.wantTraces, fi.ExportsOTelTraces())
			assert.Equal(t, tt.wantMetrics, fi.ExportsOTelMetrics())
			assert.Equal(t, tt.wantTraces, fi.ExportsOTelMetricsSpan())
			assert.Equal(t, tt.wantTraces, filtered[0].Service.ExportsOTelTraces())
			assert.Equal(t, tt.wantMetrics, filtered[0].Service.ExportsOTelMetrics())
		})
	}
}

func TestFilter_ExportsOTelSpanDetection(t *testing.T) {
	const defaultOtlpPort = 4317
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	fi := exec.New(exec.Init{})
	span := request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/random/server/span", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTelSpanMetrics(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
	assert.False(t, fi.ExportsOTelMetrics())
	assert.False(t, fi.ExportsOTelTraces())

	fi = exec.New(exec.Init{})
	span = request.Span{Type: request.EventTypeHTTPClient, Method: "GET", Path: "/v1/metrics", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTelSpanMetrics(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetricsSpan())
	assert.False(t, fi.ExportsOTelMetrics())
	assert.False(t, fi.ExportsOTelTraces())

	fi = exec.New(exec.Init{})
	span = request.Span{Type: request.EventTypeHTTPClient, Method: "GET", Path: "/v1/traces", RequestStart: 100, End: 200, Status: 200}

	pf.checkIfExportsOTelSpanMetrics(fi, &span, defaultOtlpPort)
	assert.False(t, fi.ExportsOTelMetrics())
	assert.True(t, fi.ExportsOTelMetricsSpan())
	assert.False(t, fi.ExportsOTelTraces())
	pf.checkIfExportsOTel(fi, &span, defaultOtlpPort)
	assert.True(t, fi.ExportsOTelTraces())
}

func TestFilter_TriggersOTelFiltering(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{ExcludeOTelInstrumentedServices: true, ExcludeOTelInstrumentedServicesSpanMetrics: true}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	commonSvc := exec.New(exec.Init{})
	pf.AllowPID(33, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(123, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(456, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(66, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(789, 33, commonSvc, PIDTypeGo)

	testSpans := make([]request.Span, len(spanSetWithPaths))

	service := svc.Attrs{}

	for i := range spanSetWithPaths {
		testSpans[i] = spanSetWithPaths[i]
		testSpans[i].Service = service
		testSpans[i].Status = 200
		testSpans[i].Type = request.EventTypeHTTPClient
	}

	filtered := filterService(pf.Filter(testSpans))
	assert.Len(t, filtered, 5)

	// the first one didn't see any of the /v1/metrics, /v1/traces URLs in traffic
	assert.False(t, filtered[0].ExportsOTelMetrics())
	assert.False(t, filtered[0].ExportsOTelMetricsSpan())
	assert.False(t, filtered[0].ExportsOTelTraces())

	// second one saw /v1/traces so we marked both traces and span metrics as exported
	assert.False(t, filtered[1].ExportsOTelMetrics())
	assert.True(t, filtered[1].ExportsOTelMetricsSpan())
	assert.True(t, filtered[1].ExportsOTelTraces())

	// after the third, which has url /v1/metrics, we detected everything exported
	for i := 2; i < 5; i++ {
		assert.True(t, filtered[i].ExportsOTelMetrics())
		assert.True(t, filtered[i].ExportsOTelMetricsSpan())
		assert.True(t, filtered[i].ExportsOTelTraces())
	}
}

func TestFilter_TriggersOTelSpanFiltering(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{ExcludeOTelInstrumentedServices: true}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	commonSvc := exec.New(exec.Init{})
	pf.AllowPID(33, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(123, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(456, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(66, 33, commonSvc, PIDTypeGo)
	pf.AllowPID(789, 33, commonSvc, PIDTypeGo)

	testSpans := make([]request.Span, len(spanSetWithPaths))

	service := svc.Attrs{}

	for i := range spanSetWithPaths {
		testSpans[i] = spanSetWithPaths[i]
		testSpans[i].Service = service
		testSpans[i].Status = 200
		testSpans[i].Type = request.EventTypeHTTPClient
	}

	filtered := filterService(pf.Filter(testSpans))
	assert.Len(t, filtered, 5)

	// the first one didn't see any of the /v1/metrics, /v1/traces URLs in traffic
	assert.False(t, filtered[0].ExportsOTelMetrics())
	assert.False(t, filtered[0].ExportsOTelMetricsSpan())
	assert.False(t, filtered[0].ExportsOTelTraces())

	// second one saw /v1/traces so we marked traces as exported, but not span metrics because the default config is false
	assert.False(t, filtered[1].ExportsOTelMetrics())
	assert.False(t, filtered[1].ExportsOTelMetricsSpan())
	assert.True(t, filtered[1].ExportsOTelTraces())

	// after the third, which has url /v1/metrics, we detected everything exported, but not span metrics
	for i := 2; i < 5; i++ {
		assert.True(t, filtered[i].ExportsOTelMetrics())
		assert.False(t, filtered[i].ExportsOTelMetricsSpan())
		assert.True(t, filtered[i].ExportsOTelTraces())
	}
}

func TestFilter_Cleanup(t *testing.T) {
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		switch pid {
		case 123:
			return []app.PID{pid, 1}, nil
		case 456:
			return []app.PID{pid, 2}, nil
		case 789:
			return []app.PID{pid, 3}, nil
		}
		assert.Fail(t, "fix your test, unknown pid")
		return nil, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(456, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(789, 33, exec.New(exec.Init{}), PIDTypeGo)

	// with the same namespace, it filters by user PID, as it is the PID
	// that is seen by OBI's process discovery
	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 123, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 456, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 789, HostPID: 234, Namespace: 33}},
	}, resetTraceContext(pf.Filter(spanSet)))

	// We should be able to filter on the other namespaced pids: 1, 2 and 3
	anotherSpanSet := []request.Span{
		{Pid: request.PidInfo{UserPID: 33, HostPID: 123, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 1, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 66, HostPID: 456, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 2, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 3, HostPID: 234, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 1000, HostPID: 1234, Namespace: 44}},
	}

	assert.Equal(t, []request.Span{
		{Pid: request.PidInfo{UserPID: 1, HostPID: 333, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 2, HostPID: 666, Namespace: 33}},
		{Pid: request.PidInfo{UserPID: 3, HostPID: 234, Namespace: 33}},
	}, resetTraceContext(pf.Filter(anotherSpanSet)))

	// We clean-up the first namespaced pids: 123, 456, 789. This should
	// also clean up: 1, 2, 3.
	pf.BlockPID(123, 33)
	pf.BlockPID(456, 33)
	pf.BlockPID(789, 33)
	now += pidRemovalRetention + time.Second
	pf.BlockPID(123, 33) // prunes the expired entries

	assert.False(t, pf.ValidPID(1, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(2, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(3, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(333, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(666, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(234, 33, PIDTypeGo))
}

func TestFilter_PreservesMultiplePIDTypes(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid, pid + 1000}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})

	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeKProbes)

	assert.True(t, pf.ValidPID(123, 33, PIDTypeGo))
	assert.True(t, pf.ValidPID(123, 33, PIDTypeKProbes))
	assert.True(t, pf.ValidPID(1123, 33, PIDTypeGo))
	assert.True(t, pf.ValidPID(1123, 33, PIDTypeKProbes))

	goPIDs := pf.CurrentPIDs(PIDTypeGo)
	goNamespacePIDs, goNamespaceOK := goPIDs[33]
	if assert.True(t, goNamespaceOK) {
		_, goOK := goNamespacePIDs[123]
		assert.True(t, goOK)
	}

	kprobePIDs := pf.CurrentPIDs(PIDTypeKProbes)
	kprobeNamespacePIDs, kprobeNamespaceOK := kprobePIDs[33]
	if assert.True(t, kprobeNamespaceOK) {
		_, kprobeOK := kprobeNamespacePIDs[123]
		assert.True(t, kprobeOK)
	}

	pf.BlockPID(123, 33)
	now += pidRemovalRetention + time.Second
	pf.BlockPID(123, 33) // prunes the expired entries

	assert.False(t, pf.ValidPID(123, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(123, 33, PIDTypeKProbes))
	assert.False(t, pf.ValidPID(1123, 33, PIDTypeGo))
	assert.False(t, pf.ValidPID(1123, 33, PIDTypeKProbes))
}

func TestFilterInPlace(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)

	span := func(pid app.PID, path string) request.Span {
		return request.Span{Pid: request.PidInfo{UserPID: pid, Namespace: 33}, Path: path}
	}
	newBatch := func() []request.Span {
		return []request.Span{span(456, "/a"), span(123, "/b"), span(456, "/c"), span(123, "/d")}
	}
	allowed := []request.Span{span(123, "/b"), span(123, "/d")}

	batch := newBatch()
	filtered := FilterInPlace(pf)(batch)
	assert.Same(t, &batch[0], &filtered[0])
	assert.Equal(t, allowed, resetTraceContext(filtered))
	assert.Equal(t, make([]request.Span, 2), batch[2:], "the leftover spans must not keep their references alive")

	// the exported method keeps every input span where it was
	batch = newBatch()
	filtered = pf.Filter(batch)
	assert.NotSame(t, &batch[1], &filtered[0])
	assert.Equal(t, allowed, resetTraceContext(filtered))
	assert.Equal(t, newBatch(), resetTraceContext(batch))
}

func BenchmarkFilterInPlace(b *testing.B) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeGo)
	spans := make([]request.Span, 100)
	for i := range spans {
		spans[i].Pid = request.PidInfo{UserPID: 123, Namespace: 33}
	}
	filter := FilterInPlace(pf)

	b.ReportAllocs()
	for b.Loop() {
		filter(spans)
	}
}

func resetTraceContext(spans []request.Span) []request.Span {
	for i := range spans {
		spans[i].TraceID = trace.TraceID{0}
		spans[i].SpanID = trace.SpanID{0}
		spans[i].TraceFlags = 0
	}

	return spans
}

func filterService(spans []request.Span) []svc.Attrs {
	result := []svc.Attrs{}
	for i := range spans {
		result = append(result, spans[i].Service)
	}

	return result
}

// spans captured before a pid was blocked must pass no matter how long the
// reader and batching stages delay them; spans captured after the block
// belong to a reused pid and must not
func TestBlockPIDDrainByCaptureTime(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })

	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeKProbes)
	require.True(t, pf.ValidPID(123, 33, PIDTypeKProbes))

	preBlock := int64(now - time.Second)
	pf.BlockPID(123, 33)
	postBlock := int64(now + time.Second)

	assert.True(t, pf.ValidPID(123, 33, PIDTypeKProbes),
		"events of an exited process must drain while its entry is retained")

	now += pidRemovalRetention - time.Second

	spans := pf.Filter([]request.Span{{Pid: request.PidInfo{UserPID: 123, Namespace: 33}, End: preBlock}})
	assert.Len(t, spans, 1, "spans captured before the block must survive any delivery delay")

	assert.Empty(t, pf.Filter([]request.Span{{Pid: request.PidInfo{UserPID: 123, Namespace: 33}, End: postBlock}}),
		"spans captured after the block must be dropped")
}

func serviceNamed(name string) *exec.FileInfo {
	return exec.New(exec.Init{Service: svc.Attrs{UID: svc.UID{Name: name}}})
}

func spanOf(end int64) request.Span {
	return request.Span{Pid: request.PidInfo{UserPID: 123, Namespace: 33}, End: end}
}

// a pid reused before the previous process's last spans arrived: every span
// gets the attributes of the process that produced it
func TestBlockPIDReuseKeepsPreviousGeneration(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })

	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, serviceNamed("old"), PIDTypeKProbes)
	preBlock := int64(now - time.Second)
	pf.BlockPID(123, 33)
	now += time.Second
	pf.AllowPID(123, 33, serviceNamed("new"), PIDTypeKProbes)
	postReuse := int64(now + time.Second)

	assert.True(t, pf.ValidPID(123, 33, PIDTypeKProbes), "re-allowed pid must not inherit the removal mark")

	spans := pf.Filter([]request.Span{spanOf(preBlock), spanOf(postReuse)})
	require.Len(t, spans, 2)
	assert.Equal(t, "old", spans[0].Service.UID.Name, "a span captured before the block belongs to the old process")
	assert.Equal(t, "new", spans[1].Service.UID.Name, "a span captured after the reuse belongs to the new process")

	// the old process keeps its attributes for as long as its spans may still arrive
	now = time.Hour + pidRemovalRetention - time.Second
	spans = pf.Filter([]request.Span{spanOf(preBlock)})
	require.Len(t, spans, 1)
	assert.Equal(t, "old", spans[0].Service.UID.Name, "a late span of the old process keeps its attributes")

	// once the old generation expires only the new process is left
	now += 2 * time.Second
	pf.BlockPID(456, 33)
	assert.Empty(t, pf.Filter([]request.Span{spanOf(preBlock)}), "expired generation no longer admits spans")
	spans = pf.Filter([]request.Span{spanOf(postReuse)})
	require.Len(t, spans, 1)
	assert.Equal(t, "new", spans[0].Service.UID.Name)
}

// a pid reused by a process registered for a different tracer type: the old
// type stays valid only until the old spans have drained, and never re-enters
// the BPF pid filter
func TestBlockPIDReuseAcrossTypes(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })

	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, serviceNamed("old"), PIDTypeKProbes)
	preBlock := int64(now - time.Second)
	pf.BlockPID(123, 33)
	now += time.Second
	pf.AllowPID(123, 33, serviceNamed("new"), PIDTypeGo)
	postReuse := int64(now + time.Second)

	assert.True(t, pf.ValidPID(123, 33, PIDTypeGo))
	assert.True(t, pf.ValidPID(123, 33, PIDTypeKProbes), "the old process's type stays valid while its spans drain")

	_, ok := pf.CurrentPIDs(PIDTypeKProbes)[33][123]
	assert.False(t, ok, "the previous incarnation's tracer type must not re-enter the BPF filter")
	_, ok = pf.CurrentPIDs(PIDTypeGo)[33][123]
	assert.True(t, ok)

	spans := pf.Filter([]request.Span{spanOf(preBlock), spanOf(postReuse)})
	require.Len(t, spans, 2)
	assert.Equal(t, "old", spans[0].Service.UID.Name)
	assert.Equal(t, "new", spans[1].Service.UID.Name)

	now = time.Hour + pidRemovalRetention + time.Second
	pf.BlockPID(456, 33)
	assert.False(t, pf.ValidPID(123, 33, PIDTypeKProbes), "the old type goes away with the old generation")
	assert.True(t, pf.ValidPID(123, 33, PIDTypeGo))
}

func TestBlockPIDExcludedFromCurrentPIDs(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.BlockPID(123, 33)

	pids := pf.CurrentPIDs(PIDTypeKProbes)
	_, ok := pids[33][123]
	assert.False(t, ok, "pids marked as removed must not appear in the live view")
}

func TestServiceForPID(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid, pid + 1000}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, serviceNamed("kprobes-svc"), PIDTypeKProbes)
	pf.AllowPID(456, 33, serviceNamed("go-svc"), PIDTypeGo)

	for _, pidType := range []PIDType{PIDTypeKProbes, PIDTypeGo} {
		for ns, pids := range pf.CurrentPIDs(pidType) {
			for pid, want := range pids {
				got, ok := ServiceForPID(pf, pid, ns, pidType)
				require.True(t, ok)
				assert.Equal(t, want, got, "must agree with CurrentPIDs")
			}
		}
	}

	service, ok := ServiceForPID(pf, 1123, 33, PIDTypeKProbes)
	require.True(t, ok, "every namespaced pid of the process resolves")
	assert.Equal(t, "kprobes-svc", service.UID.Name)

	_, ok = ServiceForPID(pf, 123, 33, PIDTypeGo)
	assert.False(t, ok, "the pid type must match")
	_, ok = ServiceForPID(pf, 123, 44, PIDTypeKProbes)
	assert.False(t, ok, "the namespace must match")
	_, ok = ServiceForPID(pf, 789, 33, PIDTypeKProbes)
	assert.False(t, ok)

	pf.BlockPID(123, 33)
	_, ok = ServiceForPID(pf, 123, 33, PIDTypeKProbes)
	assert.False(t, ok, "removed pids must not resolve")
}

func TestServiceForPIDDoesNotCopyTheTable(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	for pid := app.PID(1); pid <= 100; pid++ {
		pf.AllowPID(pid, 33, serviceNamed("svc"), PIDTypeKProbes)
	}

	allocs := testing.AllocsPerRun(100, func() {
		if _, ok := ServiceForPID(pf, 50, 33, PIDTypeKProbes); !ok {
			t.Fatal("expected pid 50 to resolve")
		}
	})
	assert.Zero(t, allocs)
}

type hidingPIDsFilter struct {
	*PIDsFilter
	hidden app.PID
}

func (f hidingPIDsFilter) CurrentPIDs(t PIDType) map[uint32]map[app.PID]svc.Attrs {
	current := f.PIDsFilter.CurrentPIDs(t)
	for _, pids := range current {
		delete(pids, f.hidden)
	}
	return current
}

func TestServiceForPIDHonorsWrappedCurrentPIDs(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, serviceNamed("hidden"), PIDTypeKProbes)
	pf.AllowPID(456, 33, serviceNamed("visible"), PIDTypeKProbes)
	filter := hidingPIDsFilter{PIDsFilter: pf, hidden: 123}

	_, ok := ServiceForPID(filter, 123, 33, PIDTypeKProbes)
	assert.False(t, ok, "a pid the wrapper's CurrentPIDs hides must not resolve")

	service, ok := ServiceForPID(filter, 456, 33, PIDTypeKProbes)
	require.True(t, ok)
	assert.Equal(t, "visible", service.UID.Name)
}

func TestServiceForPIDFallsBackToCurrentPIDs(t *testing.T) {
	service := svc.Attrs{UID: svc.UID{Name: "orders"}}
	filter := fakeRuntimeServiceFilter{current: map[uint32]map[app.PID]svc.Attrs{33: {123: service}}}

	got, ok := ServiceForPID(filter, 123, 33, PIDTypeKProbes)
	require.True(t, ok)
	assert.Equal(t, service, got)

	_, ok = ServiceForPID(filter, 123, 44, PIDTypeKProbes)
	assert.False(t, ok)
	_, ok = ServiceForPID(&IdentityPidsFilter{}, 123, 33, PIDTypeKProbes)
	assert.False(t, ok)
}

func TestBlockPIDPrunesExpiredEntries(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		return []app.PID{pid}, nil
	}
	now := time.Hour
	pidsFilterMonoNow = func() time.Duration { return now }
	t.Cleanup(func() { pidsFilterMonoNow = timing.MonoTimeNow })

	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(123, 33, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(456, 33, exec.New(exec.Init{}), PIDTypeKProbes)
	preBlock := int64(now - time.Second)
	pf.BlockPID(123, 33)

	now += pidRemovalRetention + time.Second
	pf.BlockPID(456, 33)

	pf.mux.RLock()
	_, ok := pf.current[33][123]
	pf.mux.RUnlock()
	assert.False(t, ok, "entries past the retention must be pruned")

	assert.False(t, pf.ValidPID(123, 33, PIDTypeKProbes))
	assert.Empty(t, pf.Filter([]request.Span{{Pid: request.PidInfo{UserPID: 123, Namespace: 33}, End: preBlock}}))
}

func TestProcPIDsReturnsOnePidPerProcess(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		if pid == 41000 {
			// a container process read from the host's /proc: host pid first
			return []app.PID{41000, 7}, nil
		}
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(41000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(900, 4026531836, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(555, 4026531836, exec.New(exec.Init{}), PIDTypeGo)

	assert.ElementsMatch(t, []app.PID{41000, 900}, pf.ProcPIDs(PIDTypeKProbes),
		"the pid AllowPID received, never the container alias")
	assert.ElementsMatch(t, []app.PID{555}, pf.ProcPIDs(PIDTypeGo))

	pf.BlockPID(41000, 4026532500)
	assert.ElementsMatch(t, []app.PID{900}, pf.ProcPIDs(PIDTypeKProbes), "blocked processes are left out")
}

// Two processes of one pid namespace whose aliases collide: X is 41000 on the
// host and 5 in the container, Y is 90000 on the host and 41000 in the
// container. Y's alias takes over X's key 41000; X must still be returned.
func TestProcPIDsSurvivesCollidingAliases(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		switch pid {
		case 41000:
			return []app.PID{41000, 5}, nil
		case 90000:
			return []app.PID{90000, 41000}, nil
		}
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(41000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(90000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)

	assert.ElementsMatch(t, []app.PID{41000, 90000}, pf.ProcPIDs(PIDTypeKProbes))
}

// Y (kprobes) is 90000 on the host and 41000 in the container; X (Go only) is
// 41000 on the host and 5 inside. X's alias lands in Y's entry, which must not
// make X a kprobes process.
func TestProcPIDsKeepsTypesPerProcessUnderCollision(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		switch pid {
		case 41000:
			return []app.PID{41000, 5}, nil
		case 90000:
			return []app.PID{90000, 41000}, nil
		}
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(90000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(41000, 4026532500, exec.New(exec.Init{}), PIDTypeGo)

	assert.ElementsMatch(t, []app.PID{90000}, pf.ProcPIDs(PIDTypeKProbes))
	assert.ElementsMatch(t, []app.PID{41000}, pf.ProcPIDs(PIDTypeGo))
}

// Same collision, both kprobes: blocking X must drop X and keep Y, although
// the entry under X's key holds Y's aliases.
func TestProcPIDsBlocksTheRightProcessUnderCollision(t *testing.T) {
	readNamespacePIDs = func(pid app.PID) ([]app.PID, error) {
		switch pid {
		case 41000:
			return []app.PID{41000, 5}, nil
		case 90000:
			return []app.PID{90000, 41000}, nil
		}
		return []app.PID{pid}, nil
	}
	pf := NewPIDsFilter(&services.DiscoveryConfig{}, slog.With("env", "testing"), &imetrics.NoopReporter{})
	pf.AllowPID(41000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)
	pf.AllowPID(90000, 4026532500, exec.New(exec.Init{}), PIDTypeKProbes)

	pf.BlockPID(41000, 4026532500)

	assert.ElementsMatch(t, []app.PID{90000}, pf.ProcPIDs(PIDTypeKProbes))
}
