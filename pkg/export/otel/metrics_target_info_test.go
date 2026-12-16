// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	"go.opentelemetry.io/obi/internal/test/collector"
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestTargetInfoEnabled(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			names := exportedMetricNames(t, enabled)

			assert.Contains(t, names, attributes.HTTPClientDuration.OTEL)
			assert.Contains(t, names, attributes.SpanMetricsCallsOTel.OTEL)
			for _, name := range []string{TargetInfo, TracesTargetInfo} {
				_, found := names[name]
				assert.Equal(t, enabled, found, name)
			}
		})
	}
}

func exportedMetricNames(t *testing.T, targetInfo bool) map[string]struct{} {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const features = export.FeatureApplicationRED | export.FeatureSpanOTel
	records := make(chan collector.MetricRecord, 100)
	mcfg := shutdownTestConfig(records, 10)
	spans := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(0))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(0))
	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{
			Features:          features,
			DisableTargetInfo: !targetInfo,
		},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		spans,
		processEvents,
	)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		reporter.reportMetrics(ctx)
		close(done)
	}()

	service := svc.Attrs{Features: features, UID: svc.UID{Name: "svc", Instance: "svc-1"}}
	processEvents.Send(exec.ProcessEvent{
		Type: exec.ProcessEventCreated,
		File: exec.New(exec.Init{Pid: 1, Service: service}),
	})
	spans.Send([]request.Span{httpClientSpan(service)})
	spans.Send([]request.Span{})

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "reportMetrics did not finish")
	}

	names := map[string]struct{}{}
	for {
		select {
		case record := <-records:
			names[record.Name] = struct{}{}
		default:
			return names
		}
	}
}

func TestTargetInfoLanguageIgnoresDiscoveryOrder(t *testing.T) {
	containerUID := svc.UID{Name: "orders", Namespace: "prod", Instance: "prod.orders-1.app"}
	provisionalUID := svc.UID{Name: "orders", Namespace: "prod", Instance: "orders-1"}
	created := func(pid app.PID, language svc.InstrumentableType, uid svc.UID) exec.ProcessEvent {
		return exec.ProcessEvent{Type: exec.ProcessEventCreated, File: exec.New(exec.Init{
			Pid: pid,
			Service: svc.Attrs{
				UID:         uid,
				ProcPID:     pid,
				SDKLanguage: language,
				Features:    export.FeatureApplicationRED | export.FeatureSpanOTel,
			},
		})}
	}
	entrypoint := created(1, svc.InstrumentableGeneric, containerUID)
	script := created(10, svc.InstrumentableGeneric, containerUID)
	java := created(372, svc.InstrumentableJava, containerUID)

	tests := []struct {
		name     string
		events   []exec.ProcessEvent
		language string
	}{
		{name: "shells first", events: []exec.ProcessEvent{entrypoint, script, java}, language: "java"},
		{name: "java first", events: []exec.ProcessEvent{java, script, entrypoint}, language: "java"},
		{name: "shell moves to the container after java", events: []exec.ProcessEvent{
			created(1, svc.InstrumentableGeneric, provisionalUID), java, entrypoint,
		}, language: "java"},
		{name: "java moves to the container after the shells", events: []exec.ProcessEvent{
			created(372, svc.InstrumentableJava, provisionalUID), entrypoint, script, java,
		}, language: "java"},
		{name: "go first", events: []exec.ProcessEvent{
			created(372, svc.InstrumentableGolang, containerUID), script, entrypoint,
		}, language: "go"},
		{name: "unknown language is not inherited", events: []exec.ProcessEvent{
			created(372, svc.InstrumentableUnknown, containerUID), entrypoint,
		}, language: "generic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reporter, events := newTargetInfoLanguageTestReporter()
			for i := range tt.events {
				reporter.onProcessEvent(&tt.events[i])
			}

			assertTargetInfoLanguage(t, reporter, events, containerUID, tt.language)
		})
	}
}

func TestTargetInfoLanguageFollowsExec(t *testing.T) {
	uid := svc.UID{Name: "orders", Namespace: "prod", Instance: "prod.orders-1.app"}
	process := func(language svc.InstrumentableType) *exec.FileInfo {
		return exec.New(exec.Init{Pid: 1, Service: svc.Attrs{
			UID:         uid,
			ProcPID:     1,
			SDKLanguage: language,
			Features:    export.FeatureApplicationRED | export.FeatureSpanOTel,
		}})
	}
	reporter, events := newTargetInfoLanguageTestReporter()
	shell := process(svc.InstrumentableGeneric)

	reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventCreated, File: shell})
	assertTargetInfoLanguage(t, reporter, events, uid, "generic")

	// Discovery reports an exec under the same PID as a termination followed by a new process.
	reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: shell})
	reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventCreated, File: process(svc.InstrumentableJava)})
	assertTargetInfoLanguage(t, reporter, events, uid, "java")
}

func TestTargetInfoKeepsRuntimeAttributes(t *testing.T) {
	uid := svc.UID{Name: "orders", Namespace: "prod", Instance: "prod.orders-1.app"}
	provisionalUID := svc.UID{Name: "orders", Namespace: "prod", Instance: "orders-1"}
	tracesOnly := services.NewExportModes()
	tracesOnly.AllowTraces()
	process := func(pid app.PID, language svc.InstrumentableType, instance svc.UID, hostName string, modes services.ExportModes) *exec.FileInfo {
		return exec.New(exec.Init{Pid: pid, Service: svc.Attrs{
			UID:         instance,
			ProcPID:     pid,
			SDKLanguage: language,
			HostName:    hostName,
			Features:    export.FeatureApplicationRED | export.FeatureSpanOTel,
			ExportModes: modes,
		}})
	}

	tests := []struct {
		name     string
		language svc.InstrumentableType
		hostName string
		modes    services.ExportModes
		moves    bool
	}{
		{name: "shell with other labels joins", language: svc.InstrumentableGeneric, hostName: "other-host", modes: services.ExportModeUnset},
		{name: "shell with other labels moves in", language: svc.InstrumentableGeneric, hostName: "other-host", modes: services.ExportModeUnset, moves: true},
		{name: "traces-only shell joins", language: svc.InstrumentableGeneric, hostName: "orders-1", modes: tracesOnly},
		{name: "traces-only shell moves in", language: svc.InstrumentableGeneric, hostName: "orders-1", modes: tracesOnly, moves: true},
		{name: "traces-only runtime joins", language: svc.InstrumentableGolang, hostName: "orders-1", modes: tracesOnly},
		{name: "traces-only runtime moves in", language: svc.InstrumentableGolang, hostName: "orders-1", modes: tracesOnly, moves: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reporter, events := newTargetInfoLanguageTestReporter()
			java := process(372, svc.InstrumentableJava, uid, "orders-1", services.ExportModeUnset)
			shell := process(1, tt.language, uid, tt.hostName, tt.modes)
			if tt.moves {
				provisional := process(1, tt.language, provisionalUID, tt.hostName, tt.modes)
				reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventCreated, File: provisional})
			}
			reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventCreated, File: java})
			reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventCreated, File: shell})

			assertTargetInfoLanguage(t, reporter, events, uid, "java")
			hostName, ok := reporter.targetMetrics[uid].resourceAttributes.Value(semconv.HostNameKey)
			require.True(t, ok)
			assert.Equal(t, "orders-1", hostName.AsString())

			reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: java})
			// The shell still runs, so the instance keeps its target info.
			assertTargetInfoLanguage(t, reporter, events, uid, "java")
			reporter.onProcessEvent(&exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: shell})
			assert.Empty(t, reporter.targetMetrics)
			assert.Len(t, events.deleteCalls, len(events.createCalls))
		})
	}
}

func newTargetInfoLanguageTestReporter() (*MetricsReporter, *mockEventMetrics) {
	events := newMockEventMetrics()
	return &MetricsReporter{
		cfg:                &otelcfg.MetricsConfig{},
		log:                slog.Default(),
		jointMetricsCfg:    &perapp.GlobalMetricsConfig{},
		targetMetrics:      map[svc.UID]*TargetMetrics{},
		pidTracker:         NewPidServiceTracker(),
		createEventMetrics: events.createEventMetrics,
		deleteEventMetrics: events.deleteEventMetrics,
	}, events
}

func assertTargetInfoLanguage(t *testing.T, reporter *MetricsReporter, events *mockEventMetrics, uid svc.UID, language string) {
	t.Helper()

	require.Len(t, reporter.targetMetrics, 1)
	require.Contains(t, reporter.targetMetrics, uid)
	target := reporter.targetMetrics[uid]
	for _, attrs := range []attribute.Set{target.resourceAttributes, target.tracesResourceAttributes} {
		got, ok := attrs.Value(semconv.TelemetrySDKLanguageKey)
		require.True(t, ok)
		assert.Equal(t, language, got.AsString())
	}
	// Each create adds a target info point and each delete removes one.
	assert.Len(t, events.createCalls, len(events.deleteCalls)+1)
}
