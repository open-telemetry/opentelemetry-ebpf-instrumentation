// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
)

const targetInfoTestFeatures = export.FeatureApplicationRED | export.FeatureSpanOTel | export.FeatureApplicationRuntime

func TestDetectedClusterNamePrecedence(t *testing.T) {
	node := metadata.NodeMeta{
		KubernetesClusterName: "detected-cluster",
		Metadata:              []metadata.Entry{{Key: attr.K8sClusterName, Value: "detected-cluster"}},
	}
	for _, tc := range []struct {
		name        string
		kubeEnabled bool
		configured  string
		decorated   bool
	}{
		{name: "decoration disabled"},
		{name: "detected", kubeEnabled: true},
		{name: "configured", kubeEnabled: true, decorated: true, configured: "configured-cluster"},
		{name: "empty decoration", kubeEnabled: true, decorated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := targetInfoTestService()
			service.Metadata = map[attr.Name]string{}
			want := "detected-cluster"
			if tc.decorated {
				service.Metadata[attr.K8sClusterName] = tc.configured
				want = tc.configured
			}
			names := labelNamesTargetInfo(tc.kubeEnabled, false, &node, nil, nil)
			reporter := &metricsReporter{nodeMeta: node, kubeEnabled: tc.kubeEnabled}
			values := reporter.labelValuesTargetInfo(&service)
			require.Len(t, values, len(names))
			gauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: TargetInfo}, names)
			registry := prometheus.NewRegistry()
			require.NoError(t, registry.Register(gauge))
			gauge.WithLabelValues(values...).Set(1)
			families := gatheredFamilies(t, registry)
			require.Equal(t, want, families[TargetInfo][0]["k8s_cluster_name"])
		})
	}
}

func newTargetInfoTestReporter(t *testing.T, enabled bool) (*metricsReporter, prometheus.Gatherer) {
	t.Helper()

	registry := testutil.NewPrometheusServer(t)
	reporter, err := newReporter(
		t.Context(),
		&global.ContextInfo{Prometheus: registry.Manager},
		&PrometheusConfig{Port: registry.Port, Path: "/metrics", TTL: time.Minute, SpanMetricsServiceCacheSize: 10},
		&perapp.GlobalMetricsConfig{
			Features:          targetInfoTestFeatures,
			DisableTargetInfo: !enabled,
		},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		nil,
		msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(1)),
		nil,
	)
	require.NoError(t, err)
	return reporter, registry
}

func targetInfoTestService() svc.Attrs {
	return svc.Attrs{
		UID:         svc.UID{Name: "orders", Namespace: "prod", Instance: "orders-1"},
		ProcPID:     101,
		SDKLanguage: svc.InstrumentableGolang,
		Features:    targetInfoTestFeatures,
	}
}

func gatheredFamilies(t *testing.T, registry prometheus.Gatherer) map[string][]map[string]string {
	t.Helper()

	families, err := registry.Gather()
	require.NoError(t, err)
	byName := map[string][]map[string]string{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			byName[family.GetName()] = append(byName[family.GetName()], labels)
		}
	}
	return byName
}

func TestTargetInfoEnabled(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			reporter, registry := newTargetInfoTestReporter(t, enabled)
			service := targetInfoTestService()

			reporter.createTargetInfos(&service)
			families := gatheredFamilies(t, registry)
			for _, name := range []string{TargetInfo, TracesTargetInfo} {
				_, found := families[name]
				assert.Equal(t, enabled, found, name)
			}

			reporter.deleteTargetInfoMetrics(&service)
			families = gatheredFamilies(t, registry)
			assert.NotContains(t, families, TargetInfo)
			assert.NotContains(t, families, TracesTargetInfo)
		})
	}
}

func TestTargetInfoDisabledKeepsRuntimeMetricLabels(t *testing.T) {
	goroutineLabels := func(enabled bool) []map[string]string {
		reporter, registry := newTargetInfoTestReporter(t, enabled)
		goroutines := int64(12)
		reporter.collectRuntimeMetrics([]runtimemetrics.RuntimeMetricSnapshot{{
			Service: targetInfoTestService(),
			Go:      &runtimemetrics.GoRuntimeMetricSnapshot{GoroutineCount: &goroutines},
		}})
		labels := gatheredFamilies(t, registry)["go_goroutine_count"]
		require.Len(t, labels, 1)
		return labels
	}

	enabled := goroutineLabels(true)
	disabled := goroutineLabels(false)
	assert.Equal(t, enabled, disabled)
	assert.Equal(t, "orders", disabled[0]["service_name"])
	assert.Equal(t, "prod/orders", disabled[0]["job"])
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
				Features:    targetInfoTestFeatures,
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
			reporter, registry := newTargetInfoTestReporter(t, true)
			for _, event := range tt.events {
				reporter.handleProcessEvent(event, slog.Default())
			}

			assertTargetInfoLanguages(t, registry, tt.language)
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
			Features:    targetInfoTestFeatures,
		}})
	}
	reporter, registry := newTargetInfoTestReporter(t, true)
	shell := process(svc.InstrumentableGeneric)

	reporter.handleProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventCreated, File: shell}, slog.Default())
	assertTargetInfoLanguages(t, registry, "generic")

	// Discovery reports an exec under the same PID as a termination followed by a new process.
	reporter.handleProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: shell}, slog.Default())
	reporter.handleProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventCreated, File: process(svc.InstrumentableJava)}, slog.Default())
	assertTargetInfoLanguages(t, registry, "java")
}

func TestTargetInfoLanguageKeepsRuntimeMetrics(t *testing.T) {
	tests := []struct {
		name          string
		moves         bool
		shellHostName string
	}{
		{name: "shells join"},
		{name: "shells with other labels join", shellHostName: "new-host"},
		{name: "shell moves in", moves: true},
		{name: "shell with other labels moves in", moves: true, shellHostName: "new-host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reporter, registry := newTargetInfoTestReporter(t, true)
			runtime := targetInfoTestService()
			runtime.HostName = "orders-1"
			shell := runtime
			shell.ProcPID = 1
			shell.SDKLanguage = svc.InstrumentableGeneric
			if tt.shellHostName != "" {
				shell.HostName = tt.shellHostName
			}
			event := func(eventType exec.ProcessEventType, service svc.Attrs) {
				reporter.handleProcessEvent(exec.ProcessEvent{
					Type: eventType,
					File: exec.New(exec.Init{Pid: service.ProcPID, Service: service}),
				}, slog.Default())
			}
			created := func(service svc.Attrs) { event(exec.ProcessEventCreated, service) }

			if tt.moves {
				provisional := shell
				provisional.UID.Instance = "provisional"
				created(provisional)
			}
			created(runtime)
			goroutines := int64(12)
			reporter.collectRuntimeMetrics([]runtimemetrics.RuntimeMetricSnapshot{{
				Service: runtime,
				Go:      &runtimemetrics.GoRuntimeMetricSnapshot{GoroutineCount: &goroutines},
			}})
			created(shell)
			script := shell
			script.ProcPID = 10
			if !tt.moves {
				created(script)
			}

			families := gatheredFamilies(t, registry)
			assert.Len(t, families["go_goroutine_count"], 1)
			assertTargetInfoLanguages(t, registry, "go")
			assert.Equal(t, runtime.HostName, families[TargetInfo][0]["host_name"])

			event(exec.ProcessEventTerminated, runtime)
			// The shell still runs, so the instance keeps its target info.
			assertTargetInfoLanguages(t, registry, "go")
			event(exec.ProcessEventTerminated, shell)
			if !tt.moves {
				event(exec.ProcessEventTerminated, script)
			}
			families = gatheredFamilies(t, registry)
			for _, name := range []string{"go_goroutine_count", TargetInfo, TracesTargetInfo} {
				assert.Empty(t, families[name], name)
			}
		})
	}
}

func TestTargetInfoLanguageIgnoresTracesOnlyProcesses(t *testing.T) {
	tracesOnly := services.NewExportModes()
	tracesOnly.AllowTraces()
	event := func(reporter *metricsReporter, eventType exec.ProcessEventType, pid app.PID, language svc.InstrumentableType, instance string, modes services.ExportModes) {
		reporter.handleProcessEvent(exec.ProcessEvent{Type: eventType, File: exec.New(exec.Init{
			Pid: pid,
			Service: svc.Attrs{
				UID:         svc.UID{Name: "orders", Namespace: "prod", Instance: instance},
				ProcPID:     pid,
				SDKLanguage: language,
				Features:    targetInfoTestFeatures,
				ExportModes: modes,
			},
		})}, slog.Default())
	}
	created := func(reporter *metricsReporter, pid app.PID, language svc.InstrumentableType, instance string, modes services.ExportModes) {
		event(reporter, exec.ProcessEventCreated, pid, language, instance, modes)
	}
	terminated := func(reporter *metricsReporter, pid app.PID, language svc.InstrumentableType, instance string, modes services.ExportModes) {
		event(reporter, exec.ProcessEventTerminated, pid, language, instance, modes)
	}

	t.Run("traces-only runtime", func(t *testing.T) {
		reporter, registry := newTargetInfoTestReporter(t, true)
		created(reporter, 372, svc.InstrumentableGolang, "orders-1", tracesOnly)
		created(reporter, 1, svc.InstrumentableGeneric, "orders-1", services.ExportModeUnset)
		assertTargetInfoLanguages(t, registry, "generic")
	})
	t.Run("traces-only shell joins", func(t *testing.T) {
		reporter, registry := newTargetInfoTestReporter(t, true)
		created(reporter, 372, svc.InstrumentableGolang, "orders-1", services.ExportModeUnset)
		created(reporter, 1, svc.InstrumentableGeneric, "orders-1", tracesOnly)
		assertTargetInfoLanguages(t, registry, "go")
	})
	t.Run("traces-only shell moves in", func(t *testing.T) {
		reporter, registry := newTargetInfoTestReporter(t, true)
		created(reporter, 1, svc.InstrumentableGeneric, "provisional", tracesOnly)
		created(reporter, 372, svc.InstrumentableGolang, "orders-1", services.ExportModeUnset)
		created(reporter, 1, svc.InstrumentableGeneric, "orders-1", tracesOnly)
		created(reporter, 10, svc.InstrumentableGeneric, "orders-1", services.ExportModeUnset)
		assertTargetInfoLanguages(t, registry, "go")
	})
	t.Run("traces-only runtime joins", func(t *testing.T) {
		reporter, registry := newTargetInfoTestReporter(t, true)
		created(reporter, 1, svc.InstrumentableGeneric, "orders-1", services.ExportModeUnset)
		created(reporter, 372, svc.InstrumentableGolang, "orders-1", tracesOnly)
		assertTargetInfoLanguages(t, registry, "generic")
	})
	for _, language := range []svc.InstrumentableType{svc.InstrumentableGolang, svc.InstrumentableGeneric} {
		t.Run("traces-only "+language.String()+" process moves in", func(t *testing.T) {
			reporter, registry := newTargetInfoTestReporter(t, true)
			created(reporter, 372, language, "provisional", tracesOnly)
			created(reporter, 1, svc.InstrumentableGeneric, "orders-1", services.ExportModeUnset)
			created(reporter, 372, language, "orders-1", tracesOnly)
			assertTargetInfoLanguages(t, registry, "generic")

			terminated(reporter, 372, language, "orders-1", tracesOnly)
			terminated(reporter, 1, svc.InstrumentableGeneric, "orders-1", services.ExportModeUnset)
			families := gatheredFamilies(t, registry)
			assert.Empty(t, families[TargetInfo])
			assert.Empty(t, families[TracesTargetInfo])
		})
	}
}

func assertTargetInfoLanguages(t *testing.T, registry prometheus.Gatherer, language string) {
	t.Helper()

	families := gatheredFamilies(t, registry)
	for _, name := range []string{TargetInfo, TracesTargetInfo} {
		require.Len(t, families[name], 1, name)
		assert.Equal(t, language, families[name][0]["telemetry_sdk_language"], name)
	}
}
