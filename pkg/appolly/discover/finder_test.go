// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestGenericTracersGroupCreatesPythonTracerOnlyWhenNeeded(t *testing.T) {
	runtimeMetrics := perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}
	exceptionsEnabled := true
	exceptions := &services.ExceptionsOverride{Enabled: &exceptionsEnabled}
	logs := otelcfg.LogsConfig{Protocol: otelcfg.ProtocolDebug}

	disabled := obi.DefaultConfig

	enabledGlobally := obi.DefaultConfig
	enabledGlobally.Metrics.Features |= export.FeatureApplicationRuntime

	enabledForInstrumentSelector := obi.DefaultConfig
	enabledForInstrumentSelector.Discovery.Instrument = services.GlobDefinitionCriteria{{Metrics: runtimeMetrics}}

	enabledForServicesSelector := obi.DefaultConfig
	enabledForServicesSelector.Discovery.Services = services.RegexDefinitionCriteria{{Metrics: runtimeMetrics}}

	exceptionLogsGlobally := obi.DefaultConfig
	exceptionLogsGlobally.Exceptions.Enabled = true
	exceptionLogsGlobally.Logs = logs

	exceptionLogsForInstrumentSelector := obi.DefaultConfig
	exceptionLogsForInstrumentSelector.Discovery.Instrument = services.GlobDefinitionCriteria{{Exceptions: exceptions}}
	exceptionLogsForInstrumentSelector.Logs = logs

	exceptionsWithoutLogs := obi.DefaultConfig
	exceptionsWithoutLogs.Exceptions.Enabled = true

	withoutPython := []string{"*generictracer.Tracer"}
	withPython := []string{"*pythontracer.Tracer", "*generictracer.Tracer"}

	for _, tc := range []struct {
		name string
		cfg  *obi.Config
		want []string
	}{
		{name: "disabled", cfg: &disabled, want: withoutPython},
		{name: "runtime metrics enabled globally", cfg: &enabledGlobally, want: withPython},
		{name: "runtime metrics enabled for an instrument selector", cfg: &enabledForInstrumentSelector, want: withPython},
		{name: "runtime metrics enabled for a services selector", cfg: &enabledForServicesSelector, want: withPython},
		{name: "exception logs enabled globally", cfg: &exceptionLogsGlobally, want: withPython},
		{name: "exception logs enabled for an instrument selector", cfg: &exceptionLogsForInstrumentSelector, want: withPython},
		{name: "exceptions enabled without logs", cfg: &exceptionsWithoutLogs, want: withoutPython},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, tracer := range newGenericTracersGroup(nil, tc.cfg, nil) {
				got = append(got, fmt.Sprintf("%T", tracer))
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
