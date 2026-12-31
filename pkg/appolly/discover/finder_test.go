// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestGenericTracersGroupCreatesPythonTracerOnlyWithRuntimeMetrics(t *testing.T) {
	runtimeMetrics := perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}

	disabled := obi.DefaultConfig

	enabledGlobally := obi.DefaultConfig
	enabledGlobally.Metrics.Features |= export.FeatureApplicationRuntime

	enabledForInstrumentSelector := obi.DefaultConfig
	enabledForInstrumentSelector.Discovery.Instrument = services.GlobDefinitionCriteria{{Metrics: runtimeMetrics}}

	enabledForServicesSelector := obi.DefaultConfig
	enabledForServicesSelector.Discovery.Services = services.RegexDefinitionCriteria{{Metrics: runtimeMetrics}}

	withoutPython := []string{"*generictracer.Tracer"}
	withPython := []string{"*pythontracer.Tracer", "*generictracer.Tracer"}

	for _, tc := range []struct {
		name string
		cfg  *obi.Config
		want []string
	}{
		{name: "disabled", cfg: &disabled, want: withoutPython},
		{name: "enabled globally", cfg: &enabledGlobally, want: withPython},
		{name: "enabled for an instrument selector", cfg: &enabledForInstrumentSelector, want: withPython},
		{name: "enabled for a services selector", cfg: &enabledForServicesSelector, want: withPython},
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
