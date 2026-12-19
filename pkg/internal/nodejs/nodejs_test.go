// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nodejs

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/ebpf"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/debug"
	"go.opentelemetry.io/obi/pkg/obi"
)

// nodejs.enabled is the global injection opt-out: with the flag off the
// injector stays disabled even when the application_runtime feature would
// otherwise trigger the agent for runtime metrics.
func TestEnabledFlagDisablesInjectionEntirely(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.NodeJS.Enabled = false
	cfg.Metrics.Features = export.FeatureApplicationRuntime
	require.False(t, NewNodeInjector(&cfg).Enabled())

	cfg.NodeJS.Enabled = true
	require.True(t, NewNodeInjector(&cfg).Enabled())
}

func TestAcceptsSkipsDeno(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.NodeJS.Enabled = true
	cfg.TracePrinter = debug.TracePrinterText

	injector := NewNodeInjector(&cfg)
	require.True(t, injector.Enabled())
	require.False(t, injector.Accepts(&ebpf.Instrumentable{Type: svc.InstrumentableDeno}))
	require.True(t, injector.Accepts(&ebpf.Instrumentable{Type: svc.InstrumentableNodejs}))
}

func TestRedisPubSubInjectionRequiresRedisTraces(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.TracePrinter = debug.TracePrinterText
	cfg.NodeJS.ManualSpans = false
	code := (&NodeInjector{cfg: &cfg}).agentCode()
	require.Contains(t, code, _redisPubSubCode)
	require.Contains(t, code, _spanContextCode)
	require.Contains(t, code, "?.configure(true)")
	require.NotContains(t, code, _spanBridgeCode)
	require.Less(t, strings.Index(code, _spanContextCode), strings.Index(code, _redisPubSubCode))
	cfg.Traces.Instrumentations = nil
	code = (&NodeInjector{cfg: &cfg}).agentCode()
	require.NotContains(t, code, _redisPubSubCode)
	require.NotContains(t, code, _spanContextCode)
	require.Contains(t, code, "?.configure(false)")
	require.Contains(t, code, "?.disable()")
}
