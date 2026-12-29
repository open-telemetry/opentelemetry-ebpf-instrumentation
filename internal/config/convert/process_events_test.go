// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
)

func TestProcessEventsConfig(t *testing.T) {
	src := &schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{Policy: schema.CapturePolicy{DefaultAction: schema.CaptureActionExclude}}}
	cfg, err := V2ToRuntime(src)
	require.NoError(t, err)
	require.False(t, cfg.ProcessEvents.Enabled)
	require.False(t, cfg.ProcessEvents.IncludeArguments)
	src.Capture.ProcessEvents = schema.ProcessEvents{Enabled: true, IncludeArguments: true}
	src.Capture.Rules = []schema.Rule{{
		Action: schema.CaptureActionInclude,
		Match:  schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker"}}},
	}}
	cfg, err = V2ToRuntime(src)
	require.NoError(t, err)
	require.True(t, cfg.ProcessEvents.Enabled)
	require.True(t, cfg.Discovery.Instrument[0].Path.MatchString("/usr/bin/worker"))
	require.False(t, cfg.ApplicationPipelineEnabled(false))
	require.True(t, cfg.EBPFPipelinesEnabled())
	_, ext := RuntimeToV2(cfg)
	require.Equal(t, src.Capture.ProcessEvents, ext.Capture.ProcessEvents)
	require.Equal(t, schema.CaptureActionExclude, ext.Capture.Policy.DefaultAction)
	saved, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.True(t, saved.ProcessEvents.Enabled)
	require.False(t, saved.ApplicationPipelineEnabled(false))
}

func TestProcessEventsRequiresExplicitSelection(t *testing.T) {
	_, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
		ProcessEvents: schema.ProcessEvents{Enabled: true},
		Rules:         []schema.Rule{{Action: schema.CaptureActionInclude}},
	}})
	require.ErrorContains(t, err, "capture.rules[0].match")
}

func TestProcessEventsGlobalCaptureModes(t *testing.T) {
	for _, tc := range []struct {
		name              string
		processEvents     bool
		traces            bool
		wantApplication   bool
		wantProcessEvents bool
	}{
		{"disabled", false, false, true, false},
		{"process-only", true, false, false, true},
		{"with-traces", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
				ProcessEvents: schema.ProcessEvents{Enabled: tc.processEvents},
				Rules: []schema.Rule{{
					Action: schema.CaptureActionInclude,
					Match:  schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker"}}},
				}},
			}})
			require.NoError(t, err)
			if tc.traces {
				cfg.Traces.TracesEndpoint = "http://localhost:4317"
			}
			require.Equal(t, tc.wantApplication, cfg.ApplicationPipelineEnabled(false))
			require.Equal(t, tc.wantProcessEvents, cfg.ProcessEvents.Enabled)
			require.NotEmpty(t, discover.FindingCriteria(cfg))
		})
	}
}

func TestProcessEventsDoesNotChangeSelection(t *testing.T) {
	for _, order := range []schema.MatchOrder{schema.MatchOrderFirstMatchWins, schema.MatchOrderLastMatchWins} {
		t.Run(string(order), func(t *testing.T) {
			src := &schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
				Policy: schema.CapturePolicy{DefaultAction: schema.CaptureActionExclude, MatchOrder: order},
				Rules: []schema.Rule{
					{Action: schema.CaptureActionInclude, Match: schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker-a"}}}},
					{Action: schema.CaptureActionInclude, Match: schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker-b"}}}},
					{Action: schema.CaptureActionExclude, Match: schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/ignored"}}}},
				},
			}}
			if order == schema.MatchOrderFirstMatchWins {
				src.Capture.Rules[0], src.Capture.Rules[2] = src.Capture.Rules[2], src.Capture.Rules[0]
			}
			disabled, err := V2ToRuntime(src)
			require.NoError(t, err)
			src.Capture.ProcessEvents.Enabled = true
			enabled, err := V2ToRuntime(src)
			require.NoError(t, err)
			require.True(t, enabled.ProcessEvents.Enabled)
			require.Equal(t, disabled.Discovery, enabled.Discovery)
			require.Len(t, enabled.Discovery.Instrument, 2)
		})
	}
}

func TestProcessEventsUsesDefaultSelection(t *testing.T) {
	for _, action := range []schema.CaptureAction{schema.CaptureActionInclude, schema.CaptureActionExclude} {
		t.Run(string(action), func(t *testing.T) {
			src := &schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
				Policy: schema.CapturePolicy{DefaultAction: action},
			}}
			disabled, err := V2ToRuntime(src)
			require.NoError(t, err)
			src.Capture.ProcessEvents.Enabled = true
			enabled, err := V2ToRuntime(src)
			require.NoError(t, err)
			require.True(t, enabled.ProcessEvents.Enabled)
			require.Equal(t, disabled.Discovery, enabled.Discovery)
		})
	}
}

func TestProcessEventsSupportsRuleMatchers(t *testing.T) {
	for _, match := range []schema.RuleMatch{
		{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker"}}},
		{Process: schema.RuleProcessMatch{ExePathRegex: "worker$"}},
		{Kubernetes: schema.RuleKubernetesMatch{NamespaceGlob: []string{"sandbox-*"}}},
	} {
		cfg, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
			ProcessEvents: schema.ProcessEvents{Enabled: true},
			Rules:         []schema.Rule{{Action: schema.CaptureActionInclude, Match: match}},
		}})
		require.NoError(t, err)
		require.True(t, cfg.ProcessEvents.Enabled)
		require.False(t, cfg.ApplicationPipelineEnabled(false))
		_, ext := RuntimeToV2(cfg)
		require.True(t, ext.Capture.ProcessEvents.Enabled)
	}
}

func TestProcessEventsRequiresLogsExporter(t *testing.T) {
	cfg, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion, Capture: schema.Capture{
		ProcessEvents: schema.ProcessEvents{Enabled: true},
		Rules: []schema.Rule{{
			Action: schema.CaptureActionInclude,
			Match:  schema.RuleMatch{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/usr/bin/worker"}}},
		}},
	}})
	require.NoError(t, err)
	require.ErrorContains(t, cfg.Validate(), "process event capture requires a logger_provider")
}
