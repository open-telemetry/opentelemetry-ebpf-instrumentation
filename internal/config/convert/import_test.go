// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/internal/config/dynamicspan"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/debug"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/filter"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"
)

func TestRuntimeConverterAcceptsJavaDynamicSpans(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		match     string
		reference string
		wantLangs string
	}{
		{name: "without language filter", match: "{process: {open_ports: 8080}}", reference: "com.example.Foo#bar"},
		{name: "wildcard language filter", match: `{process: {language_glob: ["*"]}}`, reference: "com.example.Foo#bar", wantLangs: "*"},
		{name: "mixed supported and unsupported languages", match: `{process: {language_glob: [go, java]}}`, reference: "com.example.Foo#bar", wantLangs: "{go,java}"},
		{name: "explicit language filter remains", match: "{process: {language_glob: [nodejs]}}", reference: "com.example.Foo#bar", wantLangs: "nodejs"},
		{name: "malformed selector deferred to Java runtime", match: "{process: {language_glob: [java]}}", reference: "com.example.Foo#", wantLangs: "java"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match: ` + tc.match + `
          refine:
            spans/development:
              - name: example
                on: {function: "` + tc.reference + `"}
`
			_, extension, err := schema.ParseStandaloneYAML([]byte(config))
			require.NoError(t, err)
			converted, plan, err := V2ToRuntimeWithRulePlan(extension)
			require.NoError(t, err)
			var dynamicSelector *services.GlobAttributes
			var spans []dynamicspan.Span
			for i := range converted.Discovery.Instrument {
				if configured := plan.Glob[i]; len(configured) > 0 {
					dynamicSelector = &converted.Discovery.Instrument[i]
					spans = configured
					break
				}
			}
			require.NotNil(t, dynamicSelector)
			require.Equal(t, []dynamicspan.Span{{Name: "example", FunctionReference: tc.reference}}, spans)
			require.Equal(t, tc.wantLangs, globString(dynamicSelector.Languages))
		})
	}
}

func TestRuntimeConverterAcceptsDynamicSpanRegexForNodejs(t *testing.T) {
	t.Parallel()
	config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match: {process: {language_regex: "^nodejs$"}}
          refine:
            spans/development:
              - name: example
                on: {function: "com.example.Foo#bar"}
`
	_, extension, err := schema.ParseStandaloneYAML([]byte(config))
	require.NoError(t, err)
	_, plan, err := V2ToRuntimeWithRulePlan(extension)
	require.NoError(t, err)
	require.NotEmpty(t, plan.Regex)
}

func TestRuntimeConverterAcceptsNodeDynamicSpansWithOptionalLanguageSelector(t *testing.T) {
	t.Parallel()

	for _, match := range []string{
		`{process: {exe_path_glob: ["/opt/app"]}}`,
		`{process: {language_glob: [nodejs]}}`,
	} {
		config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match: ` + match + `
          refine:
            spans/development:
              - name: checkout.place_order
                on: {function: "**/checkout.js:exports.placeOrder"}
`
		_, extension, err := schema.ParseStandaloneYAML([]byte(config))
		require.NoError(t, err)
		converted, plan, err := V2ToRuntimeWithRulePlan(extension)
		require.NoError(t, err)
		var dynamicSelector *services.GlobAttributes
		var spans []dynamicspan.Span
		for i := range converted.Discovery.Instrument {
			if configured := plan.Glob[i]; len(configured) > 0 {
				dynamicSelector = &converted.Discovery.Instrument[i]
				spans = configured
				break
			}
		}
		require.NotNil(t, dynamicSelector)
		require.Equal(t, []dynamicspan.Span{{
			Name:              "checkout.place_order",
			FunctionReference: "**/checkout.js:exports.placeOrder",
		}}, spans)
	}
}

func TestRuntimeConverterRejectsDynamicSpanLanguageSelectorsWithoutJavaOrNodejs(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		match string
	}{
		{name: "glob only", match: `{process: {language_glob: [go]}}`},
		{name: "regex only", match: `{process: {language_regex: "^go$"}}`},
		{name: "glob union has no supported runtime", match: `{process: {language_glob: [go, python]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match: ` + tc.match + `
          refine:
            spans/development:
              - name: example
                on: {function: "com.example.Foo#bar"}
`
			_, extension, err := schema.ParseStandaloneYAML([]byte(config))
			require.NoError(t, err)
			_, err = V2ToRuntime(extension)
			require.ErrorContains(t, err, "must match java or nodejs")
		})
	}
}

func TestV2DynamicSpanPlanFollowsRuleOrderingAndDefaultInsert(t *testing.T) {
	config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: include
        match_order: first_match_wins
      rules:
        - action: include
          match: {process: {exe_path_glob: ["/first/*"]}}
          refine:
            spans/development:
              - name: first
                on: {function: "com.example.First#run"}
        - action: include
          match: {process: {exe_path_glob: ["/second/*"]}}
          refine:
            spans/development:
              - name: second
                on: {function: "com.example.Second#run"}
`
	_, extension, err := schema.ParseStandaloneYAML([]byte(config))
	require.NoError(t, err)
	converted, plan, err := V2ToRuntimeWithRulePlan(extension)
	require.NoError(t, err)

	got := map[string][]dynamicspan.Span{}
	for i := range converted.Discovery.Instrument {
		selector := &converted.Discovery.Instrument[i]
		switch {
		case selector.Path.MatchString("/first/app"):
			got["first"] = plan.Glob[i]
		case selector.Path.MatchString("/second/app"):
			got["second"] = plan.Glob[i]
		case selector.Path.MatchString("/other/app"):
			require.Empty(t, plan.Glob[i], "default include must not inherit a rule's spans")
		}
	}
	require.Equal(t, []dynamicspan.Span{{Name: "first", FunctionReference: "com.example.First#run"}}, got["first"])
	require.Equal(t, []dynamicspan.Span{{Name: "second", FunctionReference: "com.example.Second#run"}}, got["second"])
}

func TestRuntimeConverterRejectsUnsupportedJavaDynamicSpans(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		match   string
		span    string
		wantErr string
	}{
		{name: "attributes", match: "java", span: `on: {function: "com.example.Foo#bar"}
                attributes: [{name: id, argument: {index: 0}}]`, wantErr: ".attributes and automatic_attributes are not currently supported"},
		{name: "unsupported target", match: "java", span: `on: {function_noret: "com.example.Foo#bar"}`, wantErr: ".on.function is the only currently supported Java span target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match: {process: {language_glob: [` + tc.match + `]}}
          refine:
            spans/development:
              - name: example
                ` + tc.span + `
`
			_, extension, err := schema.ParseStandaloneYAML([]byte(config))
			require.NoError(t, err)
			_, err = V2ToRuntime(extension)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestV2ToRuntimeAllowsEmptySpansRefinementOnExclude(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		refine string
	}{
		{name: "omitted"},
		{name: "empty", refine: "refine: {spans/development: []}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			config := `file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: exclude
          match: {process: {exe_path_glob: ["/tmp/*"]}}
          ` + tc.refine + `
`
			_, extension, err := schema.ParseStandaloneYAML([]byte(config))
			require.NoError(t, err)
			if tc.name == "empty" {
				require.NotNil(t, extension.Capture.Rules[0].Refine.Spans)
				require.Empty(t, extension.Capture.Rules[0].Refine.Spans)
			}

			_, err = V2ToRuntime(extension)
			require.NoError(t, err)
		})
	}
}

func TestV2ToRuntimeDefaultExportFoundation(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.ChannelBufferLen, got.ChannelBufferLen)
	require.Equal(t, obi.DefaultConfig.ChannelSendTimeout, got.ChannelSendTimeout)
	require.Equal(t, obi.DefaultConfig.EnforceSysCaps, got.EnforceSysCaps)
	require.Equal(t, obi.DefaultConfig.EBPF.WakeupLen, got.EBPF.WakeupLen)
	require.Equal(t, obi.DefaultConfig.EBPF.StatsWakeupDataBytes, got.EBPF.StatsWakeupDataBytes)
	require.Equal(t, obi.DefaultConfig.EBPF.BatchLength, got.EBPF.BatchLength)
	require.Equal(t, obi.DefaultConfig.EBPF.BatchTimeout, got.EBPF.BatchTimeout)
	require.Equal(t, obi.DefaultConfig.EBPF.ContextPropagation, got.EBPF.ContextPropagation)
	require.Equal(t, obi.DefaultConfig.EBPF.TCBackend, got.EBPF.TCBackend)
	require.Equal(t, obi.DefaultConfig.EBPF.ForceBPFMapReader, got.EBPF.ForceBPFMapReader)
	require.Equal(t, obi.DefaultConfig.EBPF.MapsConfig, got.EBPF.MapsConfig)
	require.Equal(t, obi.DefaultConfig.EBPF.InstrumentCuda, got.EBPF.InstrumentCuda)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.FieldNames, got.EBPF.LogEnricher.FieldNames)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.PlainText, got.EBPF.LogEnricher.PlainText)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.Source, got.NetworkFlows.Source)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.ExcludeInterfaces, got.NetworkFlows.ExcludeInterfaces)
	require.Equal(t, obi.DefaultConfig.NodeJS.Enabled, got.NodeJS.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)
	require.Equal(t, obi.DefaultConfig.Rust.Enabled, got.Rust.Enabled)
	require.Equal(t, obi.DefaultConfig.LogLevel, got.LogLevel)
	require.Equal(t, obi.DefaultConfig.LogFormat, got.LogFormat)
	require.Equal(t, obi.DefaultConfig.LogConfig, got.LogConfig)
	require.Equal(t, obi.DefaultConfig.InternalMetrics, got.InternalMetrics)
	require.Equal(t, export.FeatureApplicationRED|export.FeatureApplicationSizes, got.Metrics.Features)
	require.Contains(t, got.Traces.Instrumentations, instrumentations.InstrumentationHTTP)
	require.Contains(t, got.Traces.Instrumentations, instrumentations.InstrumentationSunRPC)
	require.NotContains(t, got.Traces.Instrumentations, instrumentations.InstrumentationDNS)
	require.Contains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationHTTP)
	require.NotContains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationDNS)
	require.Equal(t, export.DefaultConnectionInfoTTL, got.OTELMetrics.ConnectionInfoTTL)
	require.Equal(t, export.DefaultConnectionInfoTTL, got.Prometheus.ConnectionInfoTTL)
}

func TestV2ConnectionInfoTTLOverrideIsIndependentFromMetricsTTL(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	ext.Capture.Telemetry.Metrics.TTL = schema.Duration(4 * time.Minute)
	ext.Capture.Telemetry.Metrics.ConnectionInfoTTL = schema.Duration(11 * time.Minute)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, 4*time.Minute, got.OTELMetrics.TTL)
	require.Equal(t, 11*time.Minute, got.OTELMetrics.ConnectionInfoTTL)
	require.Equal(t, 11*time.Minute, got.Prometheus.ConnectionInfoTTL)

	ext.Capture.Telemetry.Metrics.ConnectionInfoTTL = schema.Duration(-time.Minute)
	_, err = V2ToRuntime(ext)
	require.EqualError(t, err, "capture.telemetry.metrics.connection_info_ttl must not be negative")

	_, parsed, err := schema.ParseStandaloneYAML([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      telemetry:
        metrics:
          ttl: 4m
          connection_info_ttl: 11m
`))
	require.NoError(t, err)
	parsedConfig, err := V2ToRuntime(parsed)
	require.NoError(t, err)
	require.Equal(t, 4*time.Minute, parsedConfig.OTELMetrics.TTL)
	require.Equal(t, 11*time.Minute, parsedConfig.OTELMetrics.ConnectionInfoTTL)
	require.Equal(t, 11*time.Minute, parsedConfig.Prometheus.ConnectionInfoTTL)
}

func TestV2ToRuntimeFlowLimitAliases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		networkPackets    int
		maxTrackedFlows   int
		wantCacheMaxFlows int
		wantErr           string
	}{
		{
			name:              "both omitted",
			wantCacheMaxFlows: obi.DefaultConfig.NetworkFlows.CacheMaxFlows,
		},
		{
			name:              "limits alias only",
			networkPackets:    71,
			wantCacheMaxFlows: 71,
		},
		{
			name:              "flow lifecycle alias only",
			maxTrackedFlows:   72,
			wantCacheMaxFlows: 72,
		},
		{
			name:              "equal aliases",
			networkPackets:    73,
			maxTrackedFlows:   73,
			wantCacheMaxFlows: 73,
		},
		{
			name:            "divergent aliases",
			networkPackets:  74,
			maxTrackedFlows: 75,
			wantErr: "capture.limits.network_packets (74) must equal " +
				"capture.network.capture.flow_lifecycle.max_tracked_flows (75): " +
				"both configure network.cache_max_flows",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Capture: schema.Capture{
					Limits: schema.CaptureLimits{
						NetworkPackets: test.networkPackets,
					},
					Network: schema.CaptureNetwork{
						Capture: schema.NetworkCapture{
							FlowLifecycle: schema.FlowLifecycle{
								MaxTrackedFlows: test.maxTrackedFlows,
							},
						},
					},
				},
			})
			if test.wantErr != "" {
				require.EqualError(t, err, test.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, test.wantCacheMaxFlows, got.NetworkFlows.CacheMaxFlows)
		})
	}
}

func TestV2ToRuntimeParsedFlowLimitAliases(t *testing.T) {
	t.Parallel()

	_, standalone, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      limits:
        network_packets: 0
`))
	require.NoError(t, err)
	_, err = V2ToRuntime(standalone)
	require.EqualError(t, err, "capture.limits.network_packets must be greater than zero")

	receiver, err := schema.ParseReceiverYAML([]byte(`
version: "2.0"
network:
  capture:
    flow_lifecycle:
      max_tracked_flows: 0
`))
	require.NoError(t, err)
	_, err = V2ToRuntime(receiver)
	require.EqualError(
		t,
		err,
		"capture.network.capture.flow_lifecycle.max_tracked_flows must be greater than zero",
	)
}

func TestV2ToRuntimeStatsWakeupDataBytes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		batching string
		want     int
	}{
		{"omitted", "wakeup_len: 500", obi.DefaultConfig.EBPF.StatsWakeupDataBytes},
		{"explicit zero", "stats: {wakeup_bytes: 0}", 0},
		{"non-default", "stats: {wakeup_bytes: 8192}", 8192},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, standalone, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      engine:
        batching:
          ` + test.batching + `
`))
			require.NoError(t, err)
			got, err := V2ToRuntime(standalone)
			require.NoError(t, err)
			require.Equal(t, test.want, got.EBPF.StatsWakeupDataBytes)

			receiver, err := schema.ParseReceiverYAML([]byte(`
version: "2.0"
engine:
  batching:
    ` + test.batching + `
`))
			require.NoError(t, err)
			got, err = V2ToRuntime(receiver)
			require.NoError(t, err)
			require.Equal(t, test.want, got.EBPF.StatsWakeupDataBytes)
		})
	}
}

func TestV2ToRuntimeStatsWakeupDataBytesExplicitZeroRoundTrip(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.EBPF.StatsWakeupDataBytes = 0
	_, ext := RuntimeToV2(&cfg)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Zero(t, got.EBPF.StatsWakeupDataBytes)
}

func TestV2ToRuntimeRejectsNegativeStatsWakeupDataBytes(t *testing.T) {
	t.Parallel()

	_, ext, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      engine:
        batching:
          stats:
            wakeup_bytes: -1
`))
	require.NoError(t, err)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.ErrorContains(t, got.ValidateStatic(), "StatsWakeupDataBytes")
}

func TestV2ToRuntimeRejectsNegativeChannelBufferLength(t *testing.T) {
	t.Parallel()

	_, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Channels: schema.CaptureChannels{BufferLen: -1},
		},
	})
	require.EqualError(t, err, "capture.channels.buffer_len must be greater than or equal to zero")
}

func TestV2ToRuntimeRejectsNegativeDstNamesPerSource(t *testing.T) {
	t.Parallel()

	_, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Limits: schema.CaptureLimits{DstNamesPerSource: -1},
		},
	})
	require.EqualError(t, err, "capture.limits.dst_names_per_source must be greater than or equal to zero")
}

func TestV2ToRuntimeFollowNATRequiresFirstCome(t *testing.T) {
	t.Parallel()

	parse := func(strategy string) *schema.Extension {
		_, ext, err := schema.ParseStandaloneYAML([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      network:
        capture:
          flow_lifecycle:
            deduplication:
              ` + strategy + `
              follow_nat: true
`))
		require.NoError(t, err)
		return ext
	}

	got, err := V2ToRuntime(parse(""))
	require.NoError(t, err)
	require.True(t, got.NetworkFlows.DeduperFollowNAT)

	got, err = V2ToRuntime(parse("strategy: first_come"))
	require.NoError(t, err)
	require.True(t, got.NetworkFlows.DeduperFollowNAT)

	_, err = V2ToRuntime(parse("strategy: none"))
	require.EqualError(t, err,
		"capture.network.capture.flow_lifecycle.deduplication.follow_nat requires the first_come strategy")
}

// A parsed v2 document that never mentions body_size_metrics inherits the default, which
// matches what v1 emits for the "application" bundle. Existing v2 documents keep their
// telemetry unchanged.
func TestV2ToRuntimeHTTPBodySizeMetricsDefaultsOn(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		http string
	}{
		{name: "no instrumentation section", http: ""},
		{name: "empty http section", http: "\n      instrumentation:\n        http: {}"},
		{
			name: "enabled without the key",
			http: "\n      instrumentation:\n        http:\n          enabled:\n            traces: true\n            metrics: true",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match:
            process:
              exe_path_glob: ["*srv*"]` + tt.http + "\n"))
			require.NoError(t, err)

			got, err := DocumentToRuntime(doc)
			require.NoError(t, err)
			require.True(t, got.Metrics.Features.AppRED())
			require.True(t, got.Metrics.Features.AppSizes())
		})
	}
}

// Setting the key to false is how a v2 document drops them.
func TestV2ToRuntimeHTTPBodySizeMetricsExplicitlyOff(t *testing.T) {
	t.Parallel()

	doc, _, err := schema.ParseStandaloneYAML([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      rules:
        - action: include
          match:
            process:
              exe_path_glob: ["*srv*"]
      instrumentation:
        http:
          enabled:
            traces: true
            metrics: true
            body_size_metrics: false
`))
	require.NoError(t, err)

	got, err := DocumentToRuntime(doc)
	require.NoError(t, err)
	require.True(t, got.Metrics.Features.AppRED())
	require.False(t, got.Metrics.Features.AppSizes())
}

func TestDocumentToRuntimeRequestPhaseSpans(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		http             string
		wantHTTPDisabled bool
	}{
		{
			name: "omitted",
			http: "{}",
		},
		{
			name: "enabled explicitly",
			http: "{request_phase_spans: true}",
		},
		{
			name:             "HTTP disabled",
			http:             "{request_phase_spans: false}",
			wantHTTPDisabled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      instrumentation:
        http:
          enabled: ` + tt.http + `
`))
			require.NoError(t, err)

			got, err := DocumentToRuntime(doc)
			require.NoError(t, err)

			require.Equal(t, tt.wantHTTPDisabled, got.Traces.DisableHTTPRequestPhaseSpans)
		})
	}
}

func TestV2ToRuntimeHTTPBodySizeMetrics(t *testing.T) {
	t.Parallel()

	t.Run("disabled explicitly", func(t *testing.T) {
		t.Parallel()

		_, ext := RuntimeToV2(nil)
		ext.Capture.Metrics.Features = nil
		ext.Capture.Instrumentation.HTTP.Enabled.BodySizeMetrics = false

		got, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.True(t, got.Metrics.Features.AppRED())
		require.False(t, got.Metrics.Features.AppSizes())
	})

	t.Run("enabled alongside the HTTP metrics", func(t *testing.T) {
		t.Parallel()

		_, ext := RuntimeToV2(nil)
		ext.Capture.Metrics.Features = nil
		ext.Capture.Instrumentation.HTTP.Enabled.BodySizeMetrics = true

		got, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.True(t, got.Metrics.Features.AppRED())
		require.True(t, got.Metrics.Features.AppSizes())
	})

	// the histograms ride on the HTTP application metric pipeline, so turning the metrics
	// off drops them too rather than producing a half-configured state
	t.Run("follows the HTTP metrics switch", func(t *testing.T) {
		t.Parallel()

		_, ext := RuntimeToV2(nil)
		ext.Capture.Metrics.Features = nil
		ext.Capture.Instrumentation.HTTP.Enabled.Metrics = false
		ext.Capture.Instrumentation.HTTP.Enabled.BodySizeMetrics = true

		got, err := V2ToRuntime(ext)
		require.NoError(t, err)
		require.False(t, got.Metrics.Features.AppSizes())
	})
}

func TestV2ToRuntimeCompleteInstrumentationCanDisableAerospike(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	instrumentation := &ext.Capture.Instrumentation
	require.NotNil(t, instrumentation.Aerospike)
	instrumentation.HTTP.Enabled.Traces = false
	instrumentation.GRPC.Enabled.Traces = false
	instrumentation.SQL.Enabled.Traces = false
	instrumentation.Redis.Enabled.Traces = false
	instrumentation.Kafka.Enabled.Traces = false
	instrumentation.Mongo.Enabled.Traces = false
	instrumentation.Couchbase.Enabled.Traces = false
	instrumentation.DNS.Enabled.Traces = false
	instrumentation.GPU.Enabled.Traces = false
	instrumentation.Aerospike.Enabled.Traces = false
	instrumentation.Aerospike.Enabled.Metrics = false

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.NotContains(t, got.Traces.Instrumentations, instrumentations.InstrumentationAerospike)
	require.NotContains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationAerospike)
	require.NotContains(t, got.Prometheus.Instrumentations, instrumentations.InstrumentationAerospike)
}

func TestV2ISO8583Enablement(t *testing.T) {
	for _, tc := range []struct {
		section         string
		traces, metrics bool
	}{
		{"", false, false},
		{"{}", false, false},
		{"{transmission_timezone: UTC}", false, false},
		{"{enabled: {traces: true}}", true, false},
		{"{enabled: {metrics: true}}", false, true},
		{"{enabled: {traces: true, metrics: true}}", true, true},
		{"{enabled: {traces: false, metrics: false}}", false, false},
	} {
		t.Run(tc.section, func(t *testing.T) {
			doc := "version: \"2.0\"\n"
			if tc.section != "" {
				doc += "instrumentation:\n  iso8583: " + tc.section + "\n"
			}
			ext, err := schema.ParseReceiverYAML([]byte(doc))
			require.NoError(t, err)
			cfg, err := V2ToRuntime(ext)
			require.NoError(t, err)
			require.Equal(t, tc.traces || tc.metrics, cfg.InstrumentationSelection().ISO8583Enabled())
			const iso = instrumentations.InstrumentationISO8583
			require.Equal(t, tc.traces, instrumentations.NewInstrumentationSelection(cfg.Traces.Instrumentations).Enabled(iso))
			require.Equal(t, tc.metrics, instrumentations.NewMetricInstrumentationSelection(cfg.OTELMetrics.Instrumentations).Enabled(iso))
			require.Equal(t, tc.metrics, instrumentations.NewMetricInstrumentationSelection(cfg.Prometheus.Instrumentations).Enabled(iso))
		})
	}
}

func TestV2ISO8583TransmissionTimezone(t *testing.T) {
	ext, err := schema.ParseReceiverYAML([]byte("version: \"2.0\"\ninstrumentation:\n  iso8583:\n    transmission_timezone: Asia/Shanghai\n"))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, "Asia/Shanghai", cfg.EBPF.ISO8583TransmissionLocation.String())
	_, exported := RuntimeToV2(cfg)
	require.Equal(t, "Asia/Shanghai", exported.Capture.Instrumentation.ISO8583.TransmissionTimezone)

	ext, err = schema.ParseReceiverYAML([]byte("version: \"2.0\"\ninstrumentation:\n  iso8583:\n    transmission_timezone: Unknown/Zone\n"))
	require.NoError(t, err)
	_, err = V2ToRuntime(ext)
	require.ErrorContains(t, err, "iso8583.transmission_timezone")
}

func TestV2ToRuntimePartialInstrumentationCanDisableAerospike(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Instrumentation: schema.Instrumentation{
				Aerospike: &schema.AerospikeInstrumentation{
					Enabled: schema.ProtocolEnablement{Traces: false, Metrics: false},
				},
			},
		},
	})
	require.NoError(t, err)

	require.NotContains(t, got.Traces.Instrumentations, instrumentations.InstrumentationAerospike)
	require.NotContains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationAerospike)
	require.NotContains(t, got.Prometheus.Instrumentations, instrumentations.InstrumentationAerospike)
}

func TestV2ToRuntimePartialAerospikeDefaultsOmittedSignals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		aerospike      string
		tracesEnabled  bool
		metricsEnabled bool
	}{
		{
			name:           "empty section",
			aerospike:      "{}",
			tracesEnabled:  true,
			metricsEnabled: true,
		},
		{
			name:           "metrics disabled",
			aerospike:      "{enabled: {metrics: false}}",
			tracesEnabled:  true,
			metricsEnabled: false,
		},
		{
			name:           "both disabled",
			aerospike:      "{enabled: {traces: false, metrics: false}}",
			tracesEnabled:  false,
			metricsEnabled: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ext, err := schema.ParseReceiverYAML([]byte("version: \"2.0\"\ninstrumentation:\n  aerospike: " + test.aerospike + "\n"))
			require.NoError(t, err)

			got, err := V2ToRuntime(ext)
			require.NoError(t, err)

			require.Equal(t, test.tracesEnabled,
				instrumentations.NewInstrumentationSelection(got.Traces.Instrumentations).AerospikeEnabled())
			require.Equal(t, test.metricsEnabled,
				instrumentations.NewMetricInstrumentationSelection(got.OTELMetrics.Instrumentations).AerospikeEnabled())
			require.Equal(t, test.metricsEnabled,
				instrumentations.NewMetricInstrumentationSelection(got.Prometheus.Instrumentations).AerospikeEnabled())
		})
	}
}

func TestV2ToRuntimeCompleteInstrumentationDefaultsMissingAerospike(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	ext.Capture.Instrumentation.Aerospike = nil
	ext.Capture.Instrumentation.HTTP.Enabled.Traces = false

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.NotContains(t, got.Traces.Instrumentations, instrumentations.InstrumentationHTTP)
	require.Contains(t, got.Traces.Instrumentations, instrumentations.InstrumentationAerospike)
}

func TestV2ToRuntimeCustomFoundation(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.ChannelBufferLen = 77
	cfg.ChannelSendTimeout = 2 * time.Second
	cfg.ChannelSendTimeoutPanic = true
	cfg.EnforceSysCaps = true

	cfg.Discovery.PollInterval = 5 * time.Second
	cfg.Discovery.MinProcessAge = 6 * time.Second
	cfg.Discovery.BPFPidFilterOff = true
	cfg.Discovery.SkipGoSpecificTracers = true
	cfg.NodeJS.Enabled = false
	cfg.Java.Enabled = false
	cfg.Java.Debug = true
	cfg.Java.DebugInstrumentation = true
	cfg.Java.Timeout = 7 * time.Second
	cfg.Rust.Enabled = true

	cfg.EBPF.BpfDebug = true
	cfg.EBPF.ProtocolDebug = true
	cfg.EBPF.WakeupLen = 8
	cfg.EBPF.StatsWakeupDataBytes = 8192
	cfg.EBPF.BatchLength = 9
	cfg.EBPF.BatchTimeout = 10 * time.Second
	cfg.EBPF.ContextPropagation = config.ContextPropagationAll
	cfg.EBPF.OverrideBPFLoopEnabled = true
	cfg.EBPF.DisableBlackBoxCP = true
	cfg.EBPF.DisableGoChannelLinks = true
	cfg.EBPF.PopulateTraceContext = true
	cfg.EBPF.TCBackend = config.TCBackendTCX
	cfg.EBPF.HighRequestVolume = true
	cfg.EBPF.ForceBPFMapReader = config.MapReaderLegacy
	cfg.EBPF.MapsConfig.GlobalScaleFactor = 2
	cfg.EBPF.BPFFSPath = "/tmp/bpf"
	cfg.EBPF.CgroupFSPath = "/host/sys/fs/cgroup"
	cfg.EBPF.MaxTransactionTime = 11 * time.Second
	cfg.EBPF.TrackRequestHeaders = true
	cfg.EBPF.HTTPRequestTimeout = 12 * time.Second
	cfg.EBPF.BufferSizes.HTTP = 100
	cfg.EBPF.BufferSizes.MySQL = 101
	cfg.EBPF.BufferSizes.Postgres = 102
	cfg.EBPF.BufferSizes.MSSQL = 103
	cfg.EBPF.BufferSizes.Kafka = 104
	cfg.EBPF.BufferSizes.TCP = 105
	cfg.EBPF.BufferSizes.Aerospike = 106
	cfg.EBPF.HeuristicSQLDetect = true
	cfg.EBPF.SanitizeDBQueryText = true
	cfg.EBPF.MySQLPreparedStatementsCacheSize = 200
	cfg.EBPF.PostgresPreparedStatementsCacheSize = 201
	cfg.EBPF.MSSQLPreparedStatementsCacheSize = 202
	cfg.EBPF.RedisDBCache.Enabled = true
	cfg.EBPF.RedisDBCache.MaxSize = 203
	cfg.EBPF.KafkaTopicUUIDCacheSize = 204
	cfg.EBPF.MongoRequestsCacheSize = 205
	cfg.EBPF.CouchbaseDBCacheSize = 206
	cfg.EBPF.DNSRequestTimeout = 13 * time.Second
	cfg.EBPF.InstrumentCuda = config.CudaModeOn

	cfg.Traces.ReportersCacheLen = 301
	cfg.Traces.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationHTTP,
		instrumentations.InstrumentationKafka,
	}
	cfg.OTELMetrics.ReportersCacheLen = 302
	cfg.OTELMetrics.MetricsEndpoint = "http://localhost:4318"
	cfg.OTELMetrics.TTL = 303 * time.Second
	cfg.OTELMetrics.ConnectionInfoTTL = 304 * time.Second
	cfg.OTELMetrics.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationHTTP,
	}
	cfg.Prometheus.Instrumentations = []instrumentations.Instrumentation{
		instrumentations.InstrumentationRedis,
		instrumentations.InstrumentationDNS,
	}
	cfg.Prometheus.Port = 9090
	cfg.Metrics.Features = export.FeatureApplicationRED |
		export.FeatureNetwork |
		export.FeatureStatsTCPRtt |
		export.FeatureStatsTCPRetransmits

	cfg.NetworkFlows.Enable = true
	cfg.NetworkFlows.Source = obi.EbpfSourceTC
	cfg.NetworkFlows.AgentIP = "192.0.2.1"
	cfg.NetworkFlows.AgentIPIface = obi.NetworkAgentIPIfaceLocal
	cfg.NetworkFlows.AgentIPType = "ipv4"
	cfg.NetworkFlows.Interfaces = []string{"eth0"}
	cfg.NetworkFlows.ExcludeInterfaces = []string{"lo", "docker0"}
	cfg.NetworkFlows.Protocols = []string{"tcp"}
	cfg.NetworkFlows.ExcludeProtocols = []string{"udp"}
	cfg.NetworkFlows.CacheMaxFlows = 300
	cfg.NetworkFlows.CacheActiveTimeout = 14 * time.Second
	cfg.NetworkFlows.Deduper = "none"
	cfg.NetworkFlows.DeduperFCTTL = 15 * time.Second
	cfg.NetworkFlows.Direction = "egress"
	cfg.NetworkFlows.Sampling = 16
	cfg.NetworkFlows.ListenInterfaces = obi.NetworkListenInterfacesPoll
	cfg.NetworkFlows.ListenPollPeriod = 17 * time.Second
	cfg.NetworkFlows.Print = true
	cfg.Attributes.MetricSpanNameAggregationLimit = 400

	require.NoError(t, yaml.Unmarshal([]byte("- cidr: 192.0.2.0/24\n  name: docs\n"), &cfg.Stats.CIDRs))
	cfg.Stats.AgentIP = "198.51.100.1"
	cfg.Stats.AgentIPIface = obi.NetworkAgentIPIfaceLocal
	cfg.Stats.AgentIPType = "ipv4"
	cfg.Stats.GeoIP.IPInfo.Path = "/var/lib/stats-ipinfo.mmdb"
	cfg.Stats.GeoIP.MaxMindInfo.CountryPath = "/var/lib/stats-country.mmdb"
	cfg.Stats.GeoIP.MaxMindInfo.ASNPath = "/var/lib/stats-asn.mmdb"
	cfg.Stats.GeoIP.CacheLen = 81
	cfg.Stats.GeoIP.CacheTTL = 82 * time.Second
	cfg.Stats.ReverseDNS.Type = "ebpf"
	cfg.Stats.ReverseDNS.CacheLen = 83
	cfg.Stats.ReverseDNS.CacheTTL = 84 * time.Second
	cfg.Stats.Print = true
	srtt := 1024
	cfg.Filters.Stats = filter.AttributeFamilyConfig{
		"srtt": {GreaterThan: &srtt},
	}

	cfg.NameResolver.Sources = []transform.Source{transform.SourceDNS, transform.SourceK8s}
	cfg.NameResolver.CacheLen = 501
	cfg.NameResolver.CacheTTL = 502 * time.Second
	cfg.Attributes.RenameUnresolvedHosts = "unknown"
	cfg.Attributes.RenameUnresolvedHostsOutgoing = "unknown-out"
	cfg.Attributes.RenameUnresolvedHostsIncoming = "unknown-in"

	cfg.EBPF.LogEnricher.Services = []config.LogEnricherServiceConfig{
		{Service: services.GlobDefinitionCriteria{{Path: services.NewGlob("*")}}},
	}
	cfg.EBPF.LogEnricher.CacheTTL = 601 * time.Second
	cfg.EBPF.LogEnricher.CacheSize = 602
	cfg.EBPF.LogEnricher.AsyncWriterWorkers = 603
	cfg.EBPF.LogEnricher.AsyncWriterChannelLen = 604
	cfg.EBPF.LogEnricher.FieldNames = config.LogEnricherFieldNames{
		TraceID: "trace.id",
		SpanID:  "span.id",
	}
	cfg.EBPF.LogEnricher.PlainText = config.LogEnricherPlainTextConfig{
		Enabled:   false,
		Placement: config.LogEnricherPlacementPrefix,
		Multiline: config.LogEnricherMultilineEachLine,
	}

	cfg.LogLevel = obi.LogLevelDebug
	cfg.LogFormat = obi.LogFormatJSON
	cfg.LogConfig = obi.LogConfigOptionYAML
	cfg.TracePrinter = debug.TracePrinterJSON
	cfg.ProfilePort = 6060
	cfg.ShutdownTimeout = 18 * time.Second
	cfg.InternalMetrics.Exporter = imetrics.InternalMetricsExporterPrometheus
	cfg.InternalMetrics.Prometheus.Port = 9090
	cfg.InternalMetrics.Prometheus.Path = "/debug/metrics"
	cfg.InternalMetrics.BpfMetricScrapeInterval = 19 * time.Second
	cfg.Prometheus.AllowServiceGraphSelfReferences = true
	cfg.Prometheus.SpanMetricsServiceCacheSize = 701
	cfg.Prometheus.ExtraResourceLabels = []string{"cloud.region"}

	_, ext := RuntimeToV2(&cfg)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, 77, got.ChannelBufferLen)
	require.Equal(t, 2*time.Second, got.ChannelSendTimeout)
	require.True(t, got.ChannelSendTimeoutPanic)
	require.True(t, got.EnforceSysCaps)
	require.Equal(t, 5*time.Second, got.Discovery.PollInterval)
	require.Equal(t, 6*time.Second, got.Discovery.MinProcessAge)
	require.True(t, got.Discovery.BPFPidFilterOff)
	require.True(t, got.Discovery.SkipGoSpecificTracers)
	require.False(t, got.NodeJS.Enabled)
	require.False(t, got.Java.Enabled)
	require.True(t, got.Rust.Enabled)
	require.True(t, got.Java.DebugInstrumentation)
	require.Equal(t, 7*time.Second, got.Java.Timeout)

	require.Equal(t, 8192, got.EBPF.StatsWakeupDataBytes)
	require.Equal(t, config.ContextPropagationAll, got.EBPF.ContextPropagation)
	require.True(t, got.EBPF.DisableGoChannelLinks)
	require.Equal(t, config.TCBackendTCX, got.EBPF.TCBackend)
	require.Equal(t, config.MapReaderLegacy, got.EBPF.ForceBPFMapReader)
	require.Equal(t, 2, got.EBPF.MapsConfig.GlobalScaleFactor)
	require.Equal(t, uint32(100), got.EBPF.BufferSizes.HTTP)
	require.Equal(t, uint32(103), got.EBPF.BufferSizes.MSSQL)
	require.True(t, got.EBPF.SanitizeDBQueryText)
	require.Equal(t, 202, got.EBPF.MSSQLPreparedStatementsCacheSize)
	require.Equal(t, config.CudaModeOn, got.EBPF.InstrumentCuda)

	require.Contains(t, got.Traces.Instrumentations, instrumentations.InstrumentationKafka)
	require.NotContains(t, got.Traces.Instrumentations, instrumentations.InstrumentationRedis)
	require.Contains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationHTTP)
	require.NotContains(t, got.OTELMetrics.Instrumentations, instrumentations.InstrumentationKafka)
	require.Contains(t, got.Prometheus.Instrumentations, instrumentations.InstrumentationDNS)
	require.Equal(t,
		export.FeatureApplicationRED|
			export.FeatureNetwork|
			export.FeatureStatsTCPRtt|
			export.FeatureStatsTCPRetransmits,
		got.Metrics.Features,
	)

	require.True(t, got.NetworkFlows.Enable)
	require.Equal(t, obi.EbpfSourceTC, got.NetworkFlows.Source)
	require.Equal(t, "192.0.2.1", got.NetworkFlows.AgentIP)
	require.Equal(t, obi.AgentTypeIface(obi.NetworkAgentIPIfaceLocal), got.NetworkFlows.AgentIPIface)
	require.Equal(t, []string{"eth0"}, got.NetworkFlows.Interfaces)
	require.Equal(t, []string{"udp"}, got.NetworkFlows.ExcludeProtocols)
	require.Equal(t, 300, got.NetworkFlows.CacheMaxFlows)
	require.Equal(t, 14*time.Second, got.NetworkFlows.CacheActiveTimeout)
	require.Equal(t, "none", got.NetworkFlows.Deduper)
	require.Equal(t, 15*time.Second, got.NetworkFlows.DeduperFCTTL)
	require.Equal(t, "egress", got.NetworkFlows.Direction)
	require.Equal(t, 16, got.NetworkFlows.Sampling)
	require.True(t, got.NetworkFlows.Print)
	require.Equal(t, 400, got.Attributes.MetricSpanNameAggregationLimit)
	require.Equal(t, 301, got.Traces.ReportersCacheLen)
	require.Equal(t, 302, got.OTELMetrics.ReportersCacheLen)
	require.Equal(t, 303*time.Second, got.OTELMetrics.TTL)
	require.Equal(t, 304*time.Second, got.OTELMetrics.ConnectionInfoTTL)
	require.Equal(t, 304*time.Second, got.Prometheus.ConnectionInfoTTL)

	require.Equal(t, "198.51.100.1", got.Stats.AgentIP)
	require.Equal(t, obi.AgentTypeIface(obi.NetworkAgentIPIfaceLocal), got.Stats.AgentIPIface)
	require.Equal(t, "ipv4", got.Stats.AgentIPType)
	require.Len(t, got.Stats.CIDRs, 1)
	require.Equal(t, "192.0.2.0/24", got.Stats.CIDRs[0].CIDR)
	require.Equal(t, "docs", got.Stats.CIDRs[0].Name)
	require.Equal(t, filter.MatchDefinition{GreaterThan: &srtt}, got.Filters.Stats["srtt"])
	require.Equal(t, "/var/lib/stats-ipinfo.mmdb", got.Stats.GeoIP.IPInfo.Path)
	require.Equal(t, "/var/lib/stats-country.mmdb", got.Stats.GeoIP.MaxMindInfo.CountryPath)
	require.Equal(t, "/var/lib/stats-asn.mmdb", got.Stats.GeoIP.MaxMindInfo.ASNPath)
	require.Equal(t, 81, got.Stats.GeoIP.CacheLen)
	require.Equal(t, 82*time.Second, got.Stats.GeoIP.CacheTTL)
	require.Equal(t, "ebpf", got.Stats.ReverseDNS.Type)
	require.Equal(t, 83, got.Stats.ReverseDNS.CacheLen)
	require.Equal(t, 84*time.Second, got.Stats.ReverseDNS.CacheTTL)
	require.True(t, got.Stats.Print)

	require.Equal(t, []transform.Source{transform.SourceDNS, transform.SourceK8s}, got.NameResolver.Sources)
	require.Equal(t, 501, got.NameResolver.CacheLen)
	require.Equal(t, 502*time.Second, got.NameResolver.CacheTTL)
	require.Equal(t, "unknown-out", got.Attributes.RenameUnresolvedHostsOutgoing)

	require.True(t, got.EBPF.LogEnricher.Enabled())
	require.Equal(t, 601*time.Second, got.EBPF.LogEnricher.CacheTTL)
	require.Equal(t, 602, got.EBPF.LogEnricher.CacheSize)
	require.Equal(t, 603, got.EBPF.LogEnricher.AsyncWriterWorkers)
	require.Equal(t, 604, got.EBPF.LogEnricher.AsyncWriterChannelLen)
	require.Equal(t, cfg.EBPF.LogEnricher.FieldNames, got.EBPF.LogEnricher.FieldNames)
	require.Equal(t, cfg.EBPF.LogEnricher.PlainText, got.EBPF.LogEnricher.PlainText)

	require.Equal(t, obi.DefaultConfig.LogLevel, got.LogLevel)
	require.Equal(t, obi.LogFormatJSON, got.LogFormat)
	require.Equal(t, obi.LogConfigOptionYAML, got.LogConfig)
	require.Equal(t, debug.TracePrinterJSON, got.TracePrinter)
	require.Equal(t, 6060, got.ProfilePort)
	require.Equal(t, 18*time.Second, got.ShutdownTimeout)
	require.Equal(t, imetrics.InternalMetricsExporterPrometheus, got.InternalMetrics.Exporter)
	require.Equal(t, 9090, got.InternalMetrics.Prometheus.Port)
	require.Equal(t, "/debug/metrics", got.InternalMetrics.Prometheus.Path)
	require.Equal(t, 19*time.Second, got.InternalMetrics.BpfMetricScrapeInterval)
	require.True(t, got.Prometheus.AllowServiceGraphSelfReferences)
	require.Equal(t, 701, got.Prometheus.SpanMetricsServiceCacheSize)
	require.Equal(t, []string{"cloud.region"}, got.Prometheus.ExtraResourceLabels)
}

func TestV2ToRuntimeImportsRules(t *testing.T) {
	t.Parallel()

	openPorts := services.IntEnum{Ranges: []services.IntRange{{Start: 8080}}}
	incomingPatterns := []string{"/orders/{id}"}
	outgoingPatterns := []string{"/inventory/{id}"}
	incomingIgnoredPatterns := []string{"/health"}
	incomingUnmatched := services.UnmatchPath
	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionExclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{
							ExportsOTLP: &schema.RuleExportsOTLP{Port: 4317, Protocol: "protobuf"},
						},
					},
				},
				{
					Action: schema.CaptureActionExclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{
							ExePathGlob: []string{"/usr/bin/*"},
						},
						Kubernetes: schema.RuleKubernetesMatch{
							NamespaceGlob: []string{"kube-*"},
						},
					},
				},
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{
							OpenPorts:      &openPorts,
							TargetPIDs:     []uint32{1234},
							LanguageGlob:   []string{"go", "python"},
							CmdArgsGlob:    []string{"serve"},
							ExePathGlob:    []string{"/srv/*"},
							ContainersOnly: true,
						},
						Kubernetes: schema.RuleKubernetesMatch{
							NamespaceGlob:  []string{"prod"},
							MetadataGlob:   map[string][]string{"k8s.deployment.name": {"checkout*"}},
							PodLabels:      map[string][]string{"app": {"checkout"}},
							PodAnnotations: map[string][]string{"team": {"payments"}},
						},
					},
					Refine: schema.RuleRefinement{
						Exports: &schema.ExportModeRefinement{Traces: true, Metrics: false},
						HTTP: &schema.HTTPRefinement{
							Routes: schema.HTTPRefinementRoutes{
								Incoming: &schema.HTTPRoutePolicy{
									Patterns:        &incomingPatterns,
									IgnoredPatterns: &incomingIgnoredPatterns,
									Unmatched:       &incomingUnmatched,
								},
								Outgoing: &schema.HTTPRoutePolicy{Patterns: &outgoingPatterns},
							},
						},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.NotNil(t, got.Routes)
	require.NotNil(t, got.Routes.Directional)
	require.Equal(t, services.UnmatchDefault, got.Routes.Directional.Incoming.Unmatch)
	require.Equal(t, services.UnmatchDefault, got.Routes.Directional.Outgoing.Unmatch)

	require.Len(t, got.Discovery.Instrument, 1)
	include := got.Discovery.Instrument[0]
	require.Equal(t, []uint32{1234}, include.PIDs)
	require.True(t, include.OpenPorts.Matches(8080))
	require.Equal(t, "{go,python}", globString(include.Languages))
	require.Equal(t, "serve", globString(include.CmdArgs))
	require.Equal(t, "/srv/*", globString(include.Path))
	require.True(t, include.ContainersOnly)
	require.Equal(t, "prod", globString(*include.Metadata[services.AttrNamespace]))
	require.Equal(t, "checkout*", globString(*include.Metadata["k8s.deployment.name"]))
	require.Equal(t, "checkout", globString(*include.PodLabels["app"]))
	require.True(t, include.ExportModes.CanExportTraces())
	require.False(t, include.ExportModes.CanExportMetrics())
	require.NotNil(t, include.Routes.PolicyOverrides)
	require.Equal(t, []string{"/orders/{id}"}, *include.Routes.PolicyOverrides.Incoming.Patterns)
	require.Equal(t, []string{"/health"}, *include.Routes.PolicyOverrides.Incoming.IgnorePatterns)
	require.Equal(t, services.UnmatchPath, *include.Routes.PolicyOverrides.Incoming.Unmatch)
	require.Equal(t, []string{"/inventory/{id}"}, *include.Routes.PolicyOverrides.Outgoing.Patterns)

	require.True(t, got.Discovery.ExcludeOTelInstrumentedServices)
	require.Equal(t, 4317, got.Discovery.DefaultOtlpGRPCPort)
	require.Equal(
		t,
		obi.DefaultConfig.Discovery.ExcludedLinuxSystemPaths,
		got.Discovery.ExcludedLinuxSystemPaths,
	)
	require.Len(t, got.Discovery.ExcludeInstrument, 1)
	exclude := got.Discovery.ExcludeInstrument[0]
	require.Equal(t, "/usr/bin/*", globString(exclude.Path))
	require.Equal(t, "kube-*", globString(*exclude.Metadata[services.AttrNamespace]))
}

func TestV2ToRuntimeSupportsContainersOnlyRule(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{DefaultAction: schema.CaptureActionExclude},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{ContainersOnly: true},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, got.Discovery.Validate())
	require.Len(t, got.Discovery.Instrument, 1)
	require.True(t, got.Discovery.Instrument[0].ContainersOnly)
}

func TestV2ToRuntimeRejectsUnsupportedExportsOTLPRules(t *testing.T) {
	t.Parallel()

	for _, rule := range []schema.Rule{
		{
			Action: schema.CaptureActionInclude,
			Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
				ExportsOTLP: &schema.RuleExportsOTLP{Port: 4317, Protocol: "protobuf"},
			}},
		},
		{
			Action: schema.CaptureActionExclude,
			Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
				ExePathGlob: []string{"/srv/*"},
				ExportsOTLP: &schema.RuleExportsOTLP{Port: 4317, Protocol: "protobuf"},
			}},
		},
	} {
		_, err := V2ToRuntime(&schema.Extension{
			Version: schema.SupportedVersion,
			Capture: schema.Capture{Rules: []schema.Rule{rule}},
		})
		require.ErrorContains(t, err, "capture.rules[0].match.process.exports_otlp")
	}
}

func TestV2ToRuntimeRejectsMixedGlobRegexRules(t *testing.T) {
	t.Parallel()

	_, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{
							ExePathGlob: []string{"/srv/*"},
						},
						Kubernetes: schema.RuleKubernetesMatch{
							NamespaceRegex: "prod-.*",
						},
					},
				},
			},
		},
	})
	require.ErrorContains(t, err, "capture.rules[0].match cannot combine glob and regular-expression selectors")
}

func TestV2ToRuntimeImportsRegexRules(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{ExePathRegex: "^/srv/.*"},
						Kubernetes: schema.RuleKubernetesMatch{
							NamespaceRegex: "prod-.*",
						},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, got.Discovery.Services, 1)
	require.Equal(t, "^/srv/.*", regexString(got.Discovery.Services[0].Path))
	require.Equal(t, "prod-.*", regexString(*got.Discovery.Services[0].Metadata[services.AttrNamespace]))
}

func TestV2ToRuntimeAddsRegexCatchAll(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionInclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{{
				Action: schema.CaptureActionExclude,
				Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
					ExePathRegex: "^/tmp/.*",
				}},
			}},
		},
	})
	require.NoError(t, err)
	require.Len(t, got.Discovery.Services, 1)
	require.Equal(t, ".*", regexString(got.Discovery.Services[0].Path))
	require.Len(t, got.Discovery.ExcludeServices, 1)
}

func TestV2ToRuntimeSupportsLastMatchExclusionPrecedence(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderLastMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"*"},
					}},
				},
				{
					Action: schema.CaptureActionExclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"/tmp/*"},
					}},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, got.Discovery.Instrument, 1)
	require.Len(t, got.Discovery.ExcludeInstrument, 1)
}

func TestV2ToRuntimePreservesFirstMatchRefinement(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"/srv/*"},
					}},
					Refine: schema.RuleRefinement{
						Exports: &schema.ExportModeRefinement{Traces: true},
						HTTP: &schema.HTTPRefinement{Routes: schema.HTTPRefinementRoutes{
							Incoming: testHTTPRoutePolicy("/first"),
						}},
					},
				},
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"*"},
					}},
					Refine: schema.RuleRefinement{
						Exports: &schema.ExportModeRefinement{Metrics: true},
						HTTP: &schema.HTTPRefinement{Routes: schema.HTTPRefinementRoutes{
							Incoming: testHTTPRoutePolicy("/second"),
						}},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, got.Discovery.Instrument, 2)

	require.Equal(t, "*", globString(got.Discovery.Instrument[0].Path))
	require.True(t, got.Discovery.Instrument[0].ExportModes.CanExportMetrics())
	require.Equal(t, []string{"/second"}, incomingRoutePatterns(got.Discovery.Instrument[0].Routes))
	require.Equal(t, "/srv/*", globString(got.Discovery.Instrument[1].Path))
	require.True(t, got.Discovery.Instrument[1].ExportModes.CanExportTraces())
	require.Equal(t, []string{"/first"}, incomingRoutePatterns(got.Discovery.Instrument[1].Routes))
}

func TestV2ToRuntimeResetsLastMatchRefinement(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderLastMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"*"},
					}},
					Refine: schema.RuleRefinement{
						Exports: &schema.ExportModeRefinement{Traces: true},
						HTTP: &schema.HTTPRefinement{Routes: schema.HTTPRefinementRoutes{
							Incoming: testHTTPRoutePolicy("/first"),
						}},
					},
				},
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"/srv/*"},
					}},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, got.Discovery.Instrument, 2)

	reset := got.Discovery.Instrument[1]
	require.Equal(t, "/srv/*", globString(reset.Path))
	require.NotEqual(t, services.ExportModeUnset, reset.ExportModes)
	require.True(t, reset.ExportModes.CanExportTraces())
	require.True(t, reset.ExportModes.CanExportMetrics())
	require.True(t, reset.ExportModes.CanExportLogs())
	require.NotNil(t, reset.Routes)
	require.Empty(t, reset.Routes.Incoming)
	require.Empty(t, reset.Routes.Outgoing)
}

func TestV2ToRuntimeRejectsInvalidExportsOTLPPort(t *testing.T) {
	t.Parallel()

	for _, port := range []int{0, 65536} {
		_, err := V2ToRuntime(&schema.Extension{
			Version: schema.SupportedVersion,
			Capture: schema.Capture{Rules: []schema.Rule{{
				Action: schema.CaptureActionExclude,
				Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
					ExportsOTLP: &schema.RuleExportsOTLP{Port: port, Protocol: "protobuf"},
				}},
			}}},
		})
		require.ErrorContains(t, err, "capture.rules[0].match.process.exports_otlp.port")
	}
}

func TestV2ToRuntimeRejectsLossyRuleSemantics(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		capture schema.Capture
		wantErr string
	}{
		{
			name: "selector families across rules",
			capture: schema.Capture{Rules: []schema.Rule{
				{
					Action: schema.CaptureActionExclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathGlob: []string{"/tmp/*"},
					}},
				},
				{
					Action: schema.CaptureActionInclude,
					Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
						ExePathRegex: "^/srv/.*",
					}},
				},
			}},
			wantErr: "cannot mix selector families across capture.rules",
		},
		{
			name: "first match precedence",
			capture: schema.Capture{
				Policy: schema.CapturePolicy{
					DefaultAction: schema.CaptureActionExclude,
					MatchOrder:    schema.MatchOrderFirstMatchWins,
				},
				Rules: []schema.Rule{
					{
						Action: schema.CaptureActionInclude,
						Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
							ExePathGlob: []string{"*"},
						}},
					},
					{
						Action: schema.CaptureActionExclude,
						Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
							ExePathGlob: []string{"/tmp/*"},
						}},
					},
				},
			},
			wantErr: "first_match_wins cannot preserve runtime exclusion precedence",
		},
		{
			name: "missing action",
			capture: schema.Capture{Rules: []schema.Rule{{
				Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
					ExePathGlob: []string{"*"},
				}},
			}}},
			wantErr: "capture.rules[0].action",
		},
		{
			name: "missing match",
			capture: schema.Capture{Rules: []schema.Rule{{
				Action: schema.CaptureActionInclude,
			}}},
			wantErr: "capture.rules[0].match must define at least one selector",
		},
		{
			name: "additional selector",
			capture: schema.Capture{Rules: []schema.Rule{{
				Action: schema.CaptureActionInclude,
				Match: schema.RuleMatch{
					AdditionalProperties: map[string]any{"custom_selector": true},
				},
			}}},
			wantErr: "capture.rules[0].match.custom_selector",
		},
		{
			name: "exclude refinement",
			capture: schema.Capture{Rules: []schema.Rule{{
				Action: schema.CaptureActionExclude,
				Match: schema.RuleMatch{Process: schema.RuleProcessMatch{
					ExePathGlob: []string{"/tmp/*"},
				}},
				Refine: schema.RuleRefinement{
					Exports: &schema.ExportModeRefinement{Traces: true},
				},
			}}},
			wantErr: "capture.rules[0].refine is not supported for exclude rules",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Capture: tc.capture,
			})
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestV2ToRuntimeRejectsMalformedRulePatterns(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		match   schema.RuleMatch
		wantErr string
	}{
		{
			name: "glob",
			match: schema.RuleMatch{
				Process: schema.RuleProcessMatch{ExePathGlob: []string{"["}},
			},
			wantErr: "capture.rules[0].match.process.exe_path_glob",
		},
		{
			name: "regex",
			match: schema.RuleMatch{
				Process: schema.RuleProcessMatch{ExePathRegex: "["},
			},
			wantErr: "capture.rules[0].match.process.exe_path_regex",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Capture: schema.Capture{
					Rules: []schema.Rule{
						{
							Action: schema.CaptureActionInclude,
							Match:  tc.match,
						},
					},
				},
			})
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestV2ToRuntimeRejectsUnsupportedFilters(t *testing.T) {
	t.Parallel()

	filter := schema.AttributeFilters{
		"service.name": {Match: "checkout"},
	}
	for _, tc := range []struct {
		name   string
		path   string
		mutate func(*schema.Extension)
	}{
		{
			name: "Go runtime",
			path: "capture.runtimes.go.filter",
			mutate: func(extension *schema.Extension) {
				extension.Capture.Runtimes.Go.Filter = filter
			},
		},
		{
			name: "Node.js runtime",
			path: "capture.runtimes.nodejs.filter",
			mutate: func(extension *schema.Extension) {
				extension.Capture.Runtimes.NodeJS.Filter = filter
			},
		},
		{
			name: "Java runtime",
			path: "capture.runtimes.java.filter",
			mutate: func(extension *schema.Extension) {
				extension.Capture.Runtimes.Java.Filter = filter
			},
		},
		{
			name: "Rust runtime",
			path: "capture.runtimes.rust.filter",
			mutate: func(extension *schema.Extension) {
				extension.Capture.Runtimes.Rust.Filter = filter
			},
		},
		{
			name: "log trace annotation",
			path: "correlation.log_trace_annotation.filter",
			mutate: func(extension *schema.Extension) {
				extension.Correlation = &schema.Correlation{
					LogTraceAnnotation: schema.LogTraceAnnotation{Filter: filter},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			extension := &schema.Extension{Version: schema.SupportedVersion}
			tc.mutate(extension)

			_, err := V2ToRuntime(extension)
			require.ErrorContains(t, err, tc.path)
		})
	}
}

func TestV2ToRuntimeDefaultIncludeAddsCatchAll(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionInclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{
				{
					Action: schema.CaptureActionExclude,
					Match: schema.RuleMatch{
						Process: schema.RuleProcessMatch{
							ExePathGlob: []string{"*/obi", "obi"},
						},
					},
				},
			},
		},
	})
	require.NoError(t, err)

	require.Len(t, got.Discovery.Instrument, 1)
	require.Equal(t, "*", globString(got.Discovery.Instrument[0].Path))
	require.Empty(t, got.Discovery.Services)
	require.Len(t, got.Discovery.ExcludeInstrument, 1)
	require.Equal(t, "{*/obi,obi}", globString(got.Discovery.ExcludeInstrument[0].Path))
	require.Empty(t, got.Discovery.ExcludeServices)
}

func TestV2ToRuntimeRulesPresenceControlsSelectorReplacement(t *testing.T) {
	t.Parallel()

	missing, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion})
	require.NoError(t, err)
	require.Equal(t, obi.DefaultConfig.Discovery.DefaultExcludeInstrument, missing.Discovery.DefaultExcludeInstrument)
	require.Equal(t, obi.DefaultConfig.Discovery.DefaultExcludeServices, missing.Discovery.DefaultExcludeServices)
	require.Equal(t,
		obi.DefaultConfig.Discovery.ExcludeOTelInstrumentedServices,
		missing.Discovery.ExcludeOTelInstrumentedServices,
	)

	empty, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				DefaultAction: schema.CaptureActionExclude,
				MatchOrder:    schema.MatchOrderFirstMatchWins,
			},
			Rules: []schema.Rule{},
		},
	})
	require.NoError(t, err)
	require.Empty(t, empty.Discovery.Instrument)
	require.Empty(t, empty.Discovery.ExcludeInstrument)
	require.Empty(t, empty.Discovery.DefaultExcludeInstrument)
	require.Empty(t, empty.Discovery.Services)
	require.Empty(t, empty.Discovery.ExcludeServices)
	require.Empty(t, empty.Discovery.DefaultExcludeServices)
	require.False(t, empty.Discovery.ExcludeOTelInstrumentedServices)
}

func TestV2ToRuntimePreservesDefaultsForMissingSections(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion})
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.ChannelBufferLen, got.ChannelBufferLen)
	require.Equal(t, obi.DefaultConfig.EBPF.BatchLength, got.EBPF.BatchLength)
	require.Equal(t, obi.DefaultConfig.Metrics.Features, got.Metrics.Features)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.Enable, got.NetworkFlows.Enable)
}

func TestV2ToRuntimePartialInstrumentationPreservesDefaults(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Instrumentation: schema.Instrumentation{
				HTTP: schema.HTTPInstrumentation{
					TrackRequestHeaders: true,
				},
			},
		},
	})
	require.NoError(t, err)

	require.True(t, got.EBPF.TrackRequestHeaders)
	require.Equal(t, obi.DefaultConfig.Traces.Instrumentations, got.Traces.Instrumentations)
	require.Equal(t, obi.DefaultConfig.OTELMetrics.Instrumentations, got.OTELMetrics.Instrumentations)
	require.Equal(t, obi.DefaultConfig.Prometheus.Instrumentations, got.Prometheus.Instrumentations)
	require.Equal(t, obi.DefaultConfig.Metrics.Features, got.Metrics.Features)
	require.Equal(t, obi.DefaultConfig.EBPF.MySQLPreparedStatementsCacheSize, got.EBPF.MySQLPreparedStatementsCacheSize)
}

func TestV2ToRuntimePartialDBSanitizeQueryText(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Instrumentation: schema.Instrumentation{
				DB: schema.DBInstrumentation{SanitizeQueryText: true},
			},
		},
	})
	require.NoError(t, err)

	require.True(t, got.EBPF.SanitizeDBQueryText)
	require.False(t, obi.DefaultConfig.EBPF.SanitizeDBQueryText)
	require.Equal(t, obi.DefaultConfig.EBPF.MySQLPreparedStatementsCacheSize, got.EBPF.MySQLPreparedStatementsCacheSize)
}

func TestV2ToRuntimePartialCaptureSectionsPreserveDefaults(t *testing.T) {
	t.Parallel()

	goChannelLinks := false
	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Capture: schema.Capture{
			Policy: schema.CapturePolicy{
				MinProcessAge: schema.Duration(6 * time.Second),
			},
			Limits: schema.CaptureLimits{
				MetricSpanNames:   400,
				DstNamesPerSource: 50,
			},
			Safety: schema.CaptureSafety{
				EnforceSystemCapabilities: true,
			},
			Channels: schema.CaptureChannels{
				BufferLen: 77,
			},
			Engine: schema.CaptureEngine{
				Debug: schema.EngineDebug{
					BPF: true,
				},
				CgroupFileSystem: schema.CgroupFileSystem{
					Path: "/host/sys/fs/cgroup",
				},
			},
			Network: schema.CaptureNetwork{
				Capture: schema.NetworkCapture{
					Enabled: true,
				},
				Stats: schema.NetworkStats{
					EndpointIdentity: schema.EndpointIdentity{
						AgentIP: "198.51.100.1",
					},
					Diagnostics: schema.StatsDiagnostics{
						PrintStats: true,
					},
				},
			},
			Runtimes: schema.CaptureRuntimes{
				Go: schema.GoRuntime{
					ChannelLinks: &goChannelLinks,
				},
				Java: schema.JavaRuntime{
					Debug: schema.JavaDebug{
						Enabled: true,
					},
				},
			},
			Telemetry: schema.CaptureTelemetry{
				Traces: schema.TracesTelemetry{
					ReportersCacheLen: 301,
				},
			},
		},
	})
	require.NoError(t, err)

	require.Equal(t, 6*time.Second, got.Discovery.MinProcessAge)
	require.Equal(t, obi.DefaultConfig.Discovery.PollInterval, got.Discovery.PollInterval)
	require.Equal(t, 400, got.Attributes.MetricSpanNameAggregationLimit)
	require.Equal(t, 50, got.Attributes.DstNamesPerSource)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.CacheMaxFlows, got.NetworkFlows.CacheMaxFlows)
	require.True(t, got.EnforceSysCaps)

	require.Equal(t, 77, got.ChannelBufferLen)
	require.Equal(t, obi.DefaultConfig.ChannelSendTimeout, got.ChannelSendTimeout)
	require.Equal(t, obi.DefaultConfig.ChannelSendTimeoutPanic, got.ChannelSendTimeoutPanic)

	require.True(t, got.EBPF.BpfDebug)
	require.Equal(t, "/host/sys/fs/cgroup", got.EBPF.CgroupFSPath)
	require.True(t, got.EBPF.DisableGoChannelLinks)
	require.Equal(t, obi.DefaultConfig.EBPF.BPFFSPath, got.EBPF.BPFFSPath)
	require.Equal(t, obi.DefaultConfig.EBPF.WakeupLen, got.EBPF.WakeupLen)
	require.Equal(t, obi.DefaultConfig.EBPF.BatchLength, got.EBPF.BatchLength)
	require.Equal(t, obi.DefaultConfig.EBPF.TCBackend, got.EBPF.TCBackend)
	require.Equal(t, obi.DefaultConfig.EBPF.ForceBPFMapReader, got.EBPF.ForceBPFMapReader)
	require.Equal(t, obi.DefaultConfig.EBPF.MaxTransactionTime, got.EBPF.MaxTransactionTime)

	require.True(t, got.NetworkFlows.Enable)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.Source, got.NetworkFlows.Source)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.ExcludeInterfaces, got.NetworkFlows.ExcludeInterfaces)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.CacheActiveTimeout, got.NetworkFlows.CacheActiveTimeout)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.Deduper, got.NetworkFlows.Deduper)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.ListenInterfaces, got.NetworkFlows.ListenInterfaces)
	require.Equal(t, export.FeatureApplicationRED|export.FeatureApplicationSizes|export.FeatureNetwork, got.Metrics.Features)
	require.Equal(t, "198.51.100.1", got.Stats.AgentIP)
	require.Equal(t, obi.DefaultConfig.Stats.AgentIPIface, got.Stats.AgentIPIface)
	require.Equal(t, obi.DefaultConfig.Stats.AgentIPType, got.Stats.AgentIPType)
	require.True(t, got.Stats.Print)
	require.Equal(t, obi.DefaultConfig.Stats.ReverseDNS.CacheTTL, got.Stats.ReverseDNS.CacheTTL)

	require.True(t, got.Java.Debug)
	require.Equal(t, obi.DefaultConfig.Discovery.SkipGoSpecificTracers, got.Discovery.SkipGoSpecificTracers)
	require.Equal(t, obi.DefaultConfig.NodeJS.Enabled, got.NodeJS.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)
	require.Equal(t, obi.DefaultConfig.Rust.Enabled, got.Rust.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Timeout, got.Java.Timeout)

	require.Equal(t, 301, got.Traces.ReportersCacheLen)
	require.Equal(t, obi.DefaultConfig.OTELMetrics.ReportersCacheLen, got.OTELMetrics.ReportersCacheLen)
	require.Equal(t, obi.DefaultConfig.OTELMetrics.TTL, got.OTELMetrics.TTL)
}

func TestV2ToRuntimeOmittedCaptureSiblingsPreserveDefaults(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	ext.Capture.Limits = schema.CaptureLimits{}
	ext.Capture.Channels = schema.CaptureChannels{}
	ext.Capture.Runtimes = schema.CaptureRuntimes{}
	ext.Capture.Telemetry = schema.CaptureTelemetry{}

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.Attributes.MetricSpanNameAggregationLimit, got.Attributes.MetricSpanNameAggregationLimit)
	require.Equal(t, obi.DefaultConfig.NetworkFlows.CacheMaxFlows, got.NetworkFlows.CacheMaxFlows)
	require.Equal(t, obi.DefaultConfig.ChannelBufferLen, got.ChannelBufferLen)
	require.Equal(t, obi.DefaultConfig.ChannelSendTimeout, got.ChannelSendTimeout)
	require.Equal(t, obi.DefaultConfig.ChannelSendTimeoutPanic, got.ChannelSendTimeoutPanic)
	require.Equal(t, obi.DefaultConfig.Discovery.SkipGoSpecificTracers, got.Discovery.SkipGoSpecificTracers)
	require.Equal(t, obi.DefaultConfig.NodeJS.Enabled, got.NodeJS.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)
	require.Equal(t, obi.DefaultConfig.Rust.Enabled, got.Rust.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Timeout, got.Java.Timeout)
	require.Equal(t, obi.DefaultConfig.Traces.ReportersCacheLen, got.Traces.ReportersCacheLen)
	require.Equal(t, obi.DefaultConfig.OTELMetrics.ReportersCacheLen, got.OTELMetrics.ReportersCacheLen)
	require.Equal(t, obi.DefaultConfig.OTELMetrics.TTL, got.OTELMetrics.TTL)
}

func TestV2ToRuntimeCompleteDaemonOmittedLoggingFieldsPreserveDefaults(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	ext.Daemon.Logging = schema.Logging{
		ConfigFormat: schema.ConfigFormatYAML,
	}
	ext.Daemon.Telemetry.Metrics.Prometheus.AllowServiceGraphSelfReferences = true
	ext.Daemon.Telemetry.Metrics.Prometheus.SpanMetricsServiceCacheSize = 0

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.LogLevel, got.LogLevel)
	require.Equal(t, obi.DefaultConfig.LogFormat, got.LogFormat)
	require.Equal(t, obi.LogConfigOptionYAML, got.LogConfig)
	require.Equal(t, obi.DefaultConfig.TracePrinter, got.TracePrinter)
	require.True(t, got.Prometheus.AllowServiceGraphSelfReferences)
	require.Equal(t, obi.DefaultConfig.Prometheus.SpanMetricsServiceCacheSize, got.Prometheus.SpanMetricsServiceCacheSize)
}

func TestV2ToRuntimePartialStandaloneSectionsPreserveDefaults(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Correlation: &schema.Correlation{
			LogTraceAnnotation: schema.LogTraceAnnotation{
				Enabled: true,
				Match: []schema.RuleMatch{
					{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/srv/*"}}},
				},
			},
		},
		Daemon: &schema.Daemon{
			Logging: schema.Logging{
				Format: schema.LogFormatJSON,
			},
		},
	})
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.LogLevel, got.LogLevel)
	require.Equal(t, obi.LogFormatJSON, got.LogFormat)
	require.Equal(t, obi.DefaultConfig.ShutdownTimeout, got.ShutdownTimeout)
	require.Equal(t, obi.DefaultConfig.InternalMetrics, got.InternalMetrics)
	require.Equal(t, obi.DefaultConfig.Prometheus.SpanMetricsServiceCacheSize, got.Prometheus.SpanMetricsServiceCacheSize)
	require.True(t, got.EBPF.LogEnricher.Enabled())
	require.Len(t, got.EBPF.LogEnricher.Services, 1)
	require.True(t, got.EBPF.LogEnricher.Services[0].Service[0].Path.MatchString("/srv/app"))
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.CacheTTL, got.EBPF.LogEnricher.CacheTTL)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.AsyncWriterWorkers, got.EBPF.LogEnricher.AsyncWriterWorkers)
}

// log_trace_annotation.match becomes the log enricher's own selection, one selector per
// clause, next to an untouched capture selection
func TestDocumentToRuntimeLogTraceAnnotationMatch(t *testing.T) {
	t.Parallel()

	const src = `
file_format: "1.0"
extensions:
  obi:
    version: '2.0'
    capture:
      policy:
        default_action: exclude
      rules:
        - action: include
          match:
            process:
              exe_path_glob:
                - /frontend
                - /backend
    correlation:
      log_trace_annotation:
        enabled: true
        match:
          - process:
              exe_path_glob: [/frontend]
          - kubernetes:
              namespace_glob: [prod-*]
`
	doc, _, err := schema.ParseStandaloneYAML([]byte(src))
	require.NoError(t, err)
	got, err := DocumentToRuntime(doc)
	require.NoError(t, err)

	require.Len(t, got.Discovery.Instrument, 1)
	require.True(t, got.Discovery.Instrument[0].Path.MatchString("/backend"))

	require.True(t, got.EBPF.LogEnricher.Enabled())
	require.Len(t, got.EBPF.LogEnricher.Services, 2)
	frontend := got.EBPF.LogEnricher.Services[0].Service[0]
	require.True(t, frontend.Path.MatchString("/frontend"))
	require.False(t, frontend.Path.MatchString("/backend"))
	prod := got.EBPF.LogEnricher.Services[1].Service[0]
	require.False(t, prod.Path.IsSet())
	require.True(t, prod.Metadata[services.AttrNamespace].MatchString("prod-payments"))
}

func TestV2ToRuntimeLogTraceAnnotationRejectsInvalidSelection(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		match []schema.RuleMatch
		want  string
	}{
		{
			name: "enabled without match",
			want: "correlation.log_trace_annotation.match must select at least one workload",
		},
		{
			name:  "empty clause",
			match: []schema.RuleMatch{{}},
			want:  "correlation.log_trace_annotation.match[0] must define",
		},
		{
			name:  "regex predicate",
			match: []schema.RuleMatch{{Process: schema.RuleProcessMatch{ExePathRegex: "^/srv/.*"}}},
			want:  "correlation.log_trace_annotation.match[0]: regex predicates are not supported",
		},
		{
			name:  "exports_otlp predicate",
			match: []schema.RuleMatch{{Process: schema.RuleProcessMatch{ExportsOTLP: &schema.RuleExportsOTLP{Port: 4317}}}},
			want:  "correlation.log_trace_annotation.match[0].process.exports_otlp is not supported",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Correlation: &schema.Correlation{
					LogTraceAnnotation: schema.LogTraceAnnotation{Enabled: true, Match: tc.match},
				},
			})
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestV2ToRuntimeLogTraceAnnotationDisabled(t *testing.T) {
	t.Parallel()

	_, ext := RuntimeToV2(nil)
	ext.Correlation.LogTraceAnnotation.Enabled = false
	ext.Correlation.LogTraceAnnotation.Match = []schema.RuleMatch{
		{Process: schema.RuleProcessMatch{ExePathGlob: []string{"/srv/*"}}},
	}

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.False(t, got.EBPF.LogEnricher.Enabled())
	require.Empty(t, got.EBPF.LogEnricher.Services)
}

func TestV2ToRuntimePartialPlainTextDisablePreservesOtherDefaults(t *testing.T) {
	t.Parallel()

	disabled := false
	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Correlation: &schema.Correlation{
			LogTraceAnnotation: schema.LogTraceAnnotation{
				PlainText: schema.PlainText{Enabled: &disabled},
			},
		},
	})
	require.NoError(t, err)

	require.False(t, got.EBPF.LogEnricher.PlainText.Enabled)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.PlainText.Placement, got.EBPF.LogEnricher.PlainText.Placement)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.PlainText.Multiline, got.EBPF.LogEnricher.PlainText.Multiline)
}

func TestV2ToRuntimePartialCorrelationCachePreservesDefaults(t *testing.T) {
	t.Parallel()

	traceField := "trace.id"
	spanField := "span.id"
	plainTextEnabled := true
	placement := config.LogEnricherPlacementPrefix
	multiline := config.LogEnricherMultilineEachLine
	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Correlation: &schema.Correlation{
			LogTraceAnnotation: schema.LogTraceAnnotation{
				FieldNames: schema.FieldNames{
					TraceID: &traceField,
					SpanID:  &spanField,
				},
				PlainText: schema.PlainText{
					Enabled:   &plainTextEnabled,
					Placement: &placement,
					Multiline: &multiline,
				},
				Cache: schema.Cache{TTL: schema.Duration(2 * time.Minute)},
				AsyncWriter: schema.AsyncWriter{
					Workers: 1,
				},
			},
		},
	})
	require.NoError(t, err)

	require.Equal(t, traceField, got.EBPF.LogEnricher.FieldNames.TraceID)
	require.Equal(t, spanField, got.EBPF.LogEnricher.FieldNames.SpanID)
	require.True(t, got.EBPF.LogEnricher.PlainText.Enabled)
	require.Equal(t, placement, got.EBPF.LogEnricher.PlainText.Placement)
	require.Equal(t, multiline, got.EBPF.LogEnricher.PlainText.Multiline)
	require.Equal(t, 2*time.Minute, got.EBPF.LogEnricher.CacheTTL)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.CacheSize, got.EBPF.LogEnricher.CacheSize)
	require.Equal(t, 1, got.EBPF.LogEnricher.AsyncWriterWorkers)
	require.Equal(t, obi.DefaultConfig.EBPF.LogEnricher.AsyncWriterChannelLen, got.EBPF.LogEnricher.AsyncWriterChannelLen)
}

func TestV2ToRuntimeRejectsInvalidLogFieldName(t *testing.T) {
	t.Parallel()

	invalid := "trace id"
	_, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Correlation: &schema.Correlation{
			LogTraceAnnotation: schema.LogTraceAnnotation{
				FieldNames: schema.FieldNames{TraceID: &invalid},
			},
		},
	})
	require.ErrorContains(t, err, "invalid log trace annotation")
}

func TestV2ToRuntimeRejectsNullLogAnnotationFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		config  string
		wantErr string
	}{
		{
			name: "trace ID",
			config: `
        field_names:
          trace_id: null`,
			wantErr: "correlation.log_trace_annotation.field_names.trace_id must not be null",
		},
		{
			name: "span ID",
			config: `
        field_names:
          span_id: null`,
			wantErr: "correlation.log_trace_annotation.field_names.span_id must not be null",
		},
		{
			name: "plain text enabled",
			config: `
        plain_text:
          enabled: null`,
			wantErr: "correlation.log_trace_annotation.plain_text.enabled must not be null",
		},
		{
			name: "plain text placement",
			config: `
        plain_text:
          placement: null`,
			wantErr: "correlation.log_trace_annotation.plain_text.placement must not be null",
		},
		{
			name: "plain text multiline",
			config: `
        plain_text:
          multiline: null`,
			wantErr: "correlation.log_trace_annotation.plain_text.multiline must not be null",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, extension, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    correlation:
      log_trace_annotation:` + test.config + "\n"))
			require.NoError(t, err)

			_, err = V2ToRuntime(extension)
			require.EqualError(t, err, test.wantErr)
		})
	}
}

func testHTTPRoutePolicy(patterns ...string) *schema.HTTPRoutePolicy {
	return &schema.HTTPRoutePolicy{Patterns: &patterns}
}

func incomingRoutePatterns(routes *services.CustomRoutesConfig) []string {
	if routes == nil || routes.PolicyOverrides == nil ||
		routes.PolicyOverrides.Incoming == nil ||
		routes.PolicyOverrides.Incoming.Patterns == nil {
		return nil
	}
	return *routes.PolicyOverrides.Incoming.Patterns
}

// The document is decoded over the exported defaults.
func TestV2ToRuntimeRustRuntimeEnabledKeepsOtherDefaults(t *testing.T) {
	t.Parallel()

	_, parsed, err := schema.ParseStandaloneYAML([]byte(`file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      runtimes:
        rust:
          enabled: true
`))
	require.NoError(t, err)

	got, err := V2ToRuntime(parsed)
	require.NoError(t, err)

	require.True(t, got.Rust.Enabled)
	require.Equal(t, obi.DefaultConfig.Discovery.SkipGoSpecificTracers, got.Discovery.SkipGoSpecificTracers)
	require.Equal(t, obi.DefaultConfig.NodeJS.Enabled, got.NodeJS.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)
	require.Equal(t, obi.DefaultConfig.Java.Timeout, got.Java.Timeout)
}
