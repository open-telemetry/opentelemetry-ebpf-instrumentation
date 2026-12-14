// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package collector

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/receiver/receivertest"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestReceiverConfigStructure(t *testing.T) {
	require.NoError(t, componenttest.CheckConfigStruct(defaultConfig()))
}

func TestReceiverConfigUnmarshalV2(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	component := confmap.NewFromStringMap(map[string]any{
		"version": "2.0",
		"rules": []any{
			map[string]any{
				"action": "include",
				"match": map[string]any{
					"process": map[string]any{"open_ports": "8080"},
				},
			},
		},
		"channels": map[string]any{"buffer_len": 123},
	})

	require.NoError(t, component.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())
	require.Equal(t, 123, cfg.runtime.ChannelBufferLen)
	require.NotNil(t, cfg.resolvedV2)
	require.Len(t, cfg.runtime.Discovery.Instrument, 2)

	var hasOpenPortSelector, hasDefaultSelector bool
	for _, selector := range cfg.runtime.Discovery.Instrument {
		if len(selector.OpenPorts.AllValues()) == 1 && selector.OpenPorts.AllValues()[0] == 8080 {
			hasOpenPortSelector = true
		}
		if selector.Path.IsSet() && selector.Path.MatchString("any-executable-path") && len(selector.OpenPorts.AllValues()) == 0 {
			hasDefaultSelector = true
		}
	}

	require.True(t, hasOpenPortSelector)
	require.True(t, hasDefaultSelector)
	require.NotNil(t, cfg.runtime.Traces.TracesExport)
	require.NotNil(t, cfg.runtime.OTELMetrics.MetricsExport)
	require.NotNil(t, cfg.runtime.Logs.LogsExport)
}

func TestReceiverConfigV2StatsWakeupDataBytes(t *testing.T) {
	for _, value := range []int{0, 8192} {
		cfg := newTestReceiverConfig(t)
		component := confmap.NewFromStringMap(map[string]any{
			"version": "2.0",
			"engine": map[string]any{
				"batching": map[string]any{
					"stats": map[string]any{"wakeup_bytes": value},
				},
			},
		})

		require.NoError(t, component.Unmarshal(cfg))
		require.NoError(t, cfg.Validate())
		require.Equal(t, value, cfg.runtime.EBPF.StatsWakeupDataBytes)
	}
}

func TestReceiverConfigUnmarshalLegacy(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	component := confmap.NewFromStringMap(map[string]any{
		"open_port": "8080",
	})

	require.NoError(t, component.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())
	require.Equal(t, []int{8080}, cfg.runtime.Port.AllValues())
	require.Nil(t, cfg.resolvedV2)
}

func TestReceiverEffectiveConfigV2(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	input := confmap.NewFromStringMap(map[string]any{
		"version": "2.0",
		"policy":  map[string]any{"match_order": "last_match_wins"},
		"rules": []any{
			map[string]any{
				"action": "include",
				"name":   "worker",
				"match":  map[string]any{"process": map[string]any{"open_ports": "8080"}},
				"refine": map[string]any{"group_job_spans": false},
			},
			map[string]any{
				"action": "include",
				"name":   "server",
				"match":  map[string]any{"process": map[string]any{"open_ports": "8081"}},
			},
		},
		"exceptions": map[string]any{"enabled": true},
		"limits":     map[string]any{"network_packets": 4096},
		"network": map[string]any{
			"stats": map[string]any{"enabled": true, "features": nil},
		},
	})
	require.NoError(t, input.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())

	effective := marshalReceiverEffectiveConfig(t, cfg)
	require.Equal(t, "2.0", effective.Get("version"))
	require.Equal(t, cfg.runtime.ChannelBufferLen, effective.Get("channels::buffer_len"))
	require.Equal(t, 4096, effective.Get("network::capture::flow_lifecycle::max_tracked_flows"))
	require.Equal(t, "last_match_wins", effective.Get("policy::match_order"))
	require.True(t, effective.Get("exceptions::enabled").(bool))
	require.Nil(t, effective.Get("metrics::features"))
	require.Nil(t, effective.Get("network::stats::features"))
	require.False(t, effective.IsSet("capture"))
	require.False(t, effective.IsSet("enrich"))
	require.False(t, effective.IsSet("correlation"))
	require.False(t, effective.IsSet("daemon"))
	rules, ok := effective.Get("rules").([]any)
	require.True(t, ok)
	require.Len(t, rules, 2)
	worker := confmap.NewFromStringMap(rules[0].(map[string]any))
	require.Equal(t, "worker", worker.Get("name"))
	require.Equal(t, "8080", worker.Get("match::process::open_ports"))
	require.False(t, worker.Get("refine::group_job_spans").(bool))
	require.Equal(t, "server", rules[1].(map[string]any)["name"])

	roundTripped := newTestReceiverConfig(t)
	require.NoError(t, effective.Unmarshal(roundTripped))
	require.NoError(t, roundTripped.Validate())
	require.Equal(t, cfg.runtime.Metrics.Features, roundTripped.runtime.Metrics.Features)
	require.Equal(t, effective.ToStringMap(), marshalReceiverEffectiveConfig(t, roundTripped).ToStringMap())
}

func TestReceiverEffectiveConfigV2RuleList(t *testing.T) {
	tests := []struct {
		name                  string
		rules                 any
		keepBuiltInExclusions bool
	}{
		{name: "null", rules: nil, keepBuiltInExclusions: true},
		{name: "empty", rules: []any{}, keepBuiltInExclusions: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := confmap.NewFromStringMap(map[string]any{
				"version": "2.0",
				"rules":   tt.rules,
			})
			cfg := newTestReceiverConfig(t)
			require.NoError(t, input.Unmarshal(cfg))
			require.NoError(t, cfg.Validate())
			require.Equal(t, tt.keepBuiltInExclusions, cfg.runtime.Discovery.ExcludeOTelInstrumentedServices)

			effective := marshalReceiverEffectiveConfig(t, cfg)
			settings := effective.ToStringMap()
			require.Contains(t, settings, "rules")
			require.Equal(t, tt.rules, settings["rules"])

			reapplied := newTestReceiverConfig(t)
			require.NoError(t, effective.Unmarshal(reapplied))
			require.NoError(t, reapplied.Validate())
			require.Equal(t, tt.keepBuiltInExclusions, reapplied.runtime.Discovery.ExcludeOTelInstrumentedServices)
			require.Equal(t, cfg.runtime.Discovery.DefaultExcludeInstrument, reapplied.runtime.Discovery.DefaultExcludeInstrument)
			require.Equal(t, cfg.runtime.Discovery.DefaultExcludeServices, reapplied.runtime.Discovery.DefaultExcludeServices)
		})
	}
}

func TestReceiverEffectiveConfigV2NullRoutePolicies(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]any
		incoming bool
		outgoing bool
	}{
		{name: "disable incoming", input: map[string]any{"incoming": nil}, outgoing: true},
		{name: "disable outgoing", input: map[string]any{"outgoing": nil}, incoming: true},
		{name: "disable both", input: map[string]any{"incoming": nil, "outgoing": nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := confmap.NewFromStringMap(map[string]any{
				"version": "2.0",
				"instrumentation": map[string]any{
					"http": map[string]any{"routes": tt.input},
				},
			})
			cfg := newTestReceiverConfig(t)
			require.NoError(t, input.Unmarshal(cfg))
			require.NoError(t, cfg.Validate())
			require.Equal(t, tt.incoming, cfg.runtime.Routes.HasIncomingPolicy())
			require.Equal(t, tt.outgoing, cfg.runtime.Routes.HasOutgoingPolicy())

			effective := marshalReceiverEffectiveConfig(t, cfg)
			routes, err := effective.Sub("instrumentation::http::routes")
			require.NoError(t, err)
			settings := routes.ToStringMap()
			for direction := range tt.input {
				require.Contains(t, settings, direction)
				require.Nil(t, settings[direction])
			}

			reapplied := newTestReceiverConfig(t)
			require.NoError(t, effective.Unmarshal(reapplied))
			require.NoError(t, reapplied.Validate())
			require.Equal(t, tt.incoming, reapplied.runtime.Routes.HasIncomingPolicy())
			require.Equal(t, tt.outgoing, reapplied.runtime.Routes.HasOutgoingPolicy())
			require.Equal(t, cfg.runtime.Routes, reapplied.runtime.Routes)
		})
	}
}

func TestReceiverEffectiveConfigV2NullRoutePolicyFields(t *testing.T) {
	incoming := map[string]any{
		"patterns":                     nil,
		"ignored_patterns":             nil,
		"ignore_mode":                  nil,
		"unmatched":                    nil,
		"wildcard_char":                nil,
		"max_path_segment_cardinality": nil,
	}
	input := confmap.NewFromStringMap(map[string]any{
		"version": "2.0",
		"instrumentation": map[string]any{
			"http": map[string]any{"routes": map[string]any{"incoming": incoming}},
		},
	})
	cfg := newTestReceiverConfig(t)
	require.NoError(t, input.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())
	require.True(t, cfg.runtime.Routes.HasIncomingPolicy())
	require.Empty(t, cfg.runtime.Routes.DirectionalPolicies().Incoming.Unmatch)

	effective := marshalReceiverEffectiveConfig(t, cfg)
	require.Equal(t, incoming, effective.Get("instrumentation::http::routes::incoming"))

	reapplied := newTestReceiverConfig(t)
	require.NoError(t, effective.Unmarshal(reapplied))
	require.NoError(t, reapplied.Validate())
	require.Equal(t, cfg.runtime.Routes, reapplied.runtime.Routes)
}

func TestReceiverEffectiveConfigV2ExplicitEmptyFeatures(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	input := confmap.NewFromStringMap(map[string]any{
		"version": "2.0",
		"metrics": map[string]any{"features": []any{}},
	})
	require.NoError(t, input.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())

	effective := marshalReceiverEffectiveConfig(t, cfg)
	require.Equal(t, []any{}, effective.Get("metrics::features"))
}

func TestReceiverEffectiveConfigLegacy(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	input := confmap.NewFromStringMap(map[string]any{
		"open_port": "8080",
		"otel_traces_export": map[string]any{
			"endpoint":       "https://user:password@traces.example",
			"batch_max_size": 123,
		},
		"otel_metrics_export": map[string]any{"endpoint": "https://metrics.example?token=secret"},
	})
	require.NoError(t, input.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())

	effective := marshalReceiverEffectiveConfig(t, cfg)
	require.Equal(t, "8080", effective.Get("open_port"))
	require.Equal(t, cfg.runtime.ChannelBufferLen, effective.Get("channel_buffer_len"))
	require.Equal(t, 123, effective.Get("otel_traces_export::batch_max_size"))
	require.False(t, effective.IsSet("otel_traces_export::endpoint"))
	require.False(t, effective.IsSet("otel_metrics_export::endpoint"))
	require.False(t, effective.IsSet("version"))
}

func TestReceiverEffectiveConfigLegacySequences(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	input := confmap.NewFromStringMap(map[string]any{
		"discovery": map[string]any{
			"instrument": []any{
				map[string]any{
					"exe_path": "*worker*",
					"exports":  []any{"traces", "metrics"},
				},
			},
		},
	})
	require.NoError(t, input.Unmarshal(cfg))
	require.NoError(t, cfg.Validate())

	effective := marshalReceiverEffectiveConfig(t, cfg)
	require.Equal(t, []any{"application"}, effective.Get("metrics::features"))
	instrument, ok := effective.Get("discovery::instrument").([]any)
	require.True(t, ok)
	require.Len(t, instrument, 1)
	rule, ok := instrument[0].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, []any{"traces", "metrics"}, rule["exports"])

	roundTripped := newTestReceiverConfig(t)
	require.NoError(t, effective.Unmarshal(roundTripped))
	require.NoError(t, roundTripped.Validate())
	require.Equal(t, cfg.runtime.Metrics.Features, roundTripped.runtime.Metrics.Features)
	require.Len(t, roundTripped.runtime.Discovery.Instrument, 1)
	selector := roundTripped.runtime.Discovery.Instrument[0]
	require.True(t, selector.Path.MatchString("/usr/bin/worker"))
	exports := selector.GetExportModes()
	require.True(t, exports.CanExportTraces())
	require.True(t, exports.CanExportMetrics())
	require.False(t, exports.CanExportLogs())
}

func TestReceiverEffectiveConfigLegacyContextPropagation(t *testing.T) {
	tests := []struct {
		name string
		mode config.ContextPropagationMode
		want any
	}{
		{name: "known", mode: config.ContextPropagationHeaders, want: "headers"},
		{name: "unknown", mode: 4, want: 4},
		{name: "mixed", mode: 4 | config.ContextPropagationHeaders, want: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newTestReceiverConfig(t)
			input := confmap.NewFromStringMap(map[string]any{
				"open_port": "8080",
				"ebpf":      map[string]any{"context_propagation": int(tt.mode)},
			})
			require.NoError(t, input.Unmarshal(cfg))
			require.NoError(t, cfg.Validate())

			effective := marshalReceiverEffectiveConfig(t, cfg)
			require.Equal(t, tt.want, effective.Get("ebpf::context_propagation"))
			require.Equal(t, tt.mode, cfg.runtime.EBPF.ContextPropagation)

			reapplied := newTestReceiverConfig(t)
			require.NoError(t, effective.Unmarshal(reapplied))
			require.NoError(t, reapplied.Validate())
			require.Equal(t, tt.mode, reapplied.runtime.EBPF.ContextPropagation)
		})
	}
}

func marshalReceiverEffectiveConfig(t *testing.T, cfg component.Config) *confmap.Conf {
	t.Helper()
	// The Collector marshals receiver configs as children of its complete config.
	config := struct {
		Receivers map[component.ID]component.Config `mapstructure:"receivers"`
	}{
		Receivers: map[component.ID]component.Config{component.NewID(typeStr): cfg},
	}
	effective := confmap.New()
	require.NoError(t, effective.Marshal(config))
	receiver, err := effective.Sub("receivers::obi")
	require.NoError(t, err)
	return receiver
}

func TestReceiverConfigRejectsStandaloneSections(t *testing.T) {
	layouts := []struct {
		name  string
		key   string
		value any
	}{
		{name: "v2", key: "version", value: "2.0"},
		{name: "legacy selector", key: "open_port", value: "8080"},
	}
	for _, layout := range layouts {
		t.Run(layout.name, func(t *testing.T) {
			for _, section := range []string{"enrich", "correlation", "daemon"} {
				t.Run(section, func(t *testing.T) {
					cfg := newTestReceiverConfig(t)
					component := confmap.NewFromStringMap(map[string]any{
						layout.key: layout.value,
						section:    map[string]any{},
					})

					err := component.Unmarshal(cfg)

					var notAllowed *schema.SectionNotAllowedError
					require.ErrorAs(t, err, &notAllowed)
					require.Equal(t, section, notAllowed.Section)
					require.Contains(t, err.Error(), "receiver config")
					require.Contains(t, err.Error(), "standalone mode")
				})
			}
		})
	}
}

func TestReceiverConfigDoesNotFallbackFromInvalidV2(t *testing.T) {
	tests := []struct {
		name      string
		component map[string]any
		check     func(*testing.T, error)
	}{
		{
			name: "unsupported version",
			component: map[string]any{
				"version":            "3.0",
				"channel_buffer_len": 123,
			},
			check: func(t *testing.T, err error) {
				var unsupported *schema.UnsupportedVersionError
				require.ErrorAs(t, err, &unsupported)
				require.Equal(t, "3.0", unsupported.Version)
			},
		},
		{
			name: "invalid capture value",
			component: map[string]any{
				"version": "2.0",
				"network": map[string]any{
					"capture": map[string]any{"source": "invalid"},
				},
				"channel_buffer_len": 123,
			},
			check: func(t *testing.T, err error) {
				require.Contains(t, err.Error(), "invalid source")
				var notV2 *schema.NotV2Error
				require.NotErrorAs(t, err, &notV2)
			},
		},
		{
			name: "standalone v2 layout with legacy selector",
			component: map[string]any{
				"file_format": "1.0",
				"extensions": map[string]any{
					"obi": map[string]any{
						"version": "2.0",
						"capture": map[string]any{},
					},
				},
				"open_port":          "8080",
				"channel_buffer_len": 123,
			},
			check: func(t *testing.T, err error) {
				var wrongLayout *schema.ReceiverLayoutError
				require.ErrorAs(t, err, &wrongLayout)
				var notV2 *schema.NotV2Error
				require.NotErrorAs(t, err, &notV2)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestReceiverConfig(t)

			err := confmap.NewFromStringMap(test.component).Unmarshal(cfg)

			require.Error(t, err)
			test.check(t, err)
			require.Equal(t, obi.DefaultConfig.ChannelBufferLen, cfg.runtime.ChannelBufferLen)
		})
	}
}

func TestReceiverV2PipelineModes(t *testing.T) {
	tests := []struct {
		name    string
		traces  bool
		metrics bool
		logs    bool
	}{
		{name: "traces", traces: true},
		{name: "metrics", metrics: true},
		{name: "traces and metrics", traces: true, metrics: true},
		{name: "logs", logs: true},
		{name: "all signals", traces: true, metrics: true, logs: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := newTestReceiverConfig(t)
			require.NoError(t, confmap.NewFromStringMap(map[string]any{
				"version": "2.0",
			}).Unmarshal(cfg))

			factory := NewFactory()
			settings := receivertest.NewNopSettings(typeStr)
			settings.ID = component.MustNewIDWithName("obi", test.name)

			if test.traces {
				consumer := consumertest.NewNop()
				receiver, err := factory.CreateTraces(t.Context(), settings, cfg, consumer)
				require.NoError(t, err)
				require.NotNil(t, cfg.runtime.Traces.TracesExport)
				t.Cleanup(func() {
					require.NoError(t, receiver.Shutdown(context.Background()))
				})
			}

			if test.logs {
				receiver, err := factory.CreateLogs(t.Context(), settings, cfg, consumertest.NewNop())
				require.NoError(t, err)
				require.NotNil(t, cfg.runtime.Logs.LogsExport)
				t.Cleanup(func() { require.NoError(t, receiver.Shutdown(context.Background())) })
			}
			if test.metrics {
				consumer := consumertest.NewNop()
				receiver, err := factory.CreateMetrics(t.Context(), settings, cfg, consumer)
				require.NoError(t, err)
				require.NotNil(t, cfg.runtime.OTELMetrics.MetricsExport)
				t.Cleanup(func() {
					require.NoError(t, receiver.Shutdown(context.Background()))
				})
			}
		})
	}
}

func newTestReceiverConfig(t *testing.T) *receiverConfig {
	t.Helper()

	cfg, ok := NewFactory().CreateDefaultConfig().(*receiverConfig)
	require.True(t, ok)
	return cfg
}

func TestReceiverConfigV2ExceptionsUseLogsConsumer(t *testing.T) {
	cfg := newTestReceiverConfig(t)
	require.NoError(t, confmap.NewFromStringMap(map[string]any{
		"version":    "2.0",
		"exceptions": map[string]any{"enabled": true},
	}).Unmarshal(cfg))
	require.True(t, cfg.runtime.ExceptionsEnabled())
	require.Empty(t, cfg.runtime.Logs.Endpoint)
	require.NotNil(t, cfg.runtime.Logs.LogsExport)
	require.NoError(t, cfg.Validate())
}
