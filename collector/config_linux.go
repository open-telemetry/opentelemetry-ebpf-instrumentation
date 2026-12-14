// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package collector // import "go.opentelemetry.io/obi/collector"

import (
	"context"
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"
	legacyyaml "gopkg.in/yaml.v3"

	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"go.opentelemetry.io/obi/internal/config/convert"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/obi"
)

type receiverConfig struct {
	runtime    *obi.Config
	resolvedV2 *schema.ReceiverConfig
}

func (c *receiverConfig) Unmarshal(component *confmap.Conf) error {
	if component == nil {
		return nil
	}

	data, err := yaml.Marshal(component.ToStringMap())
	if err != nil {
		return fmt.Errorf("marshal OBI receiver config: %w", err)
	}

	extension, err := schema.ParseReceiverYAML(data)
	if err != nil {
		if _, ok := errors.AsType[*schema.NotV2Error](err); !ok {
			return fmt.Errorf("parse OBI receiver config v2: %w", err)
		}

		cfg := defaultRuntimeConfig()
		if err := cfg.UnmarshalMap(component.ToStringMap()); err != nil {
			return fmt.Errorf("parse legacy OBI receiver config: %w", err)
		}
		c.runtime = cfg
		c.resolvedV2 = nil
		return nil
	}

	cfg, resolved, err := convert.V2ToRuntimeWithResolvedConfig(extension)
	if err != nil {
		return fmt.Errorf("convert OBI receiver config v2: %w", err)
	}
	setReceiverConsumers(cfg)
	c.runtime = cfg
	c.resolvedV2 = &schema.ReceiverConfig{Version: resolved.Version, Capture: resolved.Capture}
	return nil
}

// Marshal supplies the receiver settings for the Collector's effective config.
func (c receiverConfig) Marshal(conf *confmap.Conf) error {
	var (
		data                   []byte
		err                    error
		numericPropagationMode int
	)
	if c.resolvedV2 == nil {
		runtime := c.runtime
		if runtime != nil && runtime.EBPF.ContextPropagation&^config.ContextPropagationAll != 0 {
			// Legacy decoding accepts numeric modes whose unknown bits cannot
			// be represented as text. Restore the number after YAML encoding.
			numericPropagationMode = int(runtime.EBPF.ContextPropagation)
			snapshot := *runtime
			snapshot.EBPF.ContextPropagation = config.ContextPropagationDisabled
			runtime = &snapshot
		}
		// Legacy types return gopkg.in/yaml.v3 nodes from MarshalYAML.
		data, err = legacyyaml.Marshal(runtime)
	} else {
		data, err = yaml.Marshal(c.resolvedV2)
	}
	if err != nil {
		return fmt.Errorf("marshal OBI receiver config: %w", err)
	}

	var settings map[string]any
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return fmt.Errorf("decode OBI receiver config for Collector: %w", err)
	}
	if c.resolvedV2 == nil {
		if numericPropagationMode != 0 {
			settings["ebpf"].(map[string]any)["context_propagation"] = numericPropagationMode
		}
		// Omit legacy OTLP endpoints so the Collector masks them in raw config reports too.
		for _, exporter := range []string{"otel_metrics_export", "otel_traces_export"} {
			if exporterSettings, ok := settings[exporter].(map[string]any); ok {
				delete(exporterSettings, "endpoint")
			}
		}
	} else {
		// YAML emits nil slices as empty lists. An empty rules list clears the
		// default exclusions, and empty feature lists disable feature inheritance.
		if c.resolvedV2.Rules == nil {
			settings["rules"] = nil
		}
		if c.resolvedV2.Metrics.Features == nil {
			if metrics, ok := settings["metrics"].(map[string]any); ok {
				metrics["features"] = nil
			}
		}
		if c.resolvedV2.Network.Stats.Features == nil {
			if network, ok := settings["network"].(map[string]any); ok {
				if stats, ok := network["stats"].(map[string]any); ok {
					stats["features"] = nil
				}
			}
		}
		// YAML omits nil route policies and fields. Missing keys inherit
		// defaults, so put back the nulls that cleared them.
		instrumentation, _ := settings["instrumentation"].(map[string]any)
		http, _ := instrumentation["http"].(map[string]any)
		if routes, ok := http["routes"].(map[string]any); ok {
			for _, direction := range []string{"incoming", "outgoing"} {
				policy, ok := routes[direction].(map[string]any)
				if !ok {
					routes[direction] = nil
					continue
				}
				for _, field := range []string{"patterns", "ignored_patterns", "ignore_mode", "unmatched", "wildcard_char", "max_path_segment_cardinality"} {
					if _, set := policy[field]; !set {
						policy[field] = nil
					}
				}
			}
		}
	}
	return conf.Merge(confmap.NewFromStringMap(settings))
}

func (c *receiverConfig) Validate() error {
	if c == nil || c.runtime == nil {
		return errInvalidConfig
	}
	return c.runtime.Validate()
}

func defaultRuntimeConfig() *obi.Config {
	cfg := obi.DefaultConfig
	setReceiverConsumers(&cfg)
	return &cfg
}

func setReceiverConsumers(cfg *obi.Config) {
	cfg.Traces.TracesExport = func(context.Context, ptrace.Traces) error { return nil }
	cfg.OTELMetrics.MetricsExport = func(context.Context, pmetric.Metrics) error { return nil }
	cfg.Logs.LogsExport = func(context.Context, plog.Logs) error { return nil }
}
