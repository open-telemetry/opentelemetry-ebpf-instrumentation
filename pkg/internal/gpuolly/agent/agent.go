// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package agent reports the metrics of the GPUs of the host: the NVIDIA ones,
// which it reads through the embedded NVML helper, and the AMD and Intel ones,
// which it reads from sysfs.
package agent // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/agent"

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sync/errgroup"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/sysfs"
	"go.opentelemetry.io/obi/pkg/internal/nvml"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/transform"
)

const (
	// OBI sees the filesystem of the host through its init process, which
	// requires OBI to share the PID namespace of the host.
	hostRoot = "/proc/1/root"

	// The sysfs of a container shows the devices of the host.
	sysRoot = "/sys"
)

func alog() *slog.Logger {
	return slog.With("component", "gpuolly.Agent")
}

// Run reports the GPU device metrics through the enabled metric exporters
// until ctx is done.
func Run(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) error {
	// Config.Validate rejects it, but a program that embeds OBI as a library can skip it.
	if cfg.GPUDevices.Interval <= 0 {
		return fmt.Errorf("the GPU device metrics interval must be positive, and it is %s", cfg.GPUDevices.Interval)
	}

	alog().Info("starting GPU device metrics", "interval", cfg.GPUDevices.Interval)

	snapshot := &gpuolly.Snapshot{}
	selectorCfg := &attributes.SelectorConfig{
		SelectionCfg:            cfg.Attributes.Select,
		UseV2Selection:          cfg.Attributes.UseV2Selection,
		ExtraGroupAttributesCfg: cfg.Attributes.ExtraGroupAttributes,
	}
	if selectorCfg.SelectionCfg == nil {
		selectorCfg.SelectionCfg = attributes.Selection{}
	}

	g, ctx := errgroup.WithContext(ctx)
	if cfg.OTELMetrics.EndpointEnabled() {
		g.Go(func() error {
			nodeAttrs := kubeNodeAttributes(ctx, ctxInfo, cfg)
			return otel.ReportGPUMetrics(ctx, ctxInfo, &cfg.OTELMetrics, selectorCfg, snapshot, nodeAttrs)
		})
	}
	if cfg.Prometheus.EndpointEnabled() {
		g.Go(func() error { return prom.ReportGPUMetrics(ctx, ctxInfo, &cfg.Prometheus, selectorCfg, snapshot) })
	}

	g.Go(func() error {
		runner := nvml.RunnerConfig{Interval: cfg.GPUDevices.Interval, HostRoot: hostRoot, DriverRoot: cfg.GPUDevices.DriverRoot}
		monotonic := gpuolly.NewMonotonic()
		handle := func(s sample.Sample) {
			snapshot.Store(gpuolly.SourceNVML, monotonic.Apply(gpuolly.Convert(&s, ctxInfo.GPUProcesses.Get)))
		}
		nvml.Run(ctx, runner, handle, func() {
			// The helper counts the Xid errors since it started, so a restart starts them over.
			monotonic.StartOver(attributes.HWGPUXidErrors.Section)
			// The previous sample is no longer current.
			handle(sample.Sample{})
		})
		return nil
	})

	g.Go(func() error {
		sampleSysfs(ctx, cfg.GPUDevices.Interval, snapshot)
		return nil
	})

	return g.Wait()
}

// kubeNodeAttributes returns the cluster and node of the GPUs. A GPU is shared
// by the pods of its node, so it carries no pod, namespace or service.
func kubeNodeAttributes(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) []attribute.KeyValue {
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		return nil
	}

	var attrs []attribute.KeyValue
	if nodeName, err := ctxInfo.K8sInformer.CurrentNodeName(ctx); err != nil {
		alog().Warn("can't get the Kubernetes node, the GPU device metrics will not carry k8s.node.name", "error", err)
	} else {
		attrs = append(attrs, semconv.K8SNodeName(nodeName))
	}

	provider := &metadata.MetadataProvider{K8sInformer: ctxInfo.K8sInformer, CloudMetadata: cfg.CloudMetadata}
	if clusterName := transform.KubeClusterNameWithMetadataProvider(ctx, &cfg.Attributes.Kubernetes, provider); clusterName != "" {
		attrs = append(attrs, semconv.K8SClusterName(clusterName))
	}

	return attrs
}

// sampleSysfs keeps the readings of the AMD and Intel GPUs up to date until ctx is done.
func sampleSysfs(ctx context.Context, interval time.Duration, snapshot *gpuolly.Snapshot) {
	sampler := sysfs.NewSampler(sysRoot)
	// A driver counts the energy it reports since it was loaded.
	monotonic := gpuolly.NewMonotonic()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		snapshot.Store(gpuolly.SourceSysfs, monotonic.Apply(sampler.Sample()))

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
