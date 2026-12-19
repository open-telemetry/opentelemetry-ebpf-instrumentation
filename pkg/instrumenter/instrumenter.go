// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package instrumenter // import "go.opentelemetry.io/obi/pkg/instrumenter"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"text/template"
	"time"

	"golang.org/x/sync/errgroup"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/cloud"
	"go.opentelemetry.io/obi/pkg/docker"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/health"
	"go.opentelemetry.io/obi/pkg/internal/appolly"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	gpuagent "go.opentelemetry.io/obi/pkg/internal/gpuolly/agent"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/pipe/rdns"
	processevents "go.opentelemetry.io/obi/pkg/internal/processevents"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/metadata"
	netagent "go.opentelemetry.io/obi/pkg/netolly/agent"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	statsagent "go.opentelemetry.io/obi/pkg/statsolly/agent"
	"go.opentelemetry.io/obi/pkg/transform"
)

// Run in the foreground process. This is a blocking function and won't exit
// until both the AppO11y and NetO11y components end
func Run(
	ctx context.Context, cfg *obi.Config,
	opts ...Option,
) error {
	ctxInfo, err := BuildCommonContextInfo(ctx, cfg)
	if err != nil {
		return fmt.Errorf("can't build common context info: %w", err)
	}
	return RunWithContextInfo(ctx, cfg, ctxInfo, opts...)
}

func startHealthCheck(ctx context.Context, g *errgroup.Group, cfg obi.HealthCheckConfig) {
	switch {
	case cfg.UnixSocketPath != "":
		g.Go(func() error {
			return health.ListenAndServeUDS(ctx, cfg.UnixSocketPath)
		})
	case cfg.Port != 0:
		g.Go(func() error {
			return health.ListenAndServeTCP(ctx, cfg.ListenAddress, cfg.Port)
		})
	}
}

func RunWithContextInfo(
	ctx context.Context, cfg *obi.Config, ctxInfo *global.ContextInfo,
	opts ...Option,
) error {
	return runWithContextInfo(ctx, cfg, ctxInfo, nil, opts...)
}

// RunWithProtocolMetricSelection restricts all span-based metric families to selection.
// A nil context info is initialized as in Run; a nil selection preserves legacy behavior.
func RunWithProtocolMetricSelection(
	ctx context.Context, cfg *obi.Config, ctxInfo *global.ContextInfo,
	selection *instrumentations.InstrumentationSelection, opts ...Option,
) error {
	if ctxInfo == nil {
		var err error
		ctxInfo, err = BuildCommonContextInfo(ctx, cfg)
		if err != nil {
			return fmt.Errorf("can't build common context info: %w", err)
		}
	}
	return runWithContextInfo(ctx, cfg, ctxInfo, selection, opts...)
}

func runWithContextInfo(
	ctx context.Context, cfg *obi.Config, ctxInfo *global.ContextInfo,
	selection *instrumentations.InstrumentationSelection, opts ...Option,
) error {
	for _, opt := range opts {
		opt(ctxInfo)
	}
	if ctxInfo.OverrideAppExportQueue != nil {
		ctxInfo.ExternalSpanExport = true
	}

	if ctxInfo.CriteriaUpdates != nil && ctxInfo.DynamicSelector != nil {
		return errors.New("criteria updates cannot be combined with a dynamic PID selector")
	}

	// Enable App O11y when config enables it or when the caller passed a dynamic selector
	// (which can select by PID and/or Kubernetes workload).
	// (allows an "empty" instrumenter that only instruments PIDs added via the selector).
	app := applicationPipelineEnabled(cfg, ctxInfo)
	if app && cfg.ProcessEvents.Enabled {
		ctxInfo.ProcessEventTargets = msgh.QueueFromConfig[exec.ProcessEvent](cfg, ctxInfo.Metrics, "sharedProcessEventTargets")
		ctxInfo.ProcessEventTargetsInput = ctxInfo.ProcessEventTargets.Subscribe()
	}
	net := cfg.Enabled(obi.FeatureNetO11y) || ctxInfo.DynamicSelector != nil
	stats := cfg.Enabled(obi.FeatureStatsO11y) || ctxInfo.DynamicSelector != nil

	// if one of nodes fail, the other should stop
	g, ctx := errgroup.WithContext(ctx)
	ctx, cancelShutdownBudget := shutdown.WithExportBudget(ctx, func() time.Duration {
		return tracefs.EffectiveShutdownTimeout(cfg.ShutdownTimeout)
	})
	defer cancelShutdownBudget()

	if ctxInfo.EBPFReverseDNS != nil {
		defer ctxInfo.EBPFReverseDNS.Close(cfg.ShutdownTimeout)
	}

	startHealthCheck(ctx, g, cfg.HealthCheck)

	if cfg.GPUDevices.Enabled {
		ctxInfo.GPUProcesses = gpuolly.NewProcesses()
	}

	if app {
		g.Go(func() error {
			if err := setupAppO11y(ctx, ctxInfo, cfg, selection); err != nil {
				return fmt.Errorf("setupAppO11y: %w", err)
			}
			return nil
		})
	}

	if cfg.ProcessEvents.Enabled {
		g.Go(func() error {
			return processevents.Run(ctx, ctxInfo, cfg)
		})
	}

	if net {
		g.Go(func() error {
			if err := setupNetO11y(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("setupNetO11y: %w", err)
			}
			return nil
		})
	}

	if stats {
		g.Go(func() error {
			if err := setupStatsO11y(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("setupStatsO11y: %w", err)
			}
			return nil
		})
	}

	if cfg.GPUDevices.Enabled {
		g.Go(func() error {
			if err := gpuagent.Run(ctx, ctxInfo, cfg); err != nil {
				return fmt.Errorf("GPU device metrics: %w", err)
			}
			return nil
		})
	}

	err := g.Wait()
	shutdownInternalMetrics(ctx, cfg.ShutdownTimeout, ctxInfo.Metrics)
	if err != nil {
		return err
	}
	slog.Debug("OBI main node finished")
	return nil
}

func applicationPipelineEnabled(cfg *obi.Config, info *global.ContextInfo) bool {
	if cfg.ApplicationPipelineEnabled(info.ExternalSpanExport) || info.DynamicSelector != nil {
		return true
	}
	// Preserve empty-rule startup for existing updaters without enabling process-only request capture.
	return info.CriteriaUpdates != nil && !cfg.ProcessEvents.Enabled
}

func shutdownInternalMetrics(ctx context.Context, shutdownTimeout time.Duration, metrics imetrics.Reporter) {
	reporter, ok := metrics.(*otel.InternalMetricsReporter)
	if !ok {
		return
	}
	shutdownCtx, cancel := shutdown.Bounded(ctx, tracefs.EffectiveShutdownTimeout(shutdownTimeout))
	defer cancel()
	if err := reporter.Shutdown(shutdownCtx); err != nil {
		slog.Warn("error shutting down internal metrics provider", "error", err)
	}
}

func setupAppO11y(ctx context.Context, ctxInfo *global.ContextInfo, config *obi.Config, selection *instrumentations.InstrumentationSelection) error {
	slog.Info("starting Application Observability mode")

	instr, err := appolly.NewWithProtocolMetricSelection(ctx, ctxInfo, config, selection)
	if err != nil {
		slog.Debug("can't create new instrumenter", "error", err)
		return fmt.Errorf("can't create new instrumenter: %w", err)
	}

	if err := instr.FindAndInstrument(ctx); err != nil {
		slog.Debug("can't find target process", "error", err)
		return fmt.Errorf("can't find target process: %w", err)
	}

	if err := instr.ReadAndForward(ctx); err != nil {
		slog.Debug("read and forward auto-instrumenter", "error", err)
		return err
	}

	if err := instr.WaitUntilFinished(); err != nil {
		slog.Error("waiting for App O11y pipeline to finish", "error", err)
		return err
	}

	slog.Debug("Application O11y pipeline finished")
	return nil
}

func setupNetO11y(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) error {
	slog.Info("starting OBI in Network metrics mode")

	flowsAgent, err := netagent.FlowsAgent(ctxInfo, cfg)
	if err != nil {
		slog.Debug("can't start network metrics capture", "error", err)
		return fmt.Errorf("can't start network metrics capture: %w", err)
	}

	err = flowsAgent.Run(ctx)
	if err != nil {
		slog.Debug("can't run network metrics capture", "error", err)
		return fmt.Errorf("can't run network metrics capture: %w", err)
	}

	return nil
}

func setupStatsO11y(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) error {
	slog.Info("starting OBI in Stat metrics mode")
	statsAgent, err := statsagent.StatsAgent(ctxInfo, cfg)
	if err != nil {
		slog.Debug("can't start stat metrics capture", "error", err)
		return fmt.Errorf("can't start stat metrics capture: %w", err)
	}

	err = statsAgent.Run(ctx)
	if err != nil {
		slog.Debug("can't run stat metrics capture", "error", err)
		return fmt.Errorf("can't run stat metrics capture: %w", err)
	}

	return nil
}

func buildServiceNameTemplate(config *obi.Config) (*template.Template, error) {
	var templ *template.Template

	if config.Attributes.Kubernetes.ServiceNameTemplate != "" {
		var err error

		templ, err = template.New("serviceNameTemplate").Parse(config.Attributes.Kubernetes.ServiceNameTemplate)
		if err != nil {
			return nil, fmt.Errorf("unable to parse service name template: %w", err)
		}
	}

	return templ, nil
}

// BuildCommonContextInfo populates some globally shared components and properties
// from the user-provided configuration
func BuildCommonContextInfo(
	ctx context.Context, config *obi.Config,
) (*global.ContextInfo, error) {
	// merging deprecated resource labels definition for backwards compatibility
	resourceLabels := config.Attributes.Kubernetes.ResourceLabels
	if resourceLabels == nil {
		resourceLabels = map[string][]string{}
	}
	showDeprecation := sync.OnceFunc(func() {
		slog.Warn("The meta_source_labels (OTEL_EBPF_KUBE_META_SOURCE_LABEL_* environment variables) is deprecated." +
			" Check the documentation for more information about replacing it by the resource_labels kubernetes" +
			" YAML property")
	})
	if svc := config.Attributes.Kubernetes.MetaSourceLabels.ServiceName; svc != "" {
		resourceLabels["service.name"] = append([]string{svc}, resourceLabels["service.name"]...)
		showDeprecation()
	}
	if ns := config.Attributes.Kubernetes.MetaSourceLabels.ServiceNamespace; ns != "" {
		resourceLabels["service.namespace"] = append([]string{ns}, resourceLabels["service.namespace"]...)
		showDeprecation()
	}

	templ, err := buildServiceNameTemplate(config)
	if err != nil {
		return nil, err
	}

	promMgr := &connector.PrometheusManager{}
	ctxInfo := &global.ContextInfo{
		Prometheus:          promMgr,
		OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: &config.OTELMetrics},
		EBPFReverseDNS:      rdns.NewEBPFLookup(ctx, &config.EBPF, &config.NetworkFlows.ReverseDNS, &config.Stats.ReverseDNS),
	}
	// Node metadata must be resolved before the internal-metrics reporter is
	// created, so the reporter's OTLP resource carries host metadata (host.id,
	// etc.). The kube informer is created first — NewNodeMeta reads it but not
	// its metrics reporter — and the reporter is wired back in afterwards.
	ctxInfo.K8sInformer = kube.NewMetadataProvider(kube.MetadataConfig{
		Enable:                   config.Attributes.Kubernetes.Enable,
		KubeConfigPath:           config.Attributes.Kubernetes.KubeconfigPath,
		SyncTimeout:              config.Attributes.Kubernetes.InformersSyncTimeout,
		ReconnectInitialInterval: config.Attributes.Kubernetes.ReconnectInitialInterval,
		ResyncPeriod:             config.Attributes.Kubernetes.InformersResyncPeriod,
		DisabledInformers:        config.Attributes.Kubernetes.DisableInformers,
		MetaCacheAddr:            config.Attributes.Kubernetes.MetaCacheAddress,
		MetaCacheTLS:             config.Attributes.Kubernetes.MetaCacheTLS,
		ResourceLabels:           resourceLabels,
		RestrictLocalNode:        config.Attributes.Kubernetes.MetaRestrictLocalNode,
		ServiceNameTemplate:      templ,
	}, imetrics.NoopReporter{})

	ctxInfo.NodeMeta = metadata.NewNodeMetaWithDetectors(
		ctx,
		config.Attributes.HostID.Override,
		ctxInfo.K8sInformer,
		config.ResourceDetectors,
		config.Attributes.MetadataRetry,
	)

	ctxInfo.Metrics, err = internalMetrics(ctx, config, ctxInfo, promMgr)
	if err != nil {
		return nil, fmt.Errorf("can't create internal metrics: %w", err)
	}
	ctxInfo.K8sInformer.SetInternalMetrics(ctxInfo.Metrics)

	ctxInfo.DockerMetadata = docker.NewStore()
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		ctxInfo.DockerMetadata.Start(ctx)
	}

	if config.NameResolver != nil {
		ctxInfo.CloudMetaInventory = cloud.NewInventory(transform.CloudMetadataRefreshersWithConfig(
			ctx, &ctxInfo.NodeMeta, config.NameResolver, config.CloudMetadata,
		))
	}

	attributeGroups(config, ctxInfo)

	return ctxInfo, nil
}

func internalMetrics(
	ctx context.Context,
	config *obi.Config,
	ctxInfo *global.ContextInfo,
	promMgr *connector.PrometheusManager,
) (imetrics.Reporter, error) {
	switch {
	case config.InternalMetrics.MeterProvider != nil:
		slog.Debug("reporting internal metrics through the provided MeterProvider")
		return otel.NewInternalMetricsReporterWithProvider(ctx, config.InternalMetrics.MeterProvider, &config.InternalMetrics)
	case config.InternalMetrics.Exporter == imetrics.InternalMetricsExporterOTEL:
		slog.Debug("reporting internal metrics as OpenTelemetry")
		return otel.NewInternalMetricsReporter(ctx, ctxInfo, &config.OTELMetrics, &config.InternalMetrics)
	case config.InternalMetrics.Exporter == imetrics.InternalMetricsExporterPrometheus || config.InternalMetrics.Prometheus.Port != 0:
		slog.Debug("reporting internal metrics as Prometheus")
		metrics := imetrics.NewPrometheusReporter(&config.InternalMetrics, promMgr, nil)
		// Prometheus manager also has its own internal metrics, so we need to pass the imetrics reporter
		// TODO: remove this dependency cycle and let prommgr to create and return the PrometheusReporter
		promMgr.InstrumentWith(metrics)
		return metrics, nil
	default:
		slog.Debug("not reporting internal metrics")
		return imetrics.NoopReporter{}, nil
	}
}

// attributeGroups specifies, based in the provided configuration, which groups of attributes
// need to be enabled by default for the diverse metrics
func attributeGroups(config *obi.Config, ctxInfo *global.ContextInfo) {
	if ctxInfo.K8sInformer.IsKubeEnabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupKubernetes)
	} else if ctxInfo.DockerMetadata.IsEnabled(context.Background()) {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupContainer)
	}
	if config.Routes != nil {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupHTTPRoutes)
	}
	if config.NetworkFlows.Deduper == flowdef.DeduperNone {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetIfaceDirection)
	}
	if config.NetworkFlows.CIDRs.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetCIDR)
	}
	if config.NetworkFlows.GeoIP.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupNetGeoIP)
	}
	if config.Stats.CIDRs.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupStatsCIDR)
	}
	if config.Stats.GeoIP.Enabled() {
		ctxInfo.MetricAttributeGroups.Add(attributes.GroupStatsGeoIP)
	}
}
