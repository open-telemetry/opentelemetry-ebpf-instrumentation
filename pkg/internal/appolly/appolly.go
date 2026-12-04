// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package appolly provides public access to eBPF application observability as a library
package appolly // import "go.opentelemetry.io/obi/pkg/internal/appolly"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/traces"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/exceptions"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	msg2 "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
	"go.opentelemetry.io/obi/pkg/transform"
)

var errShutdownTimeout = errors.New("graceful shutdown has timed out while waiting for eBPF tracers to finish")

const pipelineDrainGrace = time.Second

func log() *slog.Logger {
	return slog.With("component", "obi.Instrumenter")
}

// Instrumenter finds and instrument a service/process, and forwards the traces as
// configured by the user
type Instrumenter struct {
	config    *obi.Config
	ctxInfo   *global.ContextInfo
	tracersWg *sync.WaitGroup
	bp        *appolly.Instrumenter

	// tracesInput is used to communicate the found traces between the ProcessFinder and
	// the ProcessTracer.
	tracesInput       *msg.Queue[[]request.Span]
	processEventInput *msg.Queue[exec.ProcessEvent]
	peGraphBuilder    *swarm.Instancer

	// global data structures for all eBPF tracers
	ebpfEventContext *ebpfcommon.EBPFEventContext

	runtimeMetrics *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot]

	// dynamicSelector is the runtime PID set; from WithDynamicSelector or created in New. Finder preloads from config.
	dynamicSelector  *discover.DynamicSelector
	finishers        []finisher
	shutdownDeadline time.Time

	pipelineCtx    context.Context
	cancelPipeline context.CancelFunc
	drains         *shutdown.Drains
}

type finisher struct {
	name string
	done <-chan error
}

// New Instrumenter, given a Config
func New(ctx context.Context, ctxInfo *global.ContextInfo, config *obi.Config) (*Instrumenter, error) {
	return NewWithProtocolMetricSelection(ctx, ctxInfo, config, nil)
}

func NewWithProtocolMetricSelection(ctx context.Context, ctxInfo *global.ContextInfo, config *obi.Config, selection *instrumentations.InstrumentationSelection) (*Instrumenter, error) {
	setupFeatureContextInfo(ctx, ctxInfo, config)

	tracesInput := msg2.QueueFromConfig[[]request.Span](config, ctxInfo.Metrics, "tracesInput")

	swi := &swarm.Instancer{}

	processEventsInput := msg2.QueueFromConfig[exec.ProcessEvent](config, ctxInfo.Metrics, "processEventsInput")
	processEventsHostDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config, ctxInfo.Metrics, "processEventsHostDecorated")

	swi.Add(traces.HostProcessEventDecoratorProvider(
		&config.Attributes.InstanceID,
		processEventsInput,
		processEventsHostDecorated,
	), swarm.WithID("HostProcessEventDecoratorProvider"))

	processEventsKubeDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config, ctxInfo.Metrics, "processEventsKubeDecorated")
	swi.Add(transform.KubeProcessEventDecoratorProviderWithMetadataProvider(
		&metadata.MetadataProvider{
			K8sInformer:         ctxInfo.K8sInformer,
			DetectedClusterName: ctxInfo.NodeMeta.KubernetesClusterName,
			ResourceDetectors:   config.ResourceDetectors,
		},
		&config.Attributes.Kubernetes,
		processEventsHostDecorated,
		processEventsKubeDecorated,
	), swarm.WithID("KubeProcessEventDecoratorProvider"))

	processEventsDockerDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config, ctxInfo.Metrics, "processEventsDockerDecorated")
	swi.Add(transform.DockerProcessEventDecoratorProvider(
		ctxInfo,
		processEventsKubeDecorated,
		processEventsDockerDecorated,
	), swarm.WithID("DockerProcessEventDecorator"))

	processEventCloudDecorated := msg2.QueueFromConfig[exec.ProcessEvent](config, ctxInfo.Metrics, "processEventsECSDecorated")
	swi.Add(transform.CloudProcessEventDecoratorProviderWithConfig(
		ctxInfo, config.NameResolver, processEventsDockerDecorated, processEventCloudDecorated,
	), swarm.WithID("CloudProcessEventDecorator"))

	runtimeMetrics := newRuntimeMetricsQueue(config, ctxInfo.Metrics)
	ebpfEventContext := ebpfcommon.NewEBPFEventContext()
	ebpfEventContext.Instrumentations = config.InstrumentationSelection()
	if config.ExceptionsEnabled() && config.Logs.Enabled() {
		if ctxInfo.ExceptionInput == nil {
			ctxInfo.ExceptionInput = msg2.QueueFromConfig[[]exceptions.Event](config, ctxInfo.Metrics, "exceptions")
		}
		ebpfEventContext.ExceptionInput = ctxInfo.ExceptionInput
	}
	ctxInfo.AppO11y.EBPFEventContext = ebpfEventContext

	pipelineCtx, cancelPipeline := context.WithCancel(context.WithoutCancel(ctx))
	bp, err := appolly.BuildWithProtocolMetricSelection(pipelineCtx, config, ctxInfo, tracesInput, processEventCloudDecorated, runtimeMetrics, selection)
	if err != nil {
		cancelPipeline()
		return nil, fmt.Errorf("can't instantiate instrumentation pipeline: %w", err)
	}

	sel, _ := ctxInfo.DynamicSelector.(*discover.DynamicSelector)
	// When sel is nil, finder gets nil: config target_pids are used as static criteria (FindingCriteria(cfg, false)).
	if sel != nil {
		sel.SetOnFileInfoUpdated(func(fi *exec.FileInfo) {
			processEventsInput.SendCtx(ctx, exec.ProcessEvent{Type: exec.ProcessEventCreated, File: fi})
		})
	}
	instr := &Instrumenter{
		config:            config,
		ctxInfo:           ctxInfo,
		tracersWg:         &sync.WaitGroup{},
		tracesInput:       tracesInput,
		processEventInput: processEventsInput,
		bp:                bp,
		peGraphBuilder:    swi,
		ebpfEventContext:  ebpfEventContext,
		runtimeMetrics:    runtimeMetrics,
		dynamicSelector:   sel,
		pipelineCtx:       pipelineCtx,
		cancelPipeline:    cancelPipeline,
		drains:            shutdown.NewDrains(),
	}
	return instr, nil
}

func newRuntimeMetricsQueue(config *obi.Config, metrics imetrics.Reporter) *msg.Queue[[]runtimemetrics.RuntimeMetricSnapshot] {
	jointMetricsConfig := appolly.JoinMetricsConfig(config)
	runtimeMetricsEnabled := runtimemetrics.EnabledFeatures(jointMetricsConfig.Features)

	if !runtimeMetricsEnabled.Any() ||
		!jointMetricsConfig.Features.AnyAppO11yMetric() ||
		(!config.OTELMetrics.EndpointEnabled() && !config.Prometheus.EndpointEnabled()) {
		return nil
	}

	return msg2.QueueFromConfig[[]runtimemetrics.RuntimeMetricSnapshot](config, metrics, "runtimeMetrics")
}

// FindAndInstrument searches in background for any new executable matching the
// selection criteria.
// Returns a channel that is closed when the Instrumenter completed all its tasks.
// This is: when the context is cancelled, it has unloaded all the eBPF probes.
func (i *Instrumenter) FindAndInstrument(ctx context.Context) error {
	finder := discover.NewProcessFinder(i.config, i.ctxInfo, i.tracesInput, i.runtimeMetrics, i.ebpfEventContext)
	opts := []discover.ProcessFinderStartOpt{
		discover.WithDynamicSelector(i.dynamicSelector),
	}
	processEvents, err := finder.Start(ctx, opts...)
	if err != nil {
		i.cancelPipeline()
		return fmt.Errorf("couldn't start Process Finder: %w", err)
	}

	// In the background process any process found events and annotate them with
	// the Host or Kubernetes metadata
	if err := i.startProcessEventsPipeline(); err != nil {
		i.cancelPipeline()
		return err
	}

	// registers resources that must be done before exiting OBI
	i.finishers = append(i.finishers, finisher{name: "process finder", done: finder.Done()})

	// In background, listen indefinitely for each new process and run its
	// associated ebpf.ProcessTracer once it is found.
	go i.instrumentedEventLoop(shutdown.WithDrains(ctx, i.drains), processEvents)

	return nil
}

func (i *Instrumenter) WaitUntilFinished() error {
	shutDownTimeout := i.shutdownTimeout()
	for _, f := range i.finishers {
		select {
		case <-shutDownTimeout:
			return fmt.Errorf("timed out waiting for finisher %s to finish", f.name)
		case err := <-f.done:
			if err != nil {
				return fmt.Errorf("node %q couldn't finish: %w", f.name, err)
			}
		}
	}
	return nil
}

func (i *Instrumenter) instrumentedEventLoop(ctx context.Context, processEvents <-chan discover.Event[*ebpf.Instrumentable]) {
	log := log()
	swarms.ForEachInput(ctx, processEvents, log.Debug, func(ev discover.Event[*ebpf.Instrumentable]) {
		switch ev.Type {
		case discover.EventCreated:
			pt := ev.Obj
			log.Debug("running tracer for new process",
				"inode", pt.FileInfo.Ino(), "pid", pt.FileInfo.Pid(), "exec", pt.FileInfo.CmdExePath())
			if pt.Tracer != nil {
				i.tracersWg.Go(func() {
					pt.Tracer.Run(ctx, i.ebpfEventContext, i.tracesInput)
				})
			}
			i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventCreated, File: pt.FileInfo})
		case discover.EventDeleted:
			dp := ev.Obj
			log.Debug("stopping ProcessTracer because there are no more instances of such process",
				"inode", dp.FileInfo.Ino(), "pid", dp.FileInfo.Pid(), "exec", dp.FileInfo.CmdExePath())
			if dp.Tracer != nil {
				dp.Tracer.UnlinkExecutable(dp.FileInfo, dp.ExecutableGeneration)
			}
			i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: dp.FileInfo})
		case discover.EventInstanceDeleted:
			i.handleAndDispatchProcessEvent(exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: ev.Obj.FileInfo})
		default:
			log.Error("BUG ALERT! unknown event type", "type", ev.Type)
		}
	})
}

// ReadAndForward keeps listening for traces in the BPF map, then reads,
// processes and forwards them
func (i *Instrumenter) ReadAndForward(ctx context.Context) error {
	log := log()
	log.Debug("creating instrumentation pipeline")

	log.Info("Starting main node")

	i.finishers = append(i.finishers, finisher{
		name: "Instrumenter Pipeline",
		done: i.bp.Start(i.pipelineCtx),
	})
	<-ctx.Done()

	log.Info("exiting auto-instrumenter")
	i.shutdownDeadline = time.Now().Add(tracefs.EffectiveShutdownTimeout(i.config.ShutdownTimeout))

	go i.cancelPipelineAfterDrain()

	if err := i.stop(i.tracersStopped()); err != nil {
		return fmt.Errorf("failed to stop auto-instrumenter: %w", err)
	}

	return nil
}

func (i *Instrumenter) shutdownTimeout() <-chan time.Time {
	if i.shutdownDeadline.IsZero() {
		return time.After(tracefs.EffectiveShutdownTimeout(i.config.ShutdownTimeout))
	}
	return time.After(time.Until(i.shutdownDeadline))
}

func (i *Instrumenter) tracersStopped() <-chan struct{} {
	log := log()

	stopped := make(chan struct{})
	go func() {
		log.Debug("stopped searching for new processes to instrument. Waiting for the eBPF tracers to be unloaded")
		i.tracersWg.Wait()
		close(stopped)
		log.Debug("tracers unloaded, exiting FindAndInstrument")
	}()
	return stopped
}

func (i *Instrumenter) cancelPipelineAfterDrain() {
	defer i.cancelPipeline()

	i.drains.WaitSettled(pipelineDrainGrace, time.After(time.Until(i.shutdownDeadline)/2))
}

func (i *Instrumenter) stop(tracersStopped <-chan struct{}) error {
	select {
	case <-i.shutdownTimeout():
		return errShutdownTimeout
	case <-tracersStopped:
		return nil
	}
}

func (i *Instrumenter) handleAndDispatchProcessEvent(pe exec.ProcessEvent) {
	if pe.Type == exec.ProcessEventTerminated && pe.File != nil {
		if serviceFile := pe.ServiceFile(); serviceFile != nil {
			if final, ok := serviceFile.TakePythonRuntimeMetricFinal(pe.File.Pid()); ok {
				pe.FinalPythonRuntimeMetrics = append(pe.FinalPythonRuntimeMetrics, final)
			}
		}
	}
	i.processEventInput.Send(pe)
}

func setupFeatureContextInfo(ctx context.Context, ctxInfo *global.ContextInfo, config *obi.Config) {
	ctxInfo.AppO11y.ReportRoutes = config.Routes != nil
	setupKubernetes(ctx, ctxInfo)
}

// setupKubernetes sets up common Kubernetes database and API clients that need to be accessed
// from different stages in the OBI pipeline
func setupKubernetes(ctx context.Context, ctxInfo *global.ContextInfo) {
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		return
	}

	if err := refreshK8sInformerCache(ctx, ctxInfo); err != nil {
		slog.Error("can't init Kubernetes informer. You can't setup Kubernetes discovery and your"+
			" traces won't be decorated with Kubernetes metadata", "error", err)
		ctxInfo.K8sInformer.ForceDisable()
		// Kubernetes turned out to be unavailable, so Docker becomes the fallback for
		// container metadata. Start its event watcher now: BuildCommonContextInfo skipped
		// it earlier because Kubernetes was still considered enabled at that point.
		ctxInfo.DockerMetadata.Start(ctx)
		return
	}
}

func refreshK8sInformerCache(ctx context.Context, ctxInfo *global.ContextInfo) error {
	// force the cache to be populated and cached
	_, err := ctxInfo.K8sInformer.Get(ctx)
	return err
}

func (i *Instrumenter) startProcessEventsPipeline() error {
	graph, err := i.peGraphBuilder.Instance(i.pipelineCtx)
	if err != nil {
		return fmt.Errorf("couldn't start Process Event pipeline: %w", err)
	}
	graph.Start(i.pipelineCtx, swarm.WithCancelTimeout(i.config.ShutdownTimeout))
	i.finishers = append(i.finishers, finisher{name: "process instrumenter", done: graph.Done()})
	return nil
}
