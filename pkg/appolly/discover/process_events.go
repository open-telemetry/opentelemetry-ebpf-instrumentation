// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover // import "go.opentelemetry.io/obi/pkg/appolly/discover"

import (
	"context"
	"log/slog"
	"slices"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/traces"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
	"go.opentelemetry.io/obi/pkg/transform"
)

// ProcessEventsSelection reuses discovery and metadata components without loading application instrumentation.
func ProcessEventsSelection(ctx context.Context, cfg *obi.Config, info *global.ContextInfo, output *msg.Queue[exec.ProcessEvent]) (*swarm.Runner, error) {
	scoped := *cfg
	scoped.Discovery = cfg.Discovery
	scoped.Discovery.Instrument = slices.Clone(cfg.Discovery.Instrument)
	scoped.Discovery.Services = slices.Clone(cfg.Discovery.Services)
	scoped.EBPF.LogEnricher.Services = nil
	scoped.Routes = nil
	criteria := FindingCriteria(&scoped)
	graph := &swarm.Instancer{}
	raw := msgh.QueueFromConfig[exec.ProcessEvent](cfg, info.Metrics, "auditRawTargets")
	if info.ProcessEventTargetsInput != nil {
		graph.Add(swarm.DirectInstance(func(ctx context.Context) {
			defer raw.Close()
			swarms.ForEachInput(ctx, info.ProcessEventTargetsInput, slog.Debug, func(event exec.ProcessEvent) {
				raw.SendCtx(ctx, event)
			})
		}))
	} else {
		updates := info.CriteriaUpdates
		if updates != nil {
			criteria, _ = updates.Current()
		}
		processes := msgh.QueueFromConfig[[]Event[ProcessAttrs]](cfg, info.Metrics, "auditDiscovery")
		graph.Add(swarm.DirectInstance(ProcessWatcherWithCriteriaUpdates(&scoped, ebpfcommon.NewEBPFEventContext(), processes, criteria, ProcessWatcherRescan{}, updates)))
		kubeEvents := msgh.QueueFromConfig[[]Event[ProcessAttrs]](cfg, info.Metrics, "auditKubeSelection")
		graph.Add(WatcherKubeEnricherProvider(info.K8sInformer, processes, kubeEvents))
		docker := msgh.QueueFromConfig[[]Event[ProcessAttrs]](cfg, info.Metrics, "auditDockerSelection")
		graph.Add(DockerDiscoveryDecoratorProvider(info.K8sInformer, info.DockerMetadata, kubeEvents, docker))
		language := msgh.QueueFromConfig[[]Event[ProcessAttrs]](cfg, info.Metrics, "auditLanguageSelection")
		graph.Add(LanguageDecoratorProvider(&scoped, docker, language))
		matches := msgh.QueueFromConfig[[]Event[ProcessMatch]](cfg, info.Metrics, "auditMatchedProcesses")
		graph.Add(criteriaMatcherProvider(&scoped, language, matches, criteria, nil, updates))
		graph.Add(processEventsTargetsProvider(&scoped, matches, raw))
	}

	registered := msgh.QueueFromConfig[exec.ProcessEvent](cfg, info.Metrics, "auditRegisteredTargets")
	graph.Add(processEventRegistrationProvider(info.K8sInformer, raw, registered))
	host := msgh.QueueFromConfig[exec.ProcessEvent](cfg, info.Metrics, "auditHostTargets")
	graph.Add(traces.HostProcessEventDecoratorProvider(&cfg.Attributes.InstanceID, registered, host))
	kubeTargets := msgh.QueueFromConfig[exec.ProcessEvent](cfg, info.Metrics, "auditKubeTargets")
	graph.Add(transform.KubeProcessEventDecoratorProviderWithMetadataProvider(
		&metadata.MetadataProvider{K8sInformer: info.K8sInformer, CloudMetadata: cfg.CloudMetadata},
		&cfg.Attributes.Kubernetes, host, kubeTargets))
	graph.Add(transform.DockerProcessEventDecoratorProvider(info, kubeTargets, output))
	return graph.Instance(ctx)
}

func processEventRegistrationProvider(provider kubeMetadataProvider, input, output *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !provider.IsKubeEnabled() {
			return swarm.Bypass(input, output)
		}
		store, err := provider.Get(ctx)
		if err != nil {
			return nil, err
		}
		subscription := input.Subscribe()
		return func(ctx context.Context) {
			defer output.Close()
			swarms.ForEachInput(ctx, subscription, slog.Debug, func(event exec.ProcessEvent) {
				if event.Type == exec.ProcessEventCreated {
					store.AddProcess(event.File.Pid())
				}
				output.SendCtx(ctx, event)
			})
		}, nil
	}
}

func processEventsTargetsProvider(cfg *obi.Config, matches *msg.Queue[[]Event[ProcessMatch]], output *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	input := matches.Subscribe(msg.SubscriberName("auditTargets"))
	return swarm.DirectInstance(func(ctx context.Context) {
		defer output.Close()
		ty := &typer{cfg: cfg}
		swarms.ForEachInput(ctx, input, slog.Debug, func(batch []Event[ProcessMatch]) {
			for _, match := range batch {
				if target, ok := processEventTarget(ty, match); ok {
					output.SendCtx(ctx, target)
				}
			}
		})
	})
}

var processEventNamespace = procs.FindNamespace

func processEventTarget(ty *typer, match Event[ProcessMatch]) (exec.ProcessEvent, bool) {
	if !ty.cfg.ProcessEvents.Enabled || match.Type == EventUpdated {
		return exec.ProcessEvent{}, false
	}
	process := match.Obj.Process
	if match.Obj.StartTime == 0 && process.Pid != 1 {
		return exec.ProcessEvent{}, false
	}
	service := ty.makeServiceAttrs(&match.Obj)
	if !service.ExportModes.CanExportLogs() {
		return exec.ProcessEvent{}, false
	}
	kind := exec.ProcessEventCreated
	var namespace uint32
	if match.Type == EventDeleted || match.Type == EventExecutableReplaced {
		kind = exec.ProcessEventTerminated
	} else {
		var err error
		namespace, err = processEventNamespace(process.Pid)
		if err != nil {
			return exec.ProcessEvent{}, false
		}
	}
	file := exec.New(exec.Init{
		Pid: process.Pid, Ppid: process.PPid, StartTime: match.Obj.StartTime, Ns: namespace,
		CmdExePath: process.ExePath, Service: service,
	})
	file.ApplyServiceDefaults(svc.InstrumentableGeneric)
	return exec.ProcessEvent{Type: kind, File: file}, true
}
