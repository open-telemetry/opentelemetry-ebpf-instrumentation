// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package processevents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export/otel"
	capture "go.opentelemetry.io/obi/pkg/internal/ebpf/processevents"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
	"go.opentelemetry.io/obi/pkg/processevents"
)

func Run(ctx context.Context, info *global.ContextInfo, cfg *obi.Config) error {
	if !cfg.ProcessEvents.Enabled {
		return nil
	}
	if info.ProcessEventTargetsInput == nil && info.CriteriaUpdates != nil {
		defer info.CriteriaUpdates.Stop()
	}
	if !cfg.Logs.Enabled() {
		return errors.New("process events require a logs exporter")
	}
	captureCtx, cancelCapture := context.WithCancel(ctx)
	defer cancelCapture()
	tracer := capture.New(cfg, info.Metrics)
	if err := tracer.Load(); err != nil {
		return fmt.Errorf("loading process audit capture: %w", err)
	}
	targets := msgh.QueueFromConfig[exec.ProcessEvent](cfg, info.Metrics, "processAuditTargets")
	targetInput := targets.Subscribe(msg.SubscriberName("processAuditSelection"))
	selection, err := discover.ProcessEventsSelection(captureCtx, cfg, info, targets)
	if err != nil {
		tracer.Close()
		return err
	}
	output := msgh.QueueFromConfig[[]processevents.Event](cfg, info.Metrics, "processAuditEvents")
	pipelineCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	exports := &swarm.Instancer{}
	exports.Add(otel.ProcessEventsReceiver(info, cfg.Logs, cfg.Attributes.Select, output))
	exporter, err := exports.Instance(pipelineCtx)
	if err != nil {
		tracer.Close()
		return err
	}
	exporter.Start(pipelineCtx, swarm.WithCancelTimeout(cfg.ShutdownTimeout))
	selection.Start(captureCtx, swarm.WithCancelTimeout(cfg.ShutdownTimeout))
	go swarms.ForEachInput(captureCtx, targetInput, slog.Debug, func(event exec.ProcessEvent) {
		if event.File == nil {
			return
		}
		var err error
		if event.Type == exec.ProcessEventCreated {
			err = tracer.Select(event.File)
		} else {
			err = tracer.Forget(event.File)
		}
		if err != nil {
			slog.Debug("process audit selection changed before capture", "pid", event.File.Pid(), "error", err)
		}
	})
	go tracer.Run(captureCtx, output)
	var runErr error
	select {
	case <-ctx.Done():
	case <-tracer.Done:
		runErr = errors.New("process audit capture stopped unexpectedly")
	case err := <-selection.Done():
		runErr = errors.Join(errors.New("process audit selection stopped"), err)
	case err := <-exporter.Done():
		runErr = errors.Join(errors.New("process audit export stopped"), err)
	}
	cancelCapture()
	wait := time.NewTimer(tracefs.EffectiveShutdownTimeout(cfg.ShutdownTimeout))
	defer wait.Stop()
	select {
	case <-tracer.Done:
	case <-wait.C:
		return errors.New("process audit capture shutdown timed out")
	}
	select {
	case err := <-exporter.Done():
		return errors.Join(runErr, err)
	case <-wait.C:
		return errors.New("process audit export shutdown timed out")
	}
}
