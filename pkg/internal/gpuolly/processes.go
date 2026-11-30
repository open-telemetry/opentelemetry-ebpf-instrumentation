// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly // import "go.opentelemetry.io/obi/pkg/internal/gpuolly"

import (
	"context"
	"sync"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

// Processes tracks the processes that OBI instruments and exports metrics for.
type Processes struct {
	mu    sync.RWMutex
	byPID map[app.PID]trackedProcess
}

type trackedProcess struct {
	startTime uint64
	process   *Process
}

func NewProcesses() *Processes {
	return &Processes{byPID: map[app.PID]trackedProcess{}}
}

// Get returns nil for a process that is not tracked.
func (p *Processes) Get(pid uint32) *Process {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.byPID[app.PID(pid)].process
}

func (p *Processes) update(event exec.ProcessEvent) {
	if event.File == nil {
		return
	}
	pid, startTime := event.File.Pid(), event.File.StartTime()

	p.mu.Lock()
	defer p.mu.Unlock()

	switch event.Type {
	case exec.ProcessEventCreated:
		service := event.File.ServiceAttrs()
		if !service.ExportModes.CanExportMetrics() {
			delete(p.byPID, pid)
			return
		}

		p.byPID[pid] = trackedProcess{startTime: startTime, process: &Process{
			PID:            uint32(pid),
			ExecutableName: event.File.ExecutableName(),
			Service:        service.UID,
			Metadata:       service.Metadata,
		}}
	case exec.ProcessEventTerminated:
		// A late termination of an earlier process must not remove the one that reused its PID.
		if tracked, ok := p.byPID[pid]; ok && tracked.startTime == startTime {
			delete(p.byPID, pid)
		}
	}
}

// Track keeps processes up to date with the events of the instrumented processes.
func Track(processes *Processes, events *msg.Queue[exec.ProcessEvent]) swarm.InstanceFunc {
	return func(context.Context) (swarm.RunFunc, error) {
		in := events.Subscribe(msg.SubscriberName("gpuolly.Track"))

		return func(ctx context.Context) {
			swarms.ForEachInput(ctx, in, nil, processes.update)
		}, nil
	}
}
