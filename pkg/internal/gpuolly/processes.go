// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly // import "go.opentelemetry.io/obi/pkg/internal/gpuolly"

import (
	"context"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

// Processes tracks the processes that OBI instruments and exports metrics for,
// and the GPU that NVML lists each process of the host on.
type Processes struct {
	mu    sync.RWMutex
	byPID map[app.PID]trackedProcess

	// gpus maps the host PID of each process that NVML lists on exactly one
	// GPU or MIG device to the UUID of that device.
	gpus atomic.Pointer[map[uint32]string]
}

type trackedProcess struct {
	startTime      uint64
	executableName string
	// service is the file whose attributes describe the process. The pipeline
	// keeps them up to date, so the metadata of a pod that Kubernetes reports
	// late reaches the metrics of a process that was tracked before it.
	service *exec.FileInfo
}

func NewProcesses() *Processes {
	return &Processes{byPID: map[app.PID]trackedProcess{}}
}

// Get returns nil for a process that is not tracked.
func (p *Processes) Get(pid uint32) *Process {
	if p == nil {
		return nil
	}

	p.mu.RLock()
	tracked, ok := p.byPID[app.PID(pid)]
	p.mu.RUnlock()

	if !ok {
		return nil
	}

	service := tracked.service.ServiceAttrs()

	return &Process{
		PID:            pid,
		ExecutableName: tracked.executableName,
		Service:        service.UID,
		Metadata:       service.Metadata,
	}
}

// UpdateGPUs replaces the GPUs of the processes with those that a sample of
// the NVML helper lists. A process on several devices gets none: which of
// them a CUDA call ran on cannot be told from NVML. A CUDA process can use one
// MIG device at most, so one listed on a MIG device runs its calls there.
func (p *Processes) UpdateGPUs(s *sample.Sample) {
	if p == nil {
		return
	}

	gpus := map[uint32]string{}
	ambiguous := map[uint32]bool{}
	for _, dev := range s.Devices {
		for _, process := range dev.Processes {
			if _, listed := gpus[process.PID]; listed {
				ambiguous[process.PID] = true
			}
			gpus[process.PID] = dev.UUID
		}
	}
	for pid := range ambiguous {
		delete(gpus, pid)
	}

	p.gpus.Store(&gpus)
}

// GPU returns the UUID of the only GPU or MIG device that NVML listed the
// process on in the latest sample, or "" when it listed none or several.
func (p *Processes) GPU(hostPID uint32) string {
	if p == nil {
		return ""
	}

	gpus := p.gpus.Load()
	if gpus == nil {
		return ""
	}

	return (*gpus)[hostPID]
}

func (p *Processes) update(event exec.ProcessEvent) {
	if event.File == nil {
		return
	}
	pid, startTime := event.File.Pid(), event.File.StartTime()

	p.mu.Lock()
	defer p.mu.Unlock()

	tracked, isTracked := p.byPID[pid]

	switch event.Type {
	case exec.ProcessEventCreated:
		// A late creation of an earlier process must not replace or remove the one that reused its PID.
		if isTracked && tracked.startTime > startTime {
			return
		}

		// A worker that inherits the service of an ancestor, such as a Python
		// worker, reports the attributes of that ancestor, as the other
		// metric exporters do.
		service := event.ServiceFile()
		if !service.ServiceAttrs().ExportModes.CanExportMetrics() {
			delete(p.byPID, pid)
			return
		}

		p.byPID[pid] = trackedProcess{
			startTime:      startTime,
			executableName: event.File.ExecutableName(),
			service:        service,
		}
	case exec.ProcessEventTerminated:
		// A late termination of an earlier process must not remove the one that reused its PID.
		if isTracked && tracked.startTime == startTime {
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
