// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const testPID app.PID = 4242

func processEvent(eventType exec.ProcessEventType, startTime uint64, service svc.Attrs) exec.ProcessEvent {
	file := exec.New(exec.Init{Service: service, CmdExePath: "/usr/bin/trainer", Pid: testPID, StartTime: startTime})

	return exec.ProcessEvent{Type: eventType, File: file}
}

func TestProcesses(t *testing.T) {
	service := svc.Attrs{
		UID:      svc.UID{Name: "training", Namespace: "ml"},
		Metadata: map[attr.Name]string{attr.K8sPodName: "trainer-0"},
	}

	processes := NewProcesses()
	assert.Nil(t, processes.Get(uint32(testPID)))

	processes.update(processEvent(exec.ProcessEventCreated, 100, service))
	process := processes.Get(uint32(testPID))
	require.NotNil(t, process)
	assert.Equal(t, &Process{
		PID:            uint32(testPID),
		ExecutableName: "trainer",
		Service:        service.UID,
		Metadata:       service.Metadata,
	}, process)

	// A late termination of an earlier process must not remove the one that reused its PID.
	processes.update(processEvent(exec.ProcessEventTerminated, 50, service))
	assert.NotNil(t, processes.Get(uint32(testPID)))

	processes.update(processEvent(exec.ProcessEventTerminated, 100, service))
	assert.Nil(t, processes.Get(uint32(testPID)))
}

func TestProcessesSkipServicesThatExportNoMetrics(t *testing.T) {
	processes := NewProcesses()
	processes.update(processEvent(exec.ProcessEventCreated, 100, svc.Attrs{}))
	require.NotNil(t, processes.Get(uint32(testPID)))

	tracesOnly := svc.Attrs{ExportModes: services.NewExportModes()}
	tracesOnly.ExportModes.AllowTraces()
	processes.update(processEvent(exec.ProcessEventCreated, 100, tracesOnly))
	assert.Nil(t, processes.Get(uint32(testPID)))
}

func TestProcessesIgnoreTheLateCreationOfAnEarlierProcess(t *testing.T) {
	service := svc.Attrs{UID: svc.UID{Name: "training", Namespace: "ml"}}

	processes := NewProcesses()
	processes.update(processEvent(exec.ProcessEventCreated, 100, service))

	earlier := svc.Attrs{UID: svc.UID{Name: "earlier"}, ExportModes: services.NewExportModes()}
	earlier.ExportModes.AllowTraces()
	processes.update(processEvent(exec.ProcessEventCreated, 50, earlier))

	process := processes.Get(uint32(testPID))
	require.NotNil(t, process)
	assert.Equal(t, service.UID, process.Service)
}

// A worker that inherits the service of an ancestor must report the service of
// that ancestor, which is what decides whether its metrics are exported.
func TestProcessesFollowTheServiceOfAnAncestor(t *testing.T) {
	owner := exec.New(exec.Init{
		Service:    svc.Attrs{UID: svc.UID{Name: "training", Namespace: "ml"}},
		CmdExePath: "/usr/bin/python",
		Pid:        4000,
	})

	event := processEvent(exec.ProcessEventCreated, 100, svc.Attrs{UID: svc.UID{Name: "unnamed"}})
	event.File.SetRuntimeMetricServiceSource(owner)

	processes := NewProcesses()
	processes.update(event)

	process := processes.Get(uint32(testPID))
	require.NotNil(t, process)
	assert.Equal(t, svc.UID{Name: "training", Namespace: "ml"}, process.Service)
	// The process is still reported by its own PID and executable.
	assert.Equal(t, uint32(testPID), process.PID)
	assert.Equal(t, "trainer", process.ExecutableName)
}

// The pipeline decorates the file of a process after OBI discovered it, for
// example when Kubernetes reports its pod late.
func TestProcessesReportMetadataThatArrivesLate(t *testing.T) {
	event := processEvent(exec.ProcessEventCreated, 100, svc.Attrs{UID: svc.UID{Name: "training"}})

	processes := NewProcesses()
	processes.update(event)
	assert.Empty(t, processes.Get(uint32(testPID)).Metadata)

	event.File.SetMetadata(map[attr.Name]string{attr.K8sPodName: "trainer-0"})
	assert.Equal(t, map[attr.Name]string{attr.K8sPodName: "trainer-0"}, processes.Get(uint32(testPID)).Metadata)
}

func TestProcessesWithoutTracker(t *testing.T) {
	var processes *Processes
	assert.Nil(t, processes.Get(4242))
}

// A process gets the GPU that NVML lists it on only when that GPU is the only
// one, and not a MIG device. Each sample replaces the GPUs of the previous one.
func TestProcessesGPU(t *testing.T) {
	processes := NewProcesses()
	assert.Empty(t, processes.GPU(1))

	listed := func(pids ...uint32) []sample.Process {
		var out []sample.Process
		for _, pid := range pids {
			out = append(out, sample.Process{PID: pid})
		}
		return out
	}
	processes.UpdateGPUs(&sample.Sample{Devices: []sample.Device{
		{UUID: "GPU-a", Processes: listed(1, 2)},
		{UUID: "GPU-b", Processes: listed(2, 3)},
		{UUID: "GPU-c"},
		{UUID: "MIG-d", Parent: "GPU-c", Processes: listed(4)},
	}})

	assert.Equal(t, "GPU-a", processes.GPU(1))
	assert.Empty(t, processes.GPU(2), "on two GPUs")
	assert.Equal(t, "GPU-b", processes.GPU(3))
	assert.Equal(t, "MIG-d", processes.GPU(4))

	processes.UpdateGPUs(&sample.Sample{})
	assert.Empty(t, processes.GPU(1))

	var untracked *Processes
	untracked.UpdateGPUs(&sample.Sample{Devices: []sample.Device{{UUID: "GPU-a", Processes: listed(1)}}})
	assert.Empty(t, untracked.GPU(1))
}
