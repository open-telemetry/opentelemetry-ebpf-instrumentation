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
