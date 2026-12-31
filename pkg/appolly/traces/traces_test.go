// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package traces

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestHostProcessEventDecoratorServiceSourceInstance(t *testing.T) {
	tests := []struct {
		name     string
		instance string
		want     string
	}{
		{name: "worker processed before its parent", want: "host:100"},
		{name: "already decorated parent is kept", instance: "ns.pod.container", want: "ns.pod.container"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(1))
			out := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(1))
			events := out.Subscribe()
			run, err := HostProcessEventDecoratorProvider(
				&config.InstanceIDConfig{OverrideHostname: "host"}, in, out,
			)(t.Context())
			require.NoError(t, err)
			go run(t.Context())

			parent := exec.New(exec.Init{Pid: 100})
			parent.SetHostNameInstance("", tt.instance)
			worker := exec.New(exec.Init{Pid: 101, Ppid: 100})
			worker.SetRuntimeMetricServiceSource(parent)

			in.Send(exec.ProcessEvent{Type: exec.ProcessEventCreated, File: worker})
			pe := <-events

			assert.Equal(t, "host:101", pe.File.ServiceAttrs().UID.Instance)
			assert.Equal(t, tt.want, pe.ServiceFile().ServiceAttrs().UID.Instance)
		})
	}
}
