// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package processevents_test

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"

	logdata "go.opentelemetry.io/collector/pdata/plog"

	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/docker"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/instrumenter"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

func TestProcessEventsAuditOnlyPipeline(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	root := exec.Command("/bin/sh", "-c", "while read line; do /bin/sh -c 'exit 7'; done")
	stdin, err := root.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, root.Start())
	t.Cleanup(func() { stdin.Close(); root.Process.Kill(); root.Wait() })
	cfg := obi.DefaultConfig
	cfg.ProcessEvents.Enabled = true
	cfg.Discovery.Instrument = services.GlobDefinitionCriteria{{
		Name: "audit-only", PIDs: []uint32{uint32(root.Process.Pid)},
	}}
	cfg.Discovery.MinProcessAge = 0
	cfg.Discovery.PollInterval = 10 * time.Millisecond
	cfg.ShutdownTimeout = 5 * time.Second
	cfg.CloudMetadata.DetectionEnabled = false
	cfg.Logs.BatchMaxSize, cfg.Logs.QueueSize, cfg.Logs.BatchTimeout = 1, 32, 10*time.Millisecond
	logs := make(chan logdata.Logs, 256)
	cfg.Logs.LogsExport = func(_ context.Context, batch logdata.Logs) error {
		logs <- batch
		return nil
	}
	require.False(t, cfg.ApplicationPipelineEnabled(false))
	info := &global.ContextInfo{
		Metrics:        imetrics.NoopReporter{},
		K8sInformer:    kube.NewMetadataProvider(kube.MetadataConfig{Enable: kubeflags.EnabledFalse}, imetrics.NoopReporter{}),
		DockerMetadata: docker.NewStore(),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	updater := discover.NewCriteriaUpdater(&cfg)
	go func() {
		done <- instrumenter.RunWithContextInfo(ctx, &cfg, info, instrumenter.WithCriteriaUpdater(updater))
	}()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	var stream io.Writer = stdin
	expectedParent := uint32(root.Process.Pid)
	for phase := range 2 {
		if phase == 1 {
			replacement := exec.Command("/bin/sh", "-c", "while read line; do /bin/sh -c 'exit 7'; done")
			replacementInput, err := replacement.StdinPipe()
			require.NoError(t, err)
			require.NoError(t, replacement.Start())
			t.Cleanup(func() { replacementInput.Close(); replacement.Process.Kill(); replacement.Wait() })
			next := cfg
			next.Discovery.Instrument = services.GlobDefinitionCriteria{{Name: "audit-only", PIDs: []uint32{uint32(replacement.Process.Pid)}}}
			updateCtx, stop := context.WithTimeout(ctx, time.Second)
			err = updater.Update(updateCtx, &next)
			stop()
			require.NoError(t, err)
			stream = replacementInput
			expectedParent = uint32(replacement.Process.Pid)
		}
		var execution, termination bool
		for !execution || !termination {
			select {
			case err := <-done:
				t.Fatalf("audit pipeline stopped: %v", err)
			case <-timeout.C:
				t.Fatal("audit-only pipeline emitted no complete exec/exit pair")
			case <-ticker.C:
				_, err := fmt.Fprintln(stream, "run")
				require.NoError(t, err)
			case batch := <-logs:
				for i := 0; i < batch.ResourceLogs().Len(); i++ {
					resource := batch.ResourceLogs().At(i)
					name, ok := resource.Resource().Attributes().Get("service.name")
					require.True(t, ok)
					require.Equal(t, "audit-only", name.Str())
					for j := 0; j < resource.ScopeLogs().Len(); j++ {
						records := resource.ScopeLogs().At(j).LogRecords()
						for k := 0; k < records.Len(); k++ {
							record := records.At(k)
							parent, ok := record.Attributes().Get("process.parent_pid")
							if !ok || uint32(parent.Int()) != expectedParent {
								continue
							}
							_, capturedArgs := record.Attributes().Get("process.command_args")
							require.False(t, capturedArgs)
							if record.EventName() == "obi.process.exec" {
								execution = true
							}
							if record.EventName() == "obi.process.exit" {
								code, ok := record.Attributes().Get("process.exit.code")
								require.True(t, ok)
								require.EqualValues(t, 7, code.Int())
								termination = true
							}
						}
					}
				}
			}
		}
	}
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("audit pipeline failed to drain")
	}
	require.Nil(t, info.AppO11y.EBPFEventContext, "process-only configuration must not initialize request capture")
}
