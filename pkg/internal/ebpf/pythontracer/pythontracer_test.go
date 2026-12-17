// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pythontracer

import (
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestLoadSpecsConstants(t *testing.T) {
	cfg := &obi.Config{}
	cfg.EBPF.BpfDebug = true
	cfg.EBPF.WakeupLen = 500
	cfg.EBPF.MapsConfig.GlobalScaleFactor = -3
	tracer := New(cfg, bpfMetricsReporter{})

	bundles, err := tracer.LoadSpecs()
	require.NoError(t, err)
	require.Len(t, bundles, 1)
	assert.Same(t, &tracer.bpfObjects, bundles[0].Objects)

	for name := range bundles[0].Constants {
		assert.Contains(t, bundles[0].Spec.Variables, name)
	}
	assert.Equal(t, true, bundles[0].Constants["g_bpf_debug"])
	assert.Equal(t, true, bundles[0].Constants["ringbuf_metrics_enabled"])

	ebpfconvenience.SetupMapSizes(bundles[0].Spec, cfg.EBPF.MapsConfig.GlobalScaleFactor)
	loadedRingBufSize := bundles[0].Spec.Maps[BpfMapEvents].MaxEntries
	require.Equal(t, uint32(128<<10), loadedRingBufSize)
	assert.Equal(t, loadedRingBufSize/2, bundles[0].Constants["wakeup_data_bytes"])
}

// bpfMetricsReporter collects the BPF internal metrics, so it turns the ring buffer accounting on.
type bpfMetricsReporter struct{ imetrics.NoopReporter }

func (bpfMetricsReporter) BpfInternalMetricsScrapeInterval() time.Duration { return time.Second }

func TestPythonAsyncMapsScopePointersByProcess(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	const pythonAddrKeySize = uint32(unsafe.Sizeof(struct {
		PID  uint64
		Addr uint64
	}{}))

	for _, name := range []string{"python_context_task", "python_task_state"} {
		require.Contains(t, spec.Maps, name)
		assert.Equal(t, pythonAddrKeySize, spec.Maps[name].KeySize)
	}
}
