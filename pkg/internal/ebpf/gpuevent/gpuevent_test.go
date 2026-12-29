// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuevent

import (
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestRingbufMetrics(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	require.Contains(t, spec.Maps, "ringbuf_write_stats_storage")
	assert.Equal(t, ebpf.PerCPUArray, spec.Maps["ringbuf_write_stats_storage"].Type)
	assert.Equal(t, ebpfconvenience.PinInternal, spec.Maps["ringbuf_write_stats_storage"].Pinning)
}

func TestRingbufMetricsConstant(t *testing.T) {
	tracer := New(nil, &obi.Config{}, imetrics.NoopReporter{}, nil)
	assert.Equal(t, false, tracer.constants()["ringbuf_metrics_enabled"])

	tracer = New(nil, &obi.Config{}, struct{ imetrics.NoopReporter }{}, nil)
	assert.Equal(t, false, tracer.constants()["ringbuf_metrics_enabled"])

	tracer = New(nil, &obi.Config{}, bpfMetricsReporter{}, nil)
	assert.Equal(t, true, tracer.constants()["ringbuf_metrics_enabled"])
}

// bpfMetricsReporter collects the BPF internal metrics, so it turns the ring buffer accounting on.
type bpfMetricsReporter struct{ imetrics.NoopReporter }

func (bpfMetricsReporter) BpfInternalMetricsScrapeInterval() time.Duration { return time.Second }

func TestApplyDeviceIdentityRetainsNameOnlyObservation(t *testing.T) {
	const (
		pid   = app.PID(1234)
		index = uint32(7)
		model = "NVIDIA H20"
	)

	tracer := &Tracer{
		boundDevices: map[app.PID]deviceIndexes{},
		deviceModels: map[app.PID]map[uint32]string{
			pid: {index: model},
		},
	}
	span := request.Span{Pid: request.PidInfo{HostPID: pid}}

	tracer.applyDeviceIdentity(&span, BpfCudaDeviceT{
		Index: index,
		Known: 1,
	})

	assert.True(t, span.CudaDeviceKnown)
	assert.Equal(t, index, span.CudaDeviceIndex)
	assert.Empty(t, span.CudaDeviceUUID)
	assert.Equal(t, model, span.CudaDeviceModel)
}

// A process that NVML lists on one GPU gets its UUID when CUDA revealed none.
func TestApplyDeviceIdentityTakesTheGPUFromNVML(t *testing.T) {
	const cudaUUID = "bed26f36-a0eb-994e-a0a6-a8437e7ca751"

	tracer := &Tracer{
		boundDevices: map[app.PID]deviceIndexes{},
		deviceModels: map[app.PID]map[uint32]string{},
		gpuOf: func(hostPID uint32) string {
			return map[uint32]string{
				1234: "GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10",
				4321: "MIG-0c4b7f3e-5d2a-5e8f-9b1c-3a6d8e2f4b7a",
			}[hostPID]
		},
	}

	for _, tc := range []struct {
		name   string
		pid    app.PID
		device BpfCudaDeviceT
		uuid   string
		known  bool
	}{
		{name: "unknown device", pid: 1234, device: BpfCudaDeviceT{}, uuid: "4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10"},
		{name: "known index", pid: 1234, device: BpfCudaDeviceT{Index: 1, Known: 1}, uuid: "4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10", known: true},
		{
			name:   "UUID from CUDA",
			pid:    1234,
			device: BpfCudaDeviceT{Index: 1, Known: 1, Uuid: [16]uint8{0xbe, 0xd2, 0x6f, 0x36, 0xa0, 0xeb, 0x99, 0x4e, 0xa0, 0xa6, 0xa8, 0x43, 0x7e, 0x7c, 0xa7, 0x51}},
			uuid:   cudaUUID,
			known:  true,
		},
		{name: "no GPU in NVML", pid: 5678, device: BpfCudaDeviceT{}},
		{name: "MIG device", pid: 4321, device: BpfCudaDeviceT{}, uuid: "0c4b7f3e-5d2a-5e8f-9b1c-3a6d8e2f4b7a"},
		// NVML may not list the process on the second GPU yet.
		{name: "second device", pid: 1234, device: BpfCudaDeviceT{Index: 2, Known: 1}, known: true},
		{name: "unbound thread after a second device", pid: 1234, device: BpfCudaDeviceT{}},
	} {
		span := request.Span{Pid: request.PidInfo{HostPID: tc.pid}}
		tracer.applyDeviceIdentity(&span, tc.device)

		assert.Equal(t, tc.uuid, span.CudaDeviceUUID, tc.name)
		assert.Equal(t, tc.known, span.CudaDeviceKnown, tc.name)
	}
}

func TestApplyDeviceIdentityScopesModelToProcess(t *testing.T) {
	tracer := &Tracer{
		boundDevices: map[app.PID]deviceIndexes{},
		deviceModels: map[app.PID]map[uint32]string{
			1234: {7: "NVIDIA H20"},
		},
	}
	span := request.Span{Pid: request.PidInfo{HostPID: 5678}}

	tracer.applyDeviceIdentity(&span, BpfCudaDeviceT{
		Index: 7,
		Known: 1,
	})

	assert.Empty(t, span.CudaDeviceModel)
}

func TestBlockPIDDiscardsDeviceModelsBeforePIDReuse(t *testing.T) {
	const (
		pid   = app.PID(1234)
		index = uint32(7)
		model = "NVIDIA H20"
	)

	tracer := &Tracer{
		boundDevices: map[app.PID]deviceIndexes{},
		pidsFilter:   &ebpfcommon.IdentityPidsFilter{},
		deviceModels: map[app.PID]map[uint32]string{
			pid: {index: model},
		},
	}

	tracer.BlockPID(pid, 0)
	tracer.AllowPID(pid, 0, nil)

	span := request.Span{Pid: request.PidInfo{HostPID: pid}}
	tracer.applyDeviceIdentity(&span, BpfCudaDeviceT{
		Index: index,
		Known: 1,
	})

	assert.True(t, span.CudaDeviceKnown)
	assert.Empty(t, span.CudaDeviceModel)
	assert.NotContains(t, tracer.deviceModels, pid)
}
