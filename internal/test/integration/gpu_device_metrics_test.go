// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
)

// gpuDeviceMetricsExpected are the GPU device and process series, in the
// Prometheus form the collector exports. The fixture NVML library reports all
// but hw.fan.speed, which only the fake amdgpu card in sysfs reports.
var gpuDeviceMetricsExpected = []string{
	"hw_energy_joules_total",
	"hw_errors_total",
	"hw_fan_speed_rpm",
	"hw_fan_speed_ratio",
	"hw_gpu_clock_throttled",
	"hw_gpu_memory_controller_utilization_ratio",
	"hw_gpu_memory_limit_bytes",
	"hw_gpu_memory_remapped_rows",
	"hw_gpu_memory_reserved_bytes",
	"hw_gpu_memory_retired_pages",
	"hw_gpu_memory_usage_bytes",
	"hw_gpu_memory_utilization_ratio",
	"hw_gpu_speed_hertz",
	"hw_gpu_uninstrumented_memory_usage_bytes",
	"hw_gpu_uninstrumented_utilization_ratio",
	"hw_gpu_utilization_ratio",
	"hw_gpu_xid_errors_total",
	"hw_power_watts",
	"hw_power_limit_watts",
	"hw_status",
	"hw_temperature_celsius",
	"hw_temperature_limit_celsius",
	"process_gpu_memory_usage_bytes",
	"process_gpu_utilization_ratio",
	// The MIG device of the second GPU of the fixture.
	`hw_gpu_memory_usage_bytes{hw_id="MIG-fixture",hw_parent="GPU-fixture-mig"}`,
	`hw_gpu_xid_errors_total{hw_id="MIG-fixture",hw_gpu_xid_code="43"}`,
	`process_gpu_memory_usage_bytes{hw_id="MIG-fixture"}`,
}

// TestGPUDeviceMetrics reports the GPU device metrics without a GPU. OBI shares
// the PID namespace of the target, so the NVML helper loads the fixture
// libnvidia-ml.so.1 from the target's filesystem, and the fixture reports the
// target as the process running on the GPU. Weaver live-checks the surface
// against the registry in enforce mode.
func TestGPUDeviceMetrics(t *testing.T) {
	compose, err := docker.ComposeSuite("docker-compose-gpu-devices.yml", path.Join(pathOutput, "test-suite-gpu-devices.log"))
	require.NoError(t, err)
	require.NoError(t, compose.Up())

	// Cleanups run LIFO: register compose.Close() first so it runs LAST, after
	// runWeaverValidation has stopped the still-running weaver container.
	t.Cleanup(func() { require.NoError(t, compose.Close()) })
	t.Cleanup(func() { runWeaverValidation(t) })

	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, name := range gpuDeviceMetricsExpected {
			results, err := pq.Query(name)
			if !assert.NoError(ct, err, "querying %s", name) {
				continue
			}
			assert.NotEmptyf(ct, results, "GPU device metric %s should be present", name)
		}
	}, testTimeout, 500*time.Millisecond)
}
