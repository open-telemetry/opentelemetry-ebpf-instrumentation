// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
)

const (
	sharedGPU = "GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10"
	migDevice = "MIG-6ffac41b-3e79-5c2d-bf50-417d9ea0bc32"
)

var (
	knownT4    = &gpuolly.Device{ID: sharedGPU, Name: "Tesla T4", Vendor: gpuolly.VendorNVIDIA, DriverVersion: "570.86.15"}
	knownAMD   = &gpuolly.Device{ID: "a1b2c3d4", Name: "Instinct", Vendor: gpuolly.VendorAMD, PCIAddress: "0000:03:00.0", Card: "card0"}
	knownIntel = &gpuolly.Device{ID: "0000:04:00.0", Name: "Flex", Vendor: gpuolly.VendorIntel, PCIAddress: "0000:04:00.0", Card: "card1"}
)

func knowingFinder() *gpuFinder {
	finder := newGPUFinder(alog())
	finder.learn([]*gpuolly.Device{knownT4, knownAMD, knownIntel})

	return finder
}

func TestFindGPUOfPluginDevice(t *testing.T) {
	finder := knowingFinder()

	for name, test := range map[string]struct {
		resource, id string
		expected     *gpuolly.Device
	}{
		"NVIDIA":                    {"nvidia.com/gpu", sharedGPU, knownT4},
		"NVIDIA, time-sliced":       {"nvidia.com/gpu.shared", sharedGPU + "::3", knownT4},
		"NVIDIA, MIG":               {"nvidia.com/mig-1g.5gb", migDevice, &gpuolly.Device{ID: migDevice, Vendor: gpuolly.VendorNVIDIA}},
		"NVIDIA, plugin of GKE":     {"nvidia.com/gpu", "nvidia0/vgpu0", nil},
		"NVIDIA, plugin of HAMi":    {"nvidia.com/gpu", sharedGPU + "-3", nil},
		"AMD":                       {"amd.com/gpu", "0000:03:00.0", knownAMD},
		"AMD, product name":         {"amd.com/instinct-mi300x-spx-nps1", "0000:03:00.0", knownAMD},
		"AMD, partition":            {"amd.com/cpx_nps4", "amdgpu_xcp_30", &gpuolly.Device{ID: "amdgpu_xcp_30", Vendor: gpuolly.VendorAMD}},
		"AMD, network card":         {"amd.com/nic", "0000:09:00.0", nil},
		"Intel, i915":               {"gpu.intel.com/i915", "card1-0", knownIntel},
		"Intel, xe, shared":         {"gpu.intel.com/xe", "card1-12", knownIntel},
		"Intel, monitoring":         {"gpu.intel.com/i915_monitoring", "all", nil},
		"Intel, card without a GPU": {"gpu.intel.com/i915", "card7-0", nil},
		"another vendor":            {"example.com/nic", "0000:03:00.0", nil},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.expected, finder.plugin(kubelet.PluginDevice{Resource: test.resource, ID: test.id}))
		})
	}
}

func TestFindGPU(t *testing.T) {
	finder := knowingFinder()

	assert.Equal(t, knownT4, finder.find(gpuolly.VendorNVIDIA, sharedGPU))
	assert.Equal(t, knownAMD, finder.find(gpuolly.VendorAMD, "0000:03:00.0"))
	assert.Equal(t, &gpuolly.Device{ID: "0000:0a:00.0", Vendor: gpuolly.VendorAMD}, finder.find(gpuolly.VendorAMD, "0000:0a:00.0"))
}
