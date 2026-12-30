// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dra

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	pool = "node-1"

	gpuUUID = "GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10"
	migUUID = "MIG-6ffac41b-3e79-5c2d-bf50-417d9ea0bc32"
	pciGPU  = "0000:03:00.0"
)

func TestGPUsOfEachDriver(t *testing.T) {
	const (
		nvidia = "gpu.nvidia.com"
		amd    = "gpu.amd.com"
		intel  = "gpu.intel.com"
	)

	gpus := GPUs([]*informer.Device{
		{Driver: nvidia, Pool: pool, Name: "gpu-0", Type: "gpu", Uuid: gpuUUID, PciAddress: pciGPU, Allocatable: true},
		{Driver: nvidia, Pool: pool, Name: "gpu-1-mig-19-2-3", Type: "mig", ParentUuid: gpuUUID},
		{Driver: nvidia, Pool: pool, Name: "gpu-2-mig-19-7-1", Type: "mig", Uuid: migUUID, ParentUuid: gpuUUID, Allocatable: true},
		{Driver: nvidia, Pool: pool, Name: "gpu-vfio-3", Type: "vfio", Uuid: "1c0f1c1e-3f0a-5a53-9a4e-0d8c0f6f7a11", PciAddress: pciGPU, Allocatable: true},
		{Driver: nvidia, Pool: pool, Name: "gpu-admin", Type: "admin", Allocatable: true},
		{Driver: amd, Pool: pool, Name: "gpu-0-128", PciAddress: pciGPU, Allocatable: true},
		{Driver: intel, Pool: pool, Name: "0000-03-00-0-0x56c0", PciAddress: pciGPU, Allocatable: true},
		{Driver: "compute-domain.nvidia.com", Pool: pool, Name: "channel-0", Allocatable: true},
	})

	claimed := func(driver, name string) kubelet.ClaimedDevice {
		return kubelet.ClaimedDevice{Driver: driver, Pool: pool, Name: name}
	}
	assert.Equal(t, map[kubelet.ClaimedDevice]GPU{
		claimed(nvidia, "gpu-0"):              {Vendor: gpuolly.VendorNVIDIA, ID: gpuUUID, Allocatable: true},
		claimed(nvidia, "gpu-1-mig-19-2-3"):   {Vendor: gpuolly.VendorNVIDIA, ID: gpuUUID},
		claimed(nvidia, "gpu-2-mig-19-7-1"):   {Vendor: gpuolly.VendorNVIDIA, ID: migUUID, Allocatable: true},
		claimed(nvidia, "gpu-vfio-3"):         {Vendor: gpuolly.VendorNVIDIA, ID: pciGPU, Allocatable: true},
		claimed(nvidia, "gpu-admin"):          {Vendor: gpuolly.VendorNVIDIA},
		claimed(amd, "gpu-0-128"):             {Vendor: gpuolly.VendorAMD, ID: pciGPU, Allocatable: true},
		claimed(intel, "0000-03-00-0-0x56c0"): {Vendor: gpuolly.VendorIntel, ID: pciGPU, Allocatable: true},
	}, gpus)
}
