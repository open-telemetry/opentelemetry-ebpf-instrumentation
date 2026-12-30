// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package dra finds the GPUs behind the devices of dynamic resource allocation.
package dra // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/dra"

import (
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const typeVFIO = "vfio"

type gpuDriver struct {
	vendor string
	// ids get what can identify the GPU of a device, by preference.
	ids []func(*informer.Device) string
}

var gpuDrivers = map[string]gpuDriver{
	// An instance of dynamic MIG has no identifier until a claim creates it, unlike its GPU.
	"gpu.nvidia.com": {vendor: gpuolly.VendorNVIDIA, ids: []func(*informer.Device) string{
		(*informer.Device).GetUuid, (*informer.Device).GetParentUuid,
	}},
	"gpu.amd.com":   {vendor: gpuolly.VendorAMD, ids: []func(*informer.Device) string{(*informer.Device).GetPciAddress}},
	"gpu.intel.com": {vendor: gpuolly.VendorIntel, ids: []func(*informer.Device) string{(*informer.Device).GetPciAddress}},
}

func IsGPUDriver(driver string) bool {
	_, ok := gpuDrivers[driver]
	return ok
}

// GPU is what a device of a GPU driver gives access to.
type GPU struct {
	Vendor string
	// ID is the NVML identifier of an NVIDIA GPU, and the PCI address of the others and of the VFIO devices.
	// It is empty when the device is not a GPU, such as the one that NVIDIA offers to monitoring agents.
	ID string
	// Allocatable is false for a device that is unhealthy, or that is only one of the ways to divide its GPU.
	Allocatable bool
}

// GPUs returns what the devices of the GPU drivers give access to.
func GPUs(devices []*informer.Device) map[kubelet.ClaimedDevice]GPU {
	gpus := map[kubelet.ClaimedDevice]GPU{}
	for _, device := range devices {
		driver, ok := gpuDrivers[device.GetDriver()]
		if !ok {
			continue
		}

		id := driver.gpuID(device)
		gpus[kubelet.ClaimedDevice{Driver: device.GetDriver(), Pool: device.GetPool(), Name: device.GetName()}] = GPU{
			Vendor: driver.vendor, ID: id, Allocatable: id != "" && device.GetAllocatable(),
		}
	}

	return gpus
}

func (d *gpuDriver) gpuID(device *informer.Device) string {
	// NVML can't see a GPU that a virtual machine takes over, and the driver of NVIDIA makes up its uuid.
	if device.GetType() == typeVFIO {
		return device.GetPciAddress()
	}

	for _, id := range d.ids {
		if value := id(device); value != "" {
			return value
		}
	}

	return ""
}
