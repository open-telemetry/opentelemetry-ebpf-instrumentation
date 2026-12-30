// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/agent"

import (
	"log/slog"
	"regexp"
	"strings"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
)

// amdPartitionPrefix starts the name of the kernel device of an AMD partition, such as "amdgpu_xcp_30".
const amdPartitionPrefix = "amdgpu_xcp_"

// nvidiaDevicePattern matches an NVML identifier, to which the plugin of NVIDIA appends a suffix, such as "::1",
// when the GPU is shared. HAMi appends another one, to devices that can end up on a different GPU.
var nvidiaDevicePattern = regexp.MustCompile(`^((?:GPU|MIG)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?:::\d+)?$`)

// gpuFinder finds the GPUs behind the devices that Kubernetes allocates.
type gpuFinder struct {
	log *slog.Logger
	// known holds the GPUs that OBI reads, by each of the names that Kubernetes can give them.
	// It outlives a restart of the NVML helper, so that the GPUs keep their names.
	known map[string]*gpuolly.Device
	// logged limits the log of the devices without a GPU to one per resource or driver.
	logged map[string]struct{}
}

func newGPUFinder(log *slog.Logger) *gpuFinder {
	return &gpuFinder{log: log, known: map[string]*gpuolly.Device{}, logged: map[string]struct{}{}}
}

func (f *gpuFinder) learn(gpus []*gpuolly.Device) {
	for _, gpu := range gpus {
		for _, name := range []string{gpu.ID, gpu.PCIAddress, gpu.Card} {
			if name != "" {
				f.known[name] = gpu
			}
		}
	}
}

// plugin returns nil for a device that is not a GPU, or whose GPU it can't tell.
func (f *gpuFinder) plugin(d kubelet.PluginDevice) *gpuolly.Device {
	var gpu *gpuolly.Device
	domain, resource, _ := strings.Cut(d.Resource, "/")

	switch domain {
	case "nvidia.com":
		if match := nvidiaDevicePattern.FindStringSubmatch(d.ID); match != nil {
			gpu = f.find(gpuolly.VendorNVIDIA, match[1])
		}
	case "amd.com":
		if strings.HasPrefix(d.ID, amdPartitionPrefix) {
			gpu = f.find(gpuolly.VendorAMD, d.ID)
		} else {
			// Other hardware of AMD, such as its network cards, is also named after its PCI address.
			gpu = f.known[d.ID]
		}
	case "gpu.intel.com":
		// The other resources give access to every GPU, for monitoring.
		if resource != "i915" && resource != "xe" {
			return nil
		}
		// Each share of a card has a number, such as "card0-1".
		card, _, _ := strings.Cut(d.ID, "-")
		gpu = f.known[card]
	default:
		return nil
	}

	if gpu == nil {
		f.logNotFound(d.Resource, d.ID)
	}

	return gpu
}

// find returns a GPU without a name when OBI does not read it.
func (f *gpuFinder) find(vendor, id string) *gpuolly.Device {
	if gpu, ok := f.known[id]; ok {
		return gpu
	}

	return &gpuolly.Device{ID: id, Vendor: vendor}
}

func (f *gpuFinder) logNotFound(resource, device string) {
	if _, logged := f.logged[resource]; logged {
		return
	}

	f.logged[resource] = struct{}{}
	f.log.Info("can't find the GPU of a Kubernetes device, OBI will not report the allocations of the devices without one",
		"resource", resource, "device", device)
}
