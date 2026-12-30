// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/dra"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
)

var trainer = kubelet.Container{Namespace: "ml", Pod: "trainer-0", Name: "trainer"}

func shares(count int) []kubelet.PluginDevice {
	var devices []kubelet.PluginDevice
	for share := range count {
		devices = append(devices, kubelet.PluginDevice{Resource: "nvidia.com/gpu", ID: fmt.Sprintf("%s::%d", sharedGPU, share)})
	}

	return devices
}

func trainerHolds(devices kubelet.Devices) map[kubelet.Container]kubelet.Devices {
	return map[kubelet.Container]kubelet.Devices{trainer: devices}
}

func noPods(map[attr.Name]string, kubelet.Container) {}

func testSampler(allocations *kubelet.Allocations, pods podAttributes) *allocationSampler {
	return &allocationSampler{
		log:      alog(),
		read:     func(context.Context) (*kubelet.Allocations, error) { return allocations, nil },
		snapshot: &gpuolly.Snapshot{},
		gpus:     newGPUFinder(alog()),
		loadPods: func(context.Context) (podAttributes, error) { return pods, nil },
	}
}

func TestSampleReportsAllocations(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{
		Allocatable: shares(4),
		Containers:  trainerHolds(kubelet.Devices{Plugin: shares(2)}),
	}, func(attrs map[attr.Name]string, c kubelet.Container) {
		assert.Equal(t, trainer, c)
		attrs[attr.K8sOwnerName] = "trainer"
		attrs[attr.K8sContainerName] = "sidecar"
	})
	sampler.snapshot.StoreDevices(gpuolly.SourceNVML, []*gpuolly.Device{knownT4})

	sampler.sample(t.Context())

	assert.Equal(t, []gpuolly.Reading{
		{Metric: attributes.K8sNodeGPUAllocatable, Value: 4, Device: knownT4},
		{Metric: attributes.K8sContainerGPUAllocated, Value: 2, Device: knownT4, Container: map[attr.Name]string{
			attr.K8sNamespaceName: "ml", attr.K8sPodName: "trainer-0", attr.K8sContainerName: "trainer", attr.K8sOwnerName: "trainer",
		}},
	}, sampler.snapshot.Load())
}

func TestSampleKeepsTheNamesOfTheGPUsWhileNVMLRestarts(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{Allocatable: shares(1)}, noPods)
	sampler.snapshot.StoreDevices(gpuolly.SourceNVML, []*gpuolly.Device{knownT4})
	sampler.sample(t.Context())

	sampler.snapshot.StoreDevices(gpuolly.SourceNVML, nil)
	sampler.sample(t.Context())

	assert.Equal(t, []gpuolly.Reading{{Metric: attributes.K8sNodeGPUAllocatable, Value: 1, Device: knownT4}},
		sampler.snapshot.Load())
}

func TestSampleFallsBackToWhatTheKubeletKnows(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{
		Containers: trainerHolds(kubelet.Devices{Plugin: shares(1)}),
	}, noPods)

	sampler.sample(t.Context())

	assert.Equal(t, []gpuolly.Reading{{
		Metric: attributes.K8sContainerGPUAllocated,
		Value:  1,
		Device: &gpuolly.Device{ID: sharedGPU, Vendor: gpuolly.VendorNVIDIA},
		Container: map[attr.Name]string{
			attr.K8sNamespaceName: "ml", attr.K8sPodName: "trainer-0", attr.K8sContainerName: "trainer",
		},
	}}, sampler.snapshot.Load())
}

// Loading the pods can start the Kubernetes informers.
func TestSampleLoadsPodsOnlyForAllocatedGPUs(t *testing.T) {
	allocations := &kubelet.Allocations{Allocatable: shares(1)}
	sampler := testSampler(allocations, noPods)
	loads := 0
	sampler.loadPods = func(context.Context) (podAttributes, error) {
		loads++
		return noPods, nil
	}

	sampler.sample(t.Context())
	assert.Zero(t, loads)

	allocations.Containers = trainerHolds(kubelet.Devices{Plugin: shares(1)})
	sampler.sample(t.Context())
	sampler.sample(t.Context())
	assert.Equal(t, 1, loads)
}

func TestSampleRetriesTheKubernetesMetadata(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{
		Containers: trainerHolds(kubelet.Devices{Plugin: shares(1)}),
	}, nil)
	sampler.loadPods = func(context.Context) (podAttributes, error) { return nil, errors.New("node not found") }

	sampler.sample(t.Context())
	readings := sampler.snapshot.Load()
	require.Len(t, readings, 1)
	assert.Equal(t, "trainer-0", readings[0].Container[attr.K8sPodName])
	assert.NotContains(t, readings[0].Container, attr.K8sOwnerName)

	sampler.loadPods = func(context.Context) (podAttributes, error) {
		return func(attrs map[attr.Name]string, _ kubelet.Container) { attrs[attr.K8sOwnerName] = "trainer" }, nil
	}
	sampler.sample(t.Context())
	readings = sampler.snapshot.Load()
	require.Len(t, readings, 1)
	assert.Equal(t, "trainer", readings[0].Container[attr.K8sOwnerName])
}

func TestSampleDropsAllocationsWhenTheKubeletFails(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{Allocatable: shares(1)}, noPods)
	sampler.sample(t.Context())
	assert.Len(t, sampler.snapshot.Load(), 1)

	sampler.read = func(context.Context) (*kubelet.Allocations, error) { return nil, errors.New("connection refused") }
	sampler.sample(t.Context())
	assert.Empty(t, sampler.snapshot.Load())
}

var claimedT4 = kubelet.ClaimedDevice{Driver: "gpu.nvidia.com", Pool: "node-1", Name: "gpu-0"}

func TestSampleReportsClaims(t *testing.T) {
	partition := kubelet.ClaimedDevice{Driver: "gpu.nvidia.com", Pool: "node-1", Name: "gpu-0-mig-1g5gb-19-0"}
	admin := kubelet.ClaimedDevice{Driver: "gpu.nvidia.com", Pool: "node-1", Name: "gpu-admin"}
	domain := kubelet.ClaimedDevice{Driver: "compute-domain.nvidia.com", Pool: "node-1", Name: "channel-0"}
	sampler := testSampler(&kubelet.Allocations{
		Containers: trainerHolds(kubelet.Devices{Claimed: []kubelet.ClaimedDevice{claimedT4, partition, admin, domain}}),
	}, noPods)
	sampler.claimableGPUs = func(context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error) {
		return map[kubelet.ClaimedDevice]dra.GPU{
			claimedT4: {Vendor: gpuolly.VendorNVIDIA, ID: sharedGPU, Allocatable: true},
			partition: {Vendor: gpuolly.VendorNVIDIA, ID: sharedGPU},
			admin:     {Vendor: gpuolly.VendorNVIDIA},
		}, nil
	}
	sampler.snapshot.StoreDevices(gpuolly.SourceNVML, []*gpuolly.Device{knownT4})

	sampler.sample(t.Context())

	readings := sampler.snapshot.Load()
	require.Len(t, readings, 2)
	assert.Equal(t, gpuolly.Reading{Metric: attributes.K8sNodeGPUAllocatable, Value: 1, Device: knownT4}, readings[0])
	assert.Equal(t, attributes.K8sContainerGPUAllocated, readings[1].Metric)
	assert.InDelta(t, 2, readings[1].Value, 0)
	assert.Equal(t, knownT4, readings[1].Device)
}

// A driver can remove an unhealthy GPU from its slices while a container still holds it.
func TestSampleKeepsAClaimedGPUThatIsNoLongerOffered(t *testing.T) {
	admin := kubelet.ClaimedDevice{Driver: "gpu.nvidia.com", Pool: "node-1", Name: "gpu-admin"}
	allocations := &kubelet.Allocations{Containers: trainerHolds(kubelet.Devices{Claimed: []kubelet.ClaimedDevice{claimedT4, admin}})}
	sampler := testSampler(allocations, noPods)
	claimable := map[kubelet.ClaimedDevice]dra.GPU{
		claimedT4: {Vendor: gpuolly.VendorNVIDIA, ID: sharedGPU, Allocatable: true},
		admin:     {Vendor: gpuolly.VendorNVIDIA},
	}
	sampler.claimableGPUs = func(context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error) { return claimable, nil }
	sampler.sample(t.Context())
	assert.Len(t, sampler.snapshot.Load(), 2)

	claimable = map[kubelet.ClaimedDevice]dra.GPU{}
	for range 2 {
		sampler.sample(t.Context())
		readings := sampler.snapshot.Load()
		require.Len(t, readings, 1)
		assert.Equal(t, attributes.K8sContainerGPUAllocated, readings[0].Metric)
		assert.Equal(t, sharedGPU, readings[0].Device.ID)
	}

	assert.Empty(t, sampler.gpus.logged)

	allocations.Containers = nil
	sampler.sample(t.Context())
	assert.Empty(t, sampler.snapshot.Load())
	assert.Empty(t, sampler.held)
}

func TestSampleKeepsTheOtherAllocationsWithoutTheKubernetesAPI(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{
		Allocatable: shares(1),
		Containers:  trainerHolds(kubelet.Devices{Claimed: []kubelet.ClaimedDevice{claimedT4}}),
	}, noPods)
	sampler.claimableGPUs = func(context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error) { return nil, errors.New("forbidden") }

	sampler.sample(t.Context())

	readings := sampler.snapshot.Load()
	require.Len(t, readings, 1)
	assert.Equal(t, attributes.K8sNodeGPUAllocatable, readings[0].Metric)
}

func TestSampleLooksForClaimableGPUsOnlyOnNodesWithGPUs(t *testing.T) {
	sampler := testSampler(&kubelet.Allocations{}, noPods)
	sampler.kubeEnabled = true
	calls := 0
	sampler.claimableGPUs = func(context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error) {
		calls++
		return nil, nil
	}

	sampler.sample(t.Context())
	assert.Zero(t, calls)

	sampler.snapshot.StoreDevices(gpuolly.SourceSysfs, []*gpuolly.Device{knownAMD})
	sampler.sample(t.Context())
	assert.Equal(t, 1, calls)
}
