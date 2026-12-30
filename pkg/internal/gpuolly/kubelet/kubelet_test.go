// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kubelet

import (
	"context"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	podresources "k8s.io/kubelet/pkg/apis/podresources/v1"
)

type fakeKubelet struct {
	podresources.UnimplementedPodResourcesListerServer

	allocatable []*podresources.ContainerDevices
	pods        []*podresources.PodResources
}

func (k *fakeKubelet) GetAllocatableResources(
	context.Context, *podresources.AllocatableResourcesRequest,
) (*podresources.AllocatableResourcesResponse, error) {
	return &podresources.AllocatableResourcesResponse{Devices: k.allocatable}, nil
}

func (k *fakeKubelet) List(context.Context, *podresources.ListPodResourcesRequest) (*podresources.ListPodResourcesResponse, error) {
	return &podresources.ListPodResourcesResponse{PodResources: k.pods}, nil
}

func (k *fakeKubelet) serve(t *testing.T, socket string) (stop func()) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	require.NoError(t, err)

	server := grpc.NewServer()
	podresources.RegisterPodResourcesListerServer(server, k)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	return server.Stop
}

// The path of a unix socket is limited to about 100 characters, which t.TempDir can exceed.
func socketPath(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "obi") //nolint:usetesting
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return filepath.Join(dir, "kubelet.sock")
}

func devices(resource string, ids ...string) *podresources.ContainerDevices {
	return &podresources.ContainerDevices{ResourceName: resource, DeviceIds: ids}
}

func claim(name string, deviceNames ...string) *podresources.DynamicResource {
	c := &podresources.DynamicResource{ClaimName: name, ClaimNamespace: "ml"}
	for _, device := range deviceNames {
		c.ClaimResources = append(c.ClaimResources, &podresources.ClaimResource{
			DriverName: "gpu.example.com", PoolName: "node-1", DeviceName: device,
		})
	}

	return c
}

func TestRead(t *testing.T) {
	kubelet := &fakeKubelet{
		allocatable: []*podresources.ContainerDevices{
			// The kubelet lists each device on its own.
			devices("example.com/gpu", "gpu-0"),
			devices("example.com/gpu", "gpu-1"),
			devices("example.com/nic", "eth0"),
		},
		pods: []*podresources.PodResources{
			{Namespace: "ml", Name: "trainer-0", Containers: []*podresources.ContainerResources{
				{Name: "trainer", Devices: []*podresources.ContainerDevices{
					devices("example.com/gpu", "gpu-0", "gpu-1"),
					devices("example.com/nic", "eth0"),
				}},
				{Name: "sidecar"},
			}},
			{Namespace: "ml", Name: "notebook", Containers: []*podresources.ContainerResources{
				{Name: "jupyter", DynamicResources: []*podresources.DynamicResource{claim("one", "gpu-2", "gpu-3"), claim("other", "gpu-4")}},
			}},
			{Namespace: "web", Name: "frontend", Containers: []*podresources.ContainerResources{{Name: "nginx"}}},
		},
	}
	socket := socketPath(t)
	kubelet.serve(t, socket)

	allocations, err := NewReader(socket).Read(t.Context())
	require.NoError(t, err)

	assert.Equal(t, &Allocations{
		Allocatable: []PluginDevice{
			{Resource: "example.com/gpu", ID: "gpu-0"}, {Resource: "example.com/gpu", ID: "gpu-1"}, {Resource: "example.com/nic", ID: "eth0"},
		},
		Containers: map[Container]Devices{
			{Namespace: "ml", Pod: "trainer-0", Name: "trainer"}: {Plugin: []PluginDevice{
				{Resource: "example.com/gpu", ID: "gpu-0"}, {Resource: "example.com/gpu", ID: "gpu-1"}, {Resource: "example.com/nic", ID: "eth0"},
			}},
			{Namespace: "ml", Pod: "notebook", Name: "jupyter"}: {Claimed: []ClaimedDevice{
				{Driver: "gpu.example.com", Pool: "node-1", Name: "gpu-2"},
				{Driver: "gpu.example.com", Pool: "node-1", Name: "gpu-3"},
				{Driver: "gpu.example.com", Pool: "node-1", Name: "gpu-4"},
			}},
		},
	}, allocations)
}

func TestReadCountsAClaimWithManyRequestsOnce(t *testing.T) {
	both := claim("both", "gpu-0", "gpu-1")
	kubelet := &fakeKubelet{pods: []*podresources.PodResources{
		{Namespace: "ml", Name: "trainer-0", Containers: []*podresources.ContainerResources{
			{Name: "trainer", DynamicResources: []*podresources.DynamicResource{both, both}},
		}},
	}}
	socket := socketPath(t)
	kubelet.serve(t, socket)

	allocations, err := NewReader(socket).Read(t.Context())
	require.NoError(t, err)
	assert.Len(t, allocations.Containers[Container{Namespace: "ml", Pod: "trainer-0", Name: "trainer"}].Claimed, 2)
}

func TestReadWithoutKubelet(t *testing.T) {
	_, err := NewReader(socketPath(t)).Read(t.Context())
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestReadRecoversAfterTheKubeletRestarts(t *testing.T) {
	kubelet := &fakeKubelet{allocatable: []*podresources.ContainerDevices{devices("example.com/gpu", "gpu-0")}}
	socket := socketPath(t)
	reader := NewReader(socket)

	stop := kubelet.serve(t, socket)
	_, err := reader.Read(t.Context())
	require.NoError(t, err)

	stop()
	_, err = reader.Read(t.Context())
	require.Error(t, err)

	kubelet.serve(t, socket)
	_, err = reader.Read(t.Context())
	require.NoError(t, err)
}
