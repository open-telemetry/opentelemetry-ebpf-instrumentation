// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// fakekubelet serves the pod resources API of a kubelet whose node offers a
// time-sliced NVIDIA GPU, with a share allocated to a container, and an AMD GPU.
package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net"
	"os"

	"google.golang.org/grpc"
	podresources "k8s.io/kubelet/pkg/apis/podresources/v1"
)

const (
	socket      = "/var/lib/kubelet/pod-resources/kubelet.sock"
	gpuResource = "nvidia.com/gpu"
	amdResource = "amd.com/gpu"
	firstShare  = "GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10::0"
	secondShare = "GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10::1"
	// The PCI address of the fake amdgpu card that compose mounts in sysfs.
	amdGPU = "0000:03:00.0"
)

type server struct {
	podresources.UnimplementedPodResourcesListerServer
}

func (server) GetAllocatableResources(
	context.Context, *podresources.AllocatableResourcesRequest,
) (*podresources.AllocatableResourcesResponse, error) {
	return &podresources.AllocatableResourcesResponse{Devices: []*podresources.ContainerDevices{
		{ResourceName: gpuResource, DeviceIds: []string{firstShare}},
		{ResourceName: gpuResource, DeviceIds: []string{secondShare}},
		{ResourceName: amdResource, DeviceIds: []string{amdGPU}},
	}}, nil
}

func (server) List(context.Context, *podresources.ListPodResourcesRequest) (*podresources.ListPodResourcesResponse, error) {
	return &podresources.ListPodResourcesResponse{PodResources: []*podresources.PodResources{{
		Namespace: "ml",
		Name:      "trainer-0",
		Containers: []*podresources.ContainerResources{{
			Name:    "trainer",
			Devices: []*podresources.ContainerDevices{{ResourceName: gpuResource, DeviceIds: []string{firstShare}}},
		}},
	}}}, nil
}

func main() {
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Fatalf("removing the socket of a previous run: %v", err)
	}

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", socket)
	if err != nil {
		log.Fatalf("listening: %v", err)
	}

	s := grpc.NewServer()
	podresources.RegisterPodResourcesListerServer(s, server{})
	log.Fatal(s.Serve(listener))
}
