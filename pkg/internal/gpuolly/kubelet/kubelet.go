// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package kubelet reads which containers hold the devices of the node, from
// the pod resources API that the kubelet serves on a local socket.
package kubelet // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"

import (
	"context"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	podresources "k8s.io/kubelet/pkg/apis/podresources/v1"
)

const (
	// Socket is where a kubelet with the default root directory serves the API.
	Socket = "/var/lib/kubelet/pod-resources/kubelet.sock"

	readTimeout = 5 * time.Second
)

type Container struct {
	Namespace string
	Pod       string
	Name      string
}

// PluginDevice is a device that a device plugin offers, with the identifier that the plugin gives it.
type PluginDevice struct {
	// Resource is the name that containers request, such as "nvidia.com/gpu".
	Resource string
	ID       string
}

// ClaimedDevice is a device that a driver of dynamic resource allocation offers.
type ClaimedDevice struct {
	Driver string
	Pool   string
	Name   string
}

// Devices are the devices that a container holds.
type Devices struct {
	Plugin  []PluginDevice
	Claimed []ClaimedDevice
}

type Allocations struct {
	// Allocatable holds the healthy devices of the device plugins, allocated or not.
	Allocatable []PluginDevice
	// Containers leaves out the containers without devices.
	Containers map[Container]Devices
}

type Reader struct {
	socket string
}

func NewReader(socket string) *Reader {
	return &Reader{socket: socket}
}

// Read returns an error that wraps fs.ErrNotExist when there is no kubelet.
func (r *Reader) Read(ctx context.Context) (*Allocations, error) {
	if _, err := os.Stat(r.socket); err != nil {
		return nil, fmt.Errorf("finding the kubelet socket: %w", err)
	}

	// A connection per read never waits for the reconnection backoff after the kubelet restarts.
	conn, err := grpc.NewClient("unix://"+r.socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		return nil, fmt.Errorf("connecting to the kubelet: %w", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	client := podresources.NewPodResourcesListerClient(conn)

	allocatable, err := client.GetAllocatableResources(ctx, &podresources.AllocatableResourcesRequest{})
	if err != nil {
		return nil, fmt.Errorf("getting the allocatable resources: %w", err)
	}

	pods, err := client.List(ctx, &podresources.ListPodResourcesRequest{})
	if err != nil {
		return nil, fmt.Errorf("listing the resources of the pods: %w", err)
	}

	return &Allocations{
		Allocatable: pluginDevices(allocatable.GetDevices()),
		Containers:  containers(pods.GetPodResources()),
	}, nil
}

func containers(pods []*podresources.PodResources) map[Container]Devices {
	held := map[Container]Devices{}
	for _, pod := range pods {
		for _, c := range pod.GetContainers() {
			devices := Devices{Plugin: pluginDevices(c.GetDevices()), Claimed: claimedDevices(c.GetDynamicResources())}
			if len(devices.Plugin) > 0 || len(devices.Claimed) > 0 {
				held[Container{Namespace: pod.GetNamespace(), Pod: pod.GetName(), Name: c.GetName()}] = devices
			}
		}
	}

	return held
}

func pluginDevices(resources []*podresources.ContainerDevices) []PluginDevice {
	var devices []PluginDevice
	for _, r := range resources {
		for _, id := range r.GetDeviceIds() {
			devices = append(devices, PluginDevice{Resource: r.GetResourceName(), ID: id})
		}
	}

	return devices
}

func claimedDevices(claims []*podresources.DynamicResource) []ClaimedDevice {
	// Kubernetes 1.34 lists a whole claim once for each of its requests that the container names.
	seen := map[string]struct{}{}

	var devices []ClaimedDevice
	for _, claim := range claims {
		if _, ok := seen[claim.GetClaimName()]; ok {
			continue
		}
		seen[claim.GetClaimName()] = struct{}{}

		for _, d := range claim.GetClaimResources() {
			devices = append(devices, ClaimedDevice{Driver: d.GetDriverName(), Pool: d.GetPoolName(), Name: d.GetDeviceName()})
		}
	}

	return devices
}
