// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package service // import "go.opentelemetry.io/obi/pkg/kube/kubecache/service"

import (
	"context"
	"log/slog"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes"

	"go.opentelemetry.io/obi/pkg/internal/kube/resourceslices"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

type nodeDeviceServer struct {
	informer.UnimplementedNodeDeviceServiceServer

	// watcher follows the slices of all the nodes from its first call, so a cluster
	// where no client needs them doesn't need the permission to read them.
	watcher func() (*resourceslices.Watcher, error)
}

func newNodeDeviceServer(ctx context.Context, log *slog.Logger, client kubernetes.Interface) *nodeDeviceServer {
	return &nodeDeviceServer{
		watcher: sync.OnceValues(func() (*resourceslices.Watcher, error) {
			log.Info("a client needs the devices of its node, watching the resource slices of the cluster")
			return resourceslices.Watch(ctx, client, "")
		}),
	}
}

// GetNodeDevices method of the generated protobuf definition
func (s *nodeDeviceServer) GetNodeDevices(
	ctx context.Context, request *informer.NodeDevicesRequest,
) (*informer.NodeDevices, error) {
	if request.GetNodeName() == "" {
		return nil, status.Error(codes.InvalidArgument, "missing node name")
	}

	watcher, err := s.watcher()
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	devices, err := watcher.Devices(ctx, request.GetNodeName())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}

	return &informer.NodeDevices{Devices: devices}, nil
}
