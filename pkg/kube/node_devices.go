// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube // import "go.opentelemetry.io/obi/pkg/kube"

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.opentelemetry.io/obi/pkg/internal/kube/resourceslices"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	nodeDevicesTimeout = 5 * time.Second

	// A failed lookup can list all the nodes of the cluster, so it is not repeated at every call.
	nodeNameRetryInterval = 5 * time.Minute
)

// NodeDevices returns the devices that the local node offers for dynamic resource allocation.
// It asks the k8s-cache service if it is configured. Otherwise, the first call starts
// watching the devices in the Kubernetes API until ctx is done.
func (mp *MetadataProvider) NodeDevices(ctx context.Context) ([]*informer.Device, error) {
	mp.nodeDevicesMu.Lock()
	defer mp.nodeDevicesMu.Unlock()

	nodeName, err := mp.nodeNameForDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("looking up the local node: %w", err)
	}

	if mp.cfg.MetaCacheAddr != "" {
		return mp.cachedNodeDevices(ctx, nodeName)
	}

	if mp.nodeSlices == nil {
		client, err := mp.KubeClient()
		if err != nil {
			return nil, err
		}
		if mp.nodeSlices, err = resourceslices.Watch(ctx, client, nodeName); err != nil {
			return nil, err
		}
	}

	return mp.nodeSlices.Devices(ctx, nodeName)
}

func (mp *MetadataProvider) nodeNameForDevices(ctx context.Context) (string, error) {
	if time.Now().Before(mp.nodeNameRetry) {
		return "", mp.nodeNameErr
	}

	ctx, cancel := context.WithTimeout(ctx, nodeDevicesTimeout)
	defer cancel()

	nodeName, err := mp.CurrentNodeName(ctx)
	if err != nil {
		mp.nodeNameErr, mp.nodeNameRetry = err, time.Now().Add(nodeNameRetryInterval)
	}

	return nodeName, err
}

// cachedNodeDevices connects at each call, so a connection that broke silently can't outlive it.
func (mp *MetadataProvider) cachedNodeDevices(ctx context.Context, nodeName string) ([]*informer.Device, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeDevicesTimeout)
	defer cancel()

	conn, err := newCacheSvcConn(mp.cfg.MetaCacheAddr, mp.cfg.MetaCacheTLS)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	response, err := informer.NewNodeDeviceServiceClient(conn).
		GetNodeDevices(ctx, &informer.NodeDevicesRequest{NodeName: nodeName})
	if status.Code(err) == codes.Unimplemented {
		return nil, fmt.Errorf("the k8s-cache service is too old to serve the devices of the nodes: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("asking the k8s-cache service for the devices of the node: %w", err)
	}

	return response.GetDevices(), nil
}
