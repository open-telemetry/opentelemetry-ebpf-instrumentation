// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	resourcev1 "k8s.io/api/resource/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/kube/kubecache"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/service"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
)

func gpuSlice(node, device string) *resourcev1.ResourceSlice {
	return &resourcev1.ResourceSlice{
		ObjectMeta: metav1.ObjectMeta{Name: node},
		Spec: resourcev1.ResourceSliceSpec{
			Driver:   "gpu.example.com",
			NodeName: &node,
			Pool:     resourcev1.ResourcePool{Name: node, Generation: 1, ResourceSliceCount: 1},
			Devices:  []resourcev1.Device{{Name: device}},
		},
	}
}

func freePort(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	return listener.Addr().(*net.TCPAddr).Port
}

func startCacheService(t *testing.T, port int, client *fake.Clientset) (stop func()) {
	t.Helper()

	cfg := kubecache.DefaultConfig
	cfg.Port = port
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		svc := service.InformersCache{Config: &cfg}
		stopped <- svc.Run(ctx, meta.WithKubeClient(client))
	}()

	return func() {
		cancel()
		assert.NoError(t, <-stopped)
	}
}

func providerOnNode(node string, cachePort int) *MetadataProvider {
	provider := NewMetadataProvider(MetadataConfig{
		Enable:        kubeflags.EnabledTrue,
		MetaCacheAddr: fmt.Sprintf("127.0.0.1:%d", cachePort),
	}, imetrics.NoopReporter{})
	provider.localNodeName = node

	return provider
}

func requireNodeDevice(t *testing.T, provider *MetadataProvider, pool, name string) {
	t.Helper()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		devices, err := provider.NodeDevices(t.Context())
		require.NoError(ct, err)
		require.Len(ct, devices, 1)
		assert.Equal(ct, pool, devices[0].Pool)
		assert.Equal(ct, name, devices[0].Name)
	}, 2*timeout, 10*time.Millisecond)
}

func resourceSliceRequests(client *fake.Clientset) int {
	requests := 0
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "resourceslices" {
			requests++
		}
	}

	return requests
}

func TestNodeDevicesFromTheCacheService(t *testing.T) {
	client := fake.NewClientset(gpuSlice("node-1", "gpu-1"), gpuSlice("node-2", "gpu-2"))
	port := freePort(t)
	stop := startCacheService(t, port, client)

	provider1, provider2 := providerOnNode("node-1", port), providerOnNode("node-2", port)
	_, err := provider1.Get(t.Context())
	require.NoError(t, err)
	assert.Zero(t, resourceSliceRequests(client))

	requireNodeDevice(t, provider1, "node-1", "gpu-1")
	requests := resourceSliceRequests(client)
	requireNodeDevice(t, provider2, "node-2", "gpu-2")
	assert.Equal(t, requests, resourceSliceRequests(client), "the clients must share the watch of the service")

	_, err = client.ResourceV1().ResourceSlices().Update(t.Context(), gpuSlice("node-1", "gpu-3"), metav1.UpdateOptions{})
	require.NoError(t, err)
	requireNodeDevice(t, provider1, "node-1", "gpu-3")
	requireNodeDevice(t, provider2, "node-2", "gpu-2")

	stop()
	_, err = provider1.NodeDevices(t.Context())
	require.Error(t, err, "the devices could have changed")

	defer startCacheService(t, port, fake.NewClientset(gpuSlice("node-1", "gpu-4")))()
	requireNodeDevice(t, provider1, "node-1", "gpu-4")
}

func TestNodeDevicesReportWhyTheCacheServiceHasNone(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("list", "resourceslices", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(resourcev1.Resource("resourceslices"), "", nil)
	})
	port := freePort(t)
	defer startCacheService(t, port, client)()
	provider := providerOnNode("node-1", port)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		_, err := provider.NodeDevices(t.Context())
		assert.ErrorContains(ct, err, "resourceslices.resource.k8s.io is forbidden")
	}, timeout, 10*time.Millisecond)
}

func TestNodeDevicesFromAnOlderCacheService(t *testing.T) {
	fcs := startFakeCacheService(t)

	_, err := providerOnNode("node-1", fcs.port).NodeDevices(t.Context())

	require.ErrorContains(t, err, "the k8s-cache service is too old")
}

func TestNodeDevicesDoNotRepeatAFailedNodeLookup(t *testing.T) {
	var requests atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer api.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	require.NoError(t, clientcmd.WriteToFile(clientcmdapi.Config{
		Clusters:       map[string]*clientcmdapi.Cluster{"test": {Server: api.URL}},
		Contexts:       map[string]*clientcmdapi.Context{"test": {Cluster: "test"}},
		CurrentContext: "test",
	}, kubeconfig))
	provider := providerOnNode("", freePort(t))
	provider.cfg.KubeConfigPath = kubeconfig

	_, err := provider.NodeDevices(t.Context())
	require.ErrorContains(t, err, "forbidden")
	require.NotZero(t, requests.Load())
	first := requests.Load()

	_, err = provider.NodeDevices(t.Context())
	require.ErrorContains(t, err, "forbidden")
	assert.Equal(t, first, requests.Load())

	provider.nodeNameRetry = time.Now()
	_, err = provider.NodeDevices(t.Context())
	require.ErrorContains(t, err, "forbidden")
	assert.Greater(t, requests.Load(), first)
}
