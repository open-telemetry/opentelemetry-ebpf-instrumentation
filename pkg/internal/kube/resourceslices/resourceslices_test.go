// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package resourceslices

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	resourcev1 "k8s.io/api/resource/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	node1  = "node-1"
	node2  = "node-2"
	driver = "gpu.example.com"
)

func resourceSlice(name, node string, generation, poolSlices int64, devices ...resourcev1.Device) *resourcev1.ResourceSlice {
	return &resourcev1.ResourceSlice{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: resourcev1.ResourceSliceSpec{
			Driver:   driver,
			NodeName: &node,
			Pool:     resourcev1.ResourcePool{Name: node, Generation: generation, ResourceSliceCount: poolSlices},
			Devices:  devices,
		},
	}
}

func device(name, uuid string) resourcev1.Device {
	return resourcev1.Device{Name: name, Attributes: map[resourcev1.QualifiedName]resourcev1.DeviceAttribute{
		attrUUID: {StringValue: &uuid},
	}}
}

func watchAll(t *testing.T, objects ...runtime.Object) *Watcher {
	t.Helper()

	watcher, err := Watch(t.Context(), fake.NewClientset(objects...), "")
	require.NoError(t, err)

	return watcher
}

func uuids(t *testing.T, watcher *Watcher, nodeName string) map[string]string {
	t.Helper()

	devices, err := watcher.Devices(t.Context(), nodeName)
	require.NoError(t, err)
	byName := map[string]string{}
	for _, d := range devices {
		assert.NotContains(t, byName, d.Name)
		byName[d.Name] = d.Uuid
	}

	return byName
}

func TestDevicesHoldTheAttributesThatIdentifyThem(t *testing.T) {
	full := resourcev1.Device{Name: "gpu-0", Attributes: map[resourcev1.QualifiedName]resourcev1.DeviceAttribute{
		"type":                            {StringValue: new("mig")},
		"uuid":                            {StringValue: new("MIG-1")},
		"parentUUID":                      {StringValue: new("GPU-1")},
		"resource.kubernetes.io/pciBusID": {StringValue: new("0000:03:00.0")},
		"productName":                     {StringValue: new("not needed")},
	}}
	versioned := resourcev1.Device{Name: "gpu-1", Attributes: map[resourcev1.QualifiedName]resourcev1.DeviceAttribute{
		"uuid": {IntValue: new(int64(1))},
	}}

	devices, err := watchAll(t, resourceSlice("gpus", node1, 1, 1, full, versioned)).Devices(t.Context(), node1)

	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.EqualExportedValues(t, &informer.Device{
		Driver: driver, Pool: node1, Name: "gpu-0",
		Type: "mig", Uuid: "MIG-1", ParentUuid: "GPU-1", PciAddress: "0000:03:00.0", Allocatable: true,
	}, devices[0])
	assert.EqualExportedValues(t, &informer.Device{Driver: driver, Pool: node1, Name: "gpu-1", Allocatable: true}, devices[1])
}

func TestDevicesThatAreNotAllocatable(t *testing.T) {
	partition := device("partition", "GPU-1")
	partition.ConsumesCounters = []resourcev1.DeviceCounterConsumption{{CounterSet: "gpu-0-counter-set"}}
	shared := device("shared", "GPU-1")
	shared.AllowMultipleAllocations = new(true)
	unhealthy := device("unhealthy", "GPU-1")
	unhealthy.Taints = []resourcev1.DeviceTaint{{Key: "health", Effect: resourcev1.DeviceTaintEffectNoSchedule}}
	noticed := device("noticed", "GPU-1")
	noticed.Taints = []resourcev1.DeviceTaint{{Key: "health", Effect: resourcev1.DeviceTaintEffectNone}}

	devices, err := watchAll(t, resourceSlice("gpus", node1, 1, 1, partition, shared, unhealthy, noticed)).Devices(t.Context(), node1)

	require.NoError(t, err)
	allocatable := map[string]bool{}
	for _, d := range devices {
		allocatable[d.Name] = d.Allocatable
	}
	assert.Equal(t, map[string]bool{"partition": false, "shared": false, "unhealthy": false, "noticed": true}, allocatable)
}

func TestDevicesOfEachNode(t *testing.T) {
	networkAttached := resourceSlice("network-attached", "", 1, 1, device("gpu-9", "GPU-9"))
	networkAttached.Spec.NodeName = nil
	networkAttached.Spec.AllNodes = new(true)

	watcher := watchAll(t,
		resourceSlice("first", node1, 1, 1, device("gpu-0", "GPU-1")),
		resourceSlice("second", node2, 1, 1, device("gpu-0", "GPU-2")),
		networkAttached,
	)

	assert.Equal(t, map[string]string{"gpu-0": "GPU-1"}, uuids(t, watcher, node1))
	assert.Equal(t, map[string]string{"gpu-0": "GPU-2"}, uuids(t, watcher, node2))
	assert.Empty(t, uuids(t, watcher, "node-3"))
}

func TestDevicesIgnoreTheSlicesThatADriverReplaced(t *testing.T) {
	watcher := watchAll(t,
		resourceSlice("old", node1, 1, 1, device("gpu-0", "GPU-old"), device("gpu-1", "GPU-removed")),
		resourceSlice("new", node1, 2, 1, device("gpu-0", "GPU-new")),
	)

	assert.Equal(t, map[string]string{"gpu-0": "GPU-new"}, uuids(t, watcher, node1))
}

func TestDevicesWhileADriverReplacesItsSlices(t *testing.T) {
	watcher := watchAll(t,
		resourceSlice("first", node1, 2, 2, device("gpu-0", "GPU-new")),
		resourceSlice("second", node1, 1, 2, device("gpu-0", "GPU-old"), device("gpu-1", "GPU-1")),
	)

	assert.Equal(t, map[string]string{"gpu-0": "GPU-new", "gpu-1": "GPU-1"}, uuids(t, watcher, node1))
}

func TestWatchOfANodeOnlyAsksForItsSlices(t *testing.T) {
	for nodeName, expected := range map[string]string{node1: "spec.nodeName=" + node1, "": ""} {
		client := fake.NewClientset()
		watcher, err := Watch(t.Context(), client, nodeName)
		require.NoError(t, err)
		assert.Empty(t, uuids(t, watcher, node1))

		require.NotEmpty(t, client.Actions())
		for _, action := range client.Actions() {
			var selector string
			switch a := action.(type) {
			case clienttesting.ListAction:
				selector = a.GetListRestrictions().Fields.String()
			case clienttesting.WatchAction:
				selector = a.GetWatchRestrictions().Fields.String()
			}
			assert.Equal(t, expected, selector, action.GetVerb())
		}
	}
}

func TestDevicesFollowTheChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset()
		watcher, err := Watch(t.Context(), client, "")
		require.NoError(t, err)
		assert.Empty(t, uuids(t, watcher, node1))
		resourceSlices := client.ResourceV1().ResourceSlices()

		_, err = resourceSlices.Create(t.Context(), resourceSlice("gpus", node1, 1, 1, device("gpu-0", "GPU-1")), metav1.CreateOptions{})
		require.NoError(t, err)
		synctest.Wait()
		assert.Equal(t, map[string]string{"gpu-0": "GPU-1"}, uuids(t, watcher, node1))

		_, err = resourceSlices.Update(t.Context(), resourceSlice("gpus", node1, 2, 1, device("gpu-0", "GPU-2")), metav1.UpdateOptions{})
		require.NoError(t, err)
		synctest.Wait()
		assert.Equal(t, map[string]string{"gpu-0": "GPU-2"}, uuids(t, watcher, node1))

		require.NoError(t, resourceSlices.Delete(t.Context(), "gpus", metav1.DeleteOptions{}))
		synctest.Wait()
		assert.Empty(t, uuids(t, watcher, node1))
	})
}

func TestDevicesWhileTheAPIDoesNotAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset()
		client.PrependReactor("list", "resourceslices", func(clienttesting.Action) (bool, runtime.Object, error) {
			<-t.Context().Done()
			return true, nil, t.Context().Err()
		})
		watcher, err := Watch(t.Context(), client, node1)
		require.NoError(t, err)

		started := time.Now()
		_, err = watcher.Devices(t.Context(), node1)

		require.ErrorIs(t, err, errNotSynced)
		assert.Equal(t, syncTimeout, time.Since(started))
	})
}

func TestDevicesWithoutPermission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset(resourceSlice("gpus", node1, 1, 1, device("gpu-0", "GPU-1")))
		var allowed atomic.Bool
		client.PrependReactor("list", "resourceslices", func(clienttesting.Action) (bool, runtime.Object, error) {
			return !allowed.Load(), nil, apierrors.NewForbidden(resourcev1.Resource("resourceslices"), "", nil)
		})

		watcher, err := Watch(t.Context(), client, "")
		require.NoError(t, err)
		_, err = watcher.Devices(t.Context(), node1)
		require.True(t, apierrors.IsForbidden(err), err)

		allowed.Store(true)
		assert.Eventually(t, func() bool {
			devices, err := watcher.Devices(t.Context(), node1)
			return err == nil && len(devices) == 1
		}, 10*syncTimeout, syncTimeout)
	})
}
