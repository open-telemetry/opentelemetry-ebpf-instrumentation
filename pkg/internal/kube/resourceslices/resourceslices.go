// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package resourceslices follows the devices that the drivers of dynamic resource allocation
// offer on the nodes, which they publish as ResourceSlices in the Kubernetes API.
package resourceslices // import "go.opentelemetry.io/obi/pkg/internal/kube/resourceslices"

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	resourcev1 "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	syncTimeout      = 3 * time.Second
	syncPollInterval = 50 * time.Millisecond

	nodeIndex = "node"
)

const (
	attrType       = "type"
	attrUUID       = "uuid"
	attrParentUUID = "parentUUID"
	attrPCIAddress = "resource.kubernetes.io/pciBusID"
)

var errNotSynced = errors.New("the Kubernetes API did not answer yet")

type poolID struct{ driver, name string }

// nodeSlice is what the informer stores, a small part of a ResourceSlice.
type nodeSlice struct {
	// the informers library requires to embed this field
	metav1.ObjectMeta
	node       string
	pool       poolID
	generation int64
	// poolSlices is the number of slices that the pool has in this generation.
	poolSlices int64
	devices    []*informer.Device
}

// Watcher keeps the devices of the nodes up to date.
type Watcher struct {
	slices  cache.SharedIndexInformer
	failure atomic.Pointer[error]
}

// Watch follows the ResourceSlices of a node, or of all the nodes if nodeName is empty, until ctx is done.
func Watch(ctx context.Context, client kubernetes.Interface, nodeName string) (*Watcher, error) {
	var options []informers.SharedInformerOption
	if nodeName != "" {
		options = append(options, informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.FieldSelector = fields.OneTermEqualSelector(resourcev1.ResourceSliceSelectorNodeName, nodeName).String()
		}))
	}
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0, options...)
	w := &Watcher{slices: factory.Resource().V1().ResourceSlices().Informer()}

	// The default handler logs an error at every retry, also in a cluster without this API.
	err := w.slices.SetWatchErrorHandlerWithContext(func(ctx context.Context, _ *cache.Reflector, err error) {
		slog.DebugContext(ctx, "can't watch the resource slices", "component", "kube.ResourceSlices", "error", err)
		w.failure.Store(&err)
	})
	if err != nil {
		return nil, fmt.Errorf("handling the errors of the resource slices: %w", err)
	}
	if err := w.slices.SetTransform(toNodeSlice); err != nil {
		return nil, fmt.Errorf("transforming the resource slices: %w", err)
	}
	if err := w.slices.AddIndexers(cache.Indexers{nodeIndex: indexByNode}); err != nil {
		return nil, fmt.Errorf("indexing the resource slices: %w", err)
	}

	factory.Start(ctx.Done())

	return w, nil
}

// Devices returns each device of a node once. The caller must not change them.
// It fails until the Kubernetes API answers for the first time. From then on, the devices
// are the last ones that the API reported.
func (w *Watcher) Devices(ctx context.Context, nodeName string) ([]*informer.Device, error) {
	if err := w.waitForSync(ctx); err != nil {
		return nil, fmt.Errorf("listing the resource slices: %w", err)
	}

	stored, err := w.slices.GetIndexer().ByIndex(nodeIndex, nodeName)
	if err != nil {
		return nil, fmt.Errorf("listing the resource slices of node %s: %w", nodeName, err)
	}

	type deviceID struct {
		pool poolID
		name string
	}
	known := map[deviceID]struct{}{}
	var devices []*informer.Device
	for _, slice := range currentSlices(stored) {
		for _, device := range slice.devices {
			id := deviceID{pool: slice.pool, name: device.Name}
			if _, ok := known[id]; !ok {
				known[id] = struct{}{}
				devices = append(devices, device)
			}
		}
	}

	return devices, nil
}

// waitForSync only waits for the first answer of the Kubernetes API, which can be an error.
func (w *Watcher) waitForSync(ctx context.Context) error {
	_ = wait.PollUntilContextTimeout(ctx, syncPollInterval, syncTimeout, true, func(context.Context) (bool, error) {
		return w.slices.HasSynced() || w.failure.Load() != nil, nil
	})

	if w.slices.HasSynced() {
		return nil
	}
	if failure := w.failure.Load(); failure != nil {
		return *failure
	}

	return errNotSynced
}

func indexByNode(obj any) ([]string, error) {
	slice, ok := obj.(*nodeSlice)
	if !ok {
		return nil, fmt.Errorf("was expecting a *nodeSlice. Got: %T", obj)
	}

	return []string{slice.node}, nil
}

func toNodeSlice(obj any) (any, error) {
	slice, ok := obj.(*resourcev1.ResourceSlice)
	if !ok {
		// the informer also passes objects that are already transformed
		return obj, nil
	}

	stored := &nodeSlice{
		ObjectMeta: metav1.ObjectMeta{Name: slice.Name, UID: slice.UID, ResourceVersion: slice.ResourceVersion},
		pool:       poolID{driver: slice.Spec.Driver, name: slice.Spec.Pool.Name},
		generation: slice.Spec.Pool.Generation,
		poolSlices: slice.Spec.Pool.ResourceSliceCount,
	}
	// The other slices are for devices that are not in a node, such as those attached to a network.
	if slice.Spec.NodeName == nil {
		return stored, nil
	}

	stored.node = *slice.Spec.NodeName
	for i := range slice.Spec.Devices {
		device := &slice.Spec.Devices[i]
		stored.devices = append(stored.devices, &informer.Device{
			Driver:      slice.Spec.Driver,
			Pool:        slice.Spec.Pool.Name,
			Name:        device.Name,
			Type:        stringAttribute(device, attrType),
			Uuid:        stringAttribute(device, attrUUID),
			ParentUuid:  stringAttribute(device, attrParentUUID),
			PciAddress:  stringAttribute(device, attrPCIAddress),
			Allocatable: allocatable(device),
		})
	}

	return stored, nil
}

func stringAttribute(device *resourcev1.Device, name resourcev1.QualifiedName) string {
	if value := device.Attributes[name].StringValue; value != nil {
		return *value
	}

	return ""
}

func allocatable(device *resourcev1.Device) bool {
	// Such a device competes for its hardware with the other partitions, or can be allocated many times.
	if len(device.ConsumesCounters) > 0 || (device.AllowMultipleAllocations != nil && *device.AllowMultipleAllocations) {
		return false
	}

	return !slices.ContainsFunc(device.Taints, func(taint resourcev1.DeviceTaint) bool {
		return taint.Effect == resourcev1.DeviceTaintEffectNoSchedule || taint.Effect == resourcev1.DeviceTaintEffectNoExecute
	})
}

// currentSlices returns the newest slices first, and leaves out the ones that a driver replaced
// once it has published all the new ones, which it does one by one.
func currentSlices(stored []any) []*nodeSlice {
	type pool struct{ generation, published, expected int64 }

	latest := map[poolID]pool{}
	current := make([]*nodeSlice, 0, len(stored))
	for _, obj := range stored {
		slice := obj.(*nodeSlice)
		current = append(current, slice)

		p := latest[slice.pool]
		if slice.generation > p.generation {
			p = pool{generation: slice.generation}
		}
		if slice.generation == p.generation {
			p.published++
			p.expected = slice.poolSlices
		}
		latest[slice.pool] = p
	}

	current = slices.DeleteFunc(current, func(slice *nodeSlice) bool {
		p := latest[slice.pool]
		return slice.generation < p.generation && p.published >= p.expected
	})
	slices.SortFunc(current, func(a, b *nodeSlice) int {
		return cmp.Or(cmp.Compare(b.generation, a.generation), cmp.Compare(a.Name, b.Name))
	})

	return current
}
