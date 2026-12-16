// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package k8s

import (
	"net"
	"sync"
	"testing"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
)

type fakeNotifier struct {
	mt        sync.Mutex
	observers map[string]meta.Observer
}

func (f *fakeNotifier) Subscribe(observer meta.Observer) {
	f.mt.Lock()
	defer f.mt.Unlock()
	if f.observers == nil {
		f.observers = map[string]meta.Observer{}
	}
	f.observers[observer.ID()] = observer
}

func (f *fakeNotifier) Unsubscribe(observer meta.Observer) {
	f.mt.Lock()
	defer f.mt.Unlock()
	delete(f.observers, observer.ID())
}

func (f *fakeNotifier) Notify(_ *informer.Event) {
	// no-op for tests
}

func ipAddr(ip string) pipe.IPAddr {
	var addr pipe.IPAddr
	copy(addr[:], net.ParseIP(ip).To16())
	return addr
}

func newTestDecorator(t *testing.T, store *kube.Store) *decorator {
	t.Helper()
	lru, err := simplelru.NewLRU[string, struct{}](alreadyLoggedIPsCacheLen, nil)
	require.NoError(t, err)
	return &decorator{
		log:              log(),
		alreadyLoggedIPs: lru,
		store:            store,
		processes:        newTestProcessPods(store, true, inTestContainer()),
	}
}

func TestDecorate_PodSetsServiceNameAsSource(t *testing.T) {
	notifier := &fakeNotifier{}
	store := kube.NewStore(notifier, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})

	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "src-pod",
		Namespace: "src-ns",
		Ips:       []string{"10.0.0.1"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: "src-deploy"}},
		},
	}})

	dec := newTestDecorator(t, store)
	a := &pipe.CommonAttrs{
		SrcAddr:  ipAddr("10.0.0.1"),
		DstAddr:  ipAddr("10.0.0.2"),
		Metadata: map[attr.Name]string{},
	}

	ok := dec.decorate(a, attrPrefixSrc, "10.0.0.1")
	require.True(t, ok)

	assert.Equal(t, "src-deploy", a.Metadata[attr.ServiceName])
	assert.Equal(t, "src-ns", a.Metadata[attr.ServiceNamespace])
	// source should NOT set peer attributes
	assert.Empty(t, a.Metadata[attr.ServicePeerName])
	assert.Empty(t, a.Metadata[attr.ServicePeerNamespace])
}

func TestDecorate_PodSetsServicePeerNameAsDestination(t *testing.T) {
	notifier := &fakeNotifier{}
	store := kube.NewStore(notifier, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})

	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "dst-pod",
		Namespace: "dst-ns",
		Ips:       []string{"10.0.0.2"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: "dst-deploy"}},
		},
	}})

	dec := newTestDecorator(t, store)
	a := &pipe.CommonAttrs{
		SrcAddr:  ipAddr("10.0.0.1"),
		DstAddr:  ipAddr("10.0.0.2"),
		Metadata: map[attr.Name]string{},
	}

	ok := dec.decorate(a, attrPrefixDst, "10.0.0.2")
	require.True(t, ok)

	assert.Equal(t, "dst-deploy", a.Metadata[attr.ServicePeerName])
	assert.Equal(t, "dst-ns", a.Metadata[attr.ServicePeerNamespace])
	// destination should NOT set service attributes
	assert.Empty(t, a.Metadata[attr.ServiceName])
	assert.Empty(t, a.Metadata[attr.ServiceNamespace])
}

func TestDecorate_NodeDoesNotSetServiceName(t *testing.T) {
	notifier := &fakeNotifier{}
	store := kube.NewStore(notifier, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})

	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "worker-node",
		Namespace: "",
		Ips:       []string{"10.0.1.1"},
		Kind:      "Node",
	}})

	dec := newTestDecorator(t, store)
	a := &pipe.CommonAttrs{
		SrcAddr:  ipAddr("10.0.1.1"),
		DstAddr:  ipAddr("10.0.0.2"),
		Metadata: map[attr.Name]string{},
	}

	ok := dec.decorate(a, attrPrefixSrc, "10.0.1.1")
	require.True(t, ok)

	// Node should not have any service attributes
	assert.Empty(t, a.Metadata[attr.ServiceName])
	assert.Empty(t, a.Metadata[attr.ServiceNamespace])
	assert.Empty(t, a.Metadata[attr.ServicePeerName])
	assert.Empty(t, a.Metadata[attr.ServicePeerNamespace])
}

func TestDecorate_ServiceNameFromOTELEnv(t *testing.T) {
	notifier := &fakeNotifier{}
	store := kube.NewStore(notifier, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})

	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "my-pod",
		Namespace: "my-ns",
		Ips:       []string{"10.0.0.3"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: "my-deploy"}},
			Containers: []*informer.ContainerInfo{{
				Id:  "c1",
				Env: map[string]string{"OTEL_SERVICE_NAME": "custom-svc"},
			}},
		},
	}})

	dec := newTestDecorator(t, store)
	a := &pipe.CommonAttrs{
		SrcAddr:  ipAddr("10.0.0.3"),
		DstAddr:  ipAddr("10.0.0.4"),
		Metadata: map[attr.Name]string{},
	}

	ok := dec.decorate(a, attrPrefixSrc, "10.0.0.3")
	require.True(t, ok)

	assert.Equal(t, "custom-svc", a.Metadata[attr.ServiceName])
	assert.Equal(t, "my-ns", a.Metadata[attr.ServiceNamespace])
}

func TestTransform_SrcAndDstPods(t *testing.T) {
	notifier := &fakeNotifier{}
	store := kube.NewStore(notifier, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})

	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "frontend-pod",
		Namespace: "web",
		Ips:       []string{"10.0.0.10"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: "frontend"}},
		},
	}})
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "backend-pod",
		Namespace: "api",
		Ips:       []string{"10.0.0.20"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: "backend"}},
		},
	}})

	dec := newTestDecorator(t, store)
	a := &pipe.CommonAttrs{
		SrcAddr: ipAddr("10.0.0.10"),
		DstAddr: ipAddr("10.0.0.20"),
	}

	ok := dec.transform(a)
	require.True(t, ok)

	// Source service attributes
	assert.Equal(t, "frontend", a.Metadata[attr.ServiceName])
	assert.Equal(t, "web", a.Metadata[attr.ServiceNamespace])

	// Destination peer attributes
	assert.Equal(t, "backend", a.Metadata[attr.ServicePeerName])
	assert.Equal(t, "api", a.Metadata[attr.ServicePeerNamespace])
}

func hostNetworkSocket() *pipe.CommonAttrs {
	return &pipe.CommonAttrs{
		SrcAddr:     ipAddr(testHostNodeIP),
		DstAddr:     ipAddr("10.0.0.20"),
		SrcCgroupID: testCgroupID,
		SrcPID:      testPID,
		SrcStartNs:  testSocketStartNs,
	}
}

func addPod(store *kube.Store, name, ip string) {
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      name,
		Namespace: "api",
		Ips:       []string{ip},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners: []*informer.Owner{{Kind: "Deployment", Name: name}},
		},
	}})
}

func TestTransform_HostNetworkSrcIsItsPodNotTheNode(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	dec := newTestDecorator(t, store)
	dec.processes = newTestProcessPods(store, true, inTestContainer(testPID))
	a := hostNetworkSocket()

	require.True(t, dec.transform(a))

	assert.Equal(t, testHostNetPod, a.Metadata["k8s.src.name"])
	assert.Equal(t, "Pod", a.Metadata["k8s.src.type"])
	assert.Equal(t, testHostNetPodNs, a.Metadata["k8s.src.namespace"])
	assert.Equal(t, testHostNetPodApp, a.Metadata["k8s.src.owner.name"])
	assert.Equal(t, "DaemonSet", a.Metadata["k8s.src.owner.type"])
	assert.Equal(t, testHostNodeIP, a.Metadata["k8s.src.node.ip"])
	assert.Equal(t, "worker-node", a.Metadata["k8s.src.node.name"])
	assert.Equal(t, testHostNetPodApp, a.Metadata[attr.ServiceName])
	assert.Equal(t, testHostNetPod, a.SrcName)

	assert.Equal(t, "backend", a.Metadata["k8s.dst.name"])
	assert.Equal(t, "backend", a.Metadata[attr.ServicePeerName])
}

func TestTransform_HostNetworkSrcNamesItsContainer(t *testing.T) {
	store := newTestStore()
	addPod(store, "backend", "10.0.0.20")
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name: "worker-node",
		Ips:  []string{testHostNodeIP},
		Kind: "Node",
	}})
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      testHostNetPod,
		Namespace: testHostNetPodNs,
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			HostIp:      testHostNodeIP,
			HostNetwork: true,
			Owners:      []*informer.Owner{{Kind: "DaemonSet", Name: testHostNetPodApp}},
			Containers: []*informer.ContainerInfo{
				{Id: testContainerID, Name: "main", Env: map[string]string{"OTEL_SERVICE_NAME": "agent-main"}},
				{Id: testOtherContainerID, Name: "sidecar", Env: map[string]string{"OTEL_SERVICE_NAME": "agent-sidecar"}},
			},
		},
	}})
	dec := newTestDecorator(t, store)
	procs := inTestContainer()
	procs.byPID[testPID] = container.Info{ContainerID: testOtherContainerID}
	dec.processes = newTestProcessPods(store, true, procs)
	a := hostNetworkSocket()

	require.True(t, dec.transform(a))
	assert.Equal(t, testHostNetPod, a.Metadata["k8s.src.name"])
	assert.Equal(t, "agent-sidecar", a.Metadata[attr.ServiceName])
}

func TestTransform_HostNetworkSrcWithAGatewayAddressIsItsPod(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	dec := newTestDecorator(t, store)
	dec.processes = newTestProcessPods(store, true, inTestContainer(testPID))
	a := hostNetworkSocket()
	a.SrcAddr = ipAddr("10.244.0.1") // e.g. kindnet's gateway, the source towards a pod on the node

	require.True(t, dec.transform(a), "the src side counts as found for DropExternal")
	assert.Equal(t, testHostNetPod, a.Metadata["k8s.src.name"])
	assert.Equal(t, testHostNetPodApp, a.Metadata[attr.ServiceName])
}

func TestTransform_LoopbackOfAPodWithItsOwnIPStaysUnlabeled(t *testing.T) {
	store := newTestStore()
	addPod(store, "backend", "10.0.0.20")
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "meshed",
		Namespace: "api",
		Ips:       []string{"10.0.0.30"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			Owners:     []*informer.Owner{{Kind: "Deployment", Name: "meshed"}},
			Containers: []*informer.ContainerInfo{{Id: testContainerID, Name: "main"}},
		},
	}})
	dec := newTestDecorator(t, store)
	dec.processes = newTestProcessPods(store, true, inTestContainer(testPID))
	a := hostNetworkSocket()
	a.SrcAddr = ipAddr("127.0.0.6") // Istio's sidecar source address

	require.False(t, dec.transform(a))
	assert.Empty(t, a.Metadata["k8s.src.name"])
}

func TestTransform_DualStackHostNetworkSrcWithAGatewayAddressIsItsPod(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	_ = store.On(&informer.Event{Type: informer.EventType_UPDATED, Resource: &informer.ObjectMeta{
		Name:      testHostNetPod,
		Namespace: testHostNetPodNs,
		Ips:       []string{"fd00::1"}, // the informer only drops the IPv4 host IP
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			HostIp:      testHostNodeIP,
			HostNetwork: true,
			Owners:      []*informer.Owner{{Kind: "DaemonSet", Name: testHostNetPodApp}},
			Containers:  []*informer.ContainerInfo{{Id: testContainerID, Name: "main"}},
		},
	}})
	dec := newTestDecorator(t, store)
	dec.processes = newTestProcessPods(store, true, inTestContainer(testPID))
	a := hostNetworkSocket()
	a.SrcAddr = ipAddr("10.244.0.1")

	require.True(t, dec.transform(a))
	assert.Equal(t, testHostNetPod, a.Metadata["k8s.src.name"])
}

func TestTransform_OtherPodsProcessOnTheNodeAddressKeepsTheNode(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	_ = store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
		Name:      "worker",
		Namespace: "jobs",
		Ips:       []string{"10.0.0.40"},
		Kind:      "Pod",
		Pod: &informer.PodInfo{
			HostIp:     testHostNodeIP,
			Containers: []*informer.ContainerInfo{{Id: testOtherContainerID, Name: "main"}},
		},
	}})
	dec := newTestDecorator(t, store)
	procs := inTestContainer()
	// e.g. the task a softirq interrupted while it read a host socket
	procs.byPID[testPID] = container.Info{ContainerID: testOtherContainerID}
	dec.processes = newTestProcessPods(store, true, procs)
	a := hostNetworkSocket()

	require.True(t, dec.transform(a))
	assert.Equal(t, "worker-node", a.Metadata["k8s.src.name"])
	assert.Equal(t, "Node", a.Metadata["k8s.src.type"])
}

func TestTransform_PodFoundByIPIsKept(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "frontend", "10.0.0.10")
	addPod(store, "backend", "10.0.0.20")
	dec := newTestDecorator(t, store)
	procs := inTestContainer(testPID)
	dec.processes = newTestProcessPods(store, true, procs)
	a := hostNetworkSocket()
	a.SrcAddr = ipAddr("10.0.0.10")

	require.True(t, dec.transform(a))
	assert.Equal(t, "frontend", a.Metadata["k8s.src.name"])
	assert.Equal(t, 0, procs.calls)
}

func TestTransform_HostProcessKeepsTheNode(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	dec := newTestDecorator(t, store)
	procs := inTestContainer()
	procs.errs[testHostPID] = container.ErrContainerNotFound
	dec.processes = newTestProcessPods(store, true, procs)
	a := hostNetworkSocket()
	a.SrcPID = testHostPID

	require.True(t, dec.transform(a))
	assert.Equal(t, "worker-node", a.Metadata["k8s.src.name"])
	assert.Equal(t, "Node", a.Metadata["k8s.src.type"])
	assert.Empty(t, a.Metadata[attr.ServiceName])
}

func TestTransform_WithoutProcessTheSrcIsFoundByIPOnly(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	addPod(store, "backend", "10.0.0.20")
	dec := newTestDecorator(t, store)
	procs := inTestContainer(testPID)
	dec.processes = newTestProcessPods(store, true, procs)
	a := &pipe.CommonAttrs{SrcAddr: ipAddr(testHostNodeIP), DstAddr: ipAddr("10.0.0.20")}

	require.True(t, dec.transform(a))
	assert.Equal(t, "worker-node", a.Metadata["k8s.src.name"])
	assert.Equal(t, 0, procs.calls)
}
