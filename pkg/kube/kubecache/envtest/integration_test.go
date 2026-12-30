// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package envtest

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/kube/kubecache"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/service"
)

var (
	ctx       context.Context
	k8sClient client.Client
	testEnv   *envtest.Environment

	kubeAPIIface kubernetes.Interface
)

const timeout = 10 * time.Second

var freePort int

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{AddSource: true, Level: slog.LevelDebug})))
	// setup global testEnv instances and client classes. This will create a "fake kubernetes" API
	// to integrate it within our informers' cache for unit testing without requiring
	// spinning up a Kind K8s cluster
	testEnv = &envtest.Environment{}
	cfg, err := testEnv.Start()
	if err != nil {
		slog.Error("starting test environment", "error", err)
		os.Exit(1)
	}
	k8sManager, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme.Scheme})
	if err != nil {
		slog.Error("creating manager", "error", err)
		os.Exit(1)
	}
	config := k8sManager.GetConfig()
	kubeAPIIface, err = kubernetes.NewForConfig(config)
	if err != nil {
		slog.Error("creating kube API client", "error", err)
		os.Exit(1)
	}
	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		slog.Error("creating K8s manager client", "error", err)
		os.Exit(1)
	}
	// Create a temporary listener just to get a free port
	tempListener, err := net.Listen("tcp", ":")
	if err != nil {
		slog.Error("getting a free TCP port", "error", err)
		os.Exit(1)
	}
	freePort = tempListener.(*net.TCPListener).Addr().(*net.TCPAddr).Port
	tempListener.Close()

	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(context.TODO())
	go func() {
		if err := k8sManager.Start(ctx); err != nil {
			slog.Error("starting manager", "error", err)
			cancel()
			os.Exit(1)
		}
	}()
	defer func() {
		cancel()
		if err := testEnv.Stop(); err != nil {
			slog.Error("stopping test environment", "error", err)
		}
	}()

	// Create and start informers client cache
	iConfig := kubecache.DefaultConfig
	iConfig.Port = freePort
	iConfig.SendTimeout = 150 * time.Millisecond
	svc := service.InformersCache{Config: &iConfig}
	go func() {
		if err := svc.Run(ctx,
			meta.WithResyncPeriod(iConfig.InformerResyncPeriod),
			meta.WithKubeClient(kubeAPIIface),
		); err != nil {
			slog.Error("running service", "error", err)
			os.Exit(1)
		}
	}()

	m.Run()
}

func TestAPIs(t *testing.T) {
	svcClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		svcClient.Start(ctx, ct, 0)
	}, timeout, 100*time.Millisecond)

	// wait for the service to have sent the initial snapshot of entities
	// (at the end, will send the "SYNC_FINISHED" event)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		event := ReadChannel(ct, svcClient.Messages, timeout)
		require.Equal(ct, informer.EventType_SYNC_FINISHED, event.Type)
	}, timeout, 100*time.Millisecond)

	// WHEN a pod is created
	require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
		ObjectMeta: v1.ObjectMeta{
			Name:      "second-pod",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "test-container", Image: "nginx"},
			},
		},
	}))

	// THEN the informer cache sends the notification to its subscriptors
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		event := ReadChannel(ct, svcClient.Messages, timeout)
		assert.Equal(ct, informer.EventType_CREATED, event.Type)
		require.Equal(ct, "second-pod", event.Resource.Name)
		assert.Equal(ct, "Pod", event.Resource.Kind)
		assert.Equal(ct, "default", event.Resource.Namespace)
		// not checking some pod fields as they are not set by the testenv library
		// They must be checked in integration tests
		assert.NotEmpty(ct, event.Resource.Pod.Uid)
		assert.NotEmpty(ct, event.Resource.Pod.StartTimeStr)
	}, timeout, 100*time.Millisecond)
}

// The API server of these tests is older than the ResourceSlice API that the service needs.
func TestNodeDevicesWithoutTheResourceSliceAPI(t *testing.T) {
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", freePort),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		_, err := informer.NewNodeDeviceServiceClient(conn).
			GetNodeDevices(ctx, &informer.NodeDevicesRequest{NodeName: "node-1"})
		require.Equal(ct, codes.Unavailable, status.Code(err))
		assert.ErrorContains(ct, err, "could not find the requested resource")
	}, timeout, 100*time.Millisecond)

	svcClient := serviceClient{Address: fmt.Sprintf("127.0.0.1:%d", freePort)}
	svcClient.Start(ctx, t, 0)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		require.NotZero(ct, svcClient.syncSignalOnMessage.Load())
	}, timeout, 100*time.Millisecond)
}

func TestBlockedClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// a varied number of cache clients connect concurrently. Some of them are blocked
	// after a while, and they don't release the connection
	addr := fmt.Sprintf("127.0.0.1:%d", freePort)
	never1 := &serviceClient{Address: addr, stallAfterMessages: 1000000}
	never2 := &serviceClient{Address: addr, stallAfterMessages: 1000000}
	never3 := &serviceClient{Address: addr, stallAfterMessages: 1000000}
	stall5 := &serviceClient{Address: addr, stallAfterMessages: 5}
	stall10 := &serviceClient{Address: addr, stallAfterMessages: 10}
	stall15 := &serviceClient{Address: addr, stallAfterMessages: 15}
	stall15.Start(ctx, t, 0)
	never1.Start(ctx, t, 0)
	stall5.Start(ctx, t, 0)
	never2.Start(ctx, t, 0)
	stall10.Start(ctx, t, 0)
	never3.Start(ctx, t, 0)

	// generating a large number of notifications until the gRPC buffer of the
	// server-to-client connections is full, so the "Send" operation is blocked
	allSent := make(chan struct{})
	const createdPods = 1500
	go func() {
		for n := range createdPods {
			if err := k8sClient.Create(ctx, &corev1.Pod{
				ObjectMeta: v1.ObjectMeta{
					Name:      fmt.Sprintf("pod-%02d", n),
					Namespace: "default",
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "test-container", Image: "nginx"},
					},
				},
			}); err != nil {
				t.Error(err)
			}
		}
		close(allSent)
	}()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// the clients that got stalled, just received the expected number of messages
		// before they got blocked
		require.EqualValues(ct, 5, stall5.readMessages.Load())
		require.EqualValues(ct, 10, stall10.readMessages.Load())
		require.EqualValues(ct, 15, stall15.readMessages.Load())

		// but that did not block the rest of clients, which got all the expected messages
		require.GreaterOrEqual(ct, never1.readMessages.Load(), int32(createdPods))
		require.GreaterOrEqual(ct, never2.readMessages.Load(), int32(createdPods))
		require.GreaterOrEqual(ct, never3.readMessages.Load(), int32(createdPods))
	}, timeout, 100*time.Millisecond)

	// we don't exit until all the pods have been created, to avoid failing the
	// tests because the client.Create operation fails due to premature context cancellation
	ReadChannel(t, allSent, timeout)
}

// makes sure clients can connect before the cache starts and receive both the sync
// signal and the initial data
func TestAsynchronousStartup(t *testing.T) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// generating some contents to force a new Kube Cache service to take a while
	// to synchronize during initialization
	const createdPods = 20
	for n := range createdPods {
		require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
			ObjectMeta: v1.ObjectMeta{
				Name:      fmt.Sprintf("async-pod-%02d", n),
				Namespace: "default",
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{Name: "test-container", Image: "nginx"},
				},
			},
		}))
	}

	// creating a new Kube cache service instance that will start synchronizing with
	// the previously generated amount of data (also from previous tests)
	newFreePort := testutil.FreeTCPPort(t)

	// create few clients that start trying to connect and sync
	// even before the new cache service starts
	addr := fmt.Sprintf("127.0.0.1:%d", newFreePort)
	cl1 := serviceClient{Address: addr}
	cl2 := serviceClient{Address: addr}
	cl3 := serviceClient{Address: addr}

	//nolint:testifylint
	go func() {
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			cl1.Start(ctx, ct, 0)
		}, timeout, 100*time.Millisecond)
	}()
	//nolint:testifylint
	go func() {
		require.EventuallyWithT(t, func(ct *assert.CollectT) { cl2.Start(ctx, ct, 0) }, timeout, 100*time.Millisecond)
	}()
	//nolint:testifylint
	go func() {
		require.EventuallyWithT(t, func(ct *assert.CollectT) { cl3.Start(ctx, ct, 0) }, timeout, 100*time.Millisecond)
	}()

	iConfig := kubecache.DefaultConfig
	iConfig.Port = newFreePort
	iConfig.SendTimeout = time.Second
	svc := service.InformersCache{Config: &iConfig}
	go func() {
		if err := svc.Run(ctx,
			meta.WithResyncPeriod(iConfig.InformerResyncPeriod),
			meta.WithKubeClient(kubeAPIIface),
		); err != nil {
			t.Error(err)
		}
	}()

	// The clients should have received the Sync complete signal even if they
	// connected to the cache service before it was fully synchronized
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		require.NotZero(ct, cl1.syncSignalOnMessage.Load())
		require.NotZero(ct, cl2.syncSignalOnMessage.Load())
		require.NotZero(ct, cl3.syncSignalOnMessage.Load())
	}, timeout, 100*time.Millisecond)

	// Initial informer notifications can still be draining after the sync signal.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.GreaterOrEqual(ct, cl1.readMessages.Load(), int32(createdPods+1))
		assert.GreaterOrEqual(ct, cl2.readMessages.Load(), int32(createdPods+1))
		assert.GreaterOrEqual(ct, cl3.readMessages.Load(), int32(createdPods+1))
	}, timeout, 100*time.Millisecond)
}

func TestResultsSortedByTimestamp(t *testing.T) {
	// This test:
	// 1- retrieves all the existing K8s objects from previous test runs
	// 2- expects that they are sorted by timestamp
	// 3- creates 2 more objects and expects that they are not received
	//    before the initial synchronization is finished

	// this test runs better if runs within the whole test suite
	svcClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		svcClient.Start(ctx, ct, 0)
	}, timeout, 100*time.Millisecond)

	prevTS := int64(-1)
	// should get all the messages before ordered by timestamp
	for {
		evnt := testutil.ReadChannel(t, svcClient.Messages, timeout)
		if evnt.Type == informer.EventType_SYNC_FINISHED {
			break
		}
		// once we know that the synchronization is started, we deploy to extra pods expecting that
		// the update is received after SYNC_FINISHED, as they won't be part of the "welcome" list
		// submitted on connection
		if prevTS == -1 {
			require.NoError(t, k8sClient.Create(ctx, &corev1.Service{
				ObjectMeta: v1.ObjectMeta{Name: "service1-test-result-sorted", Namespace: "default"},
				Spec: corev1.ServiceSpec{
					Ports:     []corev1.ServicePort{{Name: "foo", Port: 8080}},
					ClusterIP: "10.0.0.123", ClusterIPs: []string{"10.0.0.123"},
				},
			}))
			require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
				ObjectMeta: v1.ObjectMeta{Name: "test-result-sorted-pod", Namespace: "default"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "test-container", Image: "nginx"}}},
				Status:     corev1.PodStatus{PodIP: "10.0.0.124"},
			}))
		}
		evntTS := evnt.Resource.StatusTimeEpoch
		require.LessOrEqual(t, prevTS, evntTS)
		prevTS = evntTS
	}
	// should get two extra pods after the sync signal
	newestObjects := map[string]struct{}{
		"service1-test-result-sorted": {},
		"test-result-sorted-pod":      {},
	}
	evnt := testutil.ReadChannel(t, svcClient.Messages, timeout)
	assert.Contains(t, newestObjects, evnt.Resource.Name)
	delete(newestObjects, evnt.Resource.Name)
	evnt = testutil.ReadChannel(t, svcClient.Messages, timeout)
	assert.Contains(t, newestObjects, evnt.Resource.Name)
}

func TestFilterByTimestamp(t *testing.T) {
	// this test:
	// retrieves all the elements whose status timestamp is newer than the test start
	// (will discard all the items deployed in previous tests)
	svcClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}

	// discard any previously created element from other tests
	// due to the resolution of Kubernetes timestamps, we need to force wait a second
	time.Sleep(time.Second)
	discardEventsBefore := time.Now().Unix()

	// filtering any event before this test
	require.NoError(t, k8sClient.Create(ctx, &corev1.Service{
		ObjectMeta: v1.ObjectMeta{Name: "service1-filter-by-ts", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports:     []corev1.ServicePort{{Name: "foo", Port: 8080}},
			ClusterIP: "10.0.0.125", ClusterIPs: []string{"10.0.0.125"},
		},
	}))
	require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
		ObjectMeta: v1.ObjectMeta{Name: "pod-filter-by-ts", Namespace: "default"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "test-container", Image: "nginx"}}},
		Status:     corev1.PodStatus{PodIP: "10.0.0.126"},
	}))
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		svcClient.Start(ctx, ct, discardEventsBefore)
	}, timeout, 100*time.Millisecond)

	// API writes can reach the informer after its welcome snapshot, so collect both
	// snapshot and live events until the expected objects and SYNC_FINISHED arrive.
	expectedObjects := map[string]struct{}{
		"service1-filter-by-ts": {},
		"pod-filter-by-ts":      {},
	}
	allowedObjects := maps.Clone(expectedObjects)
	syncFinished := false
	for len(expectedObjects) > 0 || !syncFinished {
		evnt := testutil.ReadChannel(t, svcClient.Messages, timeout)
		if evnt.Type == informer.EventType_SYNC_FINISHED {
			syncFinished = true
			continue
		}
		require.NotNil(t, evnt.Resource)
		require.Contains(t, allowedObjects, evnt.Resource.Name)
		delete(expectedObjects, evnt.Resource.Name)
	}

	require.NoError(t, k8sClient.Create(ctx, &corev1.Service{
		ObjectMeta: v1.ObjectMeta{Name: "more-filter-by-ts", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports:     []corev1.ServicePort{{Name: "foo", Port: 8080}},
			ClusterIP: "10.0.0.127", ClusterIPs: []string{"10.0.0.127"},
		},
	}))
	for {
		evnt := testutil.ReadChannel(t, svcClient.Messages, timeout)
		require.NotNil(t, evnt.Resource)
		if evnt.Resource.Name == "more-filter-by-ts" {
			break
		}
		// An event may be duplicated when the welcome snapshot races its AddFunc.
		require.Contains(t, allowedObjects, evnt.Resource.Name)
	}
}

func TestReconnectReceivesUpdatedObjectAfterFromTimestampEpoch(t *testing.T) {
	svcClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}
	name := "pod-reconnect-update-ts"

	require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
		ObjectMeta: v1.ObjectMeta{
			Name:      name,
			Namespace: "default",
			Labels:    map[string]string{"version": "v1"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "test-container", Image: "nginx"},
			},
		},
		Status: corev1.PodStatus{PodIP: "10.0.0.128"},
	}))

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		svcClient.Start(ctx, ct, 0)
	}, timeout, 100*time.Millisecond)

	var initialEvent *informer.Event
	for {
		event := testutil.ReadChannel(t, svcClient.Messages, timeout)
		if event.Type == informer.EventType_SYNC_FINISHED {
			break
		}
		if event.Resource != nil && event.Resource.Name == name {
			initialEvent = event
		}
	}

	require.NotNil(t, initialEvent)

	time.Sleep(time.Second)
	reconnectFrom := time.Now().Unix()

	reconnectedClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		reconnectedClient.Start(ctx, ct, reconnectFrom)
	}, timeout, 100*time.Millisecond)

	for {
		event := testutil.ReadChannel(t, reconnectedClient.Messages, timeout)
		if event.Type == informer.EventType_SYNC_FINISHED {
			break
		}
		require.NotNil(t, event.Resource)
		require.NotEqual(t, name, event.Resource.Name)
	}

	var pod corev1.Pod
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: "default"}, &pod))
	pod.Labels["version"] = "v2"
	require.NoError(t, k8sClient.Update(ctx, &pod))

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		event := testutil.ReadChannel(t, reconnectedClient.Messages, timeout)
		require.Equal(ct, informer.EventType_UPDATED, event.Type)
		require.NotNil(ct, event.Resource)
		require.Equal(ct, name, event.Resource.Name)
		assert.GreaterOrEqual(ct, event.Resource.StatusTimeEpoch, reconnectFrom)
		assert.Equal(ct, "v2", event.Resource.Labels["version"])
	}, timeout, 100*time.Millisecond)
}

func TestReconnectReceivesDeletedObjectAfterFromTimestampEpoch(t *testing.T) {
	svcClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}
	name := "pod-reconnect-delete-ts"

	require.NoError(t, k8sClient.Create(ctx, &corev1.Pod{
		ObjectMeta: v1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "test-container", Image: "nginx"},
			},
		},
		Status: corev1.PodStatus{PodIP: "10.0.0.129"},
	}))

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		svcClient.Start(ctx, ct, 0)
	}, timeout, 100*time.Millisecond)

	var initialEvent *informer.Event
	for {
		event := testutil.ReadChannel(t, svcClient.Messages, timeout)
		if event.Type == informer.EventType_SYNC_FINISHED {
			break
		}
		if event.Resource != nil && event.Resource.Name == name {
			initialEvent = event
		}
	}

	require.NotNil(t, initialEvent)

	time.Sleep(time.Second)
	reconnectFrom := time.Now().Unix()

	reconnectedClient := serviceClient{
		Address:  fmt.Sprintf("127.0.0.1:%d", freePort),
		Messages: make(chan *informer.Event, 10),
	}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		reconnectedClient.Start(ctx, ct, reconnectFrom)
	}, timeout, 100*time.Millisecond)

	for {
		event := testutil.ReadChannel(t, reconnectedClient.Messages, timeout)
		if event.Type == informer.EventType_SYNC_FINISHED {
			break
		}
		require.NotNil(t, event.Resource)
		require.NotEqual(t, name, event.Resource.Name)
	}

	pod := &corev1.Pod{ObjectMeta: v1.ObjectMeta{Name: name, Namespace: "default"}}
	require.NoError(t, k8sClient.Delete(ctx, pod))

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		event := testutil.ReadChannel(t, reconnectedClient.Messages, timeout)
		require.Equal(ct, informer.EventType_DELETED, event.Type)
		require.NotNil(ct, event.Resource)
		require.Equal(ct, name, event.Resource.Name)
		assert.GreaterOrEqual(ct, event.Resource.StatusTimeEpoch, reconnectFrom)
	}, timeout, 100*time.Millisecond)
}

func ReadChannel[T any](t require.TestingT, inCh <-chan T, timeout time.Duration) T {
	var item T
	select {
	case item = <-inCh:
		return item
	case <-time.After(timeout):
		t.Errorf("timeout (%s) while waiting for event in input channel", timeout)
		t.FailNow()
	}
	return item
}

type serviceClient struct {
	// Address of the cache service
	Address string
	// Messages to be forwarded on read. If nil, the client won't forward anything
	Messages chan *informer.Event
	// counter of read messages
	readMessages atomic.Int32
	// if != 0, the client will be blocked when the count of read messages reach stallAfterMessages
	stallAfterMessages int32
	// stores at which message number the signal is synced
	syncSignalOnMessage atomic.Int32
}

func (sc *serviceClient) Start(ctx context.Context, t require.TestingT, fromTS int64) {
	conn, err := grpc.NewClient(sc.Address,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)

	eventsClient := informer.NewEventStreamServiceClient(conn)

	// Subscribe to the event stream.
	stream, err := eventsClient.Subscribe(ctx, &informer.SubscribeMessage{FromTimestampEpoch: fromTS})
	require.NoError(t, err)
	if err != nil {
		return
	}

	// Receive and print messages.
	go func() {
		defer conn.Close()
		for {
			if sc.stallAfterMessages != 0 && sc.stallAfterMessages == sc.readMessages.Load() {
				// just block without doing any connection activity
				// nor closing/releasing the connection
				<-stream.Context().Done()
				return
			}
			event, err := stream.Recv()
			if err != nil {
				slog.Error("receiving message at client side", "error", err)
				break
			}
			sc.readMessages.Add(1)
			if sc.Messages != nil {
				sc.Messages <- event
			}
			if event.Type == informer.EventType_SYNC_FINISHED {
				if sc.syncSignalOnMessage.Load() != 0 {
					slog.Error(fmt.Sprintf("client %s: can't receive two signal sync messages! (received at %d and %d)",
						conn.GetState().String(), sc.syncSignalOnMessage.Load(), sc.readMessages.Load()))
					return
				}
				sc.syncSignalOnMessage.Store(sc.readMessages.Load())
			}
		}
	}()
}
