// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const (
	timeout      = 5 * time.Second
	emptyTimeout = 100 * time.Millisecond
)

const (
	namespace      = "test-ns"
	containerPID   = 123
	containerID    = "container-123"
	containerName  = "container-123-name"
	containerPort  = 332
	replicaSetName = "the-deployment-123456789"
	deploymentName = "the-deployment"
	podName        = "the-deployment-123456789-abcde"
)

func testKubeMatch(t *testing.T, m Event[ProcessMatch], name string, pid app.PID) {
	assert.Equal(t, EventCreated, m.Type)
	require.Len(t, m.Obj.Criteria, 1)
	assert.Equal(t, name, m.Obj.Criteria[0].GetName())
	assert.Equal(t, pid, m.Obj.Process.Pid)
}

func TestWatcherKubeEnricher(t *testing.T) {
	type event struct {
		fn           func(input *msg.Queue[[]Event[ProcessAttrs]], fInformer meta.Notifier)
		shouldNotify bool
	}
	type testCase struct {
		name  string
		steps []event
	}
	// test deployment functions
	process := func(input *msg.Queue[[]Event[ProcessAttrs]], _ meta.Notifier) {
		newProcess(input, containerPID, []uint32{containerPort})
	}
	pod := func(_ *msg.Queue[[]Event[ProcessAttrs]], fInformer meta.Notifier) {
		deployPod(fInformer, podName, containerID, containerName, nil)
	}
	ownedPod := func(_ *msg.Queue[[]Event[ProcessAttrs]], fInformer meta.Notifier) {
		deployOwnedPod(fInformer, namespace, podName, replicaSetName, deploymentName, containerID, containerName)
	}

	// The watcherKubeEnricher has to listen and relate information from multiple asynchronous sources.
	// Each test case verifies that whatever the order of the events is, the process is forwarded
	// exactly once, and only when its pod metadata is known
	testCases := []testCase{
		{name: "process-pod", steps: []event{{fn: process, shouldNotify: false}, {fn: ownedPod, shouldNotify: true}}},
		{name: "pod-process", steps: []event{{fn: ownedPod, shouldNotify: false}, {fn: process, shouldNotify: true}}},
		{name: "process-pod (no owner)", steps: []event{{fn: process, shouldNotify: false}, {fn: pod, shouldNotify: true}}},
		{name: "pod-process (no owner)", steps: []event{{fn: pod, shouldNotify: false}, {fn: process, shouldNotify: true}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			containerInfoForPID = fakeContainerInfo

			// Setup a fake K8s API connected to the watcherKubeEnricher
			fInformer := &fakeInformer{}
			store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
			input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
			defer input.Close()
			output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
			outputCh := output.Subscribe()
			wkeNodeFunc, err := WatcherKubeEnricherProvider(&fakeMetadataProvider{store: store}, input, output)(t.Context())
			require.NoError(t, err)
			go wkeNodeFunc(t.Context())

			// deploy all the involved elements where the metadata are composed of
			// in different orders to test that watcherKubeEnricher will eventually handle everything
			var events []Event[ProcessAttrs]
			for _, step := range tc.steps {
				step.fn(input, fInformer)
				if step.shouldNotify {
					events = testutil.ReadChannel(t, outputCh, timeout)
				} else {
					testutil.ChannelEmpty(t, outputCh, emptyTimeout)
				}
			}

			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, EventCreated, event.Type)
			assert.EqualValues(t, containerPID, event.Obj.pid)
			assert.Equal(t, []uint32{containerPort}, event.Obj.openPorts)
			assert.Equal(t, containerName, event.Obj.metadata[services.AttrContainerName])
			assert.Equal(t, namespace, event.Obj.metadata[services.AttrNamespace])
			assert.Equal(t, podName, event.Obj.metadata[services.AttrPodName])
			if strings.Contains(tc.name, "(no owner)") {
				assert.Empty(t, event.Obj.metadata[services.AttrReplicaSetName])
				assert.Empty(t, event.Obj.metadata[services.AttrDeploymentName])
			} else {
				assert.Equal(t, replicaSetName, event.Obj.metadata[services.AttrReplicaSetName])
				assert.Equal(t, deploymentName, event.Obj.metadata[services.AttrDeploymentName])
			}
		})
	}
}

func TestWatcherKubeEnricherForwardsProcessesWithoutContainer(t *testing.T) {
	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputCh := output.Subscribe()
	defer output.Close()

	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{}, fmt.Errorf("looking up container: %w", container.ErrContainerNotFound)
	}
	t.Cleanup(func() {
		containerInfoForPID = prevContainerInfoForPID
	})

	now := time.Now()
	wk.now = func() time.Time { return now }

	wk.enrichProcessEvent([]Event[ProcessAttrs]{
		{Type: EventCreated, Obj: ProcessAttrs{pid: 1, openPorts: []uint32{10248}}},
	})
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)
	assert.Empty(t, wk.retryPendingProcesses())

	now = now.Add(containerLookupGracePeriod)
	assert.Equal(t, []Event[ProcessAttrs]{{
		Type: EventCreated,
		Obj:  ProcessAttrs{pid: 1, openPorts: []uint32{10248}},
	}}, wk.retryPendingProcesses())
	assert.Empty(t, wk.pendingByPID)
	assert.Empty(t, wk.containerByPID)
	assert.Empty(t, wk.processByContainer)
}

func TestWatcherKubeEnricherRetriesContainerLookup(t *testing.T) {
	var cgroupReady bool
	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(pid app.PID) (container.Info, error) {
		if !cgroupReady {
			return container.Info{}, container.ErrContainerNotFound
		}
		return fakeContainerInfo(pid)
	}
	t.Cleanup(func() { containerInfoForPID = prevContainerInfoForPID })

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputCh := output.Subscribe()
	defer output.Close()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	pod := &informer.ObjectMeta{
		Name: "pod-1", Namespace: namespace, Kind: "Pod",
		Pod: &informer.PodInfo{Containers: []*informer.ContainerInfo{{Id: "container-1", Name: "app"}}},
	}

	t.Run("on the next Pod event", func(t *testing.T) {
		cgroupReady = false
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 1}}})
		testutil.ChannelEmpty(t, outputCh, emptyTimeout)

		cgroupReady = true
		fInformer.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: pod})
		wk.enrichPodEvent(t.Context(), Event[*informer.ObjectMeta]{Type: EventCreated, Obj: pod})

		events := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, events, 1)
		assert.Equal(t, EventCreated, events[0].Type)
		assert.Equal(t, app.PID(1), events[0].Obj.pid)
		assert.Equal(t, "pod-1", events[0].Obj.metadata[services.AttrPodName])
		assert.Empty(t, wk.pendingByPID)
	})

	t.Run("on a periodic retry when the Pod is already known", func(t *testing.T) {
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventDeleted, Obj: ProcessAttrs{pid: 1}}})
		testutil.ReadChannel(t, outputCh, timeout)

		cgroupReady = false
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 1}}})
		testutil.ChannelEmpty(t, outputCh, emptyTimeout)

		cgroupReady = true
		events := wk.retryPendingProcesses()
		require.Len(t, events, 1)
		assert.Equal(t, "pod-1", events[0].Obj.metadata[services.AttrPodName])
		assert.Empty(t, wk.pendingByPID)
	})

	t.Run("never after the process terminates", func(t *testing.T) {
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventDeleted, Obj: ProcessAttrs{pid: 1}}})
		testutil.ReadChannel(t, outputCh, timeout)

		cgroupReady = false
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 2}}})
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventDeleted, Obj: ProcessAttrs{pid: 2}}})
		testutil.ReadChannel(t, outputCh, timeout)
		assert.Empty(t, wk.pendingByPID)

		cgroupReady = true
		assert.Empty(t, wk.retryPendingProcesses())
	})
}

func TestWatcherKubeEnricherDropsProcessWhoseLookupKeepsFailing(t *testing.T) {
	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{}, errors.New("reading cgroup: permission denied")
	}
	t.Cleanup(func() { containerInfoForPID = prevContainerInfoForPID })

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer output.Close()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)
	now := time.Now()
	wk.now = func() time.Time { return now }

	wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 1}}})
	require.Contains(t, wk.pendingByPID, app.PID(1))

	now = now.Add(containerLookupGracePeriod / 2)
	wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 1}}})
	now = now.Add(containerLookupGracePeriod / 2)

	assert.Empty(t, wk.retryPendingProcesses())
	assert.Empty(t, wk.pendingByPID)
}

func TestWatcherKubeEnricherAppliesK8sCriteriaAfterLateContainerLookup(t *testing.T) {
	var cgroupReady atomic.Bool
	prevContainerInfoForPID, prevProcessInfo := containerInfoForPID, processInfo
	containerInfoForPID = func(pid app.PID) (container.Info, error) {
		if !cgroupReady.Load() {
			return container.Info{}, container.ErrContainerNotFound
		}
		return fakeContainerInfo(pid)
	}
	processInfo = fakeProcessInfo
	t.Cleanup(func() {
		containerInfoForPID = prevContainerInfoForPID
		processInfo = prevProcessInfo
	})

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	inputQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer inputQueue.Close()
	connectQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]Event[ProcessMatch]](msg.ChannelBufferLen(10))
	outputCh := outputQueue.Subscribe()
	swi := swarm.Instancer{}
	swi.Add(WatcherKubeEnricherProvider(&fakeMetadataProvider{store: store}, inputQueue, connectQueue))

	pipeConfig := obi.Config{}
	require.NoError(t, yaml.Unmarshal([]byte(`discovery:
  instrument:
  - name: everything
    exe_path: "*"
  exclude_instrument:
  - k8s_namespace: kube-system
`), &pipeConfig))
	swi.Add(criteriaMatcherProvider(&pipeConfig, connectQueue, outputQueue, FindingCriteria(&pipeConfig), nil, nil))

	nodesRunner, err := swi.Instance(t.Context())
	require.NoError(t, err)
	nodesRunner.Start(t.Context())

	deployOwnedPod(fInformer, "kube-system", "coredns-abc", "coredns", "coredns", "container-77", "coredns")
	deployOwnedPod(fInformer, "apps", "web-abc", "web", "web", "container-78", "web")

	newProcess(inputQueue, 77, []uint32{53})
	newProcess(inputQueue, 78, []uint32{8080})
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)

	cgroupReady.Store(true)
	matches := testutil.ReadChannel(t, outputCh, timeout)
	require.Len(t, matches, 1)
	testKubeMatch(t, matches[0], "everything", 78)
	testutil.ChannelEmpty(t, outputCh, 2*containerLookupRetryInterval)
}

func TestWatcherKubeEnricherWithMatcher(t *testing.T) {
	containerInfoForPID = fakeContainerInfo
	processInfo = fakeProcessInfo

	// Setup a fake K8s API connected to the watcherKubeEnricher
	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	inputQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer inputQueue.Close()
	connectQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]Event[ProcessMatch]](msg.ChannelBufferLen(10))
	outputCh := outputQueue.Subscribe()
	swi := swarm.Instancer{}
	swi.Add(WatcherKubeEnricherProvider(&fakeMetadataProvider{store: store}, inputQueue, connectQueue))

	pipeConfig := obi.Config{}
	require.NoError(t, yaml.Unmarshal([]byte(`discovery:
  services:
  - name: port-only
    namespace: foo
    open_ports: 80
  - name: metadata-only
    k8s_pod_name: chichi
  - name: both
    open_ports: 443
    k8s_deployment_name: chacha*
  - name: pod-label-only
    k8s_pod_labels:
      instrument: "obi"
  - name: pod-multi-label-only
    k8s_pod_labels:
      instrument: "ebpf"
      lang: "go*"
  - name: pod-annotation-only
    k8s_pod_annotations:
      deploy.type: "canary"
  - name: pod-multi-annotation-only
    k8s_pod_annotations:
      deploy.type: "prod"
      version: "v[0-9]*"
`), &pipeConfig))

	swi.Add(criteriaMatcherProvider(&pipeConfig, connectQueue, outputQueue, FindingCriteria(&pipeConfig), nil, nil))

	nodesRunner, err := swi.Instance(t.Context())
	require.NoError(t, err)

	nodesRunner.Start(t.Context())

	// sending some events that shouldn't match any of the above discovery criteria
	// so they won't be forwarded before any of later matched events
	newProcess(inputQueue, 123, []uint32{777})
	newProcess(inputQueue, 456, []uint32{})
	newProcess(inputQueue, 789, []uint32{443})
	deployOwnedPod(fInformer, namespace, "depl-rsid-podid", "depl-rsid", "depl", "container-789", "container-789-name")

	// sending events that will match and will be forwarded
	t.Run("port-only match", func(t *testing.T) {
		newProcess(inputQueue, 12, []uint32{80})
		deployPod(fInformer, "port-only-pod", "container-12", "container-12-name", nil)
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "port-only", 12)
	})

	t.Run("metadata-only match", func(t *testing.T) {
		newProcess(inputQueue, 34, []uint32{8080})
		deployPod(fInformer, "chichi", "container-34", "container-34-name", nil)
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "metadata-only", 34)
	})

	t.Run("pod-label-only match", func(t *testing.T) {
		newProcess(inputQueue, 42, []uint32{8080})
		deployPod(fInformer, "labeltest", "container-42", "container-42-name", map[string]string{"instrument": "obi"})
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "pod-label-only", 42)
	})

	t.Run("pod-multi-label-only match", func(t *testing.T) {
		newProcess(inputQueue, 43, []uint32{8080})
		deployPod(fInformer, "multi-labeltest", "container-43", "container-43-name", map[string]string{"instrument": "ebpf", "lang": "golang"})
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "pod-multi-label-only", 43)
	})

	t.Run("pod-annotation-only match", func(t *testing.T) {
		newProcess(inputQueue, 44, []uint32{8080})
		deployPod(fInformer, "annotationtest", "container-44", "container-44-name", nil, map[string]string{"deploy.type": "canary"})
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "pod-annotation-only", 44)
	})

	t.Run("pod-multi-annotation-only match", func(t *testing.T) {
		newProcess(inputQueue, 45, []uint32{8080})
		deployPod(fInformer, "multi-annotationtest", "container-45", "container-45-name", nil, map[string]string{"deploy.type": "prod", "version": "v1"})
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "pod-multi-annotation-only", 45)
	})

	t.Run("both process and metadata match", func(t *testing.T) {
		newProcess(inputQueue, 56, []uint32{443})
		deployOwnedPod(fInformer, namespace, "chacha-rsid-podid", "chacha-rsid", "chacha", "container-56", "container-56-name")
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 1)
		testKubeMatch(t, matches[0], "both", 56)
	})

	t.Run("process deletion", func(t *testing.T) {
		inputQueue.Send([]Event[ProcessAttrs]{
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 123}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 456}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 789}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 1011}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 12}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 34}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 42}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 43}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 44}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 45}},
			{Type: EventDeleted, Obj: ProcessAttrs{pid: 56}},
		})
		// only forwards the deletion of the processes that were already matched
		matches := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, matches, 7)
		assert.Equal(t, EventDeleted, matches[0].Type)
		assert.EqualValues(t, 12, matches[0].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[1].Type)
		assert.EqualValues(t, 34, matches[1].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[2].Type)
		assert.EqualValues(t, 42, matches[2].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[3].Type)
		assert.EqualValues(t, 43, matches[3].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[4].Type)
		assert.EqualValues(t, 44, matches[4].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[5].Type)
		assert.EqualValues(t, 45, matches[5].Obj.Process.Pid)
		assert.Equal(t, EventDeleted, matches[6].Type)
		assert.EqualValues(t, 56, matches[6].Obj.Process.Pid)
	})
}

func TestWatcherKubeEnricherWithMultiPIDContainers(t *testing.T) {
	// Setup a fake K8s API connected to the watcherKubeEnricher
	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputCh := output.Subscribe()
	defer output.Close()

	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	const containerAll = "container-contains-all"
	const containerAllName = "container-contains-all-name"

	// Fake container info function that returns the same container string
	// for any PID we ask for
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{ContainerID: containerAll}, nil
	}

	// Send two PID events. Their pod is not known yet, so they are held instead of forwarded bare.
	// A process reported again (e.g. after opening a new port) replaces its previous copy
	wk.enrichProcessEvent([]Event[ProcessAttrs]{
		{Type: EventCreated, Obj: ProcessAttrs{pid: 1}},
		{Type: EventCreated, Obj: ProcessAttrs{pid: 2}},
		{Type: EventCreated, Obj: ProcessAttrs{pid: 1}},
	})

	testutil.ChannelEmpty(t, outputCh, emptyTimeout)
	assert.Len(t, wk.processByContainer[containerAll], 2)

	podEvent := &informer.ObjectMeta{
		Name: "myservice", Namespace: namespace, Labels: map[string]string{"instrument": "ebpf", "lang": "golang"}, Annotations: map[string]string{"deploy.type": "prod"},
		Kind: "Pod",
		Pod: &informer.PodInfo{
			Containers: []*informer.ContainerInfo{{Id: containerAll, Name: containerAllName}},
		},
	}

	// Let's add pod metadata now
	wk.enrichPodEvent(t.Context(), Event[*informer.ObjectMeta]{Type: EventCreated, Obj: podEvent})

	// We should see us notified about two matched processes, pid 1 and pid 2
	events := testutil.ReadChannel(t, outputCh, timeout)
	assert.Len(t, events, 2)

	for _, event := range events {
		assert.Equal(t, Event[ProcessAttrs]{
			Type: EventCreated,
			Obj: ProcessAttrs{
				pid: event.Obj.pid,
				metadata: map[string]string{
					"k8s_namespace":      "test-ns",
					"k8s_owner_name":     "myservice",
					"k8s_pod_name":       "myservice",
					"k8s_container_name": containerAllName,
				},
				podLabels: map[string]string{
					"instrument": "ebpf",
					"lang":       "golang",
				},
				podAnnotations: map[string]string{
					"deploy.type": "prod",
				},
			},
		}, event)
	}

	// Test delete of pids, ensuring we don't delete the whole containerProcessMapping
	wk.enrichProcessEvent([]Event[ProcessAttrs]{
		{Type: EventDeleted, Obj: ProcessAttrs{pid: 1}},
	})

	events = testutil.ReadChannel(t, outputCh, timeout)
	assert.Len(t, events, 1)

	pidProc, ok := wk.processByContainer[containerAll]
	assert.True(t, ok)
	assert.Len(t, pidProc, 1)

	_, ok = wk.containerByPID[app.PID(1)]
	assert.False(t, ok)

	_, ok = wk.containerByPID[app.PID(2)]
	assert.True(t, ok)

	// Let's delete the other process inside the container, the map should be cleaned up fully
	wk.enrichProcessEvent([]Event[ProcessAttrs]{
		{Type: EventDeleted, Obj: ProcessAttrs{pid: 2}},
	})

	events = testutil.ReadChannel(t, outputCh, timeout)
	assert.Len(t, events, 1)

	_, ok = wk.processByContainer[containerAll]
	assert.False(t, ok)

	_, ok = wk.containerByPID[app.PID(2)]
	assert.False(t, ok)
}

// A process seen before its Pod metadata used to be forwarded bare, matched by exe_path and never
// re-evaluated, so k8s_namespace exclusions did not apply to it
func TestWatcherKubeEnricherHoldsProcessUntilPodIsKnown(t *testing.T) {
	prevContainerInfoForPID, prevProcessInfo := containerInfoForPID, processInfo
	containerInfoForPID = fakeContainerInfo
	processInfo = fakeProcessInfo
	t.Cleanup(func() {
		containerInfoForPID = prevContainerInfoForPID
		processInfo = prevProcessInfo
	})

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	inputQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer inputQueue.Close()
	connectQueue := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]Event[ProcessMatch]](msg.ChannelBufferLen(10))
	outputCh := outputQueue.Subscribe()
	swi := swarm.Instancer{}
	swi.Add(WatcherKubeEnricherProvider(&fakeMetadataProvider{store: store}, inputQueue, connectQueue))

	pipeConfig := obi.Config{}
	require.NoError(t, yaml.Unmarshal([]byte(`discovery:
  instrument:
  - name: everything
    exe_path: "*"
  exclude_instrument:
  - k8s_namespace: kube-system
`), &pipeConfig))
	swi.Add(criteriaMatcherProvider(&pipeConfig, connectQueue, outputQueue, FindingCriteria(&pipeConfig), nil, nil))

	nodesRunner, err := swi.Instance(t.Context())
	require.NoError(t, err)
	nodesRunner.Start(t.Context())

	// both processes are discovered before their Pods are known
	newProcess(inputQueue, 77, []uint32{53})
	newProcess(inputQueue, 78, []uint32{8080})
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)

	// the excluded namespace is only known once the Pod arrives
	deployOwnedPod(fInformer, "kube-system", "coredns-abc", "coredns", "coredns", "container-77", "coredns")
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)

	deployOwnedPod(fInformer, "apps", "web-abc", "web", "web", "container-78", "web")
	matches := testutil.ReadChannel(t, outputCh, timeout)
	require.Len(t, matches, 1)
	testKubeMatch(t, matches[0], "everything", 78)
}

// a Pod sandbox is never among the Pod containers: its process is kept and never forwarded
func TestWatcherKubeEnricherNeverForwardsPodSandbox(t *testing.T) {
	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{ContainerID: "sandbox-1"}, nil
	}
	t.Cleanup(func() { containerInfoForPID = prevContainerInfoForPID })

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputCh := output.Subscribe()
	defer output.Close()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	pod := &informer.ObjectMeta{
		Name: "pod-1", Namespace: namespace, Kind: "Pod",
		Pod: &informer.PodInfo{Containers: []*informer.ContainerInfo{{Id: "container-1", Name: "app"}}},
	}
	fInformer.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: pod})
	wk.enrichPodEvent(t.Context(), Event[*informer.ObjectMeta]{Type: EventCreated, Obj: pod})

	wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 1}}})
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)

	// nor on later Pod updates
	wk.enrichPodEvent(t.Context(), Event[*informer.ObjectMeta]{Type: EventCreated, Obj: pod})
	testutil.ChannelEmpty(t, outputCh, emptyTimeout)
	assert.Len(t, wk.processByContainer["sandbox-1"], 1)
}

func TestWatcherKubeEnricherForwardsUnknownKubeletCgroupProcess(t *testing.T) {
	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{}, container.ErrUnknownKubeletCgroup
	}
	t.Cleanup(func() { containerInfoForPID = prevContainerInfoForPID })

	fInformer := &fakeInformer{}
	store := kube.NewStore(fInformer, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	outputCh := output.Subscribe()
	defer output.Close()

	logs := &bytes.Buffer{}
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)
	wk.log = slog.New(slog.NewTextHandler(logs, nil))

	// forwarded bare, as a host process, with a single warning even if reported twice
	for range 2 {
		wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventCreated, Obj: ProcessAttrs{pid: 7}}})
		events := testutil.ReadChannel(t, outputCh, timeout)
		require.Len(t, events, 1)
		assert.Equal(t, Event[ProcessAttrs]{Type: EventCreated, Obj: ProcessAttrs{pid: 7}}, events[0])
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"))
	assert.Contains(t, logs.String(), "unrecognized container ID format")
	assert.Empty(t, wk.processByContainer)

	// the warning state is dropped with the process
	wk.enrichProcessEvent([]Event[ProcessAttrs]{{Type: EventDeleted, Obj: ProcessAttrs{pid: 7}}})
	testutil.ReadChannel(t, outputCh, timeout)
	assert.Empty(t, wk.unknownCgroupWarned)
}

func newProcess(input *msg.Queue[[]Event[ProcessAttrs]], pid app.PID, ports []uint32) {
	input.Send([]Event[ProcessAttrs]{{
		Type: EventCreated,
		Obj:  ProcessAttrs{pid: pid, openPorts: ports},
	}})
}

func deployPod(fInformer meta.Notifier, name, containerID string, containerName string, labels map[string]string, annotations ...map[string]string) {
	var podAnnotations map[string]string
	if len(annotations) > 0 {
		podAnnotations = annotations[0]
	}
	fInformer.Notify(&informer.Event{
		Type: informer.EventType_CREATED,
		Resource: &informer.ObjectMeta{
			Name: name, Namespace: namespace, Labels: labels, Annotations: podAnnotations,
			Kind: "Pod",
			Pod: &informer.PodInfo{
				Containers: []*informer.ContainerInfo{{Id: containerID, Name: containerName}},
			},
		},
	})
}

func deployOwnedPod(fInformer meta.Notifier, ns, name, replicaSetName, deploymentName, containerID string, containerName string) {
	fInformer.Notify(&informer.Event{
		Type: informer.EventType_CREATED,
		Resource: &informer.ObjectMeta{
			Name: name, Namespace: ns,
			Kind: "Pod",
			Pod: &informer.PodInfo{
				Containers: []*informer.ContainerInfo{{Id: containerID, Name: containerName}},
				Owners: []*informer.Owner{
					{Name: replicaSetName, Kind: "ReplicaSet"},
					{Name: deploymentName, Kind: "Deployment"},
				},
			},
		},
	})
}

func fakeContainerInfo(pid app.PID) (container.Info, error) {
	return container.Info{ContainerID: fmt.Sprintf("container-%d", pid)}, nil
}

func fakeProcessInfo(pp ProcessAttrs) (*services.ProcessInfo, error) {
	return &services.ProcessInfo{
		Pid:       pp.pid,
		OpenPorts: pp.openPorts,
		ExePath:   fmt.Sprintf("/bin/process%d", pp.pid),
	}, nil
}

type fakeMetadataProvider struct {
	store *kube.Store
}

func (i *fakeMetadataProvider) IsKubeEnabled() bool { return true }

func (i *fakeMetadataProvider) Get(_ context.Context) (*kube.Store, error) {
	return i.store, nil
}

type fakeInformer struct {
	mt        sync.Mutex
	observers map[string]meta.Observer
}

func (f *fakeInformer) Subscribe(observer meta.Observer) {
	f.mt.Lock()
	defer f.mt.Unlock()
	if f.observers == nil {
		f.observers = map[string]meta.Observer{}
	}
	f.observers[observer.ID()] = observer
}

func (f *fakeInformer) Unsubscribe(observer meta.Observer) {
	f.mt.Lock()
	defer f.mt.Unlock()
	delete(f.observers, observer.ID())
}

func (f *fakeInformer) Notify(event *informer.Event) {
	f.mt.Lock()
	defer f.mt.Unlock()
	for _, observer := range f.observers {
		_ = observer.On(event)
	}
}

func TestWatcherKubeEnricherOnDoesNotBlockAndStopsWithEnrich(t *testing.T) {
	store := kube.NewStore(&fakeInformer{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	output.Subscribe()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	pod := &informer.ObjectMeta{
		Name: "pod-1", Namespace: namespace, Kind: "Pod",
		Pod: &informer.PodInfo{Containers: []*informer.ContainerInfo{{Id: "container-1", Name: "app"}}},
	}
	event := &informer.Event{Type: informer.EventType_CREATED, Resource: pod}

	// enrich is not running yet: On must not block regardless of how many events arrive
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		for range 1000 {
			assert.NoError(t, wk.On(event))
		}
	}()
	testutil.ReadChannel(t, delivered, timeout)

	enrichDone := make(chan struct{})
	go func() {
		defer close(enrichDone)
		wk.enrich(t.Context())
	}()
	input.Close()
	testutil.ReadChannel(t, enrichDone, timeout)

	require.ErrorIs(t, wk.On(event), errWatcherKubeEnricherStopped)
}

// A pod arriving while its process is held, followed by the process termination, must be
// published in that order, as the pod and process events are enriched and published by the
// same loop.
func TestWatcherKubeEnricherPublishesPodBeforeLaterProcessTermination(t *testing.T) {
	prevContainerInfoForPID := containerInfoForPID
	containerInfoForPID = func(_ app.PID) (container.Info, error) {
		return container.Info{ContainerID: "container-1"}, nil
	}
	t.Cleanup(func() { containerInfoForPID = prevContainerInfoForPID })

	store := kube.NewStore(&fakeInformer{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	// unbuffered, so publishing blocks until the test reads
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(0))
	outputCh := output.Subscribe()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	go wk.enrich(t.Context())

	process := ProcessAttrs{pid: 1}
	input.SendCtx(t.Context(), []Event[ProcessAttrs]{{Type: EventCreated, Obj: process}})
	require.Eventually(t, func() bool {
		wk.mt.RLock()
		defer wk.mt.RUnlock()
		return len(wk.processByContainer["container-1"]) == 1
	}, timeout, time.Millisecond)

	pod := &informer.ObjectMeta{
		Name: "pod-1", Namespace: namespace, Kind: "Pod",
		Pod: &informer.PodInfo{Containers: []*informer.ContainerInfo{{Id: "container-1", Name: "app"}}},
	}
	require.NoError(t, wk.On(&informer.Event{Type: informer.EventType_CREATED, Resource: pod}))
	// once the loop takes the signal it handles the pod event before selecting again,
	// blocked on publishing it as nobody reads the output yet
	require.Eventually(t, func() bool { return len(wk.podEventsReady) == 0 }, timeout, time.Millisecond)
	input.SendCtx(t.Context(), []Event[ProcessAttrs]{{Type: EventDeleted, Obj: process}})

	created := testutil.ReadChannel(t, outputCh, timeout)
	require.Len(t, created, 1)
	assert.Equal(t, EventCreated, created[0].Type)

	deleted := testutil.ReadChannel(t, outputCh, timeout)
	require.Len(t, deleted, 1)
	assert.Equal(t, EventDeleted, deleted[0].Type)
}

func TestWatcherKubeEnricherForwardsExecutableReplacement(t *testing.T) {
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(1))
	t.Cleanup(output.Close)
	events := output.Subscribe()
	store := kube.NewStore(&fakeInformer{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	wk := newWatcherKubeEnricher(store, nil, output)
	process := ProcessAttrs{pid: containerPID, startTime: 100, executable: cacheKey{Dev: 1, Ino: 2}}
	wk.containerByPID[containerPID] = container.Info{ContainerID: containerID}
	wk.processByContainer[containerID] = []ProcessAttrs{process}
	replacement := []Event[ProcessAttrs]{{Type: EventExecutableReplaced, Obj: process}}

	wk.enrichProcessEvent(replacement)

	require.Equal(t, replacement, testutil.ReadChannel(t, events, timeout))
	require.NotContains(t, wk.containerByPID, app.PID(containerPID))
	require.NotContains(t, wk.processByContainer, containerID)
}

func TestWatcherKubeEnricherDrainsPodEventsInBatches(t *testing.T) {
	store := kube.NewStore(&fakeInformer{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	input := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	defer input.Close()
	output := msg.NewQueue[[]Event[ProcessAttrs]](msg.ChannelBufferLen(10))
	output.Subscribe()
	wk := newWatcherKubeEnricher(store, input.Subscribe(), output)

	pod := &informer.ObjectMeta{
		Name: "pod-1", Namespace: namespace, Kind: "Pod",
		Pod: &informer.PodInfo{Containers: []*informer.ContainerInfo{{Id: "container-1", Name: "app"}}},
	}
	const queued = 2*podEventsBatchSize + 1
	for range queued {
		require.NoError(t, wk.On(&informer.Event{Type: informer.EventType_CREATED, Resource: pod}))
	}
	<-wk.podEventsReady

	wk.drainPodEvents(t.Context())

	// the rest is left for later wake-ups, so other sources are served in between
	require.Len(t, wk.podEventsReady, 1)
	remaining := 0
	for {
		if _, ok := wk.podEvents.TryDequeue(); !ok {
			break
		}
		remaining++
	}
	assert.Equal(t, queued-podEventsBatchSize, remaining)
}
