// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package k8s

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	ikube "go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	testContainerID      = "a3a2c831c9ef9fe82d17ef9d9b10a44586bcea8b3223d5b35cccc7f0d1fe9218"
	testOtherContainerID = "5e1d6ab1c0f4e2a8b7d9c3f6e8a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5"
	testCgroupID         = 7
	testRootCgroupID     = 1 // what every process reports on a cgroup v1 host
	testPID              = 100
	testOtherPID         = 200
	testHostPID          = 300
	testHostNodeIP       = "10.0.1.1"
	testHostNetPod       = "agent-x7k2p"
	testHostNetPodNs     = "obs"
	testHostNetPodApp    = "agent"
	testSocketStartNs    = uint64(10 * time.Second)
	// in clock ticks: started after the socket, so it only reused the socket's pid
	testLaterStartTicks = 20 * clockTicksPerSecond
)

var errProcessGone = errors.New("no such process")

func TestMain(m *testing.M) {
	// the start times in these tests assume a host that was never suspended
	bootOffset = func() time.Duration { return 0 }
	os.Exit(m.Run())
}

// fakeProcesses answers InfoForPID and StartTime from tables and counts the InfoForPID calls.
// A known process started at boot unless startTicks says otherwise.
type fakeProcesses struct {
	byPID      map[uint32]container.Info
	errs       map[uint32]error
	startTicks map[uint32]uint64
	startErrs  map[uint32]error
	// runs once, after the first read of either kind: another process takes the pid
	reuse func()
	calls int
}

func (f *fakeProcesses) afterRead() {
	if reuse := f.reuse; reuse != nil {
		f.reuse = nil
		reuse()
	}
}

func (f *fakeProcesses) infoForPID(pid app.PID) (container.Info, error) {
	f.calls++
	defer f.afterRead()
	if err, ok := f.errs[uint32(pid)]; ok {
		return container.Info{}, err
	}
	if info, ok := f.byPID[uint32(pid)]; ok {
		return info, nil
	}
	return container.Info{}, errProcessGone
}

func (f *fakeProcesses) startTime(pid app.PID) (uint64, error) {
	defer f.afterRead()
	if err, ok := f.startErrs[uint32(pid)]; ok {
		return 0, err
	}
	_, inContainer := f.byPID[uint32(pid)]
	_, withErr := f.errs[uint32(pid)]
	if !inContainer && !withErr {
		return 0, errProcessGone
	}
	return f.startTicks[uint32(pid)], nil
}

func newTestProcessPods(store *kube.Store, byCgroup bool, procs *fakeProcesses) *processPods {
	return &processPods{
		log:               log(),
		store:             store,
		infoForPID:        procs.infoForPID,
		startTime:         procs.startTime,
		byCgroup:          byCgroup,
		pidNamespaceKnown: true,
		containerIDs:      newContainerIDCache(byCgroup),
	}
}

// podOf drops the container name, which TestTransform_HostNetworkSrcNamesItsContainer checks.
func podOf(pod *ikube.CachedObjMeta, _ string) *ikube.CachedObjMeta {
	return pod
}

func newTestStore() *kube.Store {
	return kube.NewStore(&fakeNotifier{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
}

// addHostNetworkPod adds a Node and a hostNetwork pod on it. The informer drops a pod IP equal
// to its host IP, so on a single-stack node the pod has no IP of its own.
func addHostNetworkPod(store *kube.Store) {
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
			Containers:  []*informer.ContainerInfo{{Id: testContainerID, Name: "main"}},
		},
	}})
}

func inTestContainer(pids ...uint32) *fakeProcesses {
	procs := &fakeProcesses{
		byPID:      map[uint32]container.Info{},
		errs:       map[uint32]error{},
		startTicks: map[uint32]uint64{},
		startErrs:  map[uint32]error{},
	}
	for _, pid := range pids {
		procs.byPID[pid] = container.Info{ContainerID: testContainerID}
	}
	return procs
}

func TestProcessPodsReadsEachCgroupOnce(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)

	first := podOf(pods.pod(testCgroupID, testPID, testSocketStartNs))
	// another process of the same container, already gone: the cgroup still answers
	second := podOf(pods.pod(testCgroupID, testOtherPID, testSocketStartNs))

	require.NotNil(t, first)
	assert.Equal(t, testHostNetPod, first.Meta.Name)
	assert.Same(t, first, second)
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsWithoutCgroupV2KeysByPID(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	procs.errs[testHostPID] = container.ErrContainerNotFound
	pods := newTestProcessPods(store, false, procs)

	assert.NotNil(t, podOf(pods.pod(testRootCgroupID, testPID, testSocketStartNs)))
	assert.Nil(t, podOf(pods.pod(testRootCgroupID, testHostPID, testSocketStartNs)))
	assert.NotNil(t, podOf(pods.pod(testRootCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsRemembersAProcessOutsideContainers(t *testing.T) {
	procs := inTestContainer()
	procs.errs[testHostPID] = container.ErrUnknownKubeletCgroup
	pods := newTestProcessPods(newTestStore(), true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, testHostPID, testSocketStartNs)))
	assert.Nil(t, podOf(pods.pod(testCgroupID, testHostPID, testSocketStartNs)))
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsRetriesAfterAGoneProcess(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, testOtherPID, testSocketStartNs)))
	assert.NotNil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsFindsAPodThatReachesTheStoreLater(t *testing.T) {
	store := newTestStore()
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	addHostNetworkPod(store)
	assert.NotNil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsWithoutPIDReadsNothing(t *testing.T) {
	procs := inTestContainer()
	pods := newTestProcessPods(newTestStore(), true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, 0, testSocketStartNs)))
	assert.Equal(t, 0, procs.calls)
}

func TestProcessPodsChecksTheStartAfterTheCgroup(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer()
	procs.byPID[testPID] = container.Info{ContainerID: "0ld"} // the socket's process, no pod
	procs.reuse = func() {
		procs.byPID[testPID] = container.Info{ContainerID: testContainerID}
		procs.startTicks[testPID] = testLaterStartTicks
	}
	pods := newTestProcessPods(store, true, procs)

	// read the other way round, the later process's cgroup would pass and be cached
	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsSkipsAProcessGoneBeforeItsStartIsRead(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	procs.startErrs[testPID] = errProcessGone
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsAcceptsAProcessStartedInTheSocketsTick(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	procs.startTicks[testPID] = testSocketStartNs / uint64(time.Second/clockTicksPerSecond)
	pods := newTestProcessPods(store, true, procs)

	assert.NotNil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
}

func TestProcessPodsAcceptsAProcessStartedAfterASuspend(t *testing.T) {
	const suspended = 8 * time.Hour
	realBootOffset := bootOffset
	bootOffset = func() time.Duration { return suspended }
	t.Cleanup(func() { bootOffset = realBootOffset })

	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	// started 1 s before the socket, on the boot clock that counts the suspend
	started := suspended + time.Duration(testSocketStartNs) - time.Second
	procs.startTicks[testPID] = uint64(started / (time.Second / clockTicksPerSecond))
	pods := newTestProcessPods(store, true, procs)

	assert.NotNil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
}

func TestProcessPodsCachesACgroupWithoutExpiry(t *testing.T) {
	assert.Zero(t, containerIDCacheTTL(true))
	assert.Equal(t, processCacheTTL, containerIDCacheTTL(false))
}

func TestProcessPodsSkipsAProcessThatReusedThePid(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID, testOtherPID)
	procs.startTicks[testOtherPID] = testLaterStartTicks
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, podOf(pods.pod(testCgroupID, testOtherPID, testSocketStartNs)))
	// not cached: the next process of the cgroup still answers
	assert.NotNil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsSkipsAHostProcessThatReusedThePid(t *testing.T) {
	procs := inTestContainer()
	procs.errs[testHostPID] = container.ErrContainerNotFound
	procs.startTicks[testHostPID] = testLaterStartTicks
	pods := newTestProcessPods(newTestStore(), false, procs)

	assert.Nil(t, podOf(pods.pod(testRootCgroupID, testHostPID, testSocketStartNs)))
	assert.Nil(t, podOf(pods.pod(testRootCgroupID, testHostPID, testSocketStartNs)))
	assert.Equal(t, 2, procs.calls, "the answer of a later process is not cached")
}

func TestProcessPodsRereadsAPidThatAnotherProcessTook(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, false, procs)

	require.NotNil(t, podOf(pods.pod(testRootCgroupID, testPID, testSocketStartNs)))

	// the process exits and a host process takes its pid, then opens a socket
	delete(procs.byPID, testPID)
	procs.errs[testPID] = container.ErrContainerNotFound
	procs.startTicks[testPID] = testLaterStartTicks
	laterSocketStartNs := uint64(30 * time.Second)

	assert.Nil(t, podOf(pods.pod(testRootCgroupID, testPID, laterSocketStartNs)))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsSkipsASocketOfTheProcessBeforeThePidsOwner(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	procs.startTicks[testPID] = testLaterStartTicks
	pods := newTestProcessPods(store, false, procs)

	require.NotNil(t, podOf(pods.pod(testRootCgroupID, testPID, uint64(30*time.Second))))
	// recorded by the process that had the pid before
	assert.Nil(t, podOf(pods.pod(testRootCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsWithoutPIDNamespaceReadsNothing(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)
	pods.pidNamespaceKnown = false

	assert.Nil(t, podOf(pods.pod(testCgroupID, testPID, testSocketStartNs)))
	assert.Equal(t, 0, procs.calls)
}

func TestNewProcessPodsFollowsThePIDNamespace(t *testing.T) {
	pods := newProcessPods(newTestStore())

	assert.Equal(t, ebpfcommon.PIDNamespaceKnown(), pods.pidNamespaceKnown)
}
