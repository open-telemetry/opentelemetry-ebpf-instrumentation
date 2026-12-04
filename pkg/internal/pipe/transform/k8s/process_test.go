// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package k8s

import (
	"errors"
	"testing"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

const (
	testContainerID   = "a3a2c831c9ef9fe82d17ef9d9b10a44586bcea8b3223d5b35cccc7f0d1fe9218"
	testCgroupID      = 7
	testRootCgroupID  = 1 // what every process reports on a cgroup v1 host
	testPID           = 100
	testOtherPID      = 200
	testHostPID       = 300
	testHostNodeIP    = "10.0.1.1"
	testHostNetPod    = "agent-x7k2p"
	testHostNetPodNs  = "obs"
	testHostNetPodApp = "agent"
)

var errProcessGone = errors.New("no such process")

// fakeProcesses answers InfoForPID from a table and counts the calls.
type fakeProcesses struct {
	byPID map[uint32]container.Info
	errs  map[uint32]error
	calls int
}

func (f *fakeProcesses) infoForPID(pid app.PID) (container.Info, error) {
	f.calls++
	if err, ok := f.errs[uint32(pid)]; ok {
		return container.Info{}, err
	}
	if info, ok := f.byPID[uint32(pid)]; ok {
		return info, nil
	}
	return container.Info{}, errProcessGone
}

func newTestProcessPods(store *kube.Store, byCgroup bool, procs *fakeProcesses) *processPods {
	return &processPods{
		log:          log(),
		store:        store,
		infoForPID:   procs.infoForPID,
		byCgroup:     byCgroup,
		containerIDs: expirable.NewLRU[uint64, string](processCacheLen, nil, processCacheTTL),
	}
}

func newTestStore() *kube.Store {
	return kube.NewStore(&fakeNotifier{}, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
}

// addHostNetworkPod adds a Node and a hostNetwork pod on it. The informer drops a pod IP equal
// to its host IP, so the pod has no IP of its own.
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
			HostIp:     testHostNodeIP,
			Owners:     []*informer.Owner{{Kind: "DaemonSet", Name: testHostNetPodApp}},
			Containers: []*informer.ContainerInfo{{Id: testContainerID, Name: "main"}},
		},
	}})
}

func inTestContainer(pids ...uint32) *fakeProcesses {
	procs := &fakeProcesses{byPID: map[uint32]container.Info{}, errs: map[uint32]error{}}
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

	first := pods.pod(testCgroupID, testPID)
	// another process of the same container, already gone: the cgroup still answers
	second := pods.pod(testCgroupID, testOtherPID)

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

	assert.NotNil(t, pods.pod(testRootCgroupID, testPID))
	assert.Nil(t, pods.pod(testRootCgroupID, testHostPID))
	assert.NotNil(t, pods.pod(testRootCgroupID, testPID))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsRemembersAProcessOutsideContainers(t *testing.T) {
	procs := inTestContainer()
	procs.errs[testHostPID] = container.ErrUnknownKubeletCgroup
	pods := newTestProcessPods(newTestStore(), true, procs)

	assert.Nil(t, pods.pod(testCgroupID, testHostPID))
	assert.Nil(t, pods.pod(testCgroupID, testHostPID))
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsRetriesAfterAGoneProcess(t *testing.T) {
	store := newTestStore()
	addHostNetworkPod(store)
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, pods.pod(testCgroupID, testOtherPID))
	assert.NotNil(t, pods.pod(testCgroupID, testPID))
	assert.Equal(t, 2, procs.calls)
}

func TestProcessPodsFindsAPodThatReachesTheStoreLater(t *testing.T) {
	store := newTestStore()
	procs := inTestContainer(testPID)
	pods := newTestProcessPods(store, true, procs)

	assert.Nil(t, pods.pod(testCgroupID, testPID))
	addHostNetworkPod(store)
	assert.NotNil(t, pods.pod(testCgroupID, testPID))
	assert.Equal(t, 1, procs.calls)
}

func TestProcessPodsWithoutPIDReadsNothing(t *testing.T) {
	procs := inTestContainer()
	pods := newTestProcessPods(newTestStore(), true, procs)

	assert.Nil(t, pods.pod(testCgroupID, 0))
	assert.Equal(t, 0, procs.calls)
}
