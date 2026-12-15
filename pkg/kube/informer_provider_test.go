// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"fmt"
	"testing"
	"text/template"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
)

const localNode = "node-local"

func annotatedPod(name, nodeName, ip string) *informer.ObjectMeta {
	return &informer.ObjectMeta{
		Name:      name,
		Namespace: "shop",
		Kind:      "Pod",
		Ips:       []string{ip},
		Labels: map[string]string{
			"app":                    name,
			"app.kubernetes.io/name": name + "-from-label",
		},
		Annotations: map[string]string{
			ServiceNameAnnotation:                       name + "-from-annotation",
			ResourceAttributesPrefix + "deployment.env": "prod",
			"team":                              "inventory",
			"kubectl.kubernetes.io/restartedAt": "2026-12-01T00:00:00Z",
		},
		Pod: &informer.PodInfo{
			NodeName:   nodeName,
			Owners:     []*informer.Owner{{Name: name + "-deploy", Kind: "Deployment"}},
			Containers: []*informer.ContainerInfo{{Id: name + "-container", Name: "api"}},
		},
	}
}

func TestStripRemotePodAnnotations(t *testing.T) {
	t.Run("remote Pod keeps only resource attribute annotations", func(t *testing.T) {
		pod := annotatedPod("remote", "node-other", "10.0.0.1")
		labels := pod.Labels

		stripRemotePodAnnotations(pod, localNode)

		assert.Equal(t, map[string]string{
			ServiceNameAnnotation:                       "remote-from-annotation",
			ResourceAttributesPrefix + "deployment.env": "prod",
		}, pod.Annotations)
		assert.Equal(t, labels, pod.Labels)
	})

	t.Run("remote Pod without resource attribute annotations", func(t *testing.T) {
		pod := annotatedPod("remote", "node-other", "10.0.0.1")
		pod.Annotations = map[string]string{"team": "inventory"}

		stripRemotePodAnnotations(pod, localNode)

		assert.Nil(t, pod.Annotations)
	})

	t.Run("unscheduled Pod is treated as remote", func(t *testing.T) {
		pod := annotatedPod("pending", "", "10.0.0.1")

		stripRemotePodAnnotations(pod, localNode)

		assert.NotContains(t, pod.Annotations, "team")
	})

	t.Run("local Pod keeps every annotation for discovery selectors", func(t *testing.T) {
		pod := annotatedPod("local", localNode, "10.0.0.1")
		expected := annotatedPod("local", localNode, "10.0.0.1")

		stripRemotePodAnnotations(pod, localNode)

		assert.Equal(t, expected.Annotations, pod.Annotations)
		assert.Equal(t, expected.Labels, pod.Labels)
	})

	t.Run("non-Pod objects are untouched", func(t *testing.T) {
		svc := &informer.ObjectMeta{
			Name: "svc", Namespace: "shop", Kind: "Service",
			Annotations: map[string]string{"team": "inventory"},
		}

		stripRemotePodAnnotations(svc, localNode)

		assert.Equal(t, map[string]string{"team": "inventory"}, svc.Annotations)
	})
}

func TestRemotePodAnnotationsFilter(t *testing.T) {
	t.Run("service name template keeps every annotation", func(t *testing.T) {
		mp := &MetadataProvider{
			cfg:           &MetadataConfig{ServiceNameTemplate: template.Must(template.New("").Parse("{{.Meta.Name}}"))},
			localNodeName: localNode,
		}

		assert.Nil(t, mp.remotePodAnnotationsFilter(t.Context()))
	})

	t.Run("without a template, remote Pods are stripped", func(t *testing.T) {
		mp := &MetadataProvider{cfg: &MetadataConfig{}, localNodeName: localNode}

		filter := mp.remotePodAnnotationsFilter(t.Context())
		require.NotNil(t, filter)

		remote := annotatedPod("remote", "node-other", "10.0.0.1")
		local := annotatedPod("local", localNode, "10.0.0.2")
		filter(remote)
		filter(local)

		assert.NotContains(t, remote.Annotations, "team")
		assert.Contains(t, local.Annotations, "team")
	})
}

func TestStrippedRemotePodsResolveTheSameMetadata(t *testing.T) {
	selectingService := &informer.ObjectMeta{
		Name: "remote-svc", Namespace: "shop", Kind: "Service",
		Ips:      []string{"10.96.0.1"},
		Selector: map[string]string{"app": "remote"},
	}
	resourceLabels := ResourceLabels{
		"service.name":      {"app.kubernetes.io/name"},
		"service.namespace": {"app.kubernetes.io/part-of"},
	}
	load := func(strip bool) *Store {
		store := NewStore(&fakeInformer{}, resourceLabels, nil, imetrics.NoopReporter{})
		for _, pod := range []*informer.ObjectMeta{
			annotatedPod("remote", "node-other", "10.0.0.1"),
			annotatedPod("local", localNode, "10.0.0.2"),
		} {
			if strip {
				stripRemotePodAnnotations(pod, localNode)
			}
			require.NoError(t, store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: pod}))
		}
		require.NoError(t, store.On(&informer.Event{Type: informer.EventType_CREATED, Resource: selectingService}))
		return store
	}
	full, stripped := load(false), load(true)

	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.96.0.1"} {
		name, ns, k8sNs := full.ServiceNameNamespaceForIP(ip)
		sName, sNs, sK8sNs := stripped.ServiceNameNamespaceForIP(ip)
		assert.Equal(t, []string{name, ns, k8sNs}, []string{sName, sNs, sK8sNs}, ip)
		assert.Equal(t, full.ObjectMetaByIP(ip).OTELResourceMeta, stripped.ObjectMetaByIP(ip).OTELResourceMeta, ip)
	}
	name, _, _ := stripped.ServiceNameNamespaceForIP("10.96.0.1")
	assert.Equal(t, "remote-from-annotation", name, "Service selectors still match the labels of remote Pods")

	assert.Equal(t, full.PodByContainerID("local-container").Meta.Annotations,
		stripped.PodByContainerID("local-container").Meta.Annotations)
}

func TestClientAppliesPodMetaFilter(t *testing.T) {
	fcs := startFakeCacheService(t)
	fcs.serverResponses <- &informer.Event{
		Type:     informer.EventType_CREATED,
		Resource: annotatedPod("remote", "node-other", "10.0.0.1"),
	}
	fcs.serverResponses <- &informer.Event{Type: informer.EventType_SYNC_FINISHED}

	svc := cacheSvcClient{
		address:                  fmt.Sprintf("127.0.0.1:%d", fcs.port),
		BaseNotifier:             meta.NewBaseNotifier(klog()),
		syncTimeout:              timeout,
		reconnectInitialInterval: 10 * time.Millisecond,
		podMetaFilter: func(om *informer.ObjectMeta) {
			stripRemotePodAnnotations(om, localNode)
		},
	}
	received := &eventRecorder{events: make(chan *informer.Event, 10)}
	svc.Start(t.Context())
	svc.Subscribe(received)

	event := testutil.ReadChannel(t, received.events, timeout)
	require.Equal(t, informer.EventType_CREATED, event.Type)
	assert.Equal(t, map[string]string{
		ServiceNameAnnotation:                       "remote-from-annotation",
		ResourceAttributesPrefix + "deployment.env": "prod",
	}, event.Resource.Annotations)
}

type eventRecorder struct {
	events chan *informer.Event
}

func (r *eventRecorder) ID() string { return "event-recorder" }

func (r *eventRecorder) On(event *informer.Event) error {
	r.events <- event
	return nil
}
