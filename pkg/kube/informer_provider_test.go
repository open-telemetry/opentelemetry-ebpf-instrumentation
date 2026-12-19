// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"text/template"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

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
	trimming := func() *MetadataProvider {
		return &MetadataProvider{
			cfg:               &MetadataConfig{TrimRemotePodAnnotations: true},
			localNodeName:     localNode,
			confirmedNodeName: localNode,
		}
	}

	t.Run("not enabled keeps every annotation", func(t *testing.T) {
		mp := trimming()
		mp.cfg.TrimRemotePodAnnotations = false

		assert.Nil(t, mp.remotePodAnnotationsFilter(t.Context()))
	})

	t.Run("service name template keeps every annotation", func(t *testing.T) {
		mp := trimming()
		mp.cfg.ServiceNameTemplate = template.Must(template.New("").Parse("{{.Meta.Name}}"))

		assert.Nil(t, mp.remotePodAnnotationsFilter(t.Context()))
	})

	t.Run("guessed local node name keeps every annotation", func(t *testing.T) {
		mp := trimming()
		mp.confirmedNodeName = ""

		assert.Nil(t, mp.remotePodAnnotationsFilter(t.Context()))
	})

	t.Run("guess stored by a concurrent lookup keeps every annotation", func(t *testing.T) {
		mp := trimming()
		mp.localNodeName = "node-guessed"

		assert.Nil(t, mp.remotePodAnnotationsFilter(t.Context()))
	})

	t.Run("stalled Kube API keeps every annotation", func(t *testing.T) {
		stalled := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stalled }))
		t.Cleanup(server.Close)
		t.Cleanup(func() { close(stalled) })
		kubeConfig := filepath.Join(t.TempDir(), "kubeconfig")
		require.NoError(t, os.WriteFile(kubeConfig, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: %q}}]
contexts: [{name: c, context: {cluster: c}}]
current-context: c
`, server.URL)), 0o600))

		defaultTimeout := nodeNameLookupTimeout
		nodeNameLookupTimeout = 100 * time.Millisecond
		t.Cleanup(func() { nodeNameLookupTimeout = defaultTimeout })

		mp := &MetadataProvider{cfg: &MetadataConfig{TrimRemotePodAnnotations: true, KubeConfigPath: kubeConfig}}
		filters := make(chan func(*informer.ObjectMeta), 1)
		go func() { filters <- mp.remotePodAnnotationsFilter(t.Context()) }()

		select {
		case filter := <-filters:
			assert.Nil(t, filter)
		case <-time.After(5 * time.Second):
			t.Fatal("the node name lookup was not bounded")
		}
	})

	t.Run("confirmed local node name strips remote Pods", func(t *testing.T) {
		filter := trimming().remotePodAnnotationsFilter(t.Context())
		require.NotNil(t, filter)

		remote := annotatedPod("remote", "node-other", "10.0.0.1")
		local := annotatedPod("local", localNode, "10.0.0.2")
		filter(remote)
		filter(local)

		assert.NotContains(t, remote.Annotations, "team")
		assert.Contains(t, local.Annotations, "team")
	})
}

func TestCheckLocalHostNameWithNodeNameExactness(t *testing.T) {
	client := fake.NewClientset(
		&v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-a"}},
		&v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "ip-10-0-0-1.ec2.internal"}},
	)
	for hostName, expected := range map[string]struct {
		name  string
		exact bool
	}{
		"worker-a":  {name: "worker-a", exact: true},
		"ip-10-0-0": {name: "ip-10-0-0-1.ec2.internal", exact: false},
		"unknown":   {name: "unknown", exact: false},
	} {
		name, exact, err := checkLocalHostNameWithNodeName(t.Context(), klog(), client, hostName)
		require.NoError(t, err)
		assert.Equal(t, expected.name, name, hostName)
		assert.Equal(t, expected.exact, exact, hostName)
	}
}

func TestNodeNameFromPodConfirmsOnlyASingleMatch(t *testing.T) {
	pod := func(namespace, nodeName string) *v1.Pod {
		return &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "obi-abcde", Namespace: namespace},
			Spec:       v1.PodSpec{NodeName: nodeName},
		}
	}

	t.Run("single Pod", func(t *testing.T) {
		client := fake.NewClientset(pod("obi", "worker-a"))
		name, confirmed, err := nodeNameFromPod(t.Context(), klog(), client, "obi", "obi-abcde")
		require.NoError(t, err)
		assert.Equal(t, "worker-a", name)
		assert.True(t, confirmed)
	})

	t.Run("same Pod name in several namespaces", func(t *testing.T) {
		client := fake.NewClientset(pod("obi", "worker-a"), pod("other", "worker-b"))
		_, confirmed, err := nodeNameFromPod(t.Context(), klog(), client, "", "obi-abcde")
		require.NoError(t, err)
		assert.False(t, confirmed)
	})
}

func TestRemoteCacheClientGetsPodMetaFilter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	mp := &MetadataProvider{
		cfg:               &MetadataConfig{TrimRemotePodAnnotations: true, MetaCacheAddr: "127.0.0.1:1"},
		localNodeName:     localNode,
		confirmedNodeName: localNode,
	}

	client := mp.initRemoteInformerCacheClient(ctx)
	require.NotNil(t, client.podMetaFilter)

	pod := annotatedPod("remote", "node-other", "10.0.0.1")
	client.podMetaFilter(pod)
	assert.NotContains(t, pod.Annotations, "team")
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

func TestCachedNameKeepsOnlySuccessfulFetches(t *testing.T) {
	mp := &MetadataProvider{}

	_, err := mp.cachedName(&mp.clusterName, func() (string, error) { return "", errors.New("unavailable") })
	require.Error(t, err)

	name, err := mp.cachedName(&mp.clusterName, func() (string, error) { return "cluster-1", nil })
	require.NoError(t, err)
	assert.Equal(t, "cluster-1", name)

	name, err = mp.cachedName(&mp.clusterName, func() (string, error) { return "", errors.New("fetched again") })
	require.NoError(t, err)
	assert.Equal(t, "cluster-1", name)
}

func TestCurrentNodeNameDoesNotWaitForAStalledFetch(t *testing.T) {
	mp := &MetadataProvider{localNodeName: "node-1"}

	fetching, stalled := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(stalled) })
	go func() {
		_, _ = mp.cachedName(&mp.clusterName, func() (string, error) {
			close(fetching)
			<-stalled
			return "", errors.New("stalled")
		})
	}()
	<-fetching

	done := make(chan string, 1)
	go func() {
		name, _ := mp.CurrentNodeName(t.Context())
		done <- name
	}()

	select {
	case name := <-done:
		assert.Equal(t, "node-1", name)
	case <-time.After(5 * time.Second):
		t.Fatal("CurrentNodeName waited for the stalled cluster name fetch")
	}
}
