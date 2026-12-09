// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

func newTestKubeConfig(t *testing.T, serverURL string) string {
	t.Helper()
	kubeconfig := `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: ` + serverURL + `
    insecure-skip-tls-verify: true
  name: test
contexts:
- context:
    cluster: test
    user: test
  name: test
current-context: test
users:
- name: test
  user: {}
`
	p := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(p, []byte(kubeconfig), 0o600))
	return p
}

func TestOpenshiftClusterNameFetcher(t *testing.T) {
	t.Run("returns infrastructureName on success", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, openshiftInfraPath, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"infrastructureName":"my-cluster"}}`))
		}))
		defer srv.Close()

		mp := kube.NewMetadataProvider(kube.MetadataConfig{
			KubeConfigPath: newTestKubeConfig(t, srv.URL),
		}, imetrics.NoopReporter{})

		fetcher := openshiftClusterNameFetcher(mp)
		name, err := fetcher(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "my-cluster", name)
	})

	t.Run("returns error on non-200", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		mp := kube.NewMetadataProvider(kube.MetadataConfig{
			KubeConfigPath: newTestKubeConfig(t, srv.URL),
		}, imetrics.NoopReporter{})

		fetcher := openshiftClusterNameFetcher(mp)
		_, err := fetcher(t.Context())
		assert.ErrorContains(t, err, "OpenShift API returned 404")
	})

	t.Run("returns error on empty infrastructureName", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"infrastructureName":""}}`))
		}))
		defer srv.Close()

		mp := kube.NewMetadataProvider(kube.MetadataConfig{
			KubeConfigPath: newTestKubeConfig(t, srv.URL),
		}, imetrics.NoopReporter{})

		fetcher := openshiftClusterNameFetcher(mp)
		_, err := fetcher(t.Context())
		assert.ErrorContains(t, err, "empty infrastructureName")
	})
}

func TestFetchClusterNameOpenShiftWithCloudDetectionDisabled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != openshiftInfraPath {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":{"infrastructureName":"my-cluster"}}`))
	}))
	defer server.Close()

	mp := kube.NewMetadataProvider(kube.MetadataConfig{
		KubeConfigPath: newTestKubeConfig(t, server.URL),
	}, imetrics.NoopReporter{})

	name := fetchClusterName(t.Context(), mp, metadata.ResourceDetectors{})

	assert.Equal(t, "my-cluster", name)
}

func TestFetchClusterNameCloudDetection(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	kubeServer := httptest.NewServer(http.NotFoundHandler())
	defer kubeServer.Close()

	var cloudRequests atomic.Int32

	cloudServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudRequests.Add(1)
		http.NotFound(w, r)
	}))
	defer cloudServer.Close()

	proxyURL, err := url.Parse(cloudServer.URL)
	require.NoError(t, err)

	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
	}

	originalTransport := metadataClient.Transport
	metadataClient.Transport = transport
	t.Cleanup(func() {
		metadataClient.Transport = originalTransport
		transport.CloseIdleConnections()
	})

	tests := []struct {
		name             string
		detectors        metadata.ResourceDetectors
		expectedRequests int32
	}{
		{name: "omitted", expectedRequests: 2},
		{name: "empty", detectors: metadata.ResourceDetectors{}},
		{name: "host only", detectors: metadata.ResourceDetectors{"host"}},
		{name: "GCP", detectors: metadata.ResourceDetectors{metadata.ResourceDetectorGCP}, expectedRequests: 1},
		{name: "Azure", detectors: metadata.ResourceDetectors{metadata.ResourceDetectorAzureVM}, expectedRequests: 1},
		{name: "EC2 and ECS", detectors: metadata.ResourceDetectors{metadata.ResourceDetectorEC2, metadata.ResourceDetectorECS}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudRequests.Store(0)

			mp := kube.NewMetadataProvider(kube.MetadataConfig{
				KubeConfigPath: newTestKubeConfig(t, kubeServer.URL),
			}, imetrics.NoopReporter{})

			name := fetchClusterName(t.Context(), mp, tt.detectors)

			assert.Empty(t, name)
			assert.Equal(t, tt.expectedRequests, cloudRequests.Load())
		})
	}
}

func TestKubeClusterNameConfiguredWithCloudDetectionDisabled(t *testing.T) {
	cfg := &KubernetesDecorator{
		ClusterName: "configured-cluster",
	}

	name := KubeClusterNameWithDetectors(t.Context(), cfg, &global.ContextInfo{}, metadata.ResourceDetectors{})

	assert.Equal(t, "configured-cluster", name)
}

func TestKubeClusterNameCloudDetectionEnabledByDefault(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	kubeServer := httptest.NewServer(http.NotFoundHandler())
	defer kubeServer.Close()

	cloudServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, gcpMetadataURL, r.URL.String())
		assert.Equal(t, "Google", r.Header.Get("Metadata-Flavor"))
		_, _ = w.Write([]byte("cloud-cluster"))
	}))
	defer cloudServer.Close()

	proxyURL, err := url.Parse(cloudServer.URL)
	require.NoError(t, err)
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	originalTransport := metadataClient.Transport
	metadataClient.Transport = transport
	t.Cleanup(func() {
		metadataClient.Transport = originalTransport
		transport.CloseIdleConnections()
	})

	mp := kube.NewMetadataProvider(kube.MetadataConfig{
		KubeConfigPath: newTestKubeConfig(t, kubeServer.URL),
	}, imetrics.NoopReporter{})

	t.Run("legacy defaults", func(t *testing.T) {
		name := KubeClusterName(t.Context(), &KubernetesDecorator{}, mp)
		assert.Equal(t, "cloud-cluster", name)
	})
	t.Run("explicit detectors", func(t *testing.T) {
		ctxInfo := &global.ContextInfo{K8sInformer: mp}
		name := KubeClusterNameWithDetectors(t.Context(), &KubernetesDecorator{}, ctxInfo,
			metadata.ResourceDetectors{metadata.ResourceDetectorGCP})
		assert.Equal(t, "cloud-cluster", name)
	})
}

func TestKubeClusterNameReusesDetectedResource(t *testing.T) {
	// No informer is needed: a detected name avoids any secondary lookup.
	ctxInfo := &global.ContextInfo{NodeMeta: metadata.NodeMeta{KubernetesClusterName: "detected-cluster"}}
	require.Equal(t, "detected-cluster", KubeClusterNameWithDetectors(t.Context(), &KubernetesDecorator{}, ctxInfo, metadata.ResourceDetectors{}))
	require.Equal(t, "configured-cluster", KubeClusterNameWithDetectors(t.Context(), &KubernetesDecorator{ClusterName: "configured-cluster"}, ctxInfo, metadata.ResourceDetectors{}))
}

func TestFetchClusterNameEKSSelection(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	kubeServer := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(kubeServer.Close)
	var calls int
	original := newEKSResourceDetector
	newEKSResourceDetector = func() resource.Detector {
		calls++
		return resource.StringDetector(semconv.SchemaURL, semconv.K8SClusterNameKey, func() (string, error) {
			return "eks-cluster", nil
		})
	}
	t.Cleanup(func() { newEKSResourceDetector = original })
	for _, tc := range []struct {
		name      string
		detectors metadata.ResourceDetectors
		want      string
	}{
		{name: "omitted", want: "eks-cluster"},
		{name: "EKS", detectors: metadata.ResourceDetectors{"aws.eks"}, want: "eks-cluster"},
		{name: "EC2", detectors: metadata.ResourceDetectors{metadata.ResourceDetectorEC2}},
		{name: "empty", detectors: metadata.ResourceDetectors{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			mp := kube.NewMetadataProvider(kube.MetadataConfig{
				KubeConfigPath: newTestKubeConfig(t, kubeServer.URL),
			}, imetrics.NoopReporter{})
			require.Equal(t, tc.want, fetchClusterName(t.Context(), mp, tc.detectors))
			if tc.want == "" {
				require.Zero(t, calls)
			} else {
				require.Equal(t, 1, calls)
			}
		})
	}
}
