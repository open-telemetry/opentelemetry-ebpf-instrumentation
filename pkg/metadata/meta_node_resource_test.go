// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func TestGCEInstanceIDSurvivesHostOverride(t *testing.T) {
	detector := resource.StringDetector(semconv.SchemaURL, semconv.HostIDKey,
		func() (string, error) { return "123", nil })
	detected, err := otelNodeFetcher(ClusterGCP, detector, false)(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "123", detected.GCEInstanceID)

	var node NodeMeta
	node.merge(detected)
	node.merge(NodeMeta{HostID: "custom-exported-host"})
	assert.Equal(t, "custom-exported-host", node.HostID)
	assert.Equal(t, "123", node.GCEInstanceID)
}

func TestCloudResourceClusterNameRetention(t *testing.T) {
	detector := resource.StringDetector(semconv.SchemaURL, semconv.K8SClusterNameKey,
		func() (string, error) { return "gke-cluster", nil })
	for _, retain := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%t", retain), func(t *testing.T) {
			node := fetchEntries(t.Context(), DefaultRetryConfig,
				otelNodeFetcher(ClusterGCP, detector, retain))
			if retain {
				require.Equal(t, "gke-cluster", node.KubernetesClusterName)
				require.Contains(t, node.Metadata, Entry{Key: attr.K8sClusterName, Value: "gke-cluster"})
			} else {
				require.Empty(t, node.KubernetesClusterName)
				for _, entry := range node.Metadata {
					require.NotEqual(t, attr.K8sClusterName, entry.Key)
				}
			}
			require.Equal(t, ClusterGCP, node.Features)
		})
	}
}

func TestCloudResourceClusterNameOrder(t *testing.T) {
	gcp := resource.StringDetector(semconv.SchemaURL, semconv.K8SClusterNameKey,
		func() (string, error) { return "gke-cluster", nil })
	other := resource.StringDetector(semconv.SchemaURL, semconv.K8SClusterNameKey,
		func() (string, error) { return "other-cluster", nil })
	for _, gcpLast := range []bool{false, true} {
		t.Run(fmt.Sprintf("GCP last=%t", gcpLast), func(t *testing.T) {
			first, last := otelNodeFetcher(ClusterGCP, gcp, true), otelNodeFetcher(0, other, true)
			want := "other-cluster"
			if gcpLast {
				first, last = last, first
				want = "gke-cluster"
			}
			node := fetchEntries(t.Context(), DefaultRetryConfig, first, last)
			require.Equal(t, want, node.KubernetesClusterName)
			require.Contains(t, node.Metadata, Entry{Key: attr.K8sClusterName, Value: want})
		})
	}
}

func TestOtelNodeFetcher(t *testing.T) {
	detected := resource.NewWithAttributes(semconv.SchemaURL,
		semconv.HostIDKey.String("host-123"),
		semconv.AWSECSClusterARNKey.String("arn:aws:ecs:us-east-1:123456789012:cluster/test"),
		semconv.CloudRegionKey.String("us-east-1"),
		semconv.CloudProviderKey.String("aws"),
	)
	want := NodeMeta{
		Features: ClusterECS,
		HostID:   "host-123",
		Cluster:  "arn:aws:ecs:us-east-1:123456789012:cluster/test",
		Region:   "us-east-1",
		Metadata: []Entry{
			{Key: "aws.ecs.cluster.arn", Value: "arn:aws:ecs:us-east-1:123456789012:cluster/test"},
			{Key: "cloud.provider", Value: "aws"},
			{Key: "cloud.region", Value: "us-east-1"},
		},
	}
	for _, tc := range []struct {
		name     string
		resource *resource.Resource
		attempts int
		want     NodeMeta
	}{
		{name: "first attempt succeeds", resource: detected, attempts: 1, want: want},
		{name: "second attempt succeeds", resource: detected, attempts: 2, want: want},
		{name: "nil resource", attempts: 1},
		{name: "empty resource", resource: resource.Empty(), attempts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			detector := mockNodeDetector(func(context.Context) (*resource.Resource, error) {
				attempts++
				if attempts < tc.attempts {
					return resource.Empty(), fmt.Errorf("metadata unavailable: %w", resource.ErrPartialResource)
				}
				return tc.resource, nil
			})

			got, err := otelNodeFetcher(ClusterECS, detector, false)(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.attempts, attempts)
		})
	}

	t.Run("detector does not return before timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			detector := mockNodeDetector(func(context.Context) (*resource.Resource, error) {
				<-release
				return detected, nil
			})

			start := time.Now()
			got, err := otelNodeFetcher(ClusterECS, detector, false)(t.Context())
			require.NoError(t, err)
			assert.Equal(t, NodeMeta{}, got)
			assert.Equal(t, connectionTimeout, time.Since(start))
		})
	})
}

func TestDetectedAzureInstanceIDSurvivesHostOverride(t *testing.T) {
	const vmID = "02aab8a4-74ef-476e-8182-f6d2ba4166a6"
	for _, tc := range []struct {
		name       string
		features   NodeFeatures
		hostID     string
		instanceID string
	}{
		{name: "Azure VM", features: ClusterAzureVM, hostID: vmID, instanceID: vmID},
		{name: "Azure VM without ID", features: ClusterAzureVM},
		{name: "GCP VM", features: ClusterGCP, hostID: "12345"},
		{name: "EC2 VM", features: ClusterEC2, hostID: "i-0123456789"},
		{name: "ECS task", features: ClusterECS, hostID: "task-host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detector := mockNodeDetector(func(context.Context) (*resource.Resource, error) {
				return resource.NewWithAttributes(semconv.SchemaURL,
					semconv.HostIDKey.String(tc.hostID),
				), nil
			})
			node := fetchEntries(t.Context(), DefaultRetryConfig,
				otelNodeFetcher(tc.features, detector, false),
				func(context.Context) (NodeMeta, error) {
					return NodeMeta{HostID: "custom-host-id"}, nil
				},
			)
			assert.Equal(t, "custom-host-id", node.HostID)
			assert.Equal(t, tc.instanceID, node.AzureInstanceID)
			assert.Equal(t, tc.features, node.Features)
			assert.Empty(t, node.Metadata)
		})
	}
}

type mockNodeDetector func(context.Context) (*resource.Resource, error)

func (d mockNodeDetector) Detect(ctx context.Context) (*resource.Resource, error) {
	return d(ctx)
}
