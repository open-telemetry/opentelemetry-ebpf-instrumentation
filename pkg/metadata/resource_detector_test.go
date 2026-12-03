// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/contrib/detectors/autodetect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

func TestNodeMetaRegisteredDetectors(t *testing.T) {
	firstFinished := make(chan struct{})
	var selectedCalls, unselectedCalls atomic.Int32
	var firstDone sync.Once
	prefix := t.TempDir()
	for _, suffix := range []string{"first", "second", "unselected"} {
		name := autodetect.ID(prefix + "/" + suffix)
		autodetect.Register(name, func() resource.Detector {
			return mockNodeDetector(func(ctx context.Context) (*resource.Resource, error) {
				if strings.HasSuffix(string(name), "/unselected") {
					unselectedCalls.Add(1)
				} else {
					selectedCalls.Add(1)
				}
				if strings.HasSuffix(string(name), "/first") {
					select {
					case <-firstFinished:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				} else {
					firstDone.Do(func() { close(firstFinished) })
				}
				return resource.NewSchemaless(
					attribute.String("cloud.region", string(name)),
					attribute.String("host.id", "detected-host"),
					attribute.String("k8s.cluster.name", "detected-cluster"),
					attribute.String("container.id", "obi-container"),
					attribute.String("process.pid", "123"),
					attribute.String("service.name", "obi"),
				), nil
			})
		})
	}
	node := NewNodeMetaWithMetadataProvider(t.Context(), "host-override", &MetadataProvider{
		CloudMetadata: CloudMetadataConfig{Detectors: []CloudDetector{CloudDetector(prefix + "/first"), CloudDetector(prefix + "/second")}},
	}, DefaultRetryConfig)
	require.EqualValues(t, 2, selectedCalls.Load())
	require.Zero(t, unselectedCalls.Load())
	require.Equal(t, prefix+"/second", node.Region)
	require.Equal(t, "host-override", node.HostID)
	require.Equal(t, "detected-cluster", node.KubernetesClusterName)
	require.Contains(t, node.Metadata, Entry{Key: "k8s.cluster.name", Value: "detected-cluster"})
	require.Contains(t, node.Metadata, Entry{Key: "cloud.region", Value: prefix + "/second"})
	for _, entry := range node.Metadata {
		require.NotContains(t, []string{"container.id", "process.pid", "service.name"}, string(entry.Key))
	}
}

func TestNodeMetaUpstreamHostDetector(t *testing.T) {
	node := NewNodeMetaWithMetadataProvider(t.Context(), "", &MetadataProvider{
		CloudMetadata: CloudMetadataConfig{Detectors: []CloudDetector{"host.id"}},
	}, DefaultRetryConfig)
	expected, err := resource.New(t.Context(), resource.WithHostID())
	require.NoError(t, err)
	host, _ := expected.Set().Value("host.id")
	require.NotEmpty(t, host.AsString())
	require.Equal(t, host.AsString(), node.HostID)
}

func TestNodeMetaHostDetectorIncludesOS(t *testing.T) {
	expected, err := resource.New(t.Context(), resource.WithHost(), resource.WithOS())
	require.NoError(t, err)
	description, ok := expected.Set().Value("os.description")
	require.True(t, ok)
	require.NotEmpty(t, description.AsString())

	node := NewNodeMetaWithMetadataProvider(t.Context(), "host-override", &MetadataProvider{
		CloudMetadata: CloudMetadataConfig{Detectors: []CloudDetector{"host"}},
	}, DefaultRetryConfig)
	require.Equal(t, "host-override", node.HostID)
	require.Contains(t, node.Metadata, Entry{Key: "os.description", Value: description.AsString()})
}
