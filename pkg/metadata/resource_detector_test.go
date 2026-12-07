// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"fmt"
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
	detectors := ResourceDetectors{ResourceDetector(prefix + "/first"), ResourceDetector(prefix + "/second")}
	node := NewNodeMetaWithDetectors(t.Context(), "host-override", nil, detectors, DefaultRetryConfig)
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
	node := NewNodeMetaWithDetectors(t.Context(), "", nil, ResourceDetectors{"host.id"}, DefaultRetryConfig)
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

	node := NewNodeMetaWithDetectors(t.Context(), "host-override", nil, ResourceDetectors{"host"}, DefaultRetryConfig)
	require.Equal(t, "host-override", node.HostID)
	require.Contains(t, node.Metadata, Entry{Key: "os.description", Value: description.AsString()})
}

func TestNodeMetaKeepsPartialSharedResource(t *testing.T) {
	name := autodetect.ID(t.TempDir())
	var calls atomic.Int32
	autodetect.Register(name, func() resource.Detector {
		return mockNodeDetector(func(context.Context) (*resource.Resource, error) {
			calls.Add(1)
			return resource.NewSchemaless(
				attribute.String("host.id", "partial-host"),
				attribute.String("cloud.region", "partial-region"),
				attribute.String("k8s.cluster.name", "partial-cluster"),
				attribute.String("container.id", "obi-container"),
				attribute.String("service.name", "obi"),
			), fmt.Errorf("optional field unavailable: %w", resource.ErrPartialResource)
		})
	})
	node := NewNodeMetaWithDetectors(t.Context(), "", nil,
		ResourceDetectors{ResourceDetector(name)}, DefaultRetryConfig)
	require.EqualValues(t, 1, calls.Load())
	require.Equal(t, "partial-host", node.HostID)
	require.Equal(t, "partial-region", node.Region)
	require.Equal(t, "partial-cluster", node.KubernetesClusterName)
	require.Contains(t, node.Metadata, Entry{Key: "k8s.cluster.name", Value: "partial-cluster"})
	for _, entry := range node.Metadata {
		require.NotContains(t, []string{"container.id", "service.name"}, string(entry.Key))
	}
}

func TestSharedResourceDetectorPartialWithoutSharedAttributes(t *testing.T) {
	detector := sharedResourceDetector{mockNodeDetector(func(context.Context) (*resource.Resource, error) {
		return resource.NewSchemaless(attribute.String("service.name", "obi")), resource.ErrPartialResource
	})}
	detected, err := detector.Detect(t.Context())
	require.ErrorIs(t, err, resource.ErrPartialResource)
	require.Zero(t, detected.Len())
}
