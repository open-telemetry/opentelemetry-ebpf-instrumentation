// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func TestAzureVMAttributeFilter(t *testing.T) {
	for _, key := range []attribute.Key{
		semconv.CloudProviderKey,
		semconv.CloudPlatformKey,
		semconv.HostIDKey,
		semconv.CloudRegionKey,
		semconv.CloudResourceIDKey,
		semconv.HostNameKey,
		semconv.HostTypeKey,
		semconv.OSTypeKey,
		semconv.OSVersionKey,
	} {
		assert.True(t, azureVMAttributeFilter(key.String("value")), key)
	}

	for _, key := range []attribute.Key{
		"azure.resource_group.name",
		"azure.vm.name",
		"azure.vm.scaleset.name",
		"azure.vm.size",
		semconv.CloudAccountIDKey,
		semconv.CloudAvailabilityZoneKey,
	} {
		assert.False(t, azureVMAttributeFilter(key.String("value")), key)
	}
}

func TestFetchEntries_RetryAndKeepOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Create fetchers that fail different numbers of times before succeeding
		failOnce := makeFetcherThatFailsNTimes(ClusterECS, 1, "fetcher1", "value1")
		alwaysFails := func(_ context.Context) (NodeMeta, error) {
			return NodeMeta{Features: ClusterK8s}, errors.New("permanent failure")
		}
		failTwice := makeFetcherThatFailsNTimes(ClusterECS, 2, "fetcher2", "value2")
		succeedImmediately := makeFetcherThatFailsNTimes(ClusterEC2, 0, "fetcher3", "value3")

		entries := fetchEntries(t.Context(), DefaultRetryConfig, failOnce, alwaysFails, failTwice, succeedImmediately)

		// All fetchers should eventually succeed and return their data
		require.Equal(t, NodeMeta{
			Features: ClusterEC2 | ClusterECS,
			HostID:   "host_fetcher3",
			Metadata: []Entry{
				{Key: "fetcher1_1", Value: "value1_1"},
				{Key: "fetcher1_2", Value: "value1_2"},
				{Key: "fetcher2_1", Value: "value2_1"},
				{Key: "fetcher2_2", Value: "value2_2"},
				{Key: "fetcher3_1", Value: "value3_1"},
				{Key: "fetcher3_2", Value: "value3_2"},
			},
		}, entries)
		synctest.Wait()
	})
}

func TestFetchEntries_RetryTimeoutBoundsHangingAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// a fetcher whose request hangs until its context is done, like a call to an unreachable API
		hangs := func(ctx context.Context) (NodeMeta, error) {
			<-ctx.Done()
			return NodeMeta{}, ctx.Err()
		}
		cfg := RetryConfig{Timeout: 2 * time.Second, StartInterval: 500 * time.Millisecond, MaxInterval: time.Second}
		start := time.Now()
		entries := fetchEntries(t.Context(), cfg, hangs, makeFetcherThatFailsNTimes(ClusterEC2, 0, "fetcher1", "value1"))
		assert.Equal(t, 2*time.Second, time.Since(start))
		assert.Equal(t, "host_fetcher1", entries.HostID)
		synctest.Wait()
	})
}

func TestFetchEntries_DeduplicateByPriority(t *testing.T) {
	entries := fetchEntries(t.Context(),
		DefaultRetryConfig,
		// lowest-priority fetcher
		func(_ context.Context) (NodeMeta, error) {
			return NodeMeta{
				Features: ClusterK8s,
				HostID:   "should-be-overridden",
				Metadata: []Entry{
					{Key: "host.name", Value: "will-be-filtered"},
					{Key: "some.local.stuff", Value: "something"},
					{Key: "cloud.stuff", Value: "should-be-overridden"},
					{Key: "host.stuff", Value: "foo-stuffname"},
				},
			}, nil
		},
		// highest-priority fetcher
		func(_ context.Context) (NodeMeta, error) {
			return NodeMeta{
				Features: ClusterEC2,
				HostID:   "vm-01234567",
				Metadata: []Entry{
					{Key: "foo", Value: "bar"},
					{Key: "cloud.stuff", Value: "the-cloud-stuff"},
					{Key: "host.name", Value: "will-be-filtered"},
					{Key: "baz", Value: "bae"},
				},
			}, nil
		},
	)
	assert.Equal(t, NodeMeta{
		Features: ClusterK8s | ClusterEC2,
		HostID:   "vm-01234567",
		Metadata: []Entry{
			{Key: "baz", Value: "bae"},
			{Key: "cloud.stuff", Value: "the-cloud-stuff"},
			{Key: "foo", Value: "bar"},
			{Key: "host.stuff", Value: "foo-stuffname"},
			{Key: "some.local.stuff", Value: "something"},
		},
	}, entries)
}

func TestHostIDOverride(t *testing.T) {
	originalTimeout := connectionTimeout
	t.Cleanup(func() { connectionTimeout = originalTimeout })
	connectionTimeout = 50 * time.Millisecond
	nm := NewNodeMeta(t.Context(), "host_override", nil, DefaultRetryConfig)
	assert.Equal(t, "host_override", nm.HostID)
}

func makeFetcherThatFailsNTimes(feats NodeFeatures, failCount int, key, value string) fetcher {
	attempts := atomic.Int32{}
	return func(_ context.Context) (NodeMeta, error) {
		attempt := attempts.Add(1)
		if attempt <= int32(failCount) {
			return NodeMeta{}, errors.New("simulated failure")
		}
		return NodeMeta{
			Features: feats,
			HostID:   "host_" + key,
			Metadata: []Entry{
				{Key: attr.Name(key + "_1"), Value: value + "_1"},
				{Key: attr.Name(key + "_2"), Value: value + "_2"},
			},
		}, nil
	}
}
