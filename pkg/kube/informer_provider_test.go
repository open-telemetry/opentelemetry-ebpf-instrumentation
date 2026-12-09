// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
