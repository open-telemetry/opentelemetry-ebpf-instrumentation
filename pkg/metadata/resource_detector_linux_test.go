// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNodeMetaOSDescriptionUsesKernelRelease(t *testing.T) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	require.NoError(t, err)
	for _, detector := range []ResourceDetector{"host", "os.description"} {
		t.Run(string(detector), func(t *testing.T) {
			node := NewNodeMetaWithDetectors(t.Context(), "host-override", nil,
				ResourceDetectors{detector}, DefaultRetryConfig)
			require.Equal(t, "host-override", node.HostID)
			require.Contains(t, node.Metadata, Entry{Key: "os.description", Value: "linux " + strings.TrimSpace(string(release))})
		})
	}
}
