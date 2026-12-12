// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDotnetRuntimeRoundTrip(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := defaultRuntimeConfig()
		cfg.Dotnet.Enabled = enabled
		document, extension := RuntimeToV2(&cfg)
		require.Equal(t, enabled, extension.Capture.Runtimes.Dotnet.Enabled)
		converted, err := DocumentToRuntime(document)
		require.NoError(t, err)
		require.Equal(t, enabled, converted.Dotnet.Enabled)
	}
}
