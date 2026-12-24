// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestDotnetRuntimeOptionsYAML(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name           string
		runtimes       string
		inferNamespace bool
	}{
		{name: "omitted", runtimes: "{}"},
		{name: "empty .NET section", runtimes: "{dotnet: {}}"},
		{name: "namespace disabled", runtimes: "{dotnet: {infer_service_namespace: false}}"},
		{name: "namespace enabled", runtimes: "{dotnet: {infer_service_namespace: true}}", inferNamespace: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, standalone, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      runtimes: ` + test.runtimes + "\n"))
			require.NoError(t, err)

			receiver, err := schema.ParseReceiverYAML([]byte("version: \"2.0\"\nruntimes: " + test.runtimes + "\n"))
			require.NoError(t, err)

			for _, ext := range []*schema.Extension{standalone, receiver} {
				got, err := V2ToRuntime(ext)
				require.NoError(t, err)
				require.Equal(t, test.inferNamespace, got.Discovery.InferDotnetServiceNamespace)
				require.False(t, got.Discovery.InferGoServiceNamespace)
				require.False(t, got.Discovery.InferJavaServiceNamespace)
				require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)
				require.Equal(t, obi.DefaultConfig.NodeJS.Enabled, got.NodeJS.Enabled)

				_, exported := RuntimeToV2(got)
				require.Equal(t, test.inferNamespace, *exported.Capture.Runtimes.Dotnet.InferServiceNamespace)
			}
		})
	}
}
