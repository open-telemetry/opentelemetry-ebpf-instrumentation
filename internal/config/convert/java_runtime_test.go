// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestJavaRuntimeOptionsYAML(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name           string
		runtimes       string
		inferNamespace bool
	}{
		{name: "omitted", runtimes: "{}"},
		{name: "empty Java section", runtimes: "{java: {}}"},
		{name: "namespace disabled", runtimes: "{java: {infer_service_namespace: false}}"},
		{name: "namespace enabled", runtimes: "{java: {infer_service_namespace: true}}", inferNamespace: true},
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
				require.Equal(t, test.inferNamespace, got.Discovery.InferJavaServiceNamespace)
				require.False(t, got.Discovery.InferGoServiceNamespace)
				require.Equal(t, obi.DefaultConfig.Java.Enabled, got.Java.Enabled)

				_, exported := RuntimeToV2(got)
				require.Equal(t, test.inferNamespace, *exported.Capture.Runtimes.Java.InferServiceNamespace)
			}
		})
	}
}
