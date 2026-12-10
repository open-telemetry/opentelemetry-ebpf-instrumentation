// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package globcompat

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCollectorCompatibility(t *testing.T) {
	root, err := filepath.Abs("../..")
	require.NoError(t, err)

	moduleTemplate, err := os.ReadFile("testdata/go.mod.tmpl")
	require.NoError(t, err)
	consumer, err := os.ReadFile("testdata/consumer_test.go")
	require.NoError(t, err)

	for _, version := range []string{"v1.69.0", "v1.73.0"} {
		t.Run(version, func(t *testing.T) {
			directory := t.TempDir()
			module := fmt.Sprintf(string(moduleTemplate), version, filepath.ToSlash(root))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "go.mod"), []byte(module), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "consumer_test.go"), consumer, 0o600))

			command := exec.CommandContext(t.Context(), "go", "test", "-mod=mod", "./...")
			command.Dir = directory
			command.Env = append(os.Environ(), "GOWORK=off")
			output, err := command.CombinedOutput()
			require.NoError(t, err, "%s", output)

			command = exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Version}}", "go.opentelemetry.io/collector/confmap")
			command.Dir = directory
			command.Env = append(os.Environ(), "GOWORK=off")
			output, err = command.CombinedOutput()
			require.NoError(t, err, "%s", output)
			require.Equal(t, version+"\n", string(output))
		})
	}
}
