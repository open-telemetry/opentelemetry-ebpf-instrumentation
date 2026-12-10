// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package globcompat

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/tools"
)

func TestTransitiveGlobCompatibility(t *testing.T) {
	root := tools.ProjectDir()
	require.FileExists(t, filepath.Join(root, "go.mod"))

	moduleFormat, err := os.ReadFile("testdata/go.mod.fmt")
	require.NoError(t, err)
	consumer, err := os.ReadFile("testdata/consumer_test.go")
	require.NoError(t, err)

	// confmap changed from glob.Glob to *glob.Pattern when it adopted glob v1.
	// OBI must build with both dependency graphs without forcing upgrades.
	for _, test := range []struct {
		name           string
		confmapVersion string
		globVersion    string
	}{
		{
			name:           "legacy_glob_api",
			confmapVersion: "v1.69.0",
			globVersion:    "v0.2.3",
		},
		{
			name:           "glob_v1_api",
			confmapVersion: "v1.73.0",
			globVersion:    "v1.1.0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			module := fmt.Sprintf(string(moduleFormat), test.confmapVersion, filepath.ToSlash(root))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "go.mod"), []byte(module), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "consumer_test.go"), consumer, 0o600))

			command := exec.CommandContext(t.Context(), "go", "test", "-mod=mod", "./...")
			command.Dir = directory
			command.Env = append(os.Environ(), "GOWORK=off")
			output, err := command.CombinedOutput()
			require.NoError(t, err, "%s", output)

			command = exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Path}}@{{.Version}}", "go.opentelemetry.io/collector/confmap", "github.com/gobwas/glob")
			command.Dir = directory
			command.Env = append(os.Environ(), "GOWORK=off")
			output, err = command.CombinedOutput()
			require.NoError(t, err, "%s", output)
			require.ElementsMatch(t, []string{
				"go.opentelemetry.io/collector/confmap@" + test.confmapVersion,
				"github.com/gobwas/glob@" + test.globVersion,
			}, strings.Fields(string(output)))
		})
	}
}
