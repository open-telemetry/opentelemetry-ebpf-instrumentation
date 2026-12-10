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

	for _, version := range []string{"v1.69.0", "v1.73.0"} {
		t.Run(version, func(t *testing.T) {
			directory := t.TempDir()
			module := fmt.Sprintf(`module example.com/glob-consumer

go 1.26.0

require (
	go.opentelemetry.io/collector/confmap %s
	go.opentelemetry.io/obi v1.0.0
)

replace go.opentelemetry.io/obi => %q
`, version, filepath.ToSlash(root))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "go.mod"), []byte(module), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "compatibility_test.go"), []byte(consumer), 0o600))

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

const consumer = `package consumer

import (
	"testing"

	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/filter"
)

type customGlob struct{}

func (customGlob) Match(value string) bool { return value == "app" }

func TestCompatibility(t *testing.T) {
	if confmap.New() == nil {
		t.Fatal("missing Collector configuration")
	}
	pattern := services.NewGlob("{app,worker}-*")
	if !pattern.MatchString("app-server") || pattern.MatchString("other-server") {
		t.Fatal("unexpected glob matching behavior")
	}
	matcher := filter.Matcher[string]{Glob: customGlob{}, Getter: func(value string) string { return value }}
	if !matcher.Matches("app") || matcher.Matches("worker") {
		t.Fatal("custom glob implementation no longer works")
	}
}
`
