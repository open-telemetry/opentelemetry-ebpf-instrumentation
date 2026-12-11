// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestJavaAgentCacheKey(t *testing.T) {
	data, err := os.ReadFile("../.github/actions/build-java-agent/action.yml")
	require.NoError(t, err)
	var action struct {
		Runs struct {
			Steps []struct {
				ID  string `yaml:"id"`
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &action))
	var script string
	for _, step := range action.Runs.Steps {
		if step.ID == "cache-key" {
			script = step.Run
		}
	}
	require.NotEmpty(t, script)

	inputs := []string{
		"pkg/internal/java/agent/src/main/java/Agent.java",
		"pkg/internal/java/agent/src/main/c/agent.c",
		"pkg/internal/java/loader/src/main/java/Loader.java",
		"pkg/internal/java/agent/build.gradle.kts",
		"pkg/internal/java/.java-version",
		"javaagent.Dockerfile",
		"javaagent.Dockerfile.dockerignore",
		".dockerignore",
		"Makefile",
		".github/actions/build-java-agent/action.yml",
	}
	type cacheCase struct {
		path    string
		stage   bool
		changes bool
	}
	cases := make([]cacheCase, 0, len(inputs)+3)
	for _, path := range inputs {
		cases = append(cases, cacheCase{path: path, stage: true, changes: true})
	}
	cases = append(cases,
		cacheCase{path: "cmd/obi/main.go", stage: true},
		cacheCase{path: "pkg/internal/java/embedded/obi-java-agent.jar"},
		cacheCase{path: "pkg/internal/java/build/obi-java-agent.jar"},
	)
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			dir := t.TempDir()
			run := func(command string, args ...string) {
				cmd := exec.Command(command, args...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GITHUB_OUTPUT="+filepath.Join(dir, "output"))
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
			}
			write := func(path, content string) {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, path), []byte(content), 0o644))
			}
			key := func() string {
				write("output", "")
				run("bash", "-c", script)
				out, err := os.ReadFile(filepath.Join(dir, "output"))
				require.NoError(t, err)
				return strings.TrimSpace(string(out))
			}
			run("git", "init", "-q")
			for _, path := range inputs {
				write(path, "original input")
			}
			write("pkg/internal/java/embedded/obi-java-agent.jar", "OBI_JAVA_AGENT_PLACEHOLDER")
			run("git", "add", ".")
			before := key()
			write(tc.path, "changed input or generated output")
			if tc.stage {
				run("git", "add", "--", tc.path)
			}
			if tc.changes {
				require.NotEqual(t, before, key())
			} else {
				require.Equal(t, before, key())
			}
		})
	}
}
