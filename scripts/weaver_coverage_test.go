// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestWeaverCoverageUsesTestedRegistry(t *testing.T) {
	script := weaverRegistrySelection(t)
	root := t.TempDir()
	weaverGit(t, root, "init", "-q")
	trusted := map[string]string{}
	for _, path := range []string{
		"Makefile", "scripts/fetch-upstream-semconv.sh",
		"cmd/obi-weaver-coverage/main.go", "cmd/obi-weaver-coverage/registry.go", "cmd/obi-weaver-coverage/report.go",
	} {
		data, err := os.ReadFile(filepath.Join("..", path))
		require.NoError(t, err)
		trusted[path] = string(data)
		writeWeaverFile(t, root, path, string(data))
	}
	require.NoError(t, os.Chmod(filepath.Join(root, "scripts/fetch-upstream-semconv.sh"), 0o755))
	writeWeaverFile(t, root, "go.mod", "module fixture\n\ngo 1.26.0\n")
	writeWeaverFile(t, root, "dependencies.Dockerfile", "FROM fixture AS weaver\n")
	writeWeaverFile(t, root, "pkg/internal/java/.java-version", "25\n")
	writeWeaverFile(t, root, "bpf/bpfcore/.keep", "")
	writeWeaverFile(t, root, ".gitignore", "schemas/obi/.deps/\n")
	manifest := "dependencies:\n  - schema_url: core\n    registry_path: .deps/upstream-v1.0.0/model\n  - schema_url: genai\n    registry_path: .deps/upstream-genai-v0.1.0/model\n"
	writeWeaverFile(t, root, "schemas/obi/manifest.yaml", manifest)
	writeWeaverFile(t, root, "schemas/obi/resolved.json", `{"registry":{"metrics":[{"name":"existing.metric"}]}}`)
	writeWeaverFile(t, root, "schemas/obi/removed.yaml", "removed in the tested revision\n")
	weaverGit(t, root, "add", ".")
	weaverGit(t, root, "commit", "-qm", "trusted base")
	base := weaverGit(t, root, "rev-parse", "HEAD")

	writeWeaverFile(t, root, "schemas/obi/resolved.json", `{"registry":{"metrics":[{"name":"existing.metric"},{"name":"new.metric"}]}}`)
	writeWeaverFile(t, root, "schemas/obi/.deps/injected", "must not restore PR dependency data")
	weaverGit(t, root, "add", "-f", "schemas/obi/.deps/injected")
	require.NoError(t, os.Remove(filepath.Join(root, "schemas/obi/removed.yaml")))
	writeWeaverFile(t, root, "Makefile", "$(error must not execute the PR Makefile)\n")
	writeWeaverFile(t, root, "cmd/obi-weaver-coverage/main.go", "must not compile PR code\n")
	weaverGit(t, root, "add", "-A")
	weaverGit(t, root, "commit", "-qm", "PR adds an untested metric")
	tested := weaverGit(t, root, "rev-parse", "HEAD")
	writeWeaverFile(t, root, "schemas/obi/resolved.json", `{"registry":{"metrics":[{"name":"later.metric"}]}}`)
	weaverGit(t, root, "commit", "-qam", "branch advances after testing")
	weaverGit(t, root, "checkout", "--detach", base)
	weaverGit(t, root, "remote", "add", "origin", root)

	writeWeaverFile(t, root, "schemas/obi/.deps/upstream-v1.0.0/model/manifest.yaml", "cached core registry\n")
	writeWeaverFile(t, root, "schemas/obi/.deps/upstream-genai-v0.1.0/model/manifest.yaml", "    registry_path: .deps/upstream-v1.0.0/model\n")
	writeWeaverFile(t, root, "reports/weaver-report-test.json", `{"matched_signals":{"existing.metric":1}}`)
	oci := filepath.Join(t.TempDir(), "oci")
	writeWeaverFile(t, filepath.Dir(oci), filepath.Base(oci), `#!/bin/sh
for arg do
  case "$arg" in
    *:/obi-registry:ro) cat "${arg%:/obi-registry:ro}/resolved.json"; exit ;;
  esac
done
exit 2
`)
	require.NoError(t, os.Chmod(oci, 0o755))
	coverage := func() ([]byte, error) {
		cmd := exec.Command("make", "weaver-coverage", "OCI_BIN="+oci, "WEAVER_REPORTS_DIR=reports", "WEAVER_COVERAGE_OUT=coverage", "WEAVER_COVERAGE_ARGS=--fail-on-gap")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local")
		return cmd.CombinedOutput()
	}
	out, err := coverage()
	require.NoError(t, err, "the default-branch registry misses the new metric: %s", out)
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TESTED_SHA="+tested)
	out, err = cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	for path, want := range trusted {
		data, readErr := os.ReadFile(filepath.Join(root, path))
		require.NoError(t, readErr)
		require.Equal(t, want, string(data), "replaced trusted tooling: %s", path)
	}
	require.NoFileExists(t, filepath.Join(root, "schemas/obi/removed.yaml"))
	require.NoFileExists(t, filepath.Join(root, "schemas/obi/.deps/injected"))
	out, err = coverage()
	require.Error(t, err, "the tested registry must expose the untested metric: %s", out)
	data, err := os.ReadFile(filepath.Join(root, "coverage/coverage.json"))
	require.NoError(t, err)
	var result struct {
		Metrics struct {
			Gaps []string `json:"gaps"`
		} `json:"metrics"`
	}
	require.NoError(t, json.Unmarshal(data, &result))
	require.Equal(t, []string{"new.metric"}, result.Metrics.Gaps)
}

func TestWeaverRegistryRejectsLinks(t *testing.T) {
	script := weaverRegistrySelection(t)
	for _, kind := range []string{"symlink", "gitlink", "invalid SHA"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			weaverGit(t, root, "init", "-q")
			writeWeaverFile(t, root, "schemas/obi/manifest.yaml", "original\n")
			weaverGit(t, root, "add", ".")
			weaverGit(t, root, "commit", "-qm", "base")
			base := weaverGit(t, root, "rev-parse", "HEAD")
			switch kind {
			case "symlink":
				require.NoError(t, os.Symlink("../..", filepath.Join(root, "schemas/obi/link")))
				weaverGit(t, root, "add", ".")
			case "gitlink":
				weaverGit(t, root, "update-index", "--add", "--cacheinfo", "160000,"+base+",schemas/obi/link")
			}
			tested := "HEAD"
			if kind != "invalid SHA" {
				weaverGit(t, root, "commit", "-qm", "registry link")
				tested = weaverGit(t, root, "rev-parse", "HEAD")
				weaverGit(t, root, "checkout", "--detach", base)
			}
			weaverGit(t, root, "remote", "add", "origin", root)
			cmd := exec.Command("bash", "-c", script)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "TESTED_SHA="+tested)
			out, err := cmd.CombinedOutput()
			require.Error(t, err, "%s", out)
			data, err := os.ReadFile(filepath.Join(root, "schemas/obi/manifest.yaml"))
			require.NoError(t, err)
			require.Equal(t, "original\n", string(data))
		})
	}
}

func weaverRegistrySelection(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../.github/workflows/weaver_coverage_combined.yml")
	require.NoError(t, err)
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string            `yaml:"name"`
				Uses string            `yaml:"uses"`
				Run  string            `yaml:"run"`
				Env  map[string]string `yaml:"env"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &workflow))
	for _, step := range workflow.Jobs["aggregate"].Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") {
			require.Equal(t, "${{ github.event.repository.default_branch }}", step.With["ref"])
		}
		if step.Name == "Select registry from tested revision" {
			require.Equal(t, "${{ github.event.workflow_run.head_sha || github.sha }}", step.Env["TESTED_SHA"])
			require.NotEmpty(t, step.Run)
			return step.Run
		}
	}
	t.Fatal("coverage workflow does not select the tested registry")
	return ""
}

func weaverGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=CI Fixture", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func writeWeaverFile(t *testing.T, root, path, contents string) {
	t.Helper()
	path = filepath.Join(root, path)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o644))
}
