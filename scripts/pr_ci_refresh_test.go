// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestPRCIRefresh(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}

	contents, err := os.ReadFile("../.github/workflows/pull_request_ci.yml")
	require.NoError(t, err)
	var gate struct {
		RunName string `yaml:"run-name"`
	}
	require.NoError(t, yaml.Unmarshal(contents, &gate))
	require.Equal(t, "PR CI for #${{ github.event.pull_request.number }}", gate.RunName)

	contents, err = os.ReadFile("../.github/workflows/pull_request_ci_refresh.yml")
	require.NoError(t, err)
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				With struct {
					Script string `yaml:"script"`
				} `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(contents, &workflow))
	require.Len(t, workflow.Jobs["refresh"].Steps, 1)
	script := workflow.Jobs["refresh"].Steps[0].With.Script
	require.NotEmpty(t, script)
	t.Setenv("PR_CI_REFRESH_SCRIPT", script)
	cmd := exec.CommandContext(t.Context(), "node", "--test", "testdata/pr-ci-refresh.cjs")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	t.Logf("%s", out)
}
