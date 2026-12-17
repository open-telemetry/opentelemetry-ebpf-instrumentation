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
)

func TestCompatibilitySummary(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not available")
	}
	change := []map[string]string{{"identifier": "Removed"}}
	for _, tc := range []struct {
		name         string
		outcome      string
		fields       map[string]any
		rawReport    string
		missing      bool
		wantSummary  []string
		wantVerified bool
	}{
		{
			name: "clean", outcome: "success", wantVerified: true,
			wantSummary: []string{"Minimum Go API release class: **patch**", "No incompatible or unresolved public Go API changes introduced by this PR.", "Inherited findings: **0** incompatibility entries and **0** unresolved entries."},
		},
		{
			name: "inherited incompatibility", outcome: "success", wantVerified: true,
			fields:      map[string]any{"existing_findings": change, "release_required": "major"},
			wantSummary: []string{"No incompatible or unresolved public Go API changes introduced by this PR.", "Inherited findings: **1** incompatibility entries and **0** unresolved entries."},
		},
		{
			name: "inherited unresolved change", outcome: "success", wantVerified: true,
			fields:      map[string]any{"existing_unclassified_changes": change, "release_required": "incomplete"},
			wantSummary: []string{"No incompatible or unresolved public Go API changes introduced by this PR.", "Inherited findings: **0** incompatibility entries and **1** unresolved entries."},
		},
		{
			name: "introduced incompatibility", outcome: "failure",
			fields:      map[string]any{"findings": change, "existing_findings": change, "required_release": "major", "release_required": "major"},
			wantSummary: []string{"Introduced findings: **1** incompatibility entries and **0** unresolved entries.", "Inherited findings: **1** incompatibility entries and **0** unresolved entries."},
		},
		{
			name: "incomplete with generated reports", outcome: "failure",
			fields:      map[string]any{"unclassified_changes": change, "required_release": "incomplete", "release_required": "incomplete", "error": "unresolved source compatibility"},
			wantSummary: []string{"**INCOMPLETE:** the comparison could not be completed.", "unresolved source compatibility"},
		},
		{name: "failed comparison with clean report", outcome: "failure"},
		{name: "cancelled comparison", outcome: "cancelled"},
		{name: "comparison error with success outcome", outcome: "success", fields: map[string]any{"error": "comparison incomplete"}, wantSummary: []string{"**INCOMPLETE:** the comparison could not be completed."}},
		{name: "missing report", outcome: "failure", missing: true, wantSummary: []string{"**INCOMPLETE:** no report was produced"}},
		{name: "malformed JSON", outcome: "failure", rawReport: "{", wantSummary: []string{"**INCOMPLETE:** the report is malformed"}},
		{name: "malformed findings", outcome: "success", fields: map[string]any{"findings": "invalid"}, wantSummary: []string{"**INCOMPLETE:** the report is malformed"}},
		{name: "no baselines", outcome: "success", fields: map[string]any{"baselines": []any{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := filepath.Join(dir, "compatibility report.json")
			summaryPath := filepath.Join(dir, "summary.md")
			outputPath := filepath.Join(dir, "output")
			for _, path := range []string{summaryPath, outputPath} {
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			}
			if !tc.missing {
				report := map[string]any{
					"format_version": 2, "api_reports_generated": true,
					"findings": []any{}, "existing_findings": []any{},
					"unclassified_changes": []any{}, "existing_unclassified_changes": []any{},
					"baselines":        []map[string]string{{"version": "v1.0.0"}},
					"required_release": "patch", "release_required": "patch",
				}
				for key, value := range tc.fields {
					report[key] = value
				}
				data, err := json.Marshal(report)
				require.NoError(t, err)
				if tc.rawReport != "" {
					data = []byte(tc.rawReport)
				}
				require.NoError(t, os.WriteFile(reportPath, data, 0o600))
			}
			cmd := exec.CommandContext(t.Context(), "bash", "./compatibility-summary.sh", reportPath)
			cmd.Env = append(os.Environ(), "ARCH=amd64", "COMPARE_OUTCOME="+tc.outcome,
				"GITHUB_STEP_SUMMARY="+summaryPath, "GITHUB_OUTPUT="+outputPath)
			log, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", log)
			summary, err := os.ReadFile(summaryPath)
			require.NoError(t, err)
			require.Contains(t, string(summary), "Go API compatibility: linux/amd64")
			require.NotContains(t, strings.ToLower(string(summary)+string(log)), "advisory")
			for _, want := range tc.wantSummary {
				require.Contains(t, string(summary), want)
			}
			if strings.Contains(string(summary), "**INCOMPLETE:**") {
				require.NotContains(t, string(summary), "No incompatible or unresolved public Go API changes introduced by this PR.")
			}
			if tc.wantVerified {
				require.NotContains(t, string(summary), "Introduced findings:")
			}
			require.Equal(t, tc.outcome != "success", strings.Contains(string(log), "::error::"), "%s", log)
			output, err := os.ReadFile(outputPath)
			require.NoError(t, err)
			if tc.wantVerified {
				require.Equal(t, "verified=true\n", string(output))
			} else {
				require.Empty(t, string(output))
			}
		})
	}
}
