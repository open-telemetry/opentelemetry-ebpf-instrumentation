// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAPIReportDriftCheck(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/compatibility.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	var script string
	for _, step := range workflow.Jobs["go-api"].Steps {
		if step.Name == "Check API reports are up to date" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("API report drift check not found")
	}
	for _, tc := range []struct {
		name, report, changed, message string
	}{
		{name: "clean reports", report: `{"api_reports_generated":true}`},
		{name: "generated reports with incompatibility", report: `{"api_reports_generated":true,"required_release":"major"}`},
		{name: "generated reports with unresolved comparison", report: `{"api_reports_generated":true,"error":"unresolved source compatibility"}`},
		{name: "missing report", message: "generation did not complete"},
		{name: "malformed report", report: "invalid JSON", message: "generation did not complete"},
		{name: "missing generation status", report: `{}`, message: "generation did not complete"},
		{name: "generation failed", report: `{"api_reports_generated":false}`, message: "generation did not complete"},
		{name: "tracked drift", report: `{"api_reports_generated":true}`, changed: "current_vs_latest/linux-amd64.txt", message: "reports are stale"},
		{name: "untracked archive", report: `{"api_reports_generated":true}`, changed: "v1.1.0_vs_v1.0.0/linux-amd64.txt", message: "reports are stale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "docs/apidiffs/current_vs_latest/linux-amd64.txt"), "original\n")
			for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Record reports"}} {
				if _, err := git(t.Context(), root, args...); err != nil {
					t.Fatal(err)
				}
			}
			if tc.report != "" {
				writeFile(t, filepath.Join(root, "testoutput/compatibility.json"), tc.report)
			}
			if tc.changed != "" {
				writeFile(t, filepath.Join(root, "docs/apidiffs", tc.changed), "changed\n")
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", script)
			cmd.Dir = root
			output, err := cmd.CombinedOutput()
			if (err != nil) != (tc.message != "") || !strings.Contains(string(output), tc.message) {
				t.Fatalf("drift check: %v\n%s", err, output)
			}
		})
	}
}
