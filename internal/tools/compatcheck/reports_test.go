// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRenderAPIReport(t *testing.T) {
	changes := []apiChange{
		{Package: coreModule + "/pkg/public", Identifier: "Added", Message: "Added: added", After: "func Added()", Compatible: true, Location: "api.go:4:1"},
		{Package: coreModule + "/pkg/public", Identifier: "Removed", Message: "Removed: removed", Before: "func Removed()"},
		{Package: coreModule + "/pkg/public", Identifier: "Count", Message: "Count: value changed from 1 to 2", Unsupported: true},
	}
	got := renderAPIReport("v1.0.0", "current", "linux/amd64", changes)
	for _, want := range []string{"Baseline: v1.0.0", "Candidate: current", "Platform: linux/amd64", "Compatible changes:\n- " + coreModule + "/pkg/public: Added: added\n  candidate: func Added()", "Incompatible changes:", "released: func Removed()", "Unresolved changes:"} {
		if !bytes.Contains(got, []byte(want)) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	slices.Reverse(changes)
	changes[2].Location = "api.go:100:1"
	if regenerated := renderAPIReport("v1.0.0", "current", "linux/amd64", changes); !bytes.Equal(got, regenerated) {
		t.Fatalf("ordering or source lines change the report:\n%s\n%s", got, regenerated)
	}
	if bytes.Contains(got, []byte("api.go:")) {
		t.Fatalf("source location leaked into report:\n%s", got)
	}
	empty := renderAPIReport("v1.0.0", "current", "linux/arm64", nil)
	if !bytes.Contains(empty, []byte("Compatible changes:")) || bytes.Contains(empty, []byte("linux/amd64")) {
		t.Fatalf("invalid empty/platform report:\n%s", empty)
	}
}

func TestAPIReportArchive(t *testing.T) {
	const original = "package public;func Original(){}"
	const addition = original + ";func Released(){}"
	oldRoot := publicAPIFixture(t, original, "")
	releasedRoot := publicAPIFixture(t, addition, "")
	released, err := loadAPI(t.Context(), releasedRoot, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	client := newReleaseClient()
	client.sources["v1.0.0"] = releaseSource{root: oldRoot}
	dir := t.TempDir()
	current := filepath.Join(dir, "current_vs_latest/linux-amd64.txt")
	// Unreleased content in the old working report must not enter the archive.
	writeFile(t, current, "Baseline: v1.0.0\nUNRELEASED\n")
	files, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0", "amd64", released, nil)
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "v1.1.0_vs_v1.0.0/linux-amd64.txt")
	if !bytes.Contains(files[archive], []byte("Released: added")) || bytes.Contains(files[archive], []byte("UNRELEASED")) {
		t.Fatalf("archive must compare release APIs:\n%s", files[archive])
	}
	if !bytes.Contains(files[archive], []byte("Candidate: v1.1.0")) || !bytes.Contains(files[current], []byte("Baseline: v1.1.0")) {
		t.Fatalf("baseline did not rotate: %q", files)
	}
	for path, data := range files {
		writeFile(t, path, string(data))
	}
	rerun, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0", "amd64", released, nil)
	if err != nil || len(rerun) != 1 || !bytes.Equal(rerun[current], files[current]) {
		t.Fatalf("regeneration is not idempotent: %v %q", err, rerun)
	}
	targetDir := t.TempDir()
	writeFile(t, filepath.Join(targetDir, "current_vs_latest/linux-amd64.txt"), "Baseline: v1.0.0\n")
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	rerun, err = client.apiReportFiles(t.Context(), dir, targetDir, "v1.1.0", "amd64", released, nil)
	if err != nil || !bytes.Equal(rerun[archive], files[archive]) {
		t.Fatalf("target baseline must restore a missing rollover archive: %v %q", err, rerun)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	rerun, err = client.apiReportFiles(t.Context(), dir, targetDir, "v1.1.0", "amd64", released, nil)
	if err != nil || !bytes.Equal(rerun[archive], files[archive]) {
		t.Fatalf("removing the candidate report bypasses the target baseline: %v %q", err, rerun)
	}
	writeFile(t, current, "Baseline: v1.0.0\n")
	writeFile(t, archive, "different archive")
	if _, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0", "amd64", released, nil); err == nil || !strings.Contains(err.Error(), "different contents") {
		t.Fatalf("archive overwrite accepted: %v", err)
	}
	writeFile(t, current, "Baseline: v1.2.0\n")
	if _, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0", "amd64", released, nil); err == nil || !strings.Contains(err.Error(), "backwards") {
		t.Fatalf("backwards rotation accepted: %v", err)
	}
	writeFile(t, current, "invalid baseline")
	if _, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0", "amd64", released, nil); err == nil {
		t.Fatal("malformed baseline accepted")
	}
	writeFile(t, current, "Baseline: v1.1.0+build.1\n")
	if _, err := client.apiReportFiles(t.Context(), dir, "", "v1.1.0+build.1", "amd64", released, nil); err != nil {
		t.Fatalf("valid release metadata rejected: %v", err)
	}
}

func TestAPIReportDoesNotWaiveCompatibility(t *testing.T) {
	const original = "package public;func Original(int){};const Count=1"
	const broken = "package public;func Original(string){};const Count=1"
	const unresolved = "package public;func Original(int){};const Count=2"
	const addition = original + ";func Added(){}"
	for _, tc := range []struct {
		name, target, candidate, change    string
		code, releaseCode                  int
		prClass, releaseClass              releaseClass
		introduced, existing               int
		unclassified, existingUnclassified int
	}{
		{name: "new break", target: original, candidate: broken + ";func Added(){}", change: "Original: changed", code: exitBreak, releaseCode: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "new unresolved comparison", target: original, candidate: unresolved, change: "Count: value changed", code: exitError, releaseCode: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1},
		{name: "inherited break", target: broken, candidate: broken, change: "Original: changed", releaseCode: exitBreak, prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "inherited unresolved comparison", target: unresolved, candidate: unresolved, change: "Count: value changed", releaseCode: exitError, prClass: releasePatch, releaseClass: releaseIncomplete, existingUnclassified: 1},
		{name: "compatible addition", target: original, candidate: addition, change: "Added: added", prClass: releaseMinor, releaseClass: releaseMinor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockRelease(t, "v1.0.0", coreModule, original)
			root := publicAPIFixture(t, tc.target, "")
			writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.0.0\n")
			writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@true\n")
			for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"}} {
				if _, err := git(t.Context(), root, args...); err != nil {
					t.Fatal(err)
				}
			}
			base, err := git(t.Context(), root, "rev-parse", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(root, "pkg/public/api.go"), tc.candidate)
			dir := filepath.Join(root, "docs/apidiffs")
			path := filepath.Join(dir, "current_vs_latest/linux-amd64.txt")
			args := []string{"--repo", root, "--target", base, "--arch", "amd64", "--api-report-dir", dir, "--cache-dir", t.TempDir()}
			var first []byte
			for _, committed := range []bool{false, true} {
				if committed {
					for _, args := range [][]string{{"add", "pkg/public/api.go", "docs/apidiffs"}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Record API changes"}} {
						if _, err := git(t.Context(), root, args...); err != nil {
							t.Fatal(err)
						}
					}
				}
				reportPath := filepath.Join(t.TempDir(), "result.json")
				var output bytes.Buffer
				if code := run(t.Context(), append(args, "--report", reportPath), &output, &output); code != tc.code {
					t.Fatalf("committed=%v: exit=%d, want %d\n%s", committed, code, tc.code, &output)
				}
				data, err := os.ReadFile(reportPath)
				if err != nil {
					t.Fatal(err)
				}
				var result report
				if err := json.Unmarshal(data, &result); err != nil {
					t.Fatal(err)
				}
				if !result.APIReportsGenerated || result.BaseCommit != base || result.RequiredRelease != tc.prClass || result.ReleaseRequired != tc.releaseClass || len(result.Findings) != tc.introduced || len(result.ExistingFindings) != tc.existing || len(result.Unclassified) != tc.unclassified || len(result.ExistingUnclassified) != tc.existingUnclassified {
					t.Fatalf("committed=%v: report generation changed compatibility assessment: %s", committed, data)
				}
				current, err := os.ReadFile(path)
				if err != nil || !bytes.Contains(current, []byte(tc.change)) {
					t.Fatalf("missing API change: %v\n%s", err, current)
				}
				if !committed {
					first = current
					continue
				}
				if !bytes.Equal(first, current) {
					t.Fatalf("committing reports changes contents:\n%s\n%s", first, current)
				}
				status, err := git(t.Context(), root, "status", "--porcelain", "--", "docs/apidiffs")
				if err != nil || status != "" {
					t.Fatalf("committed reports have drift: %v\n%s", err, status)
				}
			}
			var output bytes.Buffer
			releaseReportPath := filepath.Join(t.TempDir(), "result.json")
			releaseArgs := append(args, "--release-version", "v1.1.0", "--report", releaseReportPath)
			if code := run(t.Context(), releaseArgs, &output, &output); code != tc.releaseCode {
				t.Fatalf("committing reports changed release enforcement: exit=%d, want %d\n%s", code, tc.releaseCode, &output)
			}
		})
	}
}

func TestAPIReportRolloverUsesTargetBaseline(t *testing.T) {
	const original = "package public;func Original(){}"
	const addition = original + ";func Released(){}"
	mockReleases(t, coreModule, map[string]string{"v1.0.0": original, "v1.1.0": addition})
	root := publicAPIFixture(t, addition, "")
	writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.1.0\n")
	writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@true\n")
	dir := filepath.Join(root, "docs/apidiffs")
	current := filepath.Join(dir, "current_vs_latest/linux-amd64.txt")
	writeFile(t, current, "Baseline: v1.0.0\n")
	for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target baseline"}} {
		if _, err := git(t.Context(), root, args...); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, current, string(renderAPIReport("v1.1.0", "current", "linux/amd64", nil)))
	var output bytes.Buffer
	if code := run(t.Context(), []string{"--repo", root, "--arch", "amd64", "--api-report-dir", dir}, &output, &output); code != 0 {
		t.Fatalf("rollover generation: exit=%d\n%s", code, &output)
	}
	archive := filepath.Join(dir, "v1.1.0_vs_v1.0.0/linux-amd64.txt")
	data, err := os.ReadFile(archive)
	if err != nil || !bytes.Contains(data, []byte("Released: added")) {
		t.Fatalf("missing signed-release archive: %v\n%s", err, data)
	}
	status, err := git(t.Context(), root, "status", "--porcelain", "--", "docs/apidiffs")
	if err != nil || !strings.Contains(status, "?? docs/apidiffs/v1.1.0_vs_v1.0.0/") {
		t.Fatalf("drift check must see the missing archive: %v\n%s", err, status)
	}
}

func TestAPIReportGenerationStatus(t *testing.T) {
	const original = "package public;const Count = 1"
	for _, tc := range []struct {
		name, candidate string
		code            int
		generated       bool
	}{
		{name: "success", candidate: original, generated: true},
		{name: "unresolved comparison", candidate: "package public;const Count = 2", code: exitError, generated: true},
		{name: "load failure", candidate: "invalid Go source", code: exitError},
		{name: "write failure", candidate: original, code: exitError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockRelease(t, "v1.0.0", coreModule, original)
			root := publicAPIFixture(t, original, "")
			writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.0.0\n")
			writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@true\n")
			for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"}} {
				if _, err := git(t.Context(), root, args...); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(root, "pkg/public/api.go"), tc.candidate)
			dir := filepath.Join(root, "docs/apidiffs")
			if tc.name == "write failure" {
				current := filepath.Join(dir, "current_vs_latest")
				if err := os.MkdirAll(current, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(current, 0o555); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(root, "result.json")
			var output bytes.Buffer
			code := run(t.Context(), []string{"--repo", root, "--arch", "amd64", "--api-report-dir", dir, "--report", path}, &output, &output)
			if code != tc.code {
				t.Fatalf("exit=%d, want %d\n%s", code, tc.code, &output)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var result report
			if err := json.Unmarshal(data, &result); err != nil || result.APIReportsGenerated != tc.generated {
				t.Fatalf("generation status: %v\n%s", err, data)
			}
		})
	}
}
