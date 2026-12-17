// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPRAndReleaseResults(t *testing.T) {
	const recursiveBase = "package public;type Self struct{};func(Self) M(Self){};"
	const recursiveRelease = recursiveBase + "func F[T any](v T){}"
	const recursiveTarget = recursiveBase + "func F[T interface{M(T)}](v T){}"
	const recursiveRename = recursiveBase + "func F[U interface{M(U)}](v U){}"
	const original = "package public; func F(int) {}"
	const broken = "package public; func F(string) {}"
	const addition = original + "; func Added() {}"
	const anonymous = "package public; type Event struct { Pid struct { _ int; ID int } }"
	const named = "package public; type PID struct { _ int; ID int }; type Event struct { Pid PID }"
	const methodConstraint = "package public;func F[T interface{M()}](v T){}"
	const privateConstraint = "package public;type count int;type C interface{~[]count}"
	const inferredMethod = "package public;func F[T interface{M(U)},U any](t T){}"
	const lostInference = "package public;func F[T any,U any](t T){}"
	for _, tc := range []struct {
		name, releaseAPI, targetAPI, candidateAPI, proposed                string
		version, modulePath, candidateModule, releaseModule, errorContains string
		code                                                               int
		prClass, releaseClass                                              releaseClass
		introduced, existing                                               int
		unclassified, existingUnclassified                                 int
		contextChange                                                      string
		diagnostic                                                         string
	}{
		{name: "lost method inference", releaseAPI: inferredMethod, targetAPI: inferredMethod, candidateAPI: lostInference, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1, diagnostic: "type argument inference"},
		{name: "inherited lost inference", releaseAPI: inferredMethod, targetAPI: lostInference, candidateAPI: lostInference, prClass: releasePatch, releaseClass: releaseIncomplete, existingUnclassified: 1},
		{name: "lost exact type inference", releaseAPI: "package public;func F[T int](){}", targetAPI: "package public;func F[T int](){}", candidateAPI: "package public;func F[T any](){}", code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1, diagnostic: "type argument inference"},
		{name: "narrowed generic interface parameter", releaseAPI: "package public;type I[T any] interface{}", targetAPI: "package public;type I[T ~int] interface{}", candidateAPI: "package public;type I[T int] interface{}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1, diagnostic: "I: constraints changed from [interface{}] interface{} to [interface{int}] interface{}"},
		{name: "relaxed method constraint", releaseAPI: methodConstraint, targetAPI: methodConstraint, candidateAPI: "package public;func F[T any](v T){}", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "relaxed method constraint with parameter change", releaseAPI: methodConstraint, targetAPI: methodConstraint, candidateAPI: "package public;func F[T any](v *T){}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "private constraint term rename", releaseAPI: privateConstraint, targetAPI: privateConstraint, candidateAPI: "package public;type renamed int;type C interface{~[]renamed}", prClass: releasePatch, releaseClass: releasePatch},
		{name: "private constraint term rename with element change", releaseAPI: privateConstraint, targetAPI: privateConstraint, candidateAPI: "package public;type renamed string;type C interface{~[]renamed}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "inherited private constraint term rename", releaseAPI: "package public;type C interface{~int}", targetAPI: privateConstraint, candidateAPI: "package public;type renamed int;type C interface{~[]renamed}", prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "inherited private constraint term rename with element change", releaseAPI: "package public;type C interface{~int}", targetAPI: privateConstraint, candidateAPI: "package public;type renamed string;type C interface{~[]renamed}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1, contextChange: "count: changed from int to string"},
		{
			name:          "worsened unclassified field type",
			contextChange: "PID.ID: changed from int to string",
			releaseAPI:    anonymous,
			targetAPI:     named,
			candidateAPI:  "package public; type PID struct { _ int; ID string }; type Event struct { Pid PID }",
			code:          exitError,
			prClass:       releaseIncomplete,
			releaseClass:  releaseIncomplete,
			unclassified:  1,
		},
		{
			name:          "removed unclassified field",
			contextChange: "PID.ID: removed",
			releaseAPI:    anonymous,
			targetAPI:     named,
			candidateAPI:  "package public; type PID struct { _ int }; type Event struct { Pid PID }",
			code:          exitError,
			prClass:       releaseIncomplete,
			releaseClass:  releaseIncomplete,
			unclassified:  1,
		},
		{
			name:                 "inherited unclassified private layout refactor",
			releaseAPI:           anonymous,
			targetAPI:            named,
			candidateAPI:         "package public; type PID struct { _ [64]byte; ID int }; type Event struct { Pid PID }",
			prClass:              releasePatch,
			releaseClass:         releaseIncomplete,
			existingUnclassified: 1,
		},
		{
			name:          "changed unclassified field addition",
			contextChange: "PID.Added: added",
			releaseAPI:    anonymous,
			targetAPI:     named,
			candidateAPI:  "package public; type PID struct { _ int; ID int; Added int }; type Event struct { Pid PID }",
			code:          exitError,
			prClass:       releaseIncomplete,
			releaseClass:  releaseIncomplete,
			unclassified:  1,
		},
		{
			name:                 "unrelated method addition beside inherited uncertainty",
			releaseAPI:           anonymous + ";type S struct{}",
			targetAPI:            named + ";type S struct{}",
			candidateAPI:         named + ";type S struct{};func(S)Added(){}",
			prClass:              releaseMinor,
			releaseClass:         releaseIncomplete,
			existingUnclassified: 1,
		},
		{name: "v2 unchanged", version: "v2.0.0", modulePath: coreModule + "/v2", releaseAPI: original, targetAPI: original, candidateAPI: original, prClass: releasePatch, releaseClass: releasePatch},
		{name: "v2 addition", version: "v2.0.0", modulePath: coreModule + "/v2", releaseAPI: original, targetAPI: original, candidateAPI: addition, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "v2 break", version: "v2.0.0", modulePath: coreModule + "/v2", releaseAPI: original, targetAPI: original, candidateAPI: broken, code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "v2 patch rejects addition", version: "v2.0.0", modulePath: coreModule + "/v2", proposed: "v2.0.1", releaseAPI: original, targetAPI: original, candidateAPI: addition, code: exitBreak, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "v10 addition", version: "v10.0.0", modulePath: coreModule + "/v10", releaseAPI: original, targetAPI: original, candidateAPI: addition, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "v2 candidate uses wrong major", version: "v2.0.0", modulePath: coreModule + "/v2", candidateModule: coreModule + "/v3", releaseAPI: original, targetAPI: original, candidateAPI: original, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, errorContains: "candidate module must be"},
		{name: "v2 target omits major suffix", version: "v2.0.0", modulePath: coreModule, releaseAPI: original, targetAPI: original, candidateAPI: original, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, errorContains: "target module must be"},
		{name: "v2 archive uses wrong major", version: "v2.0.0", modulePath: coreModule + "/v2", releaseModule: coreModule, releaseAPI: original, targetAPI: original, candidateAPI: original, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, errorContains: "release v2.0.0 module must be"},
		{name: "unchanged", releaseAPI: original, targetAPI: original, candidateAPI: original, prClass: releasePatch, releaseClass: releasePatch},
		{name: "inherited break", releaseAPI: original, targetAPI: broken, candidateAPI: broken, prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "new break", releaseAPI: original, targetAPI: original, candidateAPI: broken, code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "changed named parameter type", releaseAPI: "package public;func F(int){}", targetAPI: "package public;type Count int;func F(Count){}", candidateAPI: "package public;type Count string;func F(Count){}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "sealed interface method addition", releaseAPI: "package public;type I interface{seal()}", targetAPI: "package public;type I interface{seal()}", candidateAPI: "package public;type I interface{seal();Added()}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "changed inherited interface method", releaseAPI: "package public;type I interface{A()}", targetAPI: "package public;type I interface{A();B(int)}", candidateAPI: "package public;type I interface{A();B(string)}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "changed named replacement field", releaseAPI: "package public;type Event struct{Pid struct{ID int}}", targetAPI: "package public;type PID struct{ID int};type Event struct{Pid PID}", candidateAPI: "package public;type PID struct{ID string};type Event struct{Pid PID}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "second package rename", releaseAPI: "package public;func F(){}", targetAPI: "package target;func F(){}", candidateAPI: "package candidate;func F(){}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "changed concrete constraint term", contextChange: "Type context relative to the target: Count: changed from int to string", releaseAPI: "package public;type C interface{~int}", targetAPI: "package public;type Count int;type C interface{~[]Count}", candidateAPI: "package public;type Count string;type C interface{~[]Count}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "changed private constraint element", diagnostic: "count: changed from int to string", releaseAPI: "package public;type count int;type C interface{~[]count};type D interface{~[]count}", targetAPI: "package public;type count int;type C interface{~[]count};type D interface{~[]count}", candidateAPI: "package public;type count string;type C interface{~[]count};type D interface{~[]count}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "private-only nested constraint type", releaseAPI: "package public;type other struct{Exposed int};type item struct{Value int;hidden other};type C interface{~[]item}", targetAPI: "package public;type other struct{Exposed int};type item struct{Value int;hidden other};type C interface{~[]item}", candidateAPI: "package public;type other struct{};type item struct{Value int;hidden other};type C interface{~[]item}", prClass: releasePatch, releaseClass: releasePatch},
		{name: "inherited private constraint element", releaseAPI: "package public;type count int;type C interface{~[]count}", targetAPI: "package public;type count string;type C interface{~[]count}", candidateAPI: "package public;type count string;type C interface{~[]count}", prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "private constraint element gains method", releaseAPI: "package public;type count int;type C interface{~[]count}", targetAPI: "package public;type count int;type C interface{~[]count}", candidateAPI: "package public;type count int;func(count) Added(){};type C interface{~[]count}", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "widened exported named constraint", releaseAPI: "package public;type Number interface{~int}", targetAPI: "package public;type Number interface{~int}", candidateAPI: "package public;type Number interface{~int | ~string}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "worsened generic constraint", releaseAPI: "package public; func F[T any](v T) {}", targetAPI: "package public; func F[T ~int | ~string](v T) {}", candidateAPI: "package public; func F[T ~int](v T) {}", code: exitBreak, prClass: releaseMajor, releaseClass: releaseMajor, introduced: 1},
		{name: "rename inherited recursive constraint", releaseAPI: recursiveRelease, targetAPI: recursiveTarget, candidateAPI: recursiveRename, prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "new API", releaseAPI: original, targetAPI: original, candidateAPI: addition, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "concrete method addition", releaseAPI: "package public; type T struct{}", targetAPI: "package public; type T struct{}", candidateAPI: "package public; type T struct{};func(T) Added(){}", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "new exported declarations", releaseAPI: original, targetAPI: original, candidateAPI: addition + ";type S struct{};const C=1;var V int", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "field addition", releaseAPI: "package public;type S struct{A int}", targetAPI: "package public;type S struct{A int}", candidateAPI: "package public;type S struct{A,B int}", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "ABI layout refactor", releaseAPI: "package public;type S struct{A int; hidden [1]byte}", targetAPI: "package public;type S struct{A int; hidden [1]byte}", candidateAPI: "package public;type S struct{hidden [64]byte; A int}", prClass: releasePatch, releaseClass: releasePatch},
		{name: "constant value needs contract review", releaseAPI: "package public;const Count=3", targetAPI: "package public;const Count=3", candidateAPI: "package public;const Count=4", code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1},

		{name: "release rejects inherited break", releaseAPI: original, targetAPI: broken, candidateAPI: broken, proposed: "v1.1.0", code: exitBreak, prClass: releasePatch, releaseClass: releaseMajor, existing: 1},
		{name: "patch rejects new API", releaseAPI: original, targetAPI: original, candidateAPI: addition, proposed: "v1.0.1", code: exitBreak, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "new unclassified change", releaseAPI: anonymous, targetAPI: anonymous, candidateAPI: named, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1},
		{name: "inherited unclassified change", releaseAPI: anonymous, targetAPI: named, candidateAPI: named, prClass: releasePatch, releaseClass: releaseIncomplete, existingUnclassified: 1},
		{name: "release rejects unclassified change", releaseAPI: anonymous, targetAPI: named, candidateAPI: named, proposed: "v1.1.0", code: exitError, prClass: releasePatch, releaseClass: releaseIncomplete, existingUnclassified: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.version == "" {
				tc.version = "v1.0.0"
			}
			if tc.modulePath == "" {
				tc.modulePath = coreModule
			}
			if tc.releaseModule == "" {
				tc.releaseModule = tc.modulePath
			}
			mockRelease(t, tc.version, tc.releaseModule, tc.releaseAPI)
			target := publicAPIFixture(t, tc.targetAPI, "")
			writeFile(t, filepath.Join(target, "versions.yaml"), "module-sets:\n  obi:\n    version: "+tc.version+"\n")
			writeFile(t, filepath.Join(target, "go.mod"), "module "+tc.modulePath+"\n\ngo 1.26.0\n")
			writeFile(t, filepath.Join(target, "Makefile"), "docker-generate:\n\t@true\n")
			for _, args := range [][]string{
				{"init", "--quiet"},
				{"add", "."},
				{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"},
			} {
				if _, err := git(t.Context(), target, args...); err != nil {
					t.Fatal(err)
				}
			}
			candidate := target
			if tc.candidateModule != "" {
				writeFile(t, filepath.Join(candidate, "go.mod"), "module "+tc.candidateModule+"\n\ngo 1.26.0\n")
			}
			writeFile(t, filepath.Join(candidate, "pkg/public/api.go"), tc.candidateAPI)
			path := filepath.Join(t.TempDir(), "report.json")
			var output bytes.Buffer
			code := run(t.Context(), []string{"--repo", candidate, "--arch", "amd64", "--release-version", tc.proposed, "--report", path}, &output, &output)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if code != tc.code || r.RequiredRelease != tc.prClass || r.ReleaseRequired != tc.releaseClass || len(r.Findings) != tc.introduced || len(r.ExistingFindings) != tc.existing || len(r.Unclassified) != tc.unclassified || len(r.ExistingUnclassified) != tc.existingUnclassified {
				t.Fatalf("exit=%d, want %d; report=%s\n%s", code, tc.code, data, &output)
			}
			if !strings.Contains(r.Error, tc.errorContains) {
				t.Fatalf("error=%q, want substring %q", r.Error, tc.errorContains)
			}
			if !strings.Contains(output.String(), tc.diagnostic) {
				t.Fatalf("missing diagnostic %q:\n%s", tc.diagnostic, &output)
			}
			if tc.errorContains == "" && (len(r.Baselines) != 1 || r.Baselines[0].Version != tc.version) {
				t.Fatalf("incorrect release baseline: %+v", r.Baselines)
			}
			if r.Policy != "VERSIONING.md#go-module-api" || bytes.Contains(data, []byte(`"rule":`)) {
				t.Fatalf("policy must be reported once, rather than on each change: %s", data)
			}
			if tc.name == "new break" {
				for _, detail := range []string{"error: F:", "--> pkg/public/api.go:1:", "released:  func F(int)", "candidate: func F(string)", "help:", "Policy:"} {
					if !strings.Contains(output.String(), detail) {
						t.Fatalf("missing diagnostic detail %q:\n%s", detail, &output)
					}
				}
				if strings.Count(output.String(), "VERSIONING.md#go-module-api") != 1 {
					t.Fatalf("repeated policy citation:\n%s", &output)
				}
			}
			if tc.name == "constant value needs contract review" && !strings.Contains(output.String(), "error: source compatibility is unresolved") {
				t.Fatalf("unresolved comparison presented as a proven incompatibility:\n%s", &output)
			}
			if tc.contextChange != "" {
				findings := slices.Concat(r.Findings, r.Unclassified)
				if len(findings) != 1 || !strings.Contains(findings[0].Reason, tc.contextChange) {
					t.Fatalf("changed type context was not identified: %+v", findings)
				}
			}
			if len(r.Findings) == 0 && tc.code != exitError && !strings.Contains(output.String(), "No incompatible public Go API changes introduced by this PR.") {
				t.Fatalf("allowed API change reported as a finding: %s", &output)
			}
			if strings.Contains(output.String(), "Existing findings") || strings.Contains(output.String(), "PR changes:") {
				t.Fatalf("raw diff inventory leaked into PR output: %s", &output)
			}
			if (r.Error != "") != (tc.code == exitError) {
				t.Fatalf("incomplete status mismatch: %s", data)
			}
			if tc.code == exitError && !strings.Contains(output.String(), "INCOMPLETE") {
				t.Fatalf("incomplete comparison looks successful: %s", &output)
			}
		})
	}
}

func TestBitmaskReleaseClassification(t *testing.T) {
	const original = "package options;type Capabilities uint;const Read Capabilities=1;const Everything Capabilities=^Capabilities(0)"
	const added = ";const Write Capabilities=2;const Execute Capabilities=4"
	const masked = "package options;type Capabilities uint;const Read Capabilities=1;const Everything Capabilities=^Capabilities(0)&^(Write|Execute)" + added
	const clearedOld = "package options;type Capabilities uint;const Read Capabilities=1;const Everything Capabilities=^Capabilities(0)&^(Read|Write|Execute)" + added
	for _, tc := range []struct {
		name, released, target, candidate, proposed string
		code                                        int
		prClass, releaseClass                       releaseClass
		unclassified                                int
	}{
		{name: "new flag exclusions", target: original, candidate: masked, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "minor accepts new flag exclusions", target: original, candidate: masked, proposed: "v1.1.0", prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "patch rejects new flag exclusions", target: original, candidate: masked, proposed: "v1.0.1", code: exitBreak, prClass: releaseMinor, releaseClass: releaseMinor},
		{name: "inherited new flag exclusions", target: masked, candidate: masked, prClass: releasePatch, releaseClass: releaseMinor},
		{name: "released flag exclusion remains unresolved", target: original, candidate: clearedOld, code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 1},
		{name: "released flag value change remains unresolved", target: original, candidate: strings.Replace(masked, "Read Capabilities=1", "Read Capabilities=8", 1), code: exitError, prClass: releaseIncomplete, releaseClass: releaseIncomplete, unclassified: 2},
		{name: "uint8 flag exclusions", released: strings.Replace(original, "uint", "uint8", 1), target: strings.Replace(original, "uint", "uint8", 1), candidate: strings.Replace(masked, "uint", "uint8", 1), prClass: releaseMinor, releaseClass: releaseMinor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.released == "" {
				tc.released = original
			}
			mockReleasesAt(t, coreModule, "pkg/options/api.go", map[string]string{"v1.0.0": tc.released})
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "go.mod"), "module "+coreModule+"\n\ngo 1.26.0\n")
			writeFile(t, filepath.Join(root, "pkg/options/api.go"), tc.target)
			writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.0.0\n")
			writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@true\n")
			for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"}} {
				if _, err := git(t.Context(), root, args...); err != nil {
					t.Fatal(err)
				}
			}
			target, err := git(t.Context(), root, "rev-parse", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			target = strings.TrimSpace(target)
			writeFile(t, filepath.Join(root, "pkg/options/api.go"), tc.candidate)
			path := filepath.Join(t.TempDir(), "report.json")
			dir := filepath.Join(root, "docs/apidiffs")
			var output bytes.Buffer
			code := run(t.Context(), []string{"--repo", root, "--target", target, "--arch", "amd64", "--release-version", tc.proposed, "--report", path, "--api-report-dir", dir}, &output, &output)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if code != tc.code || r.RequiredRelease != tc.prClass || r.ReleaseRequired != tc.releaseClass || len(r.Findings) != 0 || len(r.ExistingFindings) != 0 || len(r.Unclassified) != tc.unclassified || len(r.ExistingUnclassified) != 0 || (r.Error != "") != (tc.code == exitError) {
				t.Fatalf("exit=%d, want %d; report=%s\n%s", code, tc.code, data, &output)
			}
			if r.BaseCommit != target || r.ReleaseBase != "v1.0.0" || len(r.Baselines) != 1 || r.Baselines[0].Version != "v1.0.0" || !r.APIReportsGenerated {
				t.Fatalf("incorrect baseline or report status: %s", data)
			}
			apiReport, err := os.ReadFile(filepath.Join(dir, "current_vs_latest/linux-amd64.txt"))
			if err != nil {
				t.Fatal(err)
			}
			compatible, unresolved, _ := strings.Cut(string(apiReport), "\nUnresolved changes:\n")
			compatible, _, _ = strings.Cut(compatible, "\nIncompatible changes:\n")
			section := compatible
			if tc.unclassified != 0 {
				section = unresolved
			}
			if !strings.Contains(section, coreModule+"/pkg/options: Everything: value changed") {
				t.Fatalf("Everything change missing from expected report section:\n%s", apiReport)
			}
		})
	}
}

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Signature execution is stubbed here; release selection, checksum verification,
// extraction, type loading, comparison, attribution and exit handling are real.
func mockRelease(t *testing.T, version, module, source string) {
	t.Helper()
	mockReleases(t, module, map[string]string{version: source})
}

func mockReleases(t *testing.T, module string, sources map[string]string) {
	t.Helper()
	mockReleasesAt(t, module, "pkg/public/api.go", sources)
}

func mockReleasesAt(t *testing.T, module, sourcePath string, sources map[string]string) {
	t.Helper()
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "cosign"), "#!/bin/sh\nexit 0\n")
	if err := os.Chmod(filepath.Join(bin, "cosign"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	assets := map[string][]byte{}
	var releases []release
	for version, source := range sources {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for name, body := range map[string]string{"go.mod": "module " + module + "\n\ngo 1.26.0\n", sourcePath: source} {
			if err := tw.WriteHeader(&tar.Header{Name: "obi-" + version + "-source-generated/" + name, Mode: 0o644, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tw, body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		archive := "obi-" + version + "-source-generated.tar.gz"
		digest := sha256.Sum256(buf.Bytes())
		releaseAssets := map[string][]byte{archive: buf.Bytes(), archive + ".bundle.json": []byte("{}"), "SHA256SUMS": fmt.Appendf(nil, "%x  %s\n", digest, archive), "SHA256SUMS.bundle.json": []byte("{}")}
		release := release{Tag: version, Immutable: true}
		for name, data := range releaseAssets {
			assets["/"+version+"/"+name] = data
			release.Assets = append(release.Assets, releaseAsset{Name: name})
		}
		releases = append(releases, release)
	}
	previous := http.DefaultTransport
	http.DefaultTransport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		var data []byte
		switch {
		case strings.HasSuffix(req.URL.Path, "/releases"):
			data, _ = json.Marshal(releases)
		case strings.Contains(req.URL.Path, "/git/ref/tags/"):
			data = []byte(`{"object":{"type":"commit","sha":"` + strings.Repeat("a", 40) + `"}}`)
		case strings.Contains(req.URL.Path, "/releases/download/"):
			_, path, _ := strings.Cut(req.URL.Path, "/releases/download")
			data = assets[path]
		default:
			return nil, fmt.Errorf("unexpected fixture request: %s", req.URL)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("missing fixture asset: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Header: make(http.Header)}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = previous })
}
