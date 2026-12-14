// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMinimumReleaseAcrossBaselines(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changes []apiChange
		want    releaseClass
	}{
		{name: "unchanged", want: releasePatch},
		{name: "compatible dependency API addition", changes: []apiChange{{Baseline: "v1.1.1", Package: "example.com/dependency", Compatible: true}}, want: releasePatch},
		{name: "exposed dependency API break", changes: []apiChange{{Baseline: "v1.1.1", Package: "example.com/dependency"}}, want: releaseMajor},
		{
			name:    "addition already released in minor",
			changes: []apiChange{{Module: coreModule, Package: coreModule, Baseline: "v1.0.0", Compatible: true}},
			want:    releasePatch,
		},
		{
			name:    "addition already released in patch",
			changes: []apiChange{{Module: coreModule, Package: coreModule, Baseline: "v1.1.0", Compatible: true}},
			want:    releasePatch,
		},
		{
			name:    "new addition",
			changes: []apiChange{{Module: coreModule, Package: coreModule, Baseline: "v1.0.0", Compatible: true}, {Module: coreModule, Package: coreModule, Baseline: "v1.1.1", Compatible: true}},
			want:    releaseMinor,
		},
		{
			name:    "older contract breaks",
			changes: []apiChange{{Module: coreModule, Package: coreModule, Baseline: "v1.0.0", Compatible: false}, {Module: coreModule, Package: coreModule, Baseline: "v1.1.1", Compatible: true}},
			want:    releaseMajor,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := minimumRelease(tc.changes, "v1.1.1"); got != tc.want {
				t.Fatalf("minimum release=%s, want %s", got, tc.want)
			}
		})
	}
}

func TestFindingAttribution(t *testing.T) {
	inherited := apiChange{Baseline: "v1.0.0", Platform: "linux/amd64", Package: coreModule + "/pkg/public", Identifier: "Old", Message: "Old: removed"}
	introduced := inherited
	introduced.Identifier = "New"
	introduced.Message = "New: removed"
	relocated := inherited
	relocated.Location = "pkg/public/api.go:20:6"
	worsened := inherited
	worsened.Message = "Old: changed from int to string"
	for _, tc := range []struct {
		name                    string
		head                    []apiChange
		newCount, existingCount int
	}{
		{"tooling-only PR", []apiChange{inherited}, 0, 1},
		{"source line moved", []apiChange{relocated}, 0, 1},
		{"new violation", []apiChange{inherited, introduced}, 1, 1},
		{"changed violation", []apiChange{worsened}, 1, 0},
		{"fixed violation", nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newFindings, existing := attributeChanges(tc.head, []apiChange{inherited})
			if len(newFindings) != tc.newCount || len(existing) != tc.existingCount {
				t.Fatalf("new=%+v existing=%+v", newFindings, existing)
			}
			if tc.name == "tooling-only PR" {
				if minimumRelease(newFindings, "v1.0.0") != releasePatch || minimumRelease(existing, "v1.0.0") != releaseMajor {
					t.Fatal("inherited break must affect release, not PR")
				}
			}
		})
	}
}

func TestTargetWorktreeLifecycle(t *testing.T) {
	const original = "package public; func F(int) {}"
	mockRelease(t, "v1.0.0", coreModule, original)
	root := publicAPIFixture(t, original, "")
	writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.0.0\n")
	writeFile(t, filepath.Join(root, "generation-input"), "target")
	writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@test \"$$(cat generation-input)\" = target\n\t@test \"$(BPF_TARGETS)\" = amd64\n")
	for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"}} {
		if _, err := git(t.Context(), root, args...); err != nil {
			t.Fatal(err)
		}
	}
	head, err := git(t.Context(), root, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "pkg/public/api.go"), "package public; func F(string) {}")
	writeFile(t, filepath.Join(root, "generation-input"), "candidate")
	status, err := git(t.Context(), root, "status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	worktrees, err := git(t.Context(), root, "worktree", "list", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code := run(t.Context(), []string{"-repo", filepath.Join(root, "pkg/public"), "-target", head, "-arch", "amd64", "-cache-dir", t.TempDir()}, &output, &output)
	if code != exitBreak || !strings.Contains(output.String(), "F: changed") {
		t.Fatalf("exit=%d, want %d: %s", code, exitBreak, &output)
	}
	artifacts := t.TempDir()
	writeFile(t, filepath.Join(artifacts, "pkg/public/api.go"), "package public")
	output.Reset()
	code = run(t.Context(), []string{"-repo", root, "-target", head, "-arch", "amd64", "-target-bpf", artifacts}, &output, &output)
	if code != exitError || !strings.Contains(output.String(), "no bpf2go generator header") {
		t.Fatalf("exit=%d, want %d: %s", code, exitError, &output)
	}
	bin := t.TempDir()
	makePath := filepath.Join(bin, "make")
	writeFile(t, makePath, "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(makePath, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	output.Reset()
	code = run(t.Context(), []string{"-repo", root, "-target", head, "-arch", "amd64"}, &output, &output)
	if code != exitError || !strings.Contains(output.String(), "generate target BPF artifacts") {
		t.Fatalf("exit=%d, want %d: %s", code, exitError, &output)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"rev-parse", "HEAD"}, head},
		{[]string{"status", "--porcelain"}, status},
		{[]string{"worktree", "list", "--porcelain"}, worktrees},
	} {
		got, err := git(t.Context(), root, tc.args...)
		if err != nil || got != tc.want {
			t.Fatalf("git %v = %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
}

func TestAttributionOfExposedConstraint(t *testing.T) {
	const public = `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; func F[T options.Number](v T) {}`
	var snapshots []*apiSnapshot
	for _, constraint := range []string{"~int | ~string | ~float64", "~int | ~string", "~int"} {
		root := publicAPIFixture(t, public, "type Number interface { "+constraint+" }")
		api, err := loadAPI(t.Context(), root, "amd64")
		if err != nil {
			t.Fatal(err)
		}
		snapshots = append(snapshots, api)
	}
	base, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	head, err := compareAPI(snapshots[0], snapshots[2], "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	introduced, _ := attributeChanges(head, base)
	if minimumRelease(introduced, "v1.0.0") != releaseMajor {
		t.Fatalf("further narrowing hidden as inherited: head=%+v base=%+v", head, base)
	}
}

func TestDiagnosticOutput(t *testing.T) {
	var output bytes.Buffer
	printDiagnostic(&output, apiChange{
		Package: coreModule + "/pkg/public", Identifier: "F",
		Baseline: "v1.0.0", Platform: "linux/amd64", Location: "pkg/public/api.go:4:6",
		Message: "F: changed from func(int) to func(string)",
		Before:  "func F(int)", After: "func F(string)",
	})
	want := `
error: F: changed from func(int) to func(string)
  --> pkg/public/api.go:4:6
   = API: go.opentelemetry.io/obi/pkg/public.F
   = baseline: v1.0.0 (linux/amd64)
   = released:  func F(int)
   = candidate: func F(string)
   = help: Keep the released declaration so existing callers compile; add a new API for the new behavior.
`
	if output.String() != want {
		t.Fatalf("diagnostic:\n%s\nwant:\n%s", &output, want)
	}
}

func TestCoreModulePaths(t *testing.T) {
	for _, tc := range []struct {
		path  string
		valid bool
	}{
		{coreModule, true},
		{coreModule + "/v2", true},
		{coreModule + "/v10", true},
		{coreModule + "/v0", false},
		{coreModule + "/v1", false},
		{coreModule + "/v02", false},
		{coreModule + "/collector", false},
		{coreModule + "/collector/v2", false},
		{"example.com/other/v2", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "go.mod"), "module "+tc.path+"\n")
			got, err := modulePath(root)
			if (err == nil) != tc.valid || (tc.valid && got != tc.path) {
				t.Fatalf("modulePath = %q, %v; valid=%t", got, err, tc.valid)
			}
		})
	}
}

func TestAttributionOfAPIChanges(t *testing.T) {
	for _, tc := range []struct {
		name, released, target, candidate, consumer, declarations string
		introduced, existing                                      int
	}{
		{
			name:         "narrowed generic interface parameter",
			released:     "package public;type I[T any] interface{}",
			target:       "package public;type I[T ~int] interface{}",
			candidate:    "package public;type I[T int] interface{}",
			declarations: "type MyInt int",
			consumer:     "var _ public.I[MyInt]",
			introduced:   1,
		},
		{
			name:         "inherited generic interface parameter rename",
			released:     "package public;type I[T any] interface{}",
			target:       "package public;type I[T ~int] interface{}",
			candidate:    "package public;type I[U ~int] interface{}",
			declarations: "type MyInt int",
			consumer:     "var _ public.I[MyInt]",
			existing:     1,
		},
		{
			name:         "narrowed generic interface body",
			released:     "package public;type I[T any] interface{~int}",
			target:       "package public;type I[T ~int] interface{~int}",
			candidate:    "package public;type I[T ~int] interface{int}",
			declarations: "type MyInt int;func Check[T public.I[int]](){}",
			consumer:     "Check[MyInt]()",
			introduced:   1,
		},
		{
			name:         "narrowed generic interface alias parameter",
			released:     "package public;type I[T any] = interface{}",
			target:       "package public;type I[T ~int] = interface{}",
			candidate:    "package public;type I[T int] = interface{}",
			declarations: "type MyInt int",
			consumer:     "var _ public.I[MyInt]",
			introduced:   1,
		},
		{
			name:         "private-only nested constraint type",
			released:     "package public;type C interface{~int}",
			target:       "package public;type other struct{Exposed int};type item struct{Value int;hidden other};type C interface{~[]item}",
			candidate:    "package public;type other struct{};type item struct{Value int;hidden other};type C interface{~[]item}",
			declarations: "func Read[T public.C](v T){_=v[0].Value;_=v[0]==v[0]}", existing: 1,
		},
		{
			name:         "changed concrete constraint term",
			released:     "package public;type C interface{~int}",
			target:       "package public;type Count int;type C interface{~[]Count}",
			candidate:    "package public;type Count string;type C interface{~[]Count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}", introduced: 1, existing: 1,
		},
		{
			name:         "inherited concrete constraint term",
			released:     "package public;type C interface{~int}",
			target:       "package public;type Count int;type C interface{~[]Count}",
			candidate:    "package public;type Count int;type C interface{~[]Count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}", existing: 2,
		},
		{
			name:         "concrete constraint term gains method",
			released:     "package public;type C interface{~int}",
			target:       "package public;type Count int;type C interface{~[]Count}",
			candidate:    "package public;type Count int;func(Count) Added(){};type C interface{~[]Count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}", existing: 2,
		},
		{
			name:         "changed private concrete constraint term",
			released:     "package public;type C interface{~int}",
			target:       "package public;type count int;type C interface{~[]count}",
			candidate:    "package public;type count string;type C interface{~[]count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}", introduced: 1,
		},
		{
			name:         "changed struct within constraint term",
			released:     "package public;type C interface{~int}",
			target:       "package public;type Item struct{Value int};type C interface{~[]Item}",
			candidate:    "package public;type Item struct{Value string};type C interface{~[]Item}",
			declarations: "func Read[T public.C](v T){var value int=v[0].Value;_=value}", introduced: 1, existing: 1,
		},
		{
			name:      "changed generic interface constraint term",
			released:  "package public;type C[T~int] interface{}",
			target:    "package public;type Count int;type C[T~[]Count] interface{}",
			candidate: "package public;type Count string;type C[T~[]Count] interface{}",
			consumer:  "var _ public.C[[]public.Count];_= []public.Count{1}", introduced: 1, existing: 1,
		},
		{
			name:      "changed concrete function constraint term",
			released:  "package public;func F[T ~int](v T){}",
			target:    "package public;type Count int;func F[T ~[]Count](v T){}",
			candidate: "package public;type Count string;func F[T ~[]Count](v T){}",
			consumer:  "public.F([]public.Count{1})", introduced: 1, existing: 1,
		},
		{
			name:      "changed named parameter type",
			released:  "package public;func F(int){}",
			target:    "package public;type Count int;func F(Count){}",
			candidate: "package public;type Count string;func F(Count){}",
			consumer:  "public.F(1)", introduced: 1, existing: 1,
		},
		{
			name:      "inherited named parameter type",
			released:  "package public;func F(int){}",
			target:    "package public;type Count int;func F(x Count){}",
			candidate: "package public;type Count int;func F(y Count){}",
			consumer:  "public.F(1)", existing: 2,
		},
		{
			name:      "inherited named parameter with added method",
			released:  "package public;func F(int){}",
			target:    "package public;type Count int;func F(Count){}",
			candidate: "package public;type Count int;func F(Count){};func(Count) Added(){}",
			consumer:  "public.F(1)", existing: 2,
		},
		{
			name:      "changed generic named parameter type",
			released:  "package public;func F[T any](T,int){}",
			target:    "package public;type Count int;func F[T any](T,Count){}",
			candidate: "package public;type Count string;func F[T any](T,Count){}",
			consumer:  "public.F(0,1)", introduced: 1, existing: 1,
		},
		{
			name:      "changed named result type",
			released:  "package public;func F()int{return 0}",
			target:    "package public;type Count int;func F()Count{return 0}",
			candidate: `package public;type Count string;func F()Count{return ""}`,
			consumer:  "_=public.F()+1", introduced: 1, existing: 1,
		},
		{
			name:      "changed named method parameter type",
			released:  "package public;type S struct{};func(S) F(int){}",
			target:    "package public;type S struct{};type Count int;func(S) F(Count){}",
			candidate: "package public;type S struct{};type Count string;func(S) F(Count){}",
			consumer:  "public.S{}.F(1)", introduced: 1, existing: 1,
		},
		{
			name:      "changed nested named function parameter type",
			released:  "package public;func F([]int){}",
			target:    "package public;type Count int;func F([]Count){}",
			candidate: "package public;type Count string;func F([]Count){}",
			consumer:  "public.F([]public.Count{1})", introduced: 1, existing: 1,
		},
		{
			name:      "changed named replacement field",
			released:  "package public;type Event struct{Pid struct{ID int}}",
			target:    "package public;type PID struct{ID int};type Event struct{Pid PID}",
			candidate: "package public;type PID struct{ID string};type Event struct{Pid PID}",
			consumer:  "var e public.Event;var id int = e.Pid.ID;_=id", introduced: 1, existing: 1,
		},
		{
			name:      "inherited named replacement",
			released:  "package public;type Event struct{Pid struct{ID int}}",
			target:    "package public;type PID struct{ID int};type Event struct{Pid PID}",
			candidate: "package public;type PID struct{ID int};type Event struct{Pid PID}",
			consumer:  "var e public.Event;var id int = e.Pid.ID;_=id", existing: 2,
		},
		{
			name:      "changed private named replacement field",
			released:  "package public;type Event struct{Pid struct{ID int}}",
			target:    "package public;type pid struct{ID int};type Event struct{Pid pid}",
			candidate: "package public;type pid struct{ID string};type Event struct{Pid pid}",
			consumer:  "var e public.Event;var id int = e.Pid.ID;_=id", introduced: 1,
		},
		{
			name:      "changed added method signature",
			released:  "package public;type I interface{A()}",
			target:    "package public;type I interface{A();B(int)}",
			candidate: "package public;type I interface{A();B(string)}",
			consumer:  "var v interface{A();B(int)};var _ public.I = v", introduced: 1,
		},
		{
			name:      "renamed method parameters",
			released:  "package public;type I interface{A()}",
			target:    "package public;type I interface{A();B(x int) (n int)}",
			candidate: "package public;type I interface{A();B(y int) (m int)}",
			consumer:  "var v interface{A();B(int) int};var _ public.I = v", existing: 1,
		},
		{
			name:      "renamed nested function parameters",
			released:  "package public;type I interface{A()}",
			target:    "package public;type I interface{A();B(func(x int))}",
			candidate: "package public;type I interface{A();B(func(y int))}",
			consumer:  "var v interface{A();B(func(int))};var _ public.I = v", existing: 1,
		},
		{
			name:      "another added method",
			released:  "package public;type I interface{A()}",
			target:    "package public;type I interface{A();B(int)}",
			candidate: "package public;type I interface{A();B(int);C()}",
			consumer:  "var v interface{A();B(int)};var _ public.I = v", introduced: 1, existing: 1,
		},
		{
			name:      "renamed interface type parameters",
			released:  "package public;type I[T,U any] interface{A(T,U)}",
			target:    "package public;type I[T,U any] interface{A(T,U);B(T,U)}",
			candidate: "package public;type I[V,W any] interface{A(V,W);B(V,W)}",
			consumer:  "var v interface{A(int,string);B(int,string)};var _ public.I[int,string] = v", existing: 1,
		},
		{
			name:      "reordered interface type arguments",
			released:  "package public;type I[T,U any] interface{A(T,U)}",
			target:    "package public;type I[T,U any] interface{A(T,U);B(T,U)}",
			candidate: "package public;type I[T,U any] interface{A(T,U);B(U,T)}",
			consumer:  "var v interface{A(int,string);B(int,string)};var _ public.I[int,string] = v", introduced: 1,
		},
		{
			name: "second package rename", released: "package public;func F(){}",
			target: "package target;func F(){}", candidate: "package candidate;func F(){}",
			consumer: "target.F()", introduced: 1,
		},
		{
			name: "inherited package rename", released: "package public;func F(){}",
			target: "package target;func F(){}", candidate: "package target;func F(){}",
			consumer: "target.F()", existing: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snapshots []*apiSnapshot
			var roots []string
			for _, source := range []string{tc.released, tc.target, tc.candidate} {
				root := publicAPIFixture(t, source, "")
				api, err := loadAPI(t.Context(), root, "amd64")
				if err != nil {
					t.Fatal(err)
				}
				roots = append(roots, root)
				snapshots = append(snapshots, api)
			}
			base, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			head, err := compareAPI(snapshots[0], snapshots[2], "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			source := "package main\nimport \"go.opentelemetry.io/obi/pkg/public\"\n" + tc.declarations + "\nfunc main(){" + tc.consumer + "}\n"
			compileConsumerSource(t, roots[1], source, true)
			compileConsumerSource(t, roots[2], source, tc.introduced == 0)
			introduced, existing := attributeChanges(head, base)
			if len(introduced) != tc.introduced || len(existing) != tc.existing {
				t.Fatalf("introduced=%+v, existing=%+v; want %d introduced, %d existing", introduced, existing, tc.introduced, tc.existing)
			}
			want := releasePatch
			if tc.introduced > 0 {
				want = releaseMajor
			}
			if got := minimumRelease(introduced, "v1.0.0"); got != want {
				t.Fatalf("release=%s, want %s", got, want)
			}
		})
	}
}
