// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const inputProgram = `package main
import ("flag"; "fmt"; "os")
func main() {
 path := flag.String("config", "", "configuration path")
 flag.Parse()
 fmt.Print(*path, os.Getenv("OTEL_EBPF_CONFIG_PATH"))
}`

func TestCommandInputResults(t *testing.T) {
	removed := strings.Replace(inputProgram, `flag.String("config",`, `flag.String("other",`, 1)
	changedDefault := strings.Replace(inputProgram, `"config", ""`, `"config", "obi.yml"`, 1)
	for _, tc := range []struct {
		name, target, candidate, proposed, diagnostic string
		code, findings, existing, unresolved          int
		class, release                                releaseClass
	}{
		{name: "self comparison", class: releasePatch, release: releasePatch},
		{name: "help change", candidate: strings.ReplaceAll(inputProgram, "configuration path", "configuration file location"), class: releasePatch, release: releasePatch},
		{name: "optional flag", candidate: strings.Replace(inputProgram, "flag.Parse()", `flag.Bool("debug", false, "debug"); flag.Parse()`, 1), class: releaseMinor, release: releaseMinor},
		{name: "flag rename", candidate: removed, code: exitBreak, findings: 1, class: releaseMajor, release: releaseMajor, diagnostic: "flag --config: removed"},
		{name: "environment rename", candidate: strings.ReplaceAll(inputProgram, "OTEL_EBPF_CONFIG_PATH", "OTEL_EBPF_CONFIG_FILE"), code: exitBreak, findings: 1, class: releaseMajor, release: releaseMajor, diagnostic: "env OTEL_EBPF_CONFIG_PATH: removed"},
		{name: "default change", candidate: changedDefault, code: exitError, unresolved: 1, class: releaseIncomplete, release: releaseIncomplete, diagnostic: "invocation compatibility review"},
		{name: "worsened inherited default", target: changedDefault, candidate: strings.Replace(changedDefault, "obi.yml", "other.yml", 1), code: exitError, unresolved: 1, class: releaseIncomplete, release: releaseIncomplete},
		{name: "flag type change", candidate: strings.Replace(inputProgram, `flag.String("config", ""`, `flag.Int("config", 0`, 1), code: exitError, unresolved: 1, class: releaseIncomplete, release: releaseIncomplete},
		{name: "inherited flag rename", target: removed, candidate: removed, existing: 1, class: releasePatch, release: releaseMajor},
		{name: "release rejects inherited rename", target: removed, candidate: removed, proposed: "v1.1.0", code: exitBreak, existing: 1, class: releasePatch, release: releaseMajor},
		{name: "patch rejects addition", candidate: strings.Replace(inputProgram, "flag.Parse()", `flag.Bool("debug", false, "debug"); flag.Parse()`, 1), proposed: "v1.0.1", code: exitBreak, class: releaseMinor, release: releaseMinor},
		{name: "unsupported registration", candidate: strings.Replace(inputProgram, "flag.Parse()", `flag.Func("custom", "custom", func(string) error {return nil}); flag.Parse()`, 1), code: exitError, class: releaseIncomplete, release: releaseIncomplete, diagnostic: "unsupported flag registration"},
		{name: "nonconstant default", candidate: strings.Replace(inputProgram, `"config", ""`, `"config", os.Getenv("OTEL_DEFAULT")`, 1), code: exitError, class: releaseIncomplete, release: releaseIncomplete, diagnostic: "nonconstant default"},
		{name: "dynamic environment name", candidate: strings.Replace(inputProgram, `fmt.Print(*path, os.Getenv("OTEL_EBPF_CONFIG_PATH"))`, `name := "OTEL_EBPF_CONFIG_PATH"; fmt.Print(*path, os.Getenv(name))`, 1), code: exitError, class: releaseIncomplete, release: releaseIncomplete, diagnostic: "constant strings"},
		{name: "empty capture", candidate: "package main;func main(){}", code: exitError, class: releaseIncomplete, release: releaseIncomplete, diagnostic: "no command input capture for cmd/obi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.target == "" {
				tc.target = inputProgram
			}
			if tc.candidate == "" {
				tc.candidate = inputProgram
			}
			files := map[string]string{"cmd/obi/main.go": inputProgram, "cmd/k8s-cache/main.go": inputProgram}
			mockRelease(t, "v1.0.0", coreModule, "package public", files)
			root := publicAPIFixture(t, "package public", "")
			for path, data := range files {
				writeFile(t, filepath.Join(root, path), data)
			}
			writeFile(t, filepath.Join(root, "cmd/obi/main.go"), tc.target)
			writeFile(t, filepath.Join(root, "versions.yaml"), "module-sets:\n  obi:\n    version: v1.0.0\n")
			writeFile(t, filepath.Join(root, "Makefile"), "docker-generate:\n\t@true\n")
			for _, args := range [][]string{{"init", "--quiet"}, {"add", "."}, {"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Establish target"}} {
				if _, err := git(t.Context(), root, args...); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(root, "cmd/obi/main.go"), tc.candidate)
			path := filepath.Join(t.TempDir(), "report.json")
			var output bytes.Buffer
			code := run(t.Context(), []string{"-command-inputs", "-repo", root, "-arch", "amd64", "-release-version", tc.proposed, "-report", path}, &output, &output)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if code != tc.code || r.RequiredRelease != tc.class || r.ReleaseRequired != tc.release || len(r.Findings) != tc.findings || len(r.ExistingFindings) != tc.existing || len(r.Unclassified) != tc.unresolved {
				t.Fatalf("exit=%d, want %d; report=%s\n%s", code, tc.code, data, &output)
			}
			if r.Surface != "command-inputs" || r.Policy != "VERSIONING.md#cli-and-environment-variables" || !strings.Contains(output.String(), tc.diagnostic) {
				t.Fatalf("wrong surface or missing diagnostic %q:\n%s", tc.diagnostic, &output)
			}
			if tc.code == exitError && !strings.Contains(output.String(), "INCOMPLETE") {
				t.Fatalf("incomplete comparison looks successful:\n%s", &output)
			}
			if tc.code != exitError && (len(r.InputCaptures) != 1 || r.InputCaptures[0].Released != 4 || r.InputCaptures[0].Target != 4 || r.InputCaptures[0].Candidate < 4) {
				t.Fatalf("incorrect input coverage: %+v", r.InputCaptures)
			}
		})
	}
}

func TestCommandInputExtraction(t *testing.T) {
	for _, tc := range []struct {
		name, program, message string
		count                  int
	}{
		{name: "import aliases", program: strings.ReplaceAll(strings.ReplaceAll(inputProgram, `"flag"`, `f "flag"`), "flag.", "f."), count: 4},
		{name: "dot import", program: strings.ReplaceAll(strings.ReplaceAll(inputProgram, `"flag"`, `. "flag"`), "flag.", ""), count: 4},
		{name: "subcommand and constants", program: `package main;import("flag";"time");const name="timeout";func main(){f:=flag.NewFlagSet("obi config validate",flag.ContinueOnError);f.Duration(name,time.Second,"timeout");f.Bool("strict",false,"strict")}`, count: 4},
		{name: "variable registration", program: `package main;import("flag";"os");var name=flag.String("config","","config");func main(){flag.Parse();os.LookupEnv("OTEL_EBPF_CONFIG_PATH")}`, count: 4},
		{name: "var registration", program: `package main;import"flag";func main(){var name string;flag.StringVar(&name,"config","","config")}`, count: 3},
		{name: "indirect registration", program: `package main;import"flag";func main(){register:=flag.String;register("config","","config")}`, message: "indirect flag registration"},
		{name: "indirect environment read", program: `package main;import"os";func main(){read:=os.Getenv;read("OTEL_EBPF_CONFIG_PATH")}`, message: "indirect environment reads"},
		{name: "unknown receiver", program: `package main;import"flag";func register(f *flag.FlagSet){f.String("config","","config")};func main(){register(flag.CommandLine)}`, message: "directly assigned flag.NewFlagSet"},
		{name: "ambiguous flag sets", program: `package main;import"flag";func main(){a:=flag.NewFlagSet("options",flag.ContinueOnError);a.String("config","","config");b:=flag.NewFlagSet("options",flag.ContinueOnError);b.String("config","","config")}`, message: "ambiguous declarations"},
		{name: "invalid source", program: `package main;func main(){broken}`, message: "undefined: broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := publicAPIFixture(t, "package public", "")
			writeFile(t, filepath.Join(root, "cmd/obi/main.go"), tc.program)
			writeFile(t, filepath.Join(root, "cmd/k8s-cache/main.go"), inputProgram)
			writeFile(t, filepath.Join(root, "cmd/obi/unused/unused.go"), `package unused;import"flag";func register(){flag.Func("unused","unused",func(string)error{return nil})}`)
			inputs, err := loadCommandInputs(t.Context(), root, "amd64")
			if tc.message != "" {
				if err == nil || !strings.Contains(err.Error(), tc.message) {
					t.Fatalf("got %v, want %s", err, tc.message)
				}
			} else if err != nil || len(inputs) != tc.count {
				t.Fatalf("capture=%+v, err=%v; want %d inputs", inputs, err, tc.count)
			}
		})
	}
}

func TestRemovedCommandInputsBreakInvocations(t *testing.T) {
	root := publicAPIFixture(t, "package public", "")
	for _, tc := range []struct {
		name, program, output string
		args                  []string
		fails                 bool
	}{
		{name: "released flag", program: inputProgram, args: []string{"--config=obi.yml"}, output: "obi.ymlfrom-env"},
		{name: "renamed flag", program: strings.ReplaceAll(inputProgram, `"config"`, `"file"`), args: []string{"--config=obi.yml"}, output: "flag provided but not defined", fails: true},
		{name: "renamed environment", program: strings.ReplaceAll(inputProgram, "OTEL_EBPF_CONFIG_PATH", "OTEL_EBPF_CONFIG_FILE"), output: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_EBPF_CONFIG_PATH", "from-env")
			t.Setenv("OTEL_EBPF_CONFIG_FILE", "")
			writeFile(t, filepath.Join(root, "cmd/obi/main.go"), tc.program)
			binary := filepath.Join(t.TempDir(), "obi")
			build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/obi")
			build.Dir = root
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build: %v\n%s", err, output)
			}
			output, err := exec.CommandContext(t.Context(), binary, tc.args...).CombinedOutput()
			if (err != nil) != tc.fails || (!tc.fails && string(output) != tc.output) || (tc.fails && !strings.Contains(string(output), tc.output)) {
				t.Fatalf("invocation: %v\n%s", err, output)
			}
		})
	}
}

func TestCommandInputBuildTags(t *testing.T) {
	root := publicAPIFixture(t, "package public", "")
	for _, command := range []string{"obi", "k8s-cache"} {
		writeFile(t, filepath.Join(root, "cmd", command, "main.go"), inputProgram)
	}
	writeFile(t, filepath.Join(root, "cmd/obi/flags_arm64.go"), `package main;import"flag";var arm=flag.Bool("arm",false,"arm option")`)
	for arch, count := range map[string]int{"amd64": 4, "arm64": 5} {
		inputs, err := loadCommandInputs(t.Context(), root, arch)
		if err != nil || len(inputs) != count {
			t.Fatalf("%s: %d inputs, want %d: %v", arch, len(inputs), count, err)
		}
	}
}

func TestCommandInputDependencyErrors(t *testing.T) {
	root := publicAPIFixture(t, "package public", "")
	program := strings.Replace(inputProgram, `"fmt"`, `"fmt";_ "go.opentelemetry.io/obi/pkg/broken"`, 1)
	writeFile(t, filepath.Join(root, "cmd/obi/main.go"), program)
	writeFile(t, filepath.Join(root, "cmd/k8s-cache/main.go"), inputProgram)
	writeFile(t, filepath.Join(root, "pkg/broken/broken.go"), "package broken;func F(){missing()}")
	if inputs, err := loadCommandInputs(t.Context(), root, "amd64"); err == nil {
		t.Fatalf("accepted ill-typed dependency: %+v", inputs)
	}
}

func TestCommandInputAttributionAcrossCommands(t *testing.T) {
	root := publicAPIFixture(t, "package public", "")
	for _, command := range []string{"obi", "k8s-cache"} {
		writeFile(t, filepath.Join(root, "cmd", command, "main.go"), `package main;import"flag";func main(){f:=flag.NewFlagSet("options",flag.ContinueOnError);f.String("config","","config")}`)
	}
	released, err := loadCommandInputs(t.Context(), root, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	target := maps.Clone(released)
	for key, input := range target {
		if input.owner == "obi" {
			input.value = `"obi.yml"`
			target[key] = input
		}
	}
	candidate := maps.Clone(target)
	for key, input := range candidate {
		input.value = `"obi.yml"`
		candidate[key] = input
	}
	head := compareCommandInputs(released, candidate, "v1.0.0", "linux/amd64")
	base := compareCommandInputs(released, target, "v1.0.0", "linux/amd64")
	introduced, inherited := attributeChanges(head, base)
	if len(introduced) != 1 || len(inherited) != 1 || introduced[0].Command != "k8s-cache" || inherited[0].Command != "obi" {
		t.Fatalf("introduced=%+v, inherited=%+v", introduced, inherited)
	}
}
