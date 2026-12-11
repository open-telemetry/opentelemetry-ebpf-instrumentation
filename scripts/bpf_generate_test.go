// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBPFGenerateProcessEvents(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("GNU make is required")
	}
	makefile, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, partial := range []bool{false, true} {
		name := "new-package"
		if partial {
			name = "missing-architecture"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path, content string) {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write("Makefile", string(makefile))
			write("dependencies.Dockerfile", "")
			write("bpf2go", "")
			const pkg = "pkg/internal/ebpf/processevents/"
			write(pkg+"source.go", "package fixture\n//go:generate $BPF2GO Bpf source.c\n")
			for _, arch := range []string{"x86", "arm64"} {
				write("pkg/existing/bpf_"+arch+"_bpfel.go", "package fixture\n")
				write("pkg/existing/bpf_"+arch+"_bpfel.o", "")
				if partial && arch == "x86" {
					write(pkg+"bpf_"+arch+"_bpfel.go", "package fixture\n")
					write(pkg+"bpf_"+arch+"_bpfel.o", "")
				}
			}
			write("bin/go", `#!/bin/sh
set -eu
[ "$1" = generate ]
[ "$4" = ./pkg/internal/ebpf/processevents/ ]
printf '%s\n' "$BPF_TARGETS" >> generate.log
case "$BPF_TARGETS" in
    amd64) arch=x86 ;;
    arm64) arch=arm64 ;;
    *) exit 1 ;;
esac
printf 'package fixture\n' > "${4}bpf_${arch}_bpfel.go"
: > "${4}bpf_${arch}_bpfel.o"
`)
			for range 2 {
				cmd := exec.Command("make", "--no-print-directory", "generate", "BPF_TARGETS=amd64,arm64", "BPF2GO="+filepath.Join(root, "bpf2go"), "GOARCH=amd64")
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("make generate failed: %v\n%s", err, output)
				}
				log, err := os.ReadFile(filepath.Join(root, "generate.log"))
				if err != nil {
					t.Fatal(err)
				}
				if lines := strings.Fields(string(log)); len(lines) != 2 || lines[0] == lines[1] {
					t.Fatalf("expected one generation per architecture: %s", log)
				}
				for _, arch := range []string{"x86", "arm64"} {
					for _, ext := range []string{"go", "o"} {
						if _, err := os.Stat(filepath.Join(root, pkg, "bpf_"+arch+"_bpfel."+ext)); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		})
	}
}
