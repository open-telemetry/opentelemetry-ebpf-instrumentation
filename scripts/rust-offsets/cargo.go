// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/mod/semver"

	"go.opentelemetry.io/obi/internal/rustabi"
)

const (
	amd64Target = "x86_64-unknown-linux-gnu"
	arm64Target = "aarch64-unknown-linux-gnu"
)

type cargoBuilder struct {
	snapshots   map[string]dependencySnapshot
	cleanBuilds bool
	root, work  string
	offline     bool
	log         io.Writer
}

type dependencySnapshot struct {
	Lock     []string `json:"lock"`
	Manifest string   `json:"manifest"`
}

func (b *cargoBuilder) command(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	// Cargo spawns rustc/linker children that must stop when the CI budget expires.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	command.Dir = b.root
	command.Env = append(os.Environ(), env...)
	command.Stderr = b.log
	output, err := command.Output()
	if err != nil {
		return output, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), errors.Join(err, ctx.Err()))
	}
	return output, nil
}

func nativeTarget() string {
	return targetForArch(runtime.GOARCH)
}

func targetForArch(arch string) string {
	switch arch {
	case "amd64":
		return amd64Target
	case "arm64":
		return arm64Target
	default:
		return ""
	}
}

func fixtureManifest(template string, c fixtureCase) (string, error) {
	if c.Library != "rustls" && c.Library != "hyper" && c.Library != "tokio" {
		return "", fmt.Errorf("unsupported offset library %q", c.Library)
	}
	pattern := regexp.MustCompile(`(` + c.Library + ` = \{ version = ")[^"]+`)
	if !pattern.MatchString(template) {
		return "", fmt.Errorf("fixture manifest has no %s dependency", c.Library)
	}
	manifest := pattern.ReplaceAllString(template, "${1}="+c.Version)
	if c.Library != "rustls" {
		if c.Variant != "default" {
			return "", fmt.Errorf("unknown %s variant %q", c.Library, c.Variant)
		}
		return manifest, nil
	}
	if !slices.Contains(rustabi.RustlsFeatureVariants(c.Version), c.Variant) {
		return "", fmt.Errorf("unaudited Rustls feature variant %q for %s", c.Variant, c.Version)
	}
	var features []string
	if c.Variant != "minimal" {
		features = strings.Split(c.Variant, "-")
	}
	if semver.Compare("v"+c.Version, "v0.23.0") >= 0 {
		features = append(features, "std")
	}
	if len(features) > 0 {
		encoded, err := json.Marshal(features)
		if err != nil {
			return "", err
		}
		manifest = strings.Replace(manifest, "default-features = false", "default-features = false, features = "+string(encoded), 1)
	}
	return manifest, nil
}

type prepareOptions struct {
	updateSnapshot bool
	refreshLocks   bool
}

func (b *cargoBuilder) prepare(ctx context.Context, c fixtureCase, compiler string, opts prepareOptions) (string, error) {
	project := filepath.Join(b.work, compiler, c.Name)
	fixture := fixturePath
	if c.Library != "rustls" {
		fixture = filepath.Join(offsetsDir, c.Library)
	}
	source := filepath.Join(b.root, fixture, "library.rs")
	template, err := os.ReadFile(filepath.Join(b.root, fixture, "Cargo.toml"))
	if err != nil {
		return "", err
	}
	manifest, err := fixtureManifest(string(template), c)
	if err != nil {
		return "", err
	}
	if err := copyFile(source, filepath.Join(project, "src", "main.rs")); err != nil {
		return "", err
	}
	path := filepath.Join(project, "Cargo.toml")
	previous, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if string(previous) != manifest {
		if err := rustabi.WriteFile(path, []byte(manifest), 0o644); err != nil {
			return "", err
		}
		if err := os.Remove(filepath.Join(project, "Cargo.lock")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	err = withDirectoryLock(ctx, filepath.Join(b.root, offsetsDir), func() error {
		return b.prepareLock(ctx, c.Name, compiler, path, manifest, opts)
	})
	return path, err
}

func readSnapshots(root string) (map[string]dependencySnapshot, error) {
	snapshots := map[string]dependencySnapshot{}
	err := readJSON(filepath.Join(root, dependenciesPath), &snapshots)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return snapshots, err
}

func (b *cargoBuilder) prepareLock(ctx context.Context, name, compiler, path, manifest string, opts prepareOptions) error {
	if b.snapshots == nil {
		var err error
		b.snapshots, err = readSnapshots(b.root)
		if err != nil {
			return err
		}
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	recorded, found := b.snapshots[name]
	lock := filepath.Join(filepath.Dir(path), "Cargo.lock")
	matches := found && recorded.Manifest == hash
	if opts.refreshLocks || (!matches && opts.updateSnapshot) {
		// prepare holds the directory lock; reload before merging another writer's snapshots.
		snapshots, err := readSnapshots(b.root)
		if err != nil {
			return err
		}
		if err := os.Remove(lock); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		args := []string{"+" + compiler, "generate-lockfile", "--manifest-path", path}
		if b.offline {
			args = append(args, "--offline")
		}
		if _, err := b.command(ctx, nil, "cargo", args...); err != nil {
			return err
		}
		data, err := os.ReadFile(lock)
		if err != nil {
			return err
		}
		snapshots[name] = dependencySnapshot{
			Lock: strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), Manifest: hash,
		}
		if err := rustabi.WriteJSON(filepath.Join(b.root, dependenciesPath), snapshots); err != nil {
			return err
		}
		b.snapshots = snapshots
		return nil
	}
	if !matches {
		return fmt.Errorf("missing or stale dependency snapshot for %s; run make update-rust-offsets", name)
	}
	return rustabi.WriteFile(lock, []byte(strings.Join(recorded.Lock, "\n")+"\n"), 0o644)
}

type fixtureBuild struct {
	compiler, manifest, library string
	targets                     []string
}

func (b *cargoBuilder) build(ctx context.Context, f fixtureBuild) (map[string]string, error) {
	if len(f.targets) == 0 {
		return nil, errors.New("no Rust build targets selected")
	}
	var targetArgs, env []string
	for _, target := range f.targets {
		if target != amd64Target && target != arm64Target {
			return nil, fmt.Errorf("unsupported Rust target %q", target)
		}
		targetArgs = append(targetArgs, "--target="+target)
		if target == nativeTarget() {
			continue
		}
		linker := "aarch64-linux-gnu-gcc"
		if target == amd64Target {
			linker = "x86_64-linux-gnu-gcc"
		}
		name := "CARGO_TARGET_" + strings.ToUpper(strings.ReplaceAll(target, "-", "_")) + "_LINKER"
		if _, exists := os.LookupEnv(name); !exists {
			env = append(env, name+"="+linker, "CC_"+strings.ReplaceAll(target, "-", "_")+"="+linker)
		}
	}
	if b.cleanBuilds {
		args := []string{
			"+" + f.compiler, "clean", "--manifest-path", f.manifest,
			"--target-dir", filepath.Join(b.work, "target"), "--package", f.library, "--package", f.library + "-offsets",
		}
		args = append(args, targetArgs...)
		if _, err := b.command(ctx, nil, "cargo", args...); err != nil {
			return nil, err
		}
	}
	args := []string{
		"+" + f.compiler, "build", "--manifest-path", f.manifest,
		"--target-dir", filepath.Join(b.work, "target"), "--locked", "--keep-going", "--message-format=json-render-diagnostics",
	}
	args = append(args, targetArgs...)
	if b.offline {
		args = append(args, "--offline")
	}
	output, buildErr := b.command(ctx, env, "cargo", args...)
	binaries, parseErr := cargoBinaries(output, b.work, f.library+"-offsets", f.targets)
	if buildErr == nil && parseErr == nil {
		for _, target := range f.targets {
			if binaries[target] == "" {
				buildErr = errors.Join(buildErr, fmt.Errorf("cargo did not report a fixture executable for %s", target))
			}
		}
	}

	return binaries, errors.Join(buildErr, parseErr)
}

// Only Cargo-reported artifacts are eligible: a failed target can leave an old executable behind.
func cargoBinaries(output []byte, work, binary string, targets []string) (map[string]string, error) {
	binaries := map[string]string{}
	for line := range bytes.SplitSeq(output, []byte{'\n'}) {
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var message struct{ Reason, Executable string }
		if err := json.Unmarshal(line, &message); err != nil {
			return binaries, fmt.Errorf("decode Cargo artifact: %w", err)
		}
		if message.Reason != "compiler-artifact" || message.Executable == "" {
			continue
		}
		for _, target := range targets {
			expected := filepath.Join(work, "target", target, "debug", binary)
			if filepath.Clean(message.Executable) == expected {
				binaries[target] = expected
			}
		}
	}
	return binaries, nil
}
