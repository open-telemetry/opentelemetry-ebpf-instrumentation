// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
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
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), errors.Join(err, ctx.Err()))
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
	if c.Library != "rustls" {
		return "", fmt.Errorf("unsupported offset library %q", c.Library)
	}
	pattern := regexp.MustCompile(`(rustls = \{ version = ")[^"]+`)
	if !pattern.MatchString(template) {
		return "", errors.New("fixture manifest has no rustls dependency")
	}
	manifest := pattern.ReplaceAllString(template, "${1}="+c.Version)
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
	source := filepath.Join(b.root, fixturePath, "library.rs")
	template, err := os.ReadFile(filepath.Join(b.root, fixturePath, "Cargo.toml"))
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
	err = withDirectoryLock(filepath.Join(b.root, offsetsDir), func() error {
		return b.prepareLock(ctx, c.Name, compiler, path, manifest, opts)
	})
	return path, err
}

func (b *cargoBuilder) prepareLock(ctx context.Context, name, compiler, path, manifest string, opts prepareOptions) error {
	snapshots := map[string]dependencySnapshot{}
	snapshotPath := filepath.Join(b.root, dependenciesPath)
	if err := readJSON(snapshotPath, &snapshots); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	recorded, found := snapshots[name]
	lock := filepath.Join(filepath.Dir(path), "Cargo.lock")
	matches := found && recorded.Manifest == hash
	if opts.refreshLocks || (!matches && opts.updateSnapshot) {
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
		return rustabi.WriteJSON(snapshotPath, snapshots)
	}
	if !matches {
		return fmt.Errorf("missing or stale dependency snapshot for %s; run make update-rust-offsets", name)
	}
	return rustabi.WriteFile(lock, []byte(strings.Join(recorded.Lock, "\n")+"\n"), 0o644)
}

type fixtureBuild struct {
	fixtureCase
	compiler, target, manifest string
}

func (b *cargoBuilder) build(ctx context.Context, f fixtureBuild) (string, error) {
	compiler, target, manifest := f.compiler, f.target, f.manifest
	if target != amd64Target && target != arm64Target {
		return "", fmt.Errorf("unsupported Rust target %q", target)
	}
	if b.cleanBuilds {
		// Keep compiled dependencies, but remove Rustls variants already measured.
		_, err := b.command(ctx, nil, "cargo", "+"+compiler, "clean", "--manifest-path", manifest,
			"--target-dir", filepath.Join(b.work, "target"), "--target="+target, "--package", "rustls", "--package", "rustls-offsets")
		if err != nil {
			return "", err
		}
	}
	args := []string{
		"+" + compiler, "build", "--manifest-path", manifest,
		"--target-dir", filepath.Join(b.work, "target"), "--locked", "--target=" + target,
	}
	if b.offline {
		args = append(args, "--offline")
	}
	var env []string
	if target != nativeTarget() {
		linker := "aarch64-linux-gnu-gcc"
		if target == amd64Target {
			linker = "x86_64-linux-gnu-gcc"
		}
		name := "CARGO_TARGET_" + strings.ToUpper(strings.ReplaceAll(target, "-", "_")) + "_LINKER"
		if _, exists := os.LookupEnv(name); !exists {
			env = append(env, name+"="+linker, "CC_"+strings.ReplaceAll(target, "-", "_")+"="+linker)
		}
	}
	if _, err := b.command(ctx, env, "cargo", args...); err != nil {
		return "", err
	}
	return filepath.Join(b.work, "target", target, "debug", "rustls-offsets"), nil
}
