// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"golang.org/x/mod/semver"
)

const (
	amd64Target = "x86_64-unknown-linux-gnu"
	arm64Target = "aarch64-unknown-linux-gnu"
)

type cargoBuilder struct {
	root, work string
	offline    bool
	log        io.Writer
}

type dependencySnapshot struct {
	Lock     []string `json:"lock"`
	Manifest string   `json:"manifest"`
}

func (b *cargoBuilder) command(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = b.root
	command.Env = append(os.Environ(), env...)
	command.Stderr = b.log
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return output, nil
}

func nativeTarget() string {
	if runtime.GOARCH == "arm64" {
		return arm64Target
	}
	return amd64Target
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
	if semver.Compare("v"+c.Version, "v0.23.0") >= 0 {
		manifest = strings.Replace(manifest, "default-features = false", `default-features = false, features = ["std"]`, 1)
	}
	return manifest, nil
}

func (b *cargoBuilder) prepare(ctx context.Context, c fixtureCase, compiler, fixture string, updateSnapshot, refresh bool) (string, error) {
	project := filepath.Join(b.work, compiler, c.Name)
	source := filepath.Join(b.root, fixturePath, "library.rs")
	templatePath := filepath.Join(b.root, fixturePath, "Cargo.toml")
	if fixture != "" {
		source = filepath.Join(fixture, "src", "main.rs")
		templatePath = filepath.Join(fixture, "Cargo.toml")
	}
	template, err := os.ReadFile(templatePath)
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
		if err := writeFile(path, []byte(manifest), 0o644); err != nil {
			return "", err
		}
		if err := os.Remove(filepath.Join(project, "Cargo.lock")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	err = withDirectoryLock(filepath.Join(b.root, "configs/offsets"), func() error {
		return b.prepareLock(ctx, c.Name, compiler, path, manifest, updateSnapshot, refresh)
	})
	return path, err
}

func (b *cargoBuilder) prepareLock(ctx context.Context, name, compiler, path, manifest string, updateSnapshot, refresh bool) error {
	snapshots := map[string]dependencySnapshot{}
	snapshotPath := filepath.Join(b.root, dependenciesPath)
	if err := readJSON(snapshotPath, &snapshots); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	recorded, found := snapshots[name]
	lock := filepath.Join(filepath.Dir(path), "Cargo.lock")
	matches := found && recorded.Manifest == hash
	if refresh || (!matches && updateSnapshot) {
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
		return writeJSON(snapshotPath, snapshots)
	}
	if !matches {
		return fmt.Errorf("missing or stale dependency snapshot for %s; run make update-rust-offsets", name)
	}
	return writeFile(lock, []byte(strings.Join(recorded.Lock, "\n")+"\n"), 0o644)
}

func (b *cargoBuilder) build(ctx context.Context, c fixtureCase, compiler, target, manifest string, offsets bool) (string, error) {
	if target != amd64Target && target != arm64Target {
		return "", fmt.Errorf("unsupported Rust target %q", target)
	}
	args := []string{
		"+" + compiler, "build", "--manifest-path", manifest,
		"--target-dir", filepath.Join(b.work, "target"), "--locked", "--target=" + target,
	}
	features := c.Features
	if features != "" {
		args = append(args, "--features="+features)
	}
	if b.offline {
		args = append(args, "--offline")
	}
	profile, destination := "release", "release"
	if offsets {
		profile, destination = "debug", "offsets"
	} else {
		args = append(args, "--release")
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
	output := filepath.Join(b.work, compiler, c.Name, target, destination, "rustcontext")
	return output, copyFile(filepath.Join(b.work, "target", target, profile, "rustcontext"), output)
}
