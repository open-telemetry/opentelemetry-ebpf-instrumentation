// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

func (c *releaseClient) apiReportFiles(ctx context.Context, dir, targetDir, version, arch string, released *apiSnapshot, changes []apiChange) (map[string][]byte, error) {
	name := "linux-" + arch + ".txt"
	current := filepath.Join(dir, "current_vs_latest", name)
	files := map[string][]byte{current: renderAPIReport(version, "current", "linux/"+arch, changes)}
	baseline := current
	if targetDir != "" {
		baseline = filepath.Join(targetDir, "current_vs_latest", name)
	}
	data, err := os.ReadFile(baseline)
	if errors.Is(err, os.ErrNotExist) && baseline != current {
		data, err = os.ReadFile(current)
	}
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	previous, ok := strings.CutPrefix(line, "Baseline: ")
	if !ok || !semver.IsValid(previous) || strings.Split(previous, "+")[0] != semver.Canonical(previous) {
		return nil, fmt.Errorf("invalid API report baseline in %s", baseline)
	}
	if previous == version {
		return files, nil
	}
	if semver.Compare(previous, version) >= 0 {
		return nil, fmt.Errorf("API report baseline cannot move backwards from %s to %s", previous, version)
	}
	source, ok := c.sources[previous]
	if !ok {
		return nil, fmt.Errorf("previous API report baseline %s is not among the verified releases", previous)
	}
	old, err := loadAPI(ctx, source.root, arch)
	if err != nil {
		return nil, fmt.Errorf("archive baseline %s: %w", previous, err)
	}
	archived, err := compareAPI(old, released, previous, "linux/"+arch)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, version+"_vs_"+previous, name)
	archive := renderAPIReport(previous, version, "linux/"+arch, archived)
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && !bytes.Equal(existing, archive) {
		return nil, fmt.Errorf("API report archive %s already exists with different contents", path)
	}
	files[path] = archive
	return files, nil
}

func renderAPIReport(baseline, candidate, platform string, changes []apiChange) []byte {
	changes = slices.Clone(changes)
	sortAPIChanges(changes)
	var out bytes.Buffer
	fmt.Fprintf(&out, "Baseline: %s\nCandidate: %s\nPlatform: %s\n", baseline, candidate, platform)
	for _, category := range []string{"Compatible", "Incompatible", "Unresolved"} {
		fmt.Fprintf(&out, "\n%s changes:\n", category)
		count := 0
		for _, change := range changes {
			kind := "Incompatible"
			if change.Unsupported {
				kind = "Unresolved"
			} else if change.Compatible {
				kind = "Compatible"
			}
			if kind != category {
				continue
			}
			count++
			fmt.Fprintf(&out, "- %s: %s\n", change.Package, change.Message)
			if change.Before != "" {
				fmt.Fprintf(&out, "  released: %s\n", change.Before)
			}
			if change.After != "" {
				fmt.Fprintf(&out, "  candidate: %s\n", change.After)
			}
		}
		if count == 0 {
			fmt.Fprintln(&out, "  none")
		}
	}
	return out.Bytes()
}
