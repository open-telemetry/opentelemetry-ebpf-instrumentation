// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	semver "github.com/hashicorp/go-version"
)

const supportedMinorCount = 4

var stableRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

type releaseConfig struct {
	Toolchains []string            `json:"toolchains"`
	Targets    []string            `json:"targets"`
	Libraries  map[string][]string `json:"libraries"`
}

type fixtureCase struct {
	Name     string            `json:"name"`
	Library  string            `json:"library"`
	Version  string            `json:"version"`
	Features string            `json:"features"`
	Env      map[string]string `json:"env"`
}

func (v releaseConfig) validate() error {
	versions := slices.Clone(v.Toolchains)
	for _, releases := range v.Libraries {
		versions = append(versions, releases...)
	}
	for _, version := range versions {
		if !stableRelease.MatchString(version) {
			return fmt.Errorf("invalid configured release %q", version)
		}
	}
	for _, target := range v.Targets {
		if target != amd64Target && target != arm64Target {
			return fmt.Errorf("unsupported Rust target %q", target)
		}
	}
	return nil
}

func latestMinors(versions []string) []string {
	minors := map[string]*semver.Version{}
	for _, text := range versions {
		if !stableRelease.MatchString(text) {
			continue
		}
		version, err := semver.NewVersion(text)
		if err != nil {
			continue
		}
		minor := text[:strings.LastIndexByte(text, '.')]
		if previous := minors[minor]; previous == nil || previous.LessThan(version) {
			minors[minor] = version
		}
	}
	latest := slices.Collect(maps.Values(minors))
	slices.SortFunc(latest, func(a, b *semver.Version) int { return a.Compare(b) })
	if len(latest) > supportedMinorCount {
		latest = latest[len(latest)-supportedMinorCount:]
	}
	result := make([]string, 0, len(latest))
	for _, version := range latest {
		result = append(result, version.String())
	}
	return result
}

func latestToolchains(tags string, configured []string) ([]string, error) {
	var versions []string
	for line := range strings.SplitSeq(tags, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "refs/tags/1.") {
			versions = append(versions, strings.TrimPrefix(fields[1], "refs/tags/"))
		}
	}
	latest := latestMinors(versions)
	if len(latest) < supportedMinorCount {
		return nil, errors.New("rust release tags do not contain four stable compiler minors")
	}
	var result []string
	for _, version := range latest {
		minor := version[:strings.LastIndexByte(version, '.')] + "."
		var previous []string
		for _, old := range configured {
			if stableRelease.MatchString(old) && strings.HasPrefix(old, minor) {
				previous = append(previous, old)
			}
		}
		slices.SortFunc(previous, func(a, b string) int {
			x, _ := semver.NewVersion(a)
			y, _ := semver.NewVersion(b)
			return x.Compare(y)
		})
		// Replace the previous latest patch, retaining extra patches exercised by CI.
		if len(previous) > 1 {
			result = append(result, previous[:len(previous)-1]...)
		}
		result = append(result, version)
	}
	return result, nil
}

func registryReleases(reader io.Reader) ([]string, error) {
	var versions []string
	decoder := json.NewDecoder(reader)
	for {
		var release struct {
			Version string `json:"vers"`
			Yanked  bool   `json:"yanked"`
		}
		err := decoder.Decode(&release)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if !release.Yanked {
			versions = append(versions, release.Version)
		}
	}
	latest := latestMinors(versions)
	if len(latest) == 0 {
		return nil, errors.New("registry index contains no stable releases")
	}
	return latest, nil
}

func discoverLibrary(ctx context.Context, name string) ([]string, error) {
	if len(name) < 4 {
		return nil, fmt.Errorf("unsupported registry name %q", name)
	}
	url := "https://index.crates.io/" + name[:2] + "/" + name[2:4] + "/" + name
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read %s releases: %s", name, response.Status)
	}
	return registryReleases(response.Body)
}

func libraryCases(libraries map[string][]string) []fixtureCase {
	var cases []fixtureCase
	for _, version := range libraries["rustls"] {
		cases = append(cases, fixtureCase{Name: "rustls-" + version, Library: "rustls", Version: version, Env: map[string]string{}})
	}
	return cases
}

func selectCases(cases []fixtureCase, names []string) ([]fixtureCase, error) {
	if len(names) == 0 {
		return cases, nil
	}
	var selected []fixtureCase
	for _, name := range names {
		index := slices.IndexFunc(cases, func(c fixtureCase) bool { return c.Name == name })
		if index < 0 {
			return nil, fmt.Errorf("unknown Rust fixture %q", name)
		}
		selected = append(selected, cases[index])
	}
	return selected, nil
}
