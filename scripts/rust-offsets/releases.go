// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	goversion "github.com/hashicorp/go-version"

	"go.opentelemetry.io/obi/internal/rustabi"
)

const supportedMinorCount = 4

var stableRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

type releaseConfig struct {
	Toolchains []string `json:"toolchains"`
	Targets    []string `json:"targets"`
	Rustls     []string `json:"rustls"`
	Hyper      []string `json:"hyper"`
	Tokio      []string `json:"tokio"`
}

type fixtureCase struct {
	Name    string `json:"name"`
	Library string `json:"library"`
	Version string `json:"version"`
	Variant string `json:"variant"`
}

func (v releaseConfig) validate() error {
	versions := slices.Clone(v.Toolchains)
	versions = append(versions, v.Rustls...)
	versions = append(versions, v.Hyper...)
	versions = append(versions, v.Tokio...)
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

func minorOf(version string) string {
	return version[:strings.LastIndexByte(version, '.')]
}

// latestMinorReleases retains every stable patch in the newest supported minors.
func latestMinorReleases(versions []string) []string {
	var releases []*goversion.Version
	for _, text := range versions {
		if !stableRelease.MatchString(text) {
			continue
		}
		version, err := goversion.NewVersion(text)
		if err == nil {
			releases = append(releases, version)
		}
	}
	slices.SortFunc(releases, func(a, b *goversion.Version) int { return a.Compare(b) })
	first, minors, previousMinor := len(releases), 0, ""
	for first > 0 {
		minor := minorOf(releases[first-1].String())
		if minor != previousMinor {
			if minors == supportedMinorCount {
				break
			}
			minors++
			previousMinor = minor
		}
		first--
	}
	result := make([]string, 0, len(releases)-first)
	for _, version := range releases[first:] {
		result = append(result, version.String())
	}
	return slices.Compact(result)
}

func latestToolchains(tags string) ([]string, error) {
	var versions []string
	for line := range strings.SplitSeq(tags, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "refs/tags/1.") {
			versions = append(versions, strings.TrimPrefix(fields[1], "refs/tags/"))
		}
	}
	latest := latestMinorReleases(versions)
	if len(latest) == 0 {
		return nil, errors.New("rust release tags contain no stable compiler releases")
	}
	return latest[len(latest)-1:], nil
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
	latest := latestMinorReleases(versions)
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

func rustlsCases(releases []string) []fixtureCase {
	var cases []fixtureCase
	for _, version := range releases {
		variants := rustabi.RustlsFeatureVariants(version)
		if len(variants) == 0 {
			// Keep an explicit failing case so a new minor cannot silently disappear.
			variants = []string{"unaudited"}
		}
		for _, variant := range variants {
			cases = append(cases, fixtureCase{Name: "rustls-" + version + "-" + variant, Library: "rustls", Version: version, Variant: variant})
		}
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

func (v releaseConfig) cases() []fixtureCase {
	cases := rustlsCases(v.Rustls)
	for _, library := range []struct {
		name     string
		versions []string
	}{{"hyper", v.Hyper}, {"tokio", v.Tokio}} {
		for _, version := range library.versions {
			cases = append(cases, fixtureCase{Name: library.name + "-" + version + "-default", Library: library.name, Version: version, Variant: "default"})
		}
	}
	return cases
}
