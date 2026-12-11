// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLatestToolchains(t *testing.T) {
	var tags strings.Builder
	for _, version := range []string{"1.96.9", "1.97.0", "1.97.1", "1.98.0", "1.98.1", "1.99.0", "1.99.2", "1.100.1", "1.100.0", "1.101.0-beta.1"} {
		tags.WriteString("hash refs/tags/" + version + "\n")
		tags.WriteString("hash refs/tags/" + version + "^{}\n")
	}
	versions, err := latestToolchains(tags.String())
	require.NoError(t, err)
	require.Equal(t, []string{"1.100.1"}, versions)
	versions, err = latestToolchains("hash refs/tags/1.100.0")
	require.NoError(t, err)
	require.Equal(t, []string{"1.100.0"}, versions)
	_, err = latestToolchains("hash refs/tags/1.101.0-beta.1")
	require.ErrorContains(t, err, "no stable compiler releases")
}

func TestRegistryReleases(t *testing.T) {
	releases := `{"vers":"0.12.9"}
{"vers":"0.13.0"}
{"vers":"0.13.5"}
{"vers":"0.14.1"}
{"vers":"1.0.0"}
{"vers":"1.1.0"}
{"vers":"1.1.1","yanked":true}
{"vers":"2.0.0-rc.1"}
{"vers":"2.0.0+custom"}`
	versions, err := registryReleases(strings.NewReader(releases), []string{"0.13.0"})
	require.NoError(t, err)
	require.Equal(t, []string{"0.13.0", "0.13.5", "0.14.1", "1.0.0", "1.1.0"}, versions)
	for _, invalid := range []string{"", "{", `{"vers":"2.0.0-rc.1"}`} {
		_, err := registryReleases(strings.NewReader(invalid), []string{"0.13.0"})
		require.Error(t, err)
	}
	_, err = registryReleases(strings.NewReader(releases), nil)
	require.ErrorContains(t, err, "no configured stable library releases")
}

func TestRegistryReleasesPreservesSupportFloor(t *testing.T) {
	releases := `{"vers":"1.9.0"}
{"vers":"1.10.0","yanked":true}
{"vers":"1.10.2"}
{"vers":"1.11.0"}
{"vers":"1.12.0"}
{"vers":"1.13.0"}
{"vers":"1.14.0"}
{"vers":"1.15.0"}
{"vers":"1.15.1","yanked":true}`
	configured := []string{"1.13.0", "1.10.0", "1.10.1"}
	want := []string{"1.10.0", "1.10.1", "1.10.2", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0"}
	versions, err := registryReleases(strings.NewReader(releases), configured)
	require.NoError(t, err)
	require.Equal(t, want, versions, "retain recorded releases and discover patches on older supported minors")

	versions, err = registryReleases(strings.NewReader(releases+"\n"+`{"vers":"1.16.0"}`), versions)
	require.NoError(t, err)
	require.Equal(t, append(want, "1.16.0"), versions, "repeated updates must not advance the support floor")
}

func TestFixtureSelection(t *testing.T) {
	cases := rustlsCases([]string{"0.20.9", "0.23.47"})
	selected, err := selectCases(cases, []string{"rustls-0.23.47-minimal"})
	require.NoError(t, err)
	require.Equal(t, "0.23.47", selected[0].Version)
	_, err = selectCases(cases, []string{"missing"})
	require.ErrorContains(t, err, "unknown Rust fixture")
}

func TestStableReleases(t *testing.T) {
	versions := []string{
		"0.19.9", "0.20.9", "0.20.0", "0.21.12", "0.21.0", "0.22.4",
		"0.23.47", "0.23.2", "0.23.46", "0.23.10", "0.23.46",
		"0.24.0-rc.1", "0.24.0+custom", "invalid",
	}
	require.Equal(t, []string{
		"0.19.9", "0.20.0", "0.20.9", "0.21.0", "0.21.12", "0.22.4",
		"0.23.2", "0.23.10", "0.23.46", "0.23.47",
	}, stableReleases(versions))
}
