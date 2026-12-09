// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestDiscoverBaseImages(t *testing.T) {
	dir := t.TempDir()
	fixtures := map[string]string{
		"Dockerfile with spaces": `FROM mcr.microsoft.com/example:literal AS build
ARG BASE_IMAGE="mcr.microsoft.com/example:default"
ARG OTHER_IMAGE='other.registry/example:default'
ARG UNRESOLVED=mcr.microsoft.com/example:${VERSION}
FROM ${BASE_IMAGE}
FROM build
FROM scratch
FROM other.registry/example:literal
FROM mcrXmicrosoftXcom/example:lookalike
`,
		"versions_test.go": `package integration
var images = []string{
    "mcr.microsoft.com/example:matrix@sha256:abc",
    "mcr.microsoft.com/example:literal",
    "other.registry/example:matrix",
    "mcrXmicrosoftXcom/example:lookalike",
}
`,
	}
	for name, content := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		registry string
		want     []string
	}{
		{
			registry: `mcr\.microsoft\.com`,
			want: []string{
				"mcr.microsoft.com/example:default",
				"mcr.microsoft.com/example:literal",
				"mcr.microsoft.com/example:matrix@sha256:abc",
			},
		},
		{
			registry: `other\.registry`,
			want: []string{
				"other.registry/example:default",
				"other.registry/example:literal",
				"other.registry/example:matrix",
			},
		},
		{registry: `missing\.registry`},
	} {
		t.Run(tc.registry, func(t *testing.T) {
			got := discoverBaseImages(t, dir, tc.registry)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("base images = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiscoverBaseImagesIncludesDotnetMatrix(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(integrationComposeDir, "dotnet_versions_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	pins := regexp.MustCompile(`"(mcr\.microsoft\.com/[^"\s]+)"`).FindAllStringSubmatch(string(data), -1)
	if len(pins) == 0 {
		t.Fatal("no SDK or ASP.NET matrix pins found")
	}
	images := discoverBaseImages(t, integrationComposeDir, `mcr\.microsoft\.com`)
	for _, pin := range pins {
		if !slices.Contains(images, pin[1]) {
			t.Errorf("matrix image is missing from the base-image cache: %s", pin[1])
		}
	}
}

func discoverBaseImages(t *testing.T, dir, registry string) []string {
	t.Helper()
	cmd := exec.Command("bash", "./discover-integration-images.sh", "--base-images")
	cmd.Env = append(os.Environ(), "SEARCH_DIR="+dir, "PREPULL_REGISTRY_RE="+registry)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("discovering base images: %v\n%s", err, output)
	}
	return strings.Fields(string(output))
}
