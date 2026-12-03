// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListCases(t *testing.T) {
	root := t.TempDir()
	versions := releaseConfig{
		Toolchains: []string{"1.100.0"}, Targets: []string{amd64Target},
		Libraries: map[string][]string{"rustls": {"0.20.9", "0.23.47"}},
	}
	require.NoError(t, writeJSON(filepath.Join(root, versionsPath), versions))
	t.Chdir(root)
	var output bytes.Buffer
	require.NoError(t, run(t.Context(), []string{"-list-cases"}, &output, io.Discard))
	var result struct {
		Toolchains []string      `json:"toolchains"`
		Cases      []fixtureCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(output.Bytes(), &result))
	require.Equal(t, []string{"1.100.0"}, result.Toolchains)
	require.Equal(t, []fixtureCase{
		{"rustls-0.20.9", "rustls", "0.20.9", "", map[string]string{}},
		{"rustls-0.23.47", "rustls", "0.23.47", "", map[string]string{}},
	}, result.Cases)
}

func TestCommandRequiresAnExplicitOperation(t *testing.T) {
	require.ErrorContains(t, run(t.Context(), nil, io.Discard, io.Discard), "choose one")
	require.ErrorContains(t, run(t.Context(), []string{"-update", "-binary", "example"}, io.Discard, io.Discard), "choose one")
	require.ErrorContains(t, run(t.Context(), []string{"-build-fixture", "example"}, io.Discard, io.Discard), "-work-dir")
}
