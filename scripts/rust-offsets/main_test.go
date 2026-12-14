// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func TestListCases(t *testing.T) {
	root := t.TempDir()
	versions := releaseConfig{
		Toolchains: []string{"1.100.0"}, Targets: []string{amd64Target},
		Rustls: []string{"0.20.9", "0.23.47"},
	}
	require.NoError(t, rustabi.WriteJSON(filepath.Join(root, versionsPath), versions))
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
		{"rustls-0.20.9-minimal", "rustls", "0.20.9", "minimal"},
		{"rustls-0.20.9-tls12", "rustls", "0.20.9", "tls12"},
		{"rustls-0.20.9-quic", "rustls", "0.20.9", "quic"},
		{"rustls-0.20.9-tls12-quic", "rustls", "0.20.9", "tls12-quic"},
		{"rustls-0.20.9-secret_extraction", "rustls", "0.20.9", "secret_extraction"},
		{"rustls-0.20.9-tls12-secret_extraction", "rustls", "0.20.9", "tls12-secret_extraction"},
		{"rustls-0.20.9-quic-secret_extraction", "rustls", "0.20.9", "quic-secret_extraction"},
		{"rustls-0.20.9-tls12-quic-secret_extraction", "rustls", "0.20.9", "tls12-quic-secret_extraction"},
		{"rustls-0.23.47-minimal", "rustls", "0.23.47", "minimal"},
		{"rustls-0.23.47-tls12", "rustls", "0.23.47", "tls12"},
	}, result.Cases)
}

func TestCommandRequiresAnExplicitOperation(t *testing.T) {
	require.ErrorContains(t, run(t.Context(), nil, io.Discard, io.Discard), "choose one")
	require.ErrorContains(t, run(t.Context(), []string{"-update", "-binary", "example"}, io.Discard, io.Discard), "choose one")
}

func TestUpdateTimeBudget(t *testing.T) {
	require.ErrorContains(t, run(t.Context(), []string{"-update", "-max-duration=-1s"}, io.Discard, io.Discard), "must not be negative")
	builder := testBuilder(t)
	t.Chdir(builder.root)
	err := run(t.Context(), []string{"-update", "-offline", "-max-duration=1ns", "-work-dir", builder.work}, io.Discard, io.Discard)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = os.Stat(filepath.Join(builder.root, offsetsPath))
	require.ErrorIs(t, err, os.ErrNotExist, "an expired budget must not publish an empty database")
}
