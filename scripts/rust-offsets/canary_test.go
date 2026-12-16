// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build rust_offset_canary

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func TestRustlsOffsetCanary(t *testing.T) {
	builder := testBuilder(t)
	builder.offline = false
	builder.log = os.Stderr
	version := latestFixture(t, builder).Version
	database, err := rustabi.Load(filepath.Join("../..", offsetsPath))
	require.NoError(t, err)

	target := nativeTarget()
	for _, c := range rustlsCases([]string{version}) {
		t.Run(c.Name, func(t *testing.T) {
			require.True(t, database.HasRustlsOffsets(runtime.GOARCH, c.Version, c.Variant),
				"missing checked-in offsets for %s on %s", c.Name, target)

			manifest, err := builder.prepare(t.Context(), c, "stable", prepareOptions{})
			require.NoError(t, err)
			binaries, err := builder.build(t.Context(), fixtureBuild{
				compiler: "stable", manifest: manifest, library: c.Library, targets: []string{target},
			})
			require.NoError(t, err)
			measured, err := rustabi.Inspect(binaries[target])
			require.NoError(t, err)
			require.Equal(t, runtime.GOARCH, measured.Compiler.Arch)
			require.NotEmpty(t, measured.Types)
			for _, record := range measured.Types {
				require.Equal(t, c.Library, record.Library)
				require.Equal(t, c.Version, record.Version)
			}

			t.Logf("rustc %s, %s, %s", measured.Compiler.Rustc, target, c.Name)
			measured.Variant = c.Variant
			require.NoError(t, database.Add(measured), "measured layouts: %+v", measured.Types)
		})
	}
}
