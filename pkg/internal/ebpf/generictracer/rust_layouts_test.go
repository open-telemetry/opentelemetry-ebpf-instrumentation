// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"debug/elf"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func TestGenerateRustOffsets(t *testing.T) {
	path, output := os.Getenv("OBI_RUST_OFFSET_BINARY"), os.Getenv("OBI_RUST_OFFSET_OUTPUT")
	if path == "" || output == "" {
		t.Skip("set the build-time Rust offset input and output paths")
	}
	profile, err := rustabi.Inspect(path)
	require.NoError(t, err)
	database, err := rustabi.Load(output)
	require.NoError(t, err)
	require.NoError(t, database.Add(profile))
	require.NoError(t, database.Write(output))
}

func TestRustLayoutsResolveIndependently(t *testing.T) {
	hyper, err := elf.Open("../../../../internal/rustabi/testdata/hyper/hyper.elf")
	require.NoError(t, err)
	defer hyper.Close()
	tls, err := elf.Open("../../../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	defer tls.Close()

	// Combine the retained dependency metadata from two compiled fixtures.
	hyper.Sections = append(hyper.Sections, tls.Sections...)
	build, err := rustabi.ReadCompiler(hyper)
	require.NoError(t, err)
	database, err := rustOffsetDatabase()
	require.NoError(t, err)
	for _, missing := range []string{"", "hyper", "tokio", "rustls"} {
		t.Run("missing_"+missing, func(t *testing.T) {
			db := database
			db.Libraries = slices.DeleteFunc(slices.Clone(database.Libraries), func(entry rustabi.LibraryOffsets) bool {
				return entry.Library == missing
			})
			executable := rustExecutable{probes: rustProbeSymbols{hasHyper: true, hasTokio: true}}
			executable.resolveLayouts(hyper, build, db)
			require.NoError(t, executable.err, "optional layouts must not block task probes")
			if missing == "rustls" {
				require.Error(t, executable.tlsErr)
				require.Zero(t, executable.tls)
			} else {
				require.NoError(t, executable.tlsErr)
				require.Equal(t, BpfRustlsConfigT{
					Enabled: 1, TlsExternalDeframer: 1, TlsPlaintext: 80, TlsSendable: 136,
					TlsDecrypter: 32, TlsEncrypter: 16, TlsDeframerPointer: 8, TlsDeframerUsed: 24,
				}, executable.tls)
			}
			if missing == "hyper" || missing == "tokio" {
				require.Error(t, executable.hyperErr)
				require.Nil(t, executable.hyper)
			} else {
				require.NoError(t, executable.hyperErr)
				require.Equal(t, &BpfRustHyperOffsetsT{
					SenderPointer: 8, SendPosition: 136, ReceivePosition: 432, ListSender: 128, ListReceivePosition: 16,
				}, executable.hyper)
			}
		})
	}
}

func TestRustCrateMetadataFailurePreservesTaskTracking(t *testing.T) {
	f, err := elf.Open("../../../../internal/rustabi/testdata/hyper/hyper.elf")
	require.NoError(t, err)
	defer f.Close()
	build, err := rustabi.ReadCompiler(f)
	require.NoError(t, err)
	database, err := rustOffsetDatabase()
	require.NoError(t, err)
	require.NoError(t, database.CheckCompiler(build))

	// Present the fixture's source paths as malformed compressed Cargo metadata.
	metadata := f.Section(".rodata.obi.dependencies")
	require.NotNil(t, metadata)
	metadata.Name = ".dep-v0"
	executable := rustExecutable{probes: rustProbeSymbols{hasHyper: true, hasTokio: true}}
	executable.resolveLayouts(f, build, database)
	require.NoError(t, executable.err)
	require.Nil(t, executable.hyper)
	require.Zero(t, executable.tls)
	require.ErrorContains(t, executable.hyperErr, "reading .dep-v0")
	require.ErrorContains(t, executable.tlsErr, "reading .dep-v0")
}
