// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/json"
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

func TestRustLayoutsRejectSourcesIndependently(t *testing.T) {
	image, err := os.ReadFile("../../../../internal/rustabi/testdata/hyper/hyper.elf")
	require.NoError(t, err)
	base, err := elf.NewFile(bytes.NewReader(image))
	require.NoError(t, err)
	defer base.Close()
	tls, err := elf.Open("../../../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	defer tls.Close()
	base.Sections = append(base.Sections, tls.Sections...)
	crates, err := rustabi.ReadCrates(base)
	require.NoError(t, err)
	build, err := rustabi.ReadCompiler(base)
	require.NoError(t, err)
	database, err := rustOffsetDatabase()
	require.NoError(t, err)
	baseline := rustExecutable{probes: rustProbeSymbols{hasHyper: true, hasTokio: true}}
	baseline.resolveLayouts(base, build, database)
	require.NoError(t, baseline.tlsErr)
	require.NoError(t, baseline.hyperErr)
	require.EqualValues(t, 1, baseline.tls.Enabled)
	require.NotNil(t, baseline.hyper)

	for _, library := range []string{"hyper", "tokio", "rustls"} {
		for _, source := range []string{"git", "local"} {
			for _, order := range []string{"registry_first", "unsupported_first"} {
				t.Run(library+"/"+source+"/"+order, func(t *testing.T) {
					var packages []map[string]string
					for _, name := range []string{"rustls", "hyper", "tokio"} {
						packages = append(packages, map[string]string{"name": name, "version": crates.Versions[name][0], "source": "registry"})
					}
					packages = append(packages, map[string]string{"name": library, "version": crates.Versions[library][0], "source": source})
					if order == "unsupported_first" {
						slices.Reverse(packages)
					}
					var compressed bytes.Buffer
					writer := zlib.NewWriter(&compressed)
					require.NoError(t, json.NewEncoder(writer).Encode(map[string]any{"packages": packages}))
					require.NoError(t, writer.Close())

					// Reuse the fixture's section storage; layout selection does not read DWARF.
					data := slices.Clone(image)
					f, err := elf.NewFile(bytes.NewReader(data))
					require.NoError(t, err)
					defer f.Close()
					metadata := f.Section(".debug_info")
					require.NotNil(t, metadata)
					require.GreaterOrEqual(t, metadata.FileSize, uint64(compressed.Len()))
					copy(data[metadata.Offset:], compressed.Bytes())
					metadata.Name, metadata.Flags, metadata.Size = ".dep-v0", 0, uint64(compressed.Len())

					executable := rustExecutable{probes: baseline.probes}
					executable.resolveLayouts(f, build, database)
					require.NoError(t, executable.err, "source validation must not block task probes")
					if library == "rustls" {
						require.ErrorContains(t, executable.tlsErr, "rustls ")
						require.Zero(t, executable.tls)
						require.NoError(t, executable.hyperErr)
						require.Equal(t, baseline.hyper, executable.hyper)
					} else {
						require.NoError(t, executable.tlsErr)
						require.Equal(t, baseline.tls, executable.tls)
						require.ErrorContains(t, executable.hyperErr, library+" ")
						require.Nil(t, executable.hyper)
					}
				})
			}
		}
	}
}
