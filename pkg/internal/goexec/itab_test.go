// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"debug/elf"
	"errors"
	"io"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/goabi"
	"go.opentelemetry.io/obi/internal/goversion"
	"go.opentelemetry.io/obi/internal/test/tools"
)

func TestIsITabEntry(t *testing.T) {
	cases := []struct {
		name string
		sym  string
		want bool
	}{
		{"new prefix", "go:itab.*net/http.response,net/http.ResponseWriter", true},
		{"old prefix", "go.itab.*net/http.response,net/http.ResponseWriter", true},
		{"not itab", "go:typelink.blah", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isITabEntry(c.sym); got != c.want {
				t.Errorf("isITabEntry(%q) = %v, want %v", c.sym, got, c.want)
			}
		})
	}
}

func TestITabType(t *testing.T) {
	cases := []struct {
		name string
		sym  string
		want string
	}{
		{"valid new", "go:itab.*net/http.response,net/http.ResponseWriter", "*net/http.response"},
		{"valid old", "go.itab.*net/http.response,net/http.ResponseWriter", "*net/http.response"},
		{"short", "go:itab.", ""},
		{"no comma", "go:itab.something", ""},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := iTabType(c.sym); got != c.want {
				t.Errorf("iTabType(%q) = %q, want %q", c.sym, got, c.want)
			}
		})
	}
}

func TestFindInterfaceImplsFromGo127Moduledata(t *testing.T) {
	goVersion, _, err := getGoDetails(smallELF)
	require.NoError(t, err)
	if !goVersionAtLeast(goVersion, minGoRuntimeTypeMetadataVersion) {
		t.Skip("Go 1.27 moduledata is not available")
	}

	elfFile := compileELF(
		tools.ProjectDir()+"/pkg/internal/goexec/testdata/itab/main.go",
		"-ldflags", "-s -w",
	)
	t.Cleanup(func() { require.NoError(t, elfFile.Close()) })

	implementations, err := findInterfaceImpls(elfFile)
	require.NoError(t, err)
	for _, typeName := range []string{
		"*main.workerImpl",
		"main.arrayWorker",
		"main.chanWorker",
		"main.funcWorker",
		"main.mapWorker",
		"main.scalarWorker",
		"main.sliceWorker",
		"main.structWorker",
	} {
		assert.NotZero(t, implementations[typeName], typeName)
	}
	assert.NotZero(t, implementations["go.opentelemetry.io/otel/trace.attributeOption"])
	assert.NotZero(t, implementations["*errors.errorString"])
}

func TestFindInterfaceImplsWithUngeneratedVersionAndCompatibleDWARF(t *testing.T) {
	goVersion, _, err := getGoDetails(smallELF)
	require.NoError(t, err)
	if !goVersionAtLeast(goVersion, minGoRuntimeTypeMetadataVersion) {
		t.Skip("Go 1.27 moduledata is not available")
	}

	elfFile := compileELF(tools.ProjectDir() + "/pkg/internal/goexec/testdata/itab/main.go")
	t.Cleanup(func() { require.NoError(t, elfFile.Close()) })

	// The future label verifies that dynamic discovery does not depend on generated
	// coverage. The DWARF comes from the current toolchain, so this does not model a future ABI.
	implementations, err := findInterfaceImplsFromModuledata(elfFile, goversion.MustParse("go999.0.0"))
	require.NoError(t, err)
	assert.NotZero(t, implementations["*main.workerImpl"])
	assert.NotZero(t, implementations["go.opentelemetry.io/otel/trace.attributeOption"])
}

func TestLoadGeneratedGoRuntimeABI(t *testing.T) {
	for _, goVersion := range []string{
		"1.27.1",
		"go1.27.1",
		"1.27.2",
		"go1.27.2",
		"go1.26.2-X:nodwarf5",
	} {
		t.Run(goVersion, func(t *testing.T) {
			_, err := loadGeneratedGoRuntimeABI(goversion.MustParse(goVersion))
			require.NoError(t, err)
		})
	}

	for _, goVersion := range []string{
		"go1.26.2-custom",
		"go1.26.2-X:arenas",
		"go1.27.999",
		"go999.0.0",
	} {
		t.Run(goVersion, func(t *testing.T) {
			_, err := loadGeneratedGoRuntimeABI(goversion.MustParse(goVersion))
			require.ErrorContains(t, err, "runtime ABI is not generated")
		})
	}
}

func TestFindInterfaceImplsRejectsUngeneratedVersionWithoutDWARF(t *testing.T) {
	elfFile := compileELF(
		tools.ProjectDir()+"/pkg/internal/goexec/testdata/itab/main.go",
		"-ldflags", "-s -w",
	)
	t.Cleanup(func() { require.NoError(t, elfFile.Close()) })

	_, err := findInterfaceImplsFromModuledata(elfFile, goversion.MustParse("go999.0.0"))
	require.ErrorContains(t, err, "DWARF discovery")
	require.ErrorContains(t, err, "generated fallback")
	require.ErrorContains(t, err, "runtime ABI is not generated")
}

func TestResolveGoRuntimeABI(t *testing.T) {
	generated, err := loadGeneratedGoRuntimeABI(goversion.MustParse("go1.27.0"))
	require.NoError(t, err)

	dynamic := generated
	dynamic.Moduledata.PCHeader = 1
	generated.Moduledata.PCHeader = 2

	actual, err := resolveGoRuntimeABI(
		func() (goabi.ABI, error) { return dynamic, nil },
		func() (goabi.ABI, error) { return generated, nil },
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), actual.Moduledata.PCHeader)

	actual, err = resolveGoRuntimeABI(
		func() (goabi.ABI, error) { return dynamic, errors.New("incomplete") },
		func() (goabi.ABI, error) { return generated, nil },
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), actual.Moduledata.PCHeader)

	_, err = resolveGoRuntimeABI(
		func() (goabi.ABI, error) { return goabi.ABI{}, errors.New("incomplete") },
		func() (goabi.ABI, error) { return goabi.ABI{}, errors.New("unsupported version") },
	)
	require.ErrorContains(t, err, "DWARF discovery: incomplete")
	require.ErrorContains(t, err, "generated fallback: unsupported version")
}

func TestFindGRPCInterfaceImplsFromGo127Moduledata(t *testing.T) {
	goVersion, _, err := getGoDetails(smallGRPCElf)
	require.NoError(t, err)
	if !goVersionAtLeast(goVersion, minGoRuntimeTypeMetadataVersion) {
		t.Skip("Go 1.27 moduledata is not available")
	}

	_, err = smallGRPCElf.Symbols()
	require.ErrorIs(t, err, elf.ErrNoSymbols)

	implementations, err := findInterfaceImpls(smallGRPCElf)
	require.NoError(t, err)
	assert.NotZero(t, implementations["*net.TCPConn"])
	assert.NotZero(t, implementations["*google.golang.org/grpc/internal/credentials.syscallConn"])
	assert.NotZero(t, implementations["*crypto/tls.Conn"])
}

func TestITabHashesMatchTheRuntimeItab(t *testing.T) {
	// The eBPF side compares this hash with the one in the itab of a live error value. The test
	// process is built by the same toolchain, so its io.EOF itab must carry the same hash.
	err := io.EOF
	itab := (*[2]unsafe.Pointer)(unsafe.Pointer(&err))[0]
	runtimeHash := *(*uint32)(unsafe.Add(itab, itabHashOffset))

	in := newInspection(smallGRPCElf)
	itypes, findErr := in.findInterfaceImpls()
	require.NoError(t, findErr)

	hashes := in.itabHashes(itypes)
	require.Contains(t, hashes, "*errors.errorString")
	assert.Equal(t, runtimeHash, hashes["*errors.errorString"])
}
