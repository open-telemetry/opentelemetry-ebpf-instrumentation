// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package nvml

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const testHelper = `#!/bin/sh
echo '{"devices":[{"uuid":"GPU-aaaa"}]}'
echo "interval $2" >&2
exit 3
`

// The stand-in helpers are shell scripts, which the shell runs the way the
// loader of the host runs the real helper.
func useTestHelper(t *testing.T, script string) {
	originalHelper, originalLoader := embeddedHelper, hostLoader
	embeddedHelper = []byte(script)
	hostLoader = func() (string, error) { return "/bin/sh", nil }
	t.Cleanup(func() { embeddedHelper, hostLoader = originalHelper, originalLoader })
}

// Runs a stand-in for the helper the way OBI runs the real one: from an
// in-memory file, with the host filesystem as its root.
func TestRunOnce(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the root directory of the helper requires root")
	}

	useTestHelper(t, testHelper)

	var samples []sample.Sample
	err := runOnce(t.Context(), RunnerConfig{Interval: 7 * time.Second, HostRoot: "/"}, func(s sample.Sample) {
		samples = append(samples, s)
	})

	require.Len(t, samples, 1)
	require.Len(t, samples[0].Devices, 1)
	assert.Equal(t, "GPU-aaaa", samples[0].Devices[0].UUID)

	// The exit status and the error output of the helper explain why it stopped.
	require.Error(t, err)
	require.ErrorContains(t, err, "exit status 3")
	require.ErrorContains(t, err, "interval 7s")
}

func TestRunOnceReportsMissingLibrary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the root directory of the helper requires root")
	}

	useTestHelper(t, "#!/bin/sh\nexit 2\n")

	err := runOnce(t.Context(), RunnerConfig{Interval: time.Second, HostRoot: "/"}, func(sample.Sample) {})
	assert.True(t, noLibrary(err), "error: %v", err)
}

// A helper that writes something OBI cannot read must not be left writing into
// a pipe that nothing reads, which would block it and OBI with it.
func TestRunOnceStopsAHelperThatCannotBeRead(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the root directory of the helper requires root")
	}

	useTestHelper(t, "#!/bin/sh\necho 'not a sample'\nwhile true; do echo \"$(date)\"; done\n")

	done := make(chan error, 1)
	go func() {
		done <- runOnce(t.Context(), RunnerConfig{Interval: time.Second, HostRoot: "/"}, func(sample.Sample) {
			t.Error("an invalid line must not be reported as a sample")
		})
	}()

	select {
	case err := <-done:
		require.ErrorContains(t, err, "decoding an NVML sample")
	case <-time.After(30 * time.Second):
		t.Fatal("runOnce did not return, the helper is blocked writing its output")
	}
}

func TestInterpreterNamesTheLoaderOfADynamicExecutable(t *testing.T) {
	loader, err := interpreter("/bin/sh")
	require.NoError(t, err)
	assert.FileExists(t, loader)
}
