// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe

import (
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func restoreAttachments(t *testing.T) {
	t.Helper()
	pmu, exactPMU, trace := attachPMU, attachExactPMU, attachTraceFSEvent
	t.Cleanup(func() {
		attachPMU, attachExactPMU, attachTraceFSEvent = pmu, exactPMU, trace
	})
}

func TestAttach(t *testing.T) {
	m := useTestMonitor(t)
	for _, ret := range []bool{false, true} {
		for _, tc := range []struct {
			name             string
			pmuErr, traceErr error
			fallback         bool
		}{
			{name: "PMU success"},
			{name: "EACCES", pmuErr: fmt.Errorf("opening perf event: %w", unix.EACCES), fallback: true},
			{name: "EPERM", pmuErr: unix.EPERM},
			{name: "EINVAL", pmuErr: unix.EINVAL},
			{name: "ENOENT", pmuErr: unix.ENOENT},
			{name: "fallback failure", pmuErr: unix.EACCES, traceErr: unix.EROFS, fallback: true},
		} {
			t.Run(fmt.Sprintf("%s/return=%t", tc.name, ret), func(t *testing.T) {
				restoreAttachments(t)
				prog := &ebpf.Program{}
				want := &nopCloser{}
				pmuCalls, traceCalls := 0, 0
				attachPMU = func(symbol string, got *ebpf.Program, gotRet bool) (io.Closer, error) {
					pmuCalls++
					assert.Equal(t, "tcp_sendmsg", symbol)
					assert.Same(t, prog, got)
					assert.Equal(t, ret, gotRet)
					if tc.pmuErr != nil {
						return nil, tc.pmuErr
					}
					return want, nil
				}
				attachTraceFSEvent = func(got *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
					traceCalls++
					assert.Same(t, prog, got)
					assert.Equal(t, tracefs.Options{Type: tracefs.Kprobe, Targets: []string{"tcp_sendmsg"}, Return: ret}, opts)
					if tc.traceErr != nil {
						return nil, tc.traceErr
					}
					return want, nil
				}

				got, err := Attach("tcp_sendmsg", prog, ret)
				assert.Empty(t, m.probes)
				assert.Equal(t, 1, pmuCalls)
				if tc.fallback {
					assert.Equal(t, 1, traceCalls)
				} else {
					assert.Zero(t, traceCalls)
				}
				if tc.pmuErr == nil || (tc.fallback && tc.traceErr == nil) {
					require.NoError(t, err)
					assert.Same(t, want, got)
				} else {
					require.ErrorIs(t, err, tc.pmuErr)
					if tc.traceErr != nil {
						require.ErrorIs(t, err, tc.traceErr)
					}
					assert.Nil(t, got)
				}
			})
		}
	}
}

func TestAttachAmbiguousPMUName(t *testing.T) {
	m := useTestMonitor(t)
	addTestLivepatch(t, m.patchDir, "patch", "listener")
	const symbols = "0020 t listener [patch]\n0010 T listener\n0030 t listener [unrelated]\n"
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(symbols), 0o600))
	for _, ret := range []bool{false, true} {
		for _, tc := range []struct {
			name      string
			targetErr error
			traceFS   bool
		}{
			{name: "PMU by qualified name"},
			{name: "PMU access denied", targetErr: unix.EACCES, traceFS: true},
			{name: "PMU rejects qualified name", targetErr: unix.EINVAL},
		} {
			t.Run(fmt.Sprintf("%s/return=%t", tc.name, ret), func(t *testing.T) {
				restoreAttachments(t)
				attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
				want := &countedLink{}
				var targets []string
				attachExactPMU = func(target string, _ *ebpf.Program, gotRet bool) (io.Closer, error) {
					targets = append(targets, target)
					assert.Equal(t, ret, gotRet)
					if tc.targetErr != nil {
						return nil, tc.targetErr
					}
					return want, nil
				}
				var usedTraceFS bool
				attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
					usedTraceFS = true
					assert.Equal(t, tracefs.Options{Type: tracefs.Kprobe, Targets: []string{"patch:listener"}, Return: ret}, opts)
					return want, nil
				}

				link, err := Attach("listener", nil, ret)
				if tc.targetErr != nil && !tc.traceFS {
					require.ErrorIs(t, err, tc.targetErr)
					require.ErrorIs(t, err, unix.EADDRNOTAVAIL)
					assert.Nil(t, link)
				} else {
					require.NoError(t, err)
					require.Len(t, m.probes, 1)
					require.NoError(t, link.Close())
					assert.Equal(t, 1, want.closes)
				}
				assert.Equal(t, []string{"patch:listener"}, targets)
				assert.Equal(t, tc.traceFS, usedTraceFS)
				assert.Empty(t, m.probes)
			})
		}
	}
}

func TestAttachResolvesSyscallName(t *testing.T) {
	m := useTestMonitor(t)
	prefixed := syscallPrefix() + "sys_connect"
	addTestLivepatch(t, m.patchDir, "patch", prefixed)
	symbols := "0010 T sys_connect\n0020 T " + prefixed + "\n0030 t " + prefixed + " [patch]\n"
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(symbols), 0o600))
	t.Run("PMU retried the prefixed name", func(t *testing.T) {
		restoreAttachments(t)
		attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
		attachExactPMU = func(target string, _ *ebpf.Program, _ bool) (io.Closer, error) {
			require.Equal(t, "patch:"+prefixed, target)
			return nopCloser{}, nil
		}
		probe, err := Attach("sys_connect", nil, false)
		require.NoError(t, err)
		require.NoError(t, probe.Close())
	})
	t.Run("tracefs duplicate unloaded before lookup", func(t *testing.T) {
		restoreAttachments(t)
		attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
		var attempts int
		attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
			require.Equal(t, []string{"sys_connect"}, opts.Targets)
			attempts++
			if attempts == 1 {
				return nil, unix.EADDRNOTAVAIL
			}
			return nopCloser{}, nil
		}
		probe, err := Attach("sys_connect", nil, false)
		require.NoError(t, err)
		require.NoError(t, probe.Close())
		require.Equal(t, 2, attempts)
	})
}

func TestAttachResolvesAmbiguousTraceFSName(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"listener", unix.EADDRNOTAVAIL},
		{"listener", unix.EINVAL},
		{syscallPrefix() + "listener", unix.EINVAL},
	} {
		t.Run(fmt.Sprintf("%s/%v", tc.name, tc.err), func(t *testing.T) {
			restoreAttachments(t)
			m := useTestMonitor(t)
			addTestLivepatch(t, m.patchDir, "patch", tc.name)
			base := "0010 T " + tc.name + "\n"
			require.NoError(t, os.WriteFile(m.kallsyms, []byte(base), 0o600))
			attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
			var attached []string
			attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
				target := opts.Targets[0]
				switch target {
				case tc.name:
					// The livepatch is visible when tracefs rejects this particular name.
					require.NoError(t, os.WriteFile(m.kallsyms, []byte(base+"0020 t "+tc.name+"\t[patch]\n"), 0o600))
					return nil, tc.err
				case "listener":
					return nil, unix.ENOENT
				}
				attached = append(attached, target)
				return &nopCloser{}, nil
			}

			probe, err := Attach("listener", nil, false)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, probe.Close()) })
			assert.Equal(t, []string{"patch:" + tc.name}, attached)
			assert.Len(t, m.probes, 1)
		})
	}
}

func TestAttachPreservesUnambiguousTraceFSError(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0010 T listener\n"), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
	invalid := fmt.Errorf("original name: %w", unix.EINVAL)
	missing := fmt.Errorf("prefixed name: %w", unix.ENOENT)
	attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
		switch opts.Targets[0] {
		case "listener":
			return nil, invalid
		case syscallPrefix() + "listener":
			return nil, missing
		}
		return &nopCloser{}, nil
	}

	probe, err := Attach("listener", nil, false)
	require.Nil(t, probe)
	require.ErrorIs(t, err, unix.EACCES)
	require.ErrorIs(t, err, invalid)
	require.ErrorIs(t, err, missing)
}

func TestTraceFSReusesKallsymsForPrefix(t *testing.T) {
	patched := syscallPrefix() + "sys_connect"
	for _, name := range []string{"missing", "sys_connect"} {
		t.Run(name, func(t *testing.T) {
			restoreAttachments(t)
			m := useTestMonitor(t)
			addTestLivepatch(t, m.patchDir, "patch", patched)
			symbols := "0 T " + patched + "\n0 t " + patched + " [patch]\n"
			require.NoError(t, os.WriteFile(m.kallsyms, []byte(symbols), 0o600))
			attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
			prefixed := syscallPrefix() + name
			var attempts []string
			attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
				target := opts.Targets[0]
				attempts = append(attempts, target)
				if target == prefixed {
					// A second lookup would now report ENOENT.
					require.NoError(t, os.Remove(m.kallsyms))
				}
				if target == "patch:"+patched {
					return nopCloser{}, nil
				}
				return nil, unix.EINVAL
			}

			probe, err := Attach(name, nil, false)
			if name == "missing" {
				require.ErrorIs(t, err, unix.EACCES)
				require.ErrorIs(t, err, unix.EINVAL)
				require.NotErrorIs(t, err, os.ErrNotExist)
				require.Nil(t, probe)
				require.Equal(t, []string{name, prefixed}, attempts)
			} else {
				require.NoError(t, err)
				require.NoError(t, probe.Close())
				require.Equal(t, []string{name, prefixed, "patch:" + patched}, attempts)
			}
		})
	}
}

func TestTraceFSRetrySyscallPrefix(t *testing.T) {
	require.NotEmpty(t, syscallPrefix(), "OBI supports amd64 and arm64")
	m := useTestMonitor(t)
	require.NoError(t, os.Remove(m.patchDir))
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0010 T "+syscallPrefix()+"sys_connect\n"), 0o600))
	for _, ret := range []bool{false, true} {
		for _, firstErr := range []error{unix.ENOENT, unix.EINVAL, unix.EACCES, unix.EPERM} {
			t.Run(fmt.Sprintf("%s/return=%t", firstErr, ret), func(t *testing.T) {
				restoreAttachments(t)
				attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
				var targets []string
				want := &nopCloser{}
				attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
					assert.Equal(t, ret, opts.Return)
					targets = append(targets, opts.Targets...)
					if len(targets) == 1 {
						return nil, firstErr
					}
					return want, nil
				}

				got, err := Attach("sys_connect", nil, ret)
				if errors.Is(firstErr, unix.ENOENT) || errors.Is(firstErr, unix.EINVAL) {
					require.NoError(t, err)
					assert.Same(t, want, got)
					assert.Equal(t, []string{"sys_connect", syscallPrefix() + "sys_connect"}, targets)
				} else {
					require.ErrorIs(t, err, firstErr)
					assert.Nil(t, got)
					assert.Equal(t, []string{"sys_connect"}, targets)
				}
			})
		}
	}
}
