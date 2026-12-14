// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package tracefs

import (
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func TestWithFallback(t *testing.T) {
	for _, kind := range []ProbeType{Uprobe, Kprobe} {
		t.Run(string(kind), func(t *testing.T) {
			for _, tc := range []struct {
				name                          string
				perfErr, traceErr, resolveErr error
				byName, resolve               bool
			}{
				{name: "PMU success"},
				{name: "EACCES", perfErr: unix.EACCES, byName: true},
				{name: "wrapped EACCES", perfErr: fmt.Errorf("opening perf event: %w", unix.EACCES), byName: true},
				{name: "EPERM", perfErr: unix.EPERM},
				{name: "EINVAL", perfErr: unix.EINVAL},
				{name: "ENOENT", perfErr: unix.ENOENT},
				{name: "tracefs failure", perfErr: unix.EACCES, traceErr: unix.EROFS, byName: true},
				{name: "ambiguous PMU symbol", perfErr: fmt.Errorf("opening perf event: %w", unix.EADDRNOTAVAIL), resolve: true},
				{name: "symbol lookup denied", perfErr: unix.EADDRNOTAVAIL, resolveErr: unix.EACCES, resolve: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fallbackUsed.Store(false)
					t.Cleanup(func() { fallbackUsed.Store(false) })
					want := &nopCloser{}
					var calls []string
					attempt := func(name string, err error) func() (io.Closer, error) {
						return func() (io.Closer, error) {
							calls = append(calls, name)
							if err != nil {
								return nil, err
							}
							return want, nil
						}
					}
					got, err := WithFallback(kind, AttachFuncs[io.Closer]{
						PMU:        attempt("PMU", tc.perfErr),
						TraceFS:    attempt("tracefs", tc.traceErr),
						ResolvePMU: attempt("resolve", tc.resolveErr),
					})
					wantCalls := []string{"PMU"}
					lastErr := tc.perfErr
					if tc.byName {
						wantCalls = append(wantCalls, "tracefs")
						lastErr = tc.traceErr
					}
					if tc.resolve && kind == Kprobe {
						wantCalls = append(wantCalls, "resolve")
						lastErr = tc.resolveErr
					}
					assert.Equal(t, wantCalls, calls)
					if lastErr == nil {
						require.NoError(t, err)
						assert.Same(t, want, got)
					} else {
						require.ErrorIs(t, err, lastErr)
						require.ErrorIs(t, err, tc.perfErr)
						if tc.byName && tc.traceErr != nil {
							require.ErrorIs(t, err, tc.traceErr)
						}
						assert.Nil(t, got)
					}
					// A fallback can return a pending kprobe without creating a tracefs event.
					assert.Equal(t, time.Second, EffectiveShutdownTimeout(time.Second))
				})
			}
		})
	}
}
