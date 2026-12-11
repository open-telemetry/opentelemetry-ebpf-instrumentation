// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package xdp

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the text Linux gives ERANGE, the errno veth returns above its driver-mode MTU limit
var errAttach = errors.New("numerical result out of range")

func TestAttachToInterfaces(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 2, MTU: 1500, Name: "eth0"},
		{Index: 3, MTU: 9000, Name: "f13big"},
		{Index: 4, MTU: 1500, Name: "f13small"},
	}

	tests := []struct {
		name      string
		failing   map[int]bool
		wantLinks int
		wantWarns []string
		wantDebug string
	}{
		{
			name:      "all attached",
			wantLinks: 3,
			wantDebug: `interfaces="[eth0 f13big f13small]" attached=3 tried=3`,
		},
		{
			name:      "one refused",
			failing:   map[int]bool{3: true},
			wantLinks: 2,
			wantWarns: []string{`interface=f13big mtu=9000 error="numerical result out of range"`},
			wantDebug: `interfaces="[eth0 f13small]" attached=2 tried=3`,
		},
		{
			name:      "all refused",
			failing:   map[int]bool{2: true, 3: true, 4: true},
			wantLinks: 0,
			wantWarns: []string{
				`interface=eth0 mtu=1500 error="numerical result out of range"`,
				`interface=f13big mtu=9000 error="numerical result out of range"`,
				`interface=f13small mtu=1500 error="numerical result out of range"`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)

			attach := attachXDP
			t.Cleanup(func() { attachXDP = attach })
			attachXDP = func(opts link.XDPOptions) (link.Link, error) {
				if tt.failing[opts.Interface] {
					return nil, errAttach
				}
				return nil, nil
			}

			links := attachToInterfaces(nil, ifaces)

			assert.Len(t, links, tt.wantLinks)

			var warns, debugs []string
			for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
				switch {
				case strings.Contains(line, "level=WARN"):
					warns = append(warns, line)
				case strings.Contains(line, "level=DEBUG"):
					debugs = append(debugs, line)
				}
			}

			require.Len(t, warns, len(tt.wantWarns))
			for i, want := range tt.wantWarns {
				assert.Contains(t, warns[i], want)
			}

			if tt.wantDebug == "" {
				assert.Empty(t, debugs)
				return
			}
			require.Len(t, debugs, 1)
			assert.Contains(t, debugs[0], tt.wantDebug)
		})
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logs bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })

	return &logs
}
