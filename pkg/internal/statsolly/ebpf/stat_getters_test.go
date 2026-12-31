// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func TestTCPResetCauseIsOmittedWhenNotInferred(t *testing.T) {
	otelGetter, ok := StatGetters(attr.NetworkTCPResetCause)
	require.True(t, ok)
	promGetter, ok := StatStringGetters(attr.NetworkTCPResetCause)
	require.True(t, ok)

	for _, tc := range []struct {
		name string
		stat *Stat
		want string
	}{
		{name: "application", stat: resetStat(CodeResetCauseApplication), want: "application"},
		{name: "timeout", stat: resetStat(CodeResetCauseTimeout), want: "timeout"},
		{name: "not inferred", stat: resetStat(CodeResetCauseUnknown)},
		{name: "not a reset", stat: &Stat{Type: StatTypeTCPRetransmit, TCPRetransmit: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.want == "" {
				assert.Equal(t, attribute.KeyValue{}, otelGetter(tc.stat))
			} else {
				assert.Equal(t, attribute.String(string(attr.NetworkTCPResetCause), tc.want), otelGetter(tc.stat))
			}
			assert.Equal(t, tc.want, promGetter(tc.stat))
		})
	}
}

func TestTCPHandshakeRoleOnTCPIoRetransmitAndReset(t *testing.T) {
	otelGetter, ok := StatGetters(attr.NetworkTCPHandshakeRole)
	require.True(t, ok)
	promGetter, ok := StatStringGetters(attr.NetworkTCPHandshakeRole)
	require.True(t, ok)

	for _, st := range []struct {
		name string
		stat func(role uint8) *Stat
	}{
		{name: "io", stat: func(role uint8) *Stat {
			return &Stat{
				Type:  StatTypeTCPIo,
				TCPIo: &TCPIo{Direction: uint8(CodeDirectionTransmit), Role: role, Bytes: 100},
			}
		}},
		{name: "retransmit", stat: func(role uint8) *Stat {
			return &Stat{Type: StatTypeTCPRetransmit, TCPRetransmit: true, TCPRetransmitRole: role}
		}},
		{name: "reset", stat: func(role uint8) *Stat {
			stat := resetStat(CodeResetCauseApplication)
			stat.TCPReset.Role = role
			return stat
		}},
	} {
		for _, tc := range []struct {
			role NetworkTCPHandshakeRoleCode
			want NetworkTCPHandshakeRoleType
		}{
			{role: CodeRoleClient, want: RoleClient},
			{role: CodeRoleServer, want: RoleServer},
			{role: CodeRoleUnknown, want: RoleUnknown},
		} {
			t.Run(st.name+"/"+string(tc.want), func(t *testing.T) {
				stat := st.stat(uint8(tc.role))
				assert.Equal(t, attribute.String(string(attr.NetworkTCPHandshakeRole), string(tc.want)), otelGetter(stat))
				assert.Equal(t, string(tc.want), promGetter(stat))
			})
		}
	}
}

func resetStat(cause TCPResetCauseCode) *Stat {
	return &Stat{
		Type: StatTypeTCPReset,
		TCPReset: &TCPReset{
			Direction: uint8(CodeDirectionTransmit),
			Cause:     uint8(cause),
		},
	}
}
