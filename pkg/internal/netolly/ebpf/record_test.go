// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

func TestAccumulate(t *testing.T) {
	type testCase struct {
		input    []NetFlowMetrics
		expected NetFlowMetrics
	}
	tcs := []testCase{{
		input: []NetFlowMetrics{
			{Packets: 0x7, Bytes: 0x22d, StartMonoTimeNs: 0x176a790b240b, EndMonoTimeNs: 0x176a792a755b, Flags: 1, IfaceDirection: 1},
		},
		expected: NetFlowMetrics{
			Packets: 0x7, Bytes: 0x22d, StartMonoTimeNs: 0x176a790b240b, EndMonoTimeNs: 0x176a792a755b, Flags: 1, IfaceDirection: 1,
		},
	}, {
		input: []NetFlowMetrics{
			{Packets: 0x3, Bytes: 0x5c4, StartMonoTimeNs: 0x17f3e9613a7f, EndMonoTimeNs: 0x17f3e979816e, Flags: 1, IfaceDirection: 0},
			{Packets: 0x2, Bytes: 0x8c, StartMonoTimeNs: 0x17f3e9633a7f, EndMonoTimeNs: 0x17f3e96f164e, Flags: 1, IfaceDirection: 1},
		},
		expected: NetFlowMetrics{
			Packets: 0x5, Bytes: 0x5c4 + 0x8c, StartMonoTimeNs: 0x17f3e9613a7f, EndMonoTimeNs: 0x17f3e979816e, Flags: 1, IfaceDirection: 0,
		},
	}}
	for i, tc := range tcs {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			agg := NetFlowMetrics{}
			for _, mt := range tc.input {
				agg.Accumulate(&mt)
			}
			assert.Equal(t,
				tc.expected,
				agg)
		})
	}
}

func TestCrossesZones(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		want     bool
	}{
		{src: "us-east-1a", dst: "us-east-1b", want: true},
		{src: "us-east-1a", dst: "us-east-1a", want: false},
		{src: "us-east-1a", dst: "", want: false},
		{src: "", dst: "us-east-1b", want: false},
		{src: "", dst: "", want: false},
	} {
		r := Record{CommonAttrs: pipe.CommonAttrs{SrcZone: tc.src, DstZone: tc.dst}}
		assert.Equal(t, tc.want, r.CrossesZones(), "src=%q dst=%q", tc.src, tc.dst)
	}
}
