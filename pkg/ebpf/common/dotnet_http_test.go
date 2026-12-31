// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestRuntimeHTTPObservationsKeepMetrics(t *testing.T) {
	for _, runtimeTrace := range []uint8{0, 1} {
		http1 := request.Span{Type: request.EventTypeHTTP}
		markResponseObservation(&http1, &BPFHTTPInfo{RuntimeTrace: runtimeTrace})
		http2 := http2InfoToSpan(&BPFHTTP2Info{Type: uint8(request.EventTypeHTTP), RuntimeTrace: runtimeTrace}, "GET", "/", "/", "peer", "host", 80, 200, HTTP2, "host")
		for _, span := range []request.Span{http1, http2} {
			require.Equal(t, runtimeTrace != 0, request.IgnoreTraces(&span))
			require.False(t, request.IgnoreMetrics(&span))
			require.False(t, request.IgnoreDurations(&span))
		}
	}
}
