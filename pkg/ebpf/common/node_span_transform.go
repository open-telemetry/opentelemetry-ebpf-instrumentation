// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

// nodeSpanRecord is the JSON payload shared by spanbridge.js and redis_pubsub.js.
// BPF forwards it through node_span_event_t without decoding the JSON.
type nodeSpanRecord struct {
	V         int            `json:"v"`
	Name      string         `json:"name"`
	TraceID   string         `json:"tid"`
	SpanID    string         `json:"sid"`
	ParentID  string         `json:"psid"`
	RootTrace bool           `json:"rootTrace"`
	ExtParent bool           `json:"extParent"`
	Kind      int            `json:"kind"`
	StartNs   string         `json:"startNs"`
	DurNs     string         `json:"durNs"`
	EndWallNs string         `json:"endWallNs"`
	Status    int            `json:"status"`
	StatusMsg string         `json:"statusMsg"`
	Attrs     map[string]any `json:"attrs"`

	Redis *nodeRedisPubSubRecord `json:"redis,omitempty"`
}

// ReadNodeSpanEventIntoSpan decodes manual spans and Redis callback spans
// from the shared Node.js event transport.
func ReadNodeSpanEventIntoSpan(record *ringbuf.Record) (request.Span, bool, error) {
	event, err := ReinterpretCast[NodeSpanEvent](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}

	plen := int(event.PayloadLen)
	if plen <= 0 || plen > len(event.Payload) {
		return request.Span{}, true, errors.New("invalid node span payload length")
	}

	var rec nodeSpanRecord
	if err := json.Unmarshal(event.Payload[:plen], &rec); err != nil {
		return request.Span{}, true, err
	}
	if rec.Name == "" {
		return request.Span{}, true, errors.New("node span without a name")
	}

	spanID, err := parseSpanID(rec.SpanID)
	if err != nil {
		return request.Span{}, true, err
	}

	// Both producers encode process.hrtime durations as decimal nanoseconds.
	durNs, err := strconv.ParseInt(rec.DurNs, 10, 64)
	if err != nil || durNs < 0 {
		return request.Span{}, true, errors.New("invalid node span duration")
	}
	// BPF timestamps completion on the monotonic clock. An explicit end time
	// may move the end, but must not shift the duration-derived start.
	anchor := int64(event.EndKtime)
	start := anchor - durNs
	end := anchor
	if rec.EndWallNs != "" {
		if wallEnd, err := strconv.ParseInt(rec.EndWallNs, 10, 64); err == nil {
			if monoEnd, ok := nodeExplicitEnd(wallEnd, anchor); ok && monoEnd >= start {
				end = monoEnd
			}
		}
	}

	if rec.Redis != nil {
		return readNodeRedisPubSub(&rec, event, spanID, start, end)
	}

	return readNodeManualSpan(&rec, event, spanID, start, end), false, nil
}

func parseTraceID(s string) (trace.TraceID, error) {
	var id trace.TraceID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, errors.New("invalid trace id")
	}
	copy(id[:], b)
	return id, nil
}

func parseSpanID(s string) (trace.SpanID, error) {
	var id trace.SpanID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, errors.New("invalid span id")
	}
	copy(id[:], b)
	return id, nil
}
