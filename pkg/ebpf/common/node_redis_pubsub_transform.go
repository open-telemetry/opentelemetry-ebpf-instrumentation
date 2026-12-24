// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"errors"
	"math"
	"unicode/utf8"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

type nodeRedisPubSubRecord struct {
	Channel  string `json:"channel"`
	BodySize uint64 `json:"bodySize"`
	Failed   bool   `json:"failed"`
}

func readNodeRedisPubSub(rec *nodeSpanRecord, event *NodeSpanEvent, spanID trace.SpanID, start, end int64) (request.Span, bool, error) {
	message := rec.Redis
	if start < 0 || end < start || message.BodySize > math.MaxInt64 || len(message.Channel) > 256 || !utf8.ValidString(message.Channel) {
		return request.Span{}, true, errors.New("invalid Node Redis Pub/Sub event")
	}
	traceID, err := parseTraceID(rec.TraceID)
	if err != nil {
		return request.Span{}, true, err
	}
	status := 0
	if message.Failed {
		status = 1
	}
	return request.Span{
		Type:          request.EventTypeRedisPubSub,
		Method:        request.MessagingProcess,
		Path:          message.Channel,
		ContentLength: int64(message.BodySize),
		RequestStart:  start,
		Start:         start,
		End:           end,
		TraceID:       traceID,
		SpanID:        spanID,
		TraceFlags:    TPFlagSampled,
		Status:        status,
		Pid: request.PidInfo{
			HostPID:   app.PID(event.Pid.HostPid),
			UserPID:   app.PID(event.Pid.UserPid),
			Namespace: event.Pid.Ns,
		},
	}, false, nil
}
