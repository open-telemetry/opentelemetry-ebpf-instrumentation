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
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

func readGoRedisPubSub(record *ringbuf.Record) (request.Span, bool, error) {
	event, err := ReinterpretCast[GoRedisPubSubInfo](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}
	if int(event.ChannelLen) > len(event.Channel) || event.BodySize > math.MaxInt64 ||
		event.StartMonotimeNs > event.EndMonotimeNs || event.EndMonotimeNs > math.MaxInt64 {
		return request.Span{}, true, errors.New("invalid Redis receive event")
	}
	channel := string(event.Channel[:event.ChannelLen])
	if !utf8.ValidString(channel) {
		return request.Span{}, true, errors.New("invalid Redis channel encoding")
	}
	return request.Span{
		Type:          request.EventTypeRedisPubSub,
		Method:        request.MessagingReceive,
		Path:          channel,
		ContentLength: int64(event.BodySize),
		RequestStart:  int64(event.StartMonotimeNs),
		Start:         int64(event.StartMonotimeNs),
		End:           int64(event.EndMonotimeNs),
		TraceID:       trace.TraceID(event.Tp.TraceId),
		SpanID:        trace.SpanID(event.Tp.SpanId),
		ParentSpanID:  trace.SpanID(event.Tp.ParentId),
		TraceFlags:    event.Tp.Flags,
		Pid:           request.PidInfo{HostPID: app.PID(event.Pid.HostPid), UserPID: app.PID(event.Pid.UserPid), Namespace: event.Pid.Ns},
	}, false, nil
}
