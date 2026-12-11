// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
)

// nodeSpanAttr mirrors tracesgen.SpanAttr (itself the Go mirror of the BPF
// otel_attribute_t): the JSON marshaling of a slice of these is the exact
// Statement encoding manualSpanAttributes expects for EventTypeManualSpan.
type nodeSpanAttr struct {
	ValLength uint16
	Vtype     uint8
	Reserved  uint8
	Key       [32]uint8
	Value     [128]uint8
}

func readNodeManualSpan(rec *nodeSpanRecord, event *NodeSpanEvent, spanID trace.SpanID, start, end int64) request.Span {
	var traceID trace.TraceID
	var parentSpanID trace.SpanID
	traceFlags := uint8(TPFlagSampled)
	if event.HasParentCtx != 0 && !rec.RootTrace {
		traceID = trace.TraceID(event.ParentTraceId)
		parentSpanID = trace.SpanID(event.ParentSpanId)
		traceFlags = event.ParentFlags
	} else if tid, err := parseTraceID(rec.TraceID); err == nil {
		traceID = tid
		if rec.RootTrace && event.HasParentCtx != 0 && traceID == trace.TraceID(event.ParentTraceId) {
			traceFlags = event.ParentFlags
		}
	}
	// Preserve bridge parents and consumer traces. Re-anchoring an external
	// parent onto a request trace would point at a span in a different trace.
	if rec.ParentID != "" && (rec.RootTrace || !rec.ExtParent || event.HasParentCtx == 0) {
		if psid, err := parseSpanID(rec.ParentID); err == nil {
			parentSpanID = psid
		}
	}

	attrs := ""
	if a, err := encodedNodeAttrs(rec.Attrs); err == nil && a != nil {
		attrs = string(a)
	}

	return request.Span{
		Type:         request.EventTypeManualSpan,
		SpanKind:     nodeKindToSpanKind(rec.Kind),
		Method:       rec.Name,
		Statement:    attrs,
		Path:         rec.StatusMsg,
		RequestStart: start,
		Start:        start,
		End:          end,
		TraceID:      traceID,
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		TraceFlags:   traceFlags,
		Status:       nodeStatusToCode(rec.Status),
		Pid: request.PidInfo{
			HostPID:   app.PID(event.Pid.HostPid),
			UserPID:   app.PID(event.Pid.UserPid),
			Namespace: event.Pid.Ns,
		},
	}
}

// The OTel JS SpanKind enum is zero-based (INTERNAL=0); Go's is shifted by
// one. ValidateSpanKind falls back to Internal for out-of-range values.
func nodeKindToSpanKind(jsKind int) trace.SpanKind {
	return trace.ValidateSpanKind(trace.SpanKind(jsKind + 1))
}

// The pipeline assumes one monotonic time domain anchored by BPF ktime; an
// explicit span.end(t) farther than this from the sentinel anchor is ignored
// so a wrong app clock cannot corrupt trace timing.
const maxNodeExplicitEndSkew = 5 * time.Minute

func nodeExplicitEnd(wallEndNs, anchorMono int64) (int64, bool) {
	if wallEndNs <= 0 {
		return 0, false
	}
	wallNow := time.Now().UnixNano()
	monoNow := int64(timing.MonoTimeNow())
	monoEnd, ok := translateAutoSpanTimestamp(wallEndNs, wallNow, monoNow)
	if !ok {
		return 0, false
	}
	skew := monoEnd - anchorMono
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(maxNodeExplicitEndSkew) {
		return 0, false
	}
	return monoEnd, true
}

// nodeStatusToCode maps an OpenTelemetry JS SpanStatusCode (UNSET=0, OK=1,
// ERROR=2) to the Go `codes.Code` convention (Unset=0, Error=1, Ok=2) that
// the traces pipeline uses for EventTypeManualSpan (request.SpanStatusCode).
// The two enums assign OK and ERROR the opposite values, so a raw copy would
// invert the status.
func nodeStatusToCode(jsStatus int) int {
	switch jsStatus {
	case 1: // JS OK
		return int(codes.Ok)
	case 2: // JS ERROR
		return int(codes.Error)
	default: // JS UNSET / unknown
		return int(codes.Unset)
	}
}

// encodedNodeAttrs converts the bridge's JSON attributes into the Statement
// encoding shared with the Go manual-span path (JSON array of SpanAttr).
func encodedNodeAttrs(in map[string]any) ([]byte, error) {
	if len(in) == 0 {
		return nil, nil
	}
	attrs := make([]nodeSpanAttr, 0, len(in))
	for k, v := range in {
		if len(attrs) == cap(attrs) {
			break
		}
		a := nodeSpanAttr{}
		copy(a.Key[:len(a.Key)-1], k) // keep NUL termination
		switch val := v.(type) {
		case bool:
			a.Vtype = uint8(attribute.BOOL)
			if val {
				a.Value[0] = 1
			}
		case float64:
			if val == math.Trunc(val) && val >= math.MinInt64 && val <= math.MaxInt64 {
				a.Vtype = uint8(attribute.INT64)
				binary.LittleEndian.PutUint64(a.Value[:8], uint64(int64(val)))
			} else {
				a.Vtype = uint8(attribute.FLOAT64)
				binary.LittleEndian.PutUint64(a.Value[:8], math.Float64bits(val))
			}
		case string:
			a.Vtype = uint8(attribute.STRING)
			n := copy(a.Value[:len(a.Value)-1], val) // keep NUL termination
			a.ValLength = uint16(n)
		default:
			continue
		}
		attrs = append(attrs, a)
	}
	if len(attrs) == 0 {
		return nil, nil
	}
	return json.Marshal(attrs)
}
