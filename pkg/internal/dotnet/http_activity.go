// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const maximumPendingHTTPActivities = 8192

type httpActivityKey struct {
	trace trace.TraceID
	span  trace.SpanID
}

type httpActivityPair struct {
	start *request.Span
	stop  *request.Span
}

type httpActivityDecoder struct {
	pending map[httpActivityKey]httpActivityPair
	consume func(request.Span) error
}

// ReadHTTPSpans emits complete runtime-owned HTTP activities. Sequence loss or
// bounded-buffer exhaustion ends collection; incomplete spans are never emitted.
func ReadHTTPSpans(stream io.Reader, expectedPID uint64, consume func(request.Span) error) error {
	decoder := netTraceDecoder{http: &httpActivityDecoder{
		pending: make(map[httpActivityKey]httpActivityPair), consume: consume,
	}}
	return readNetTraceEvents(stream, expectedPID, &decoder, func(netTraceRuntimeEvent) error { return nil })
}

func (d *httpActivityDecoder) observe(metadata netTraceMetadataHeader, event netTraceEventHeader, payload *bytes.Reader) error {
	if metadata.ProviderName != "Microsoft-Diagnostics-DiagnosticSource" {
		return nil
	}
	var start bool
	switch metadata.EventName {
	case "Activity1Start", "Activity2Start", "ActivityStart":
		start = true
	case "Activity1Stop", "Activity2Stop", "ActivityStop":
	default:
		return nil
	}
	source, err := readNetTraceString(payload)
	if err != nil {
		return err
	}
	name, err := readNetTraceString(payload)
	if err != nil {
		return err
	}
	kind := request.EventType(0)
	switch {
	case source == "Microsoft.AspNetCore" && strings.HasPrefix(name, "Microsoft.AspNetCore.Hosting.HttpRequestIn."):
		kind = request.EventTypeHTTP
	case source == "HttpHandlerDiagnosticListener" && strings.HasPrefix(name, "System.Net.Http.HttpRequestOut."):
		kind = request.EventTypeHTTPClient
	case source == "Grpc.Net.Client" && name == "Grpc.Net.Client.GrpcOut":
		kind = request.EventTypeGRPCClient
	default:
		return nil
	}
	fields, err := readActivityProjection(payload)
	if err != nil {
		return err
	}
	span, err := projectedHTTPSpan(fields, kind, event.Timestamp, start)
	if err != nil {
		return fmt.Errorf("decoding %s %s: %w", source, name, err)
	}
	key := httpActivityKey{trace: span.TraceID, span: span.SpanID}
	pair, exists := d.pending[key]
	if !exists && len(d.pending) >= maximumPendingHTTPActivities {
		return errors.New("pending .NET HTTP activities exceed limit")
	}
	if start {
		if pair.start != nil {
			return errors.New("duplicate .NET HTTP activity start")
		}
		pair.start = &span
	} else {
		if pair.stop != nil {
			return errors.New("duplicate .NET HTTP activity stop")
		}
		pair.stop = &span
	}
	if pair.start == nil || pair.stop == nil {
		d.pending[key] = pair
		return nil
	}
	delete(d.pending, key)
	// grpc-dotnet adds its server tags after the hosting Activity starts.
	if pair.start.Type == request.EventTypeHTTP && pair.stop.Type == request.EventTypeGRPC {
		pair.start.Type = pair.stop.Type
		pair.start.Path = pair.stop.Path
		pair.start.Method = ""
	}
	if pair.stop.End < pair.start.Start || pair.stop.Type != pair.start.Type || pair.stop.ParentSpanID != pair.start.ParentSpanID {
		return errors.New("inconsistent .NET HTTP activity pair")
	}
	pair.start.End = pair.stop.End
	pair.start.Status = pair.stop.Status
	request.SetIgnoreMetrics(pair.start)
	return d.consume(*pair.start)
}

func readActivityProjection(payload *bytes.Reader) (map[string]string, error) {
	var count uint16
	if err := binary.Read(payload, binary.LittleEndian, &count); err != nil {
		return nil, err
	}
	if count > 32 {
		return nil, errors.New(".NET activity projection exceeds field limit")
	}
	fields := make(map[string]string, count)
	for range count {
		key, err := readNetTraceString(payload)
		if err != nil {
			return nil, err
		}
		value, err := readNetTraceString(payload)
		if err != nil {
			return nil, err
		}
		if _, exists := fields[key]; exists || len(key) > 64 || len(value) > 8192 {
			return nil, errors.New("invalid .NET activity projection field")
		}
		fields[key] = value
	}
	if payload.Len() != 0 {
		return nil, errors.New("trailing .NET activity projection bytes")
	}
	return fields, nil
}

func projectedHTTPSpan(fields map[string]string, kind request.EventType, timestamp int64, start bool) (request.Span, error) {
	span := request.Span{Type: kind, RequestStart: timestamp, Start: timestamp, End: timestamp}
	var err error
	if span.TraceID, err = trace.TraceIDFromHex(fields["TraceId"]); err != nil {
		return request.Span{}, err
	}
	if span.SpanID, err = trace.SpanIDFromHex(fields["SpanId"]); err != nil {
		return request.Span{}, err
	}
	if len(fields["ParentSpanId"]) != 16 {
		return request.Span{}, errors.New("invalid .NET activity parent ID")
	}
	if _, err := hex.Decode(span.ParentSpanID[:], []byte(fields["ParentSpanId"])); err != nil {
		return request.Span{}, err
	}
	id := fields["Id"]
	if len(id) != 55 || id[:3] != "00-" || id[35] != '-' || id[52] != '-' || id[3:35] != fields["TraceId"] || id[36:52] != fields["SpanId"] || timestamp <= 0 {
		return request.Span{}, errors.New("inconsistent .NET W3C activity ID")
	}
	var flags [1]byte
	if _, err := hex.Decode(flags[:], []byte(id[53:])); err != nil {
		return request.Span{}, err
	}
	span.TraceFlags = flags[0]
	grpcMethod, err := projectedActivityTag(fields["Tags"], "grpc.method")
	if err != nil {
		return request.Span{}, err
	}
	if !start {
		if kind == request.EventTypeHTTP && grpcMethod != "" {
			span.Type, span.Path = request.EventTypeGRPC, grpcMethod
		}
		if span.Type == request.EventTypeGRPC || span.Type == request.EventTypeGRPCClient {
			status, err := projectedActivityTag(fields["Tags"], "grpc.status_code")
			if err != nil {
				return request.Span{}, err
			}
			span.Status, err = strconv.Atoi(status)
			if err != nil || request.GRPCStatusCodeString(span.Status) == "" {
				return request.Span{}, errors.New("missing or invalid .NET gRPC status")
			}
		} else {
			span.Status = dotnetHTTPStatus(fields["Status"])
		}
		return span, nil
	}
	span.Method, span.Path = fields["Method"], fields["Path"]
	if kind == request.EventTypeHTTP {
		if fields["Protocol"] == "HTTP/2" {
			span.ProtoVersion = request.ProtoVersionHTTP2
		} else {
			span.ProtoVersion = request.ProtoVersionHTTP11
		}
		span.Host, span.Peer = fields["LocalIp"], fields["RemoteIp"]
		span.HostPort, _ = strconv.Atoi(fields["LocalPort"])
		span.PeerPort, _ = strconv.Atoi(fields["RemotePort"])
		span.FullPath = span.Path
		return span, nil
	}
	if kind == request.EventTypeGRPCClient {
		span.Path = grpcMethod
		if span.Path == "" {
			span.Path = fields["DisplayName"]
		}
		return span, nil
	}
	uri, err := url.Parse(fields["Uri"])
	if err != nil || uri == nil || uri.Hostname() == "" {
		return request.Span{}, errors.New("invalid .NET HTTP request URI")
	}
	span.Host, span.HostName = uri.Hostname(), uri.Hostname()
	span.HostPort, _ = strconv.Atoi(uri.Port())
	if span.HostPort == 0 {
		span.HostPort = 80
		if uri.Scheme == "https" {
			span.HostPort = 443
		}
	}
	span.Path, span.FullPath = uri.Path, uri.RequestURI()
	span.Statement = uri.Scheme + request.SchemeHostSeparator + uri.Host
	return span, nil
}

// DiagnosticSource's *Enumerate formats each Activity tag as [key, value],
// separated by commas. Only fetch the gRPC tags; unrelated tag values may contain
// that punctuation. Duplicate or unterminated matches are ambiguous.
func projectedActivityTag(tags, key string) (string, error) {
	prefix := "[" + key + ", "
	var value string
	found := false
	for tags != "" {
		position := strings.Index(tags, prefix)
		if position < 0 {
			break
		}
		boundary := position == 0 || tags[position-1] == ','
		tags = tags[position+len(prefix):]
		if !boundary {
			continue
		}
		var ok bool
		value, tags, ok = strings.Cut(tags, "]")
		if !ok || found || (tags != "" && tags[0] != ',') {
			return "", fmt.Errorf("invalid .NET Activity tag %s", key)
		}
		found = true
	}
	return value, nil
}

func dotnetHTTPStatus(value string) int {
	if numeric, err := strconv.Atoi(value); err == nil {
		return numeric
	}
	return dotnetHTTPStatusNames[value]
}

var dotnetHTTPStatusNames = func() map[string]int {
	// HttpResponseMessage.StatusCode is an enum; DiagnosticSource calls ToString.
	names := map[string]int{
		"Ambiguous": 300, "Moved": 301, "Redirect": 302,
		"RedirectMethod": 303, "Unused": 306, "RedirectKeepVerb": 307, "UnprocessableEntity": 422,
		"RequestEntityTooLarge": 413, "RequestUriTooLong": 414,
		"RequestedRangeNotSatisfiable": 416, "HttpVersionNotSupported": 505,
	}
	removeSeparators := strings.NewReplacer(" ", "", "-", "")
	for code := 100; code <= 599; code++ {
		if name := http.StatusText(code); name != "" {
			names[removeSeparators.Replace(name)] = code
		}
	}
	return names
}()
