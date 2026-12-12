// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestHTTPActivityPairing(t *testing.T) {
	var spans []request.Span
	decoder := httpActivityDecoder{pending: map[httpActivityKey]httpActivityPair{}, consume: func(span request.Span) error {
		spans = append(spans, span)
		return nil
	}}
	for _, operation := range []struct {
		span  string
		start bool
		time  int64
	}{
		{"1111111111111111", true, 10},
		{"2222222222222222", false, 40},
		{"1111111111111111", false, 30},
		{"2222222222222222", true, 20},
	} {
		name := "Activity1Stop"
		eventID := uint32(24)
		event := "Microsoft.AspNetCore.Hosting.HttpRequestIn.Stop"
		if operation.start {
			eventID = 22
			name, event = "Activity1Start", "Microsoft.AspNetCore.Hosting.HttpRequestIn.Start"
		}
		fields := activityFields(operation.span)
		fields["Method"], fields["Path"], fields["Status"] = "GET", "/work", "200"
		err := decoder.observe(netTraceMetadataHeader{ProviderName: "Microsoft-Diagnostics-DiagnosticSource", EventName: name, EventID: eventID},
			netTraceEventHeader{Timestamp: operation.time}, activityPayload("Microsoft.AspNetCore", event, fields))
		require.NoError(t, err)
	}
	require.Len(t, spans, 2)
	require.Empty(t, decoder.pending)
	for _, span := range spans {
		require.Equal(t, "/work", span.Path)
		require.Equal(t, 200, span.Status)
		require.Equal(t, "3333333333333333", span.ParentSpanID.String())
		require.EqualValues(t, 20, span.End-span.Start)
		require.True(t, request.IgnoreMetrics(&span))
		require.False(t, request.IgnoreTraces(&span))
	}
}

func TestHTTPActivityProjection(t *testing.T) {
	fields := activityFields("1111111111111111")
	fields["Uri"], fields["Method"] = "https://example.test:8443/call?id=one", "POST"
	for _, flags := range []string{"00", "01", "03"} {
		fields["Id"] = fields["Id"][:53] + flags
		span, err := projectedHTTPSpan(fields, request.EventTypeHTTPClient, 1, true)
		require.NoError(t, err)
		require.Equal(t, "example.test", span.Host)
		require.Equal(t, 8443, span.HostPort)
		require.Equal(t, "/call", span.Path)
		require.Equal(t, "/call?id=one", span.FullPath)
		require.Equal(t, "POST", span.Method)
		require.Equal(t, flags, fmt.Sprintf("%02x", span.TraceFlags))
	}
	for _, field := range []string{"TraceId", "SpanId", "ParentSpanId", "Id", "Uri"} {
		t.Run(field, func(t *testing.T) {
			broken := activityFields("1111111111111111")
			broken["Uri"] = "http://example.test"
			broken[field] = "invalid"
			_, err := projectedHTTPSpan(broken, request.EventTypeHTTPClient, 1, true)
			require.Error(t, err)
		})
	}
}

func TestHTTPActivityProjectionRejectsMalformedPayload(t *testing.T) {
	valid := activityPayload("", "", activityFields("1111111111111111"))
	_, err := readNetTraceString(valid)
	require.NoError(t, err)
	_, err = readNetTraceString(valid)
	require.NoError(t, err)
	data := make([]byte, valid.Len())
	_, err = valid.Read(data)
	require.NoError(t, err)
	for size := range len(data) {
		_, err := readActivityProjection(bytes.NewReader(data[:size]))
		require.Error(t, err)
	}
	_, err = readActivityProjection(bytes.NewReader(append(data, 0)))
	require.ErrorContains(t, err, "trailing")
	_, err = readActivityProjection(bytes.NewReader([]byte{33, 0}))
	require.ErrorContains(t, err, "limit")
}

func activityFields(span string) map[string]string {
	return map[string]string{
		"TraceId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "SpanId": span, "ParentSpanId": "3333333333333333",
		"Id": "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-" + span + "-01",
	}
}

func activityPayload(source, name string, fields map[string]string) *bytes.Reader {
	var data []byte
	appendString := func(value string) {
		for _, unit := range utf16.Encode([]rune(value + "\x00")) {
			data = binary.LittleEndian.AppendUint16(data, unit)
		}
	}
	appendString(source)
	appendString(name)
	data = binary.LittleEndian.AppendUint16(data, uint16(len(fields)))
	for key, value := range fields {
		appendString(key)
		appendString(value)
	}
	return bytes.NewReader(data)
}

func TestDotnetHTTPStatus(t *testing.T) {
	for name, code := range map[string]int{"200": 200, "OK": 200, "NotFound": 404, "Redirect": 302, "RequestUriTooLong": 414, "HttpVersionNotSupported": 505, "ServiceUnavailable": 503} {
		require.Equal(t, code, dotnetHTTPStatus(name), name)
	}
}

func TestGRPCActivityPairing(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, stopFirst := range []bool{false, true} {
			for _, status := range []int{0, 1, 2, 4, 7, 13, 16} {
				t.Run(fmt.Sprintf("server=%t/stopFirst=%t/status=%d", server, stopFirst, status), func(t *testing.T) {
					var spans []request.Span
					decoder := httpActivityDecoder{pending: map[httpActivityKey]httpActivityPair{}, consume: func(span request.Span) error {
						spans = append(spans, span)
						return nil
					}}
					for _, start := range []bool{!stopFirst, stopFirst} {
						fields := activityFields("1111111111111111")
						source, event, name := "Grpc.Net.Client", "Grpc.Net.Client.GrpcOut", "ActivityStart"
						fields["DisplayName"] = "not the RPC method"
						fields["Tags"] = "[grpc.method, /probe.Echo/Call]"
						if server {
							source, event, name = "Microsoft.AspNetCore", "Microsoft.AspNetCore.Hosting.HttpRequestIn.Start", "Activity1Start"
							fields["Method"], fields["Path"], fields["Protocol"] = "POST", "/original", "HTTP/2"
							delete(fields, "Tags")
						}
						timestamp := int64(10)
						if !start {
							name = "ActivityStop"
							if server {
								event, name = "Microsoft.AspNetCore.Hosting.HttpRequestIn.Stop", "Activity1Stop"
							}
							fields["Status"] = "200"
							fields["Tags"] = fmt.Sprintf("[unrelated, a,b],[grpc.method, /probe.Echo/Call],[grpc.status_code, %d]", status)
							timestamp = 20
						}
						require.NoError(t, decoder.observe(netTraceMetadataHeader{ProviderName: "Microsoft-Diagnostics-DiagnosticSource", EventName: name}, netTraceEventHeader{Timestamp: timestamp}, activityPayload(source, event, fields)))
					}
					require.Len(t, spans, 1)
					kind := request.EventTypeGRPCClient
					if server {
						kind = request.EventTypeGRPC
					}
					require.Equal(t, kind, spans[0].Type)
					require.Equal(t, "/probe.Echo/Call", spans[0].Path)
					require.Equal(t, status, spans[0].Status)
					require.Equal(t, "3333333333333333", spans[0].ParentSpanID.String())
					require.EqualValues(t, 10, spans[0].Start)
					require.EqualValues(t, 20, spans[0].End)
					require.True(t, request.IgnoreMetrics(&spans[0]))
				})
			}
		}
	}
}

func TestGRPCActivityRejectsInvalidStatus(t *testing.T) {
	for _, status := range []string{"", "invalid", "-1", "17", "200"} {
		fields := activityFields("1111111111111111")
		fields["Status"] = "200"
		fields["Tags"] = "[grpc.method, /probe.Echo/Call],[grpc.status_code, " + status + "]"
		for _, kind := range []request.EventType{request.EventTypeHTTP, request.EventTypeGRPCClient} {
			span, err := projectedHTTPSpan(fields, kind, 1, false)
			require.ErrorContains(t, err, "gRPC status")
			require.Zero(t, span)
		}
	}
}

func TestProjectedActivityTag(t *testing.T) {
	for _, tags := range []string{"[grpc.status_code, 7", "[grpc.status_code, 7],[grpc.status_code, 0]", "[grpc.status_code, 7]trailing"} {
		_, err := projectedActivityTag(tags, "grpc.status_code")
		require.Error(t, err, tags)
	}
	value, err := projectedActivityTag("[other, words,with,punctuation],[grpc.status_code, 7],[later, tag]", "grpc.status_code")
	require.NoError(t, err)
	require.Equal(t, "7", value)
	value, err = projectedActivityTag("[other, grpc.status_code, 7]", "grpc.status_code")
	require.NoError(t, err)
	require.Empty(t, value)
}
