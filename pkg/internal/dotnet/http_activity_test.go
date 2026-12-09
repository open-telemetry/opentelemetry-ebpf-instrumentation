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
