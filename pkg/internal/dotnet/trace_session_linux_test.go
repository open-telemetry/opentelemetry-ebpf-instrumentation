// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTraceSessionProviders(t *testing.T) {
	request, err := encodeTraceSessionStart()
	require.NoError(t, err)
	reader := bytes.NewReader(request[20:])
	var size, format, count uint32
	require.NoError(t, binary.Read(reader, binary.LittleEndian, &size))
	require.NoError(t, binary.Read(reader, binary.LittleEndian, &format))
	rundown, err := reader.ReadByte()
	require.NoError(t, err)
	require.Zero(t, rundown)
	require.Equal(t, eventPipeBufferSizeMB, size)
	require.Equal(t, eventPipeFormatNetTrace, format)
	require.NoError(t, binary.Read(reader, binary.LittleEndian, &count))
	require.EqualValues(t, 2, count)
	for _, expected := range []struct {
		name     string
		keywords uint64
		level    uint32
	}{
		{"Microsoft-Diagnostics-DiagnosticSource", 0x3, 5},
		{"System.Threading.Tasks.TplEventSource", 0x80, 4},
	} {
		var keywords uint64
		var level uint32
		require.NoError(t, binary.Read(reader, binary.LittleEndian, &keywords))
		require.NoError(t, binary.Read(reader, binary.LittleEndian, &level))
		name, err := readIPCString(reader)
		require.NoError(t, err)
		arguments, err := readIPCString(reader)
		require.NoError(t, err)
		require.Equal(t, expected.name, name)
		require.Equal(t, expected.keywords, keywords)
		require.Equal(t, expected.level, level)
		if expected.keywords == 0x3 {
			require.Contains(t, arguments, "FilterAndPayloadSpecs=\"Microsoft.AspNetCore/")
			require.Equal(t, byte('"'), arguments[len(arguments)-1])
			require.Contains(t, arguments, "HttpHandlerDiagnosticListener/System.Net.Http.HttpRequestOut:-\n")
			require.Contains(t, arguments, "HttpRequestIn.Start@Activity1Start:-"+traceProjection)
			require.Contains(t, arguments, "HttpRequestOut.Start@Activity2Start:-"+traceProjection)
			require.Contains(t, arguments, "Status=Response.StatusCode;Tags=*Activity.Tags.*Enumerate")
			require.Contains(t, arguments, "[AS]Grpc.Net.Client/-Propagate:-TraceId;SpanId;ParentSpanId;Id;DisplayName;Tags=Tags.*Enumerate")
		} else {
			require.Empty(t, arguments)
		}
	}
	require.Zero(t, reader.Len())
}

func TestTraceSessionRuntimeVersions(t *testing.T) {
	for _, version := range []int{5, 6, 7, 8, 9, 10, 11} {
		t.Run("net"+strconv.Itoa(version), func(t *testing.T) {
			payload := processInfo2VersionFixture(t, strconv.Itoa(version)+".0.30")
			response, err := encodeIPCMessage(ipcCommandSetServer, ipcResponseOK, payload)
			require.NoError(t, err)
			path, done := serveDiagnosticIPC(t, func(conn net.Conn) error {
				if err := expectProcessInfo2Request(conn); err != nil {
					return err
				}
				_, err := io.Copy(conn, bytes.NewReader(response))
				return err
			})
			directory := filepath.Dir(path)
			require.NoError(t, os.Rename(path, filepath.Join(directory, "dotnet-diagnostic-42-1-socket")))
			_, info, err := resolveDiagnosticSocketVersions(t.Context(), directory, 42, 1, 6, 10)
			if version >= 6 && version <= 10 {
				require.NoError(t, err)
				require.Equal(t, strconv.Itoa(version)+".0.30", info.CLRVersion)
			} else {
				require.ErrorIs(t, err, errUnsupportedRuntime)
			}
			require.NoError(t, <-done)
		})
	}
}
