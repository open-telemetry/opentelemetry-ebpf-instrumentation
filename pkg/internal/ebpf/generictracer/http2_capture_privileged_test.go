// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func TestHTTP2HeaderCaptureBounds(t *testing.T) {
	pageSize := unix.Getpagesize()
	memory, err := unix.Mmap(-1, 0, 2*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Munmap(memory)) })
	require.NoError(t, unix.Mprotect(memory[pageSize:], unix.PROT_NONE))

	var request bytes.Buffer
	request.WriteString(http2.ClientPreface)
	require.NoError(t, http2.NewFramer(&request, nil).WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1, BlockFragment: []byte{0x82, 0x87, 0x84}, EndHeaders: true, EndStream: true,
	}))
	response := rustH2Frames(t, rustH2Headers(1, true))
	connection := javaHTTP1Packet(40000)

	for _, test := range []struct {
		name    string
		opcode  byte
		payload []byte
		headers []byte
		kind    byte
	}{
		{"request", javaHTTP1SendOp, request.Bytes(), request.Bytes()[len(http2.ClientPreface):], ebpfcommon.EventTypeKHTTP2RequestHeaders},
		{"response", javaHTTP1ReceiveOp, response, response, ebpfcommon.EventTypeKHTTP2ResponseHeaders},
	} {
		t.Run(test.name, func(t *testing.T) {
			objects := loadJavaHTTP1Reservations(t, true)
			reader, err := ringbuf.NewReader(objects.Events)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reader.Close()) })
			if test.opcode == javaHTTP1ReceiveOp {
				javaHTTP1Data(connection, javaHTTP1SendOp, request.Bytes())
			}

			// Put the plaintext against an unreadable page: copying past its end must fail.
			packet := memory[pageSize-javaHTTP1ValueOffset-len(test.payload) : pageSize]
			copy(packet, connection[:javaHTTP1ValueOffset])
			packet[0] = test.opcode
			if test.opcode == javaHTTP1ReceiveOp {
				copy(packet[javaHTTP1SourceAddress:javaHTTP1DestinationAddress], connection[javaHTTP1DestinationAddress:javaHTTP1SourcePort])
				copy(packet[javaHTTP1DestinationAddress:javaHTTP1SourcePort], connection[javaHTTP1SourceAddress:javaHTTP1DestinationAddress])
				copy(packet[javaHTTP1SourcePort:javaHTTP1DestinationPort], connection[javaHTTP1DestinationPort:javaHTTP1LengthField])
				copy(packet[javaHTTP1DestinationPort:javaHTTP1LengthField], connection[javaHTTP1SourcePort:javaHTTP1DestinationPort])
			}
			binary.NativeEndian.PutUint32(packet[javaHTTP1LengthField:], uint32(len(test.payload)))
			copy(packet[javaHTTP1ValueOffset:], test.payload)
			javaHTTP1Ioctl(packet)

			reader.SetDeadline(time.Now().Add(2 * time.Second))
			for {
				record, err := reader.Read()
				require.NoError(t, err)
				if record.RawSample[0] != test.kind {
					continue
				}
				var event BpfHttp2GrpcRequestT
				require.NoError(t, binary.Read(bytes.NewReader(record.RawSample), binary.NativeEndian, &event))
				captured := event.Data[:]
				if test.opcode == javaHTTP1ReceiveOp {
					captured = event.RetData[:]
				}
				require.EqualValues(t, len(test.headers), event.Len)
				require.Equal(t, test.headers, captured[:len(test.headers)])
				require.Equal(t, make([]byte, len(captured)-len(test.headers)), captured[len(test.headers):])
				break
			}
		})
	}
}
