// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The first request starts when its connection is accepted or connected. That time is kept
// under the sorted connection, larger port first. When the server has the larger port,
// this is the reverse of the client-to-server order reported to user space.
func TestHTTP1RequestStartsWhenConnectionOpened(t *testing.T) {
	const opened = uint64(1234)
	for _, isServer := range []bool{true, false} {
		objects := loadJavaHTTP1Reservations(t, false)
		for _, ports := range []struct{ client, server uint16 }{
			{client: 45000, server: 8080},
			{client: 45000, server: 40000},
			{client: 45000, server: 50000},
			{client: 20000, server: 40000},
			{client: 5000, server: 8080},
		} {
			t.Run(fmt.Sprintf("server=%t/client_port=%d/server_port=%d", isServer, ports.client, ports.server), func(t *testing.T) {
				local, remote, op := ports.client, ports.server, byte(javaHTTP1SendOp)
				if isServer {
					local, remote, op = ports.server, ports.client, javaHTTP1ReceiveOp
				}
				connection := javaHTTP1Packet(local)
				binary.NativeEndian.PutUint16(connection[javaHTTP1DestinationPort:], remote)

				sorted := BpfConnectionInfoT{S_port: local, D_port: remote}
				sorted.S_addr[15], sorted.D_addr[15] = 1, 2
				if sorted.D_port > sorted.S_port {
					sorted.S_addr, sorted.D_addr = sorted.D_addr, sorted.S_addr
					sorted.S_port, sorted.D_port = sorted.D_port, sorted.S_port
				}
				require.NoError(t, objects.Connections.Put(sorted, BpfTrackedConnectionT{Time: opened}))

				javaHTTP1Data(connection, op, []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))

				var info BpfHttpInfoT
				require.NoError(t, objects.HTTP.Lookup(BpfPidConnectionInfoT{Conn: sorted, Pid: uint32(os.Getpid())}, &info), "the request was recorded")
				require.Equal(t, opened, info.ReqMonotimeNs)
				require.Equal(t, ports.client, info.ConnInfo.S_port)
				require.Equal(t, ports.server, info.ConnInfo.D_port)

				var tracked BpfTrackedConnectionT
				require.NoError(t, objects.Connections.Lookup(sorted, &tracked))
				require.Zero(t, tracked.Time, "the first request consumes the open time")
			})
		}
	}
}
