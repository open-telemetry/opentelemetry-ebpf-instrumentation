// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"testing"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

type redisDBExchange struct {
	req     []byte
	resp    string
	unseen  int // bytes sent but not captured
	newConn bool
}

func newRedisDBContext(t *testing.T) *EBPFParseContext {
	t.Helper()
	ctx := NewEBPFParseContext(nil, nil, nil)
	var err error
	ctx.redisDBCache, err = simplelru.NewLRU[BpfConnectionInfoT, int](10, nil)
	require.NoError(t, err)
	return ctx
}

func redisNamespace(t *testing.T, ctx *EBPFParseContext, x redisDBExchange) string {
	t.Helper()
	event := makeRedisTCPEvent(directionSend)
	event.ReqLen = uint32(len(x.req) + x.unseen)
	event.NewConn = x.newConn

	span, ignore, matched, err := matchRedis(ctx, event,
		largebuf.NewLargeBufferFrom(x.req), largebuf.NewLargeBufferFrom([]byte(x.resp)))
	require.NoError(t, err)
	require.True(t, matched)
	require.False(t, ignore)
	return span.DBNamespace
}

func TestRedisDefaultDB(t *testing.T) {
	get := redisDBExchange{req: respArray("GET", "k"), resp: "$-1\r\n"}
	first := func(x redisDBExchange) redisDBExchange {
		x.newConn = true
		return x
	}
	command := func(resp string, args ...string) redisDBExchange {
		return redisDBExchange{req: respArray(args...), resp: resp}
	}
	setName := respArray("CLIENT", "SETNAME", "x")

	tests := []struct {
		name      string
		exchanges []redisDBExchange
		want      []string
	}{
		{
			name:      "connection seen from its start",
			exchanges: []redisDBExchange{first(get), get},
			want:      []string{"0", "0"},
		},
		{
			name:      "connection already open at attach",
			exchanges: []redisDBExchange{get, get},
			want:      []string{"", ""},
		},
		{
			name:      "select on an open connection",
			exchanges: []redisDBExchange{command("+OK\r\n", "SELECT", "2"), get},
			want:      []string{"", "2"},
		},
		{
			name:      "select on a new connection",
			exchanges: []redisDBExchange{first(command("+OK\r\n", "SELECT", "2")), get},
			want:      []string{"0", "2"},
		},
		{
			name:      "failed select",
			exchanges: []redisDBExchange{first(command("-ERR DB index is out of range\r\n", "SELECT", "99")), get},
			want:      []string{"0", "0"},
		},
		{
			name:      "reset goes back to the default",
			exchanges: []redisDBExchange{command("+OK\r\n", "SELECT", "2"), command("+RESET\r\n", "RESET"), get},
			want:      []string{"", "2", "0"},
		},
		{
			name: "failed reset",
			exchanges: []redisDBExchange{
				command("+OK\r\n", "SELECT", "2"), command("-ERR unknown command 'RESET'\r\n", "RESET"), get,
			},
			want: []string{"", "2", "2"},
		},
		{
			name: "select inside a pipeline",
			exchanges: []redisDBExchange{first(redisDBExchange{
				req: append(bytes.Clone(setName), respArray("SELECT", "4")...), resp: "+OK\r\n+OK\r\n",
			}), get},
			want: []string{"0", "4"},
		},
		{
			name:      "first commands not all captured, they may hide a select",
			exchanges: []redisDBExchange{first(redisDBExchange{req: setName, unseen: 500, resp: "+OK\r\n"}), get},
			want:      []string{"", ""},
		},
		{
			name: "first commands cut inside a command",
			exchanges: []redisDBExchange{first(redisDBExchange{
				req: append(bytes.Clone(setName), "*2\r\n$6\r\nSEL"...), resp: "+OK\r\n",
			}), get},
			want: []string{"", ""},
		},
		{
			name: "select in a new connection's truncated commands, they may hide another",
			exchanges: []redisDBExchange{
				first(redisDBExchange{req: respArray("SELECT", "2"), unseen: 500, resp: "+OK\r\n"}), get,
			},
			want: []string{"", ""},
		},
		{
			name: "select in an open connection's truncated commands, they may hide another",
			exchanges: []redisDBExchange{
				command("+OK\r\n", "SELECT", "3"),
				{req: respArray("SELECT", "2"), unseen: 500, resp: "+OK\r\n"},
				get,
			},
			want: []string{"", "3", ""},
		},
		{
			name: "other truncated commands keep the known database",
			exchanges: []redisDBExchange{
				command("+OK\r\n", "SELECT", "3"),
				{req: get.req, unseen: 500, resp: get.resp},
				get,
			},
			want: []string{"", "3", "3"},
		},
		{
			name: "select whose reply was not captured, as when a long HELLO reply comes first",
			exchanges: []redisDBExchange{first(redisDBExchange{
				req: append(respArray("HELLO", "3"), respArray("SELECT", "2")...), resp: "%7\r\n$6\r\nserver\r\n",
			}), get},
			want: []string{"0", "2"},
		},
		{
			name:      "a new connection reuses the address of an old one",
			exchanges: []redisDBExchange{command("+OK\r\n", "SELECT", "2"), first(get)},
			want:      []string{"", "0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newRedisDBContext(t)
			var got []string
			for _, x := range tt.exchanges {
				got = append(got, redisNamespace(t, ctx, x))
			}
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("tracking disabled", func(t *testing.T) {
		assert.Empty(t, redisNamespace(t, NewEBPFParseContext(nil, nil, nil), first(get)))
	})
}
