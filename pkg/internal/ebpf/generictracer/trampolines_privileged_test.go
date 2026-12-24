// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
	"go.opentelemetry.io/obi/pkg/obi"
)

func attachTCPTrampolines(t *testing.T) *BpfObjects {
	t.Helper()
	require.NoError(t, rlimit.RemoveMemlock())
	if err := features.HaveProgramType(ebpf.Tracing); err != nil {
		t.Skipf("no tracing support: %v", err)
	}
	cfg := obi.DefaultConfig
	cfg.EBPF.TrackRequestHeaders = true
	tracer := New(nil, &cfg, nil)
	bundles, err := tracer.LoadSpecs()
	require.NoError(t, err)
	bundle := bundles[0]
	for _, m := range bundle.Spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	const testMapScale = -4
	ebpfconvenience.SetupMapSizes(bundle.Spec, testMapScale)
	opts, err := ebpfconvenience.LoadOptions(bundle.Spec, bundle.Constants, nil, &sync.Mutex{}, "", btf.NewCache())
	require.NoError(t, err)
	var tracing kprobe.Trampolines
	defer tracing.Close()
	require.NoError(t, tracing.LoadAndAssign(bundle.Spec, bundle.Objects, opts))
	t.Cleanup(func() { require.NoError(t, tracer.Close()) })

	objs := &tracer.bpfObjects
	pid := uint32(os.Getpid())
	require.NoError(t, objs.ValidPids.Put(pid/64, uint64(1)<<(pid%64)))
	attach := func(symbol string, prog *ebpf.Program, ret bool) {
		t.Helper()
		l, err := tracing.Attach(symbol, prog, func(symbol string, prog *ebpf.Program) (io.Closer, error) {
			major, minor := ebpfcommon.KernelVersion()
			if ret && (major < 5 || (major == 5 && minor < 17)) {
				return kprobe.Attach(symbol, prog, true)
			}
			return nil, fmt.Errorf("unexpected kprobe fallback for %s (return=%t)", symbol, ret)
		})
		require.NoError(t, err)
		tracer.AddCloser(l)
	}
	// Leave the socket filter and tcp_cleanup_rbuf detached so neither can
	// produce a request if a send or receive tail call fails.
	for _, symbol := range []string{"tcp_sendmsg", "tcp_recvmsg"} {
		probes := tracer.KProbes()[symbol]
		attach(symbol, probes.Start, false)
		attach(symbol, probes.End, true)
	}
	return objs
}

func TestTCPTracingTailCalls(t *testing.T) {
	objs := attachTCPTrampolines(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := listener.Accept()
	require.NoError(t, err)
	defer server.Close()

	request := []byte("GET /trampoline HTTP/1.1\r\nHost: example.test\r\n\r\n")
	checkRequest := func(args *ebpf.Map) {
		t.Helper()
		var id uint64
		require.ErrorIs(t, args.NextKey(nil, &id), ebpf.ErrKeyNotExist, "return hook left pending arguments")
		it := objs.OngoingHttp.Iterate()
		var key BpfPidConnectionInfoT
		var req BpfHttpInfoT
		found := it.Next(&key, &req)
		require.NoError(t, it.Err())
		require.True(t, found, "missing HTTP request")
		require.True(t, bytes.HasPrefix(req.Buf[:], request))
		require.NoError(t, objs.OngoingHttp.Delete(key))
	}
	_, err = client.Write(request)
	require.NoError(t, err)
	checkRequest(objs.ActiveSendArgs)
	_, err = io.ReadFull(server, make([]byte, len(request)))
	require.NoError(t, err)
	checkRequest(objs.ActiveRecvArgs)
}
