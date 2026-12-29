// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package cgroupskb // import "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/cgroupskb"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/rdns/store"
)

// bounds how late an answer is stored while fewer answers than the wakeup threshold of
// rdns_cgroup_skb.c are pending
const pollInterval = 100 * time.Millisecond

func log() *slog.Logger {
	return slog.With("component", "cgroupskb.DNSPacketInspector")
}

// StartDNSPacketInspector in a background goroutine. The returned channel is closed
// once the inspector has stopped and detached from the cgroup hierarchy.
func StartDNSPacketInspector(ctx context.Context, answers *store.Answers, ebpfCfg *config.EBPFTracer) (<-chan struct{}, error) {
	tracer, err := newTracer(ebpfCfg)
	if err != nil {
		return nil, fmt.Errorf("instantiating cgroup_skb tracer: %w", err)
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		tracerLoop(ctx, answers, tracer)
	}()

	return stopped, nil
}

func tracerLoop(ctx context.Context, answers *store.Answers, tracer *tracer) {
	defer tracer.Close()

	log := log()

	log.Debug("listening to DNS answers")

	record := ringbuf.Record{}

	for {
		select {
		case <-ctx.Done():
			log.Debug("context cancelled, exiting..")
			return
		default:
		}

		// the idea here is to avoid copying 'record' when passing it to a
		// channel - this allows its allocated memory to be reused by
		// subsequent ReadInto() calls, allowing the record data to be parsed
		// in place by parseDNSMessage()
		tracer.ringbuf.SetDeadline(time.Now().Add(pollInterval))
		err := tracer.ringbuf.ReadInto(&record)
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				log.Debug("ringbuf closed, exiting..")
				return
			} else if !errors.Is(err, os.ErrDeadlineExceeded) {
				log.Error("reading from ringbuf", "error", err)
			}
			continue
		}

		storeDNSAnswer(log, answers, record.RawSample)
	}
}

func storeDNSAnswer(log *slog.Logger, answers *store.Answers, sample []byte) {
	event, err := ebpfcommon.ReinterpretCast[BpfDnsAnswerT](sample)
	if err != nil || int(event.Len) > len(event.Msg) {
		return
	}

	name, addrs := parseDNSAnswer(event.Msg[:event.Len])
	if len(addrs) == 0 {
		return
	}

	log.Debug("received DNS answer", "host", name, "ips", len(addrs), "cgroup", event.CgroupId,
		"client", net.IP(event.Client[:]))
	answers.Store(event.CgroupId, event.Client, name, addrs)
}

// parseDNSAnswer returns the queried name and the A and AAAA addresses of the answer,
// or nothing when any part of the message is malformed.
func parseDNSAnswer(msg []byte) (string, []store.IP) {
	var parser dnsmessage.Parser

	if _, err := parser.Start(msg); err != nil {
		return "", nil
	}

	question, err := parser.Question()
	if err != nil {
		return "", nil
	}

	if err := parser.SkipAllQuestions(); err != nil {
		return "", nil
	}

	var addrs []store.IP

	for {
		header, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return "", nil
		}

		addr, ok, err := answerAddress(&parser, header)
		if err != nil {
			return "", nil
		}
		if ok {
			addrs = append(addrs, addr)
		}
	}

	return strings.TrimSuffix(question.Name.String(), "."), addrs
}

// answerAddress consumes the answer body. The parser does not check the length of A and AAAA bodies.
func answerAddress(parser *dnsmessage.Parser, header dnsmessage.ResourceHeader) (store.IP, bool, error) {
	switch {
	case header.Type == dnsmessage.TypeA && header.Length == net.IPv4len:
		body, err := parser.AResource()
		return store.IP(net.IP(body.A[:]).To16()), err == nil, err
	case header.Type == dnsmessage.TypeAAAA && header.Length == net.IPv6len:
		body, err := parser.AAAAResource()
		return body.AAAA, err == nil, err
	default:
		return store.IP{}, false, parser.SkipAnswer()
	}
}
