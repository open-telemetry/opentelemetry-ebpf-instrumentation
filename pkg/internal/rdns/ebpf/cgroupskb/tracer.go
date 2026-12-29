// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package cgroupskb // import "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/cgroupskb"

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/cgroupv2"
	convenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

const (
	// const defined in bpf/common/globals.h as "volatile const"
	gBpfDebug = "g_bpf_debug"
)

type tracer struct {
	bpfObjects *BpfObjects
	link       link.Link
	ringbuf    *ringbuf.Reader
}

func (t *tracer) Close() error {
	if t.link != nil {
		t.link.Close()
		t.link = nil
	}

	if t.ringbuf != nil {
		t.ringbuf.Close()
		t.ringbuf = nil
	}

	if t.bpfObjects != nil {
		t.bpfObjects.Close()
		t.bpfObjects = nil
	}

	return nil
}

func newTracer(ebpfCfg *config.EBPFTracer) (*tracer, error) {
	objects := BpfObjects{}
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("loading BPF data: %w", err)
	}

	convenience.SetupMapSizes(spec, ebpfCfg.MapsConfig.GlobalScaleFactor)

	sharedMaps := map[string]*ebpf.Map{}
	var mu sync.Mutex
	if err := convenience.LoadSpec(spec, &objects, map[string]any{
		gBpfDebug: ebpfCfg.BpfDebug,
	}, sharedMaps, &mu, "", nil); err != nil {
		return nil, err
	}

	tracer := tracer{bpfObjects: &objects}

	tracer.link, err = cgroupv2.Attach(objects.ObiDnsAnswers, ebpf.AttachCGroupInetIngress, ebpfCfg.CgroupFSPath)
	if err != nil {
		_ = tracer.Close()
		return nil, fmt.Errorf("attaching to the cgroup v2 root: %w", err)
	}

	tracer.ringbuf, err = ringbuf.NewReader(objects.DnsAnswers)
	if err != nil {
		_ = tracer.Close()
		return nil, fmt.Errorf("creating ringbuffer reader: %w", err)
	}
	return &tracer, nil
}
