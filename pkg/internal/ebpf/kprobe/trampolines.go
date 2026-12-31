// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"

	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

// We separate the fentry/fexit tracing programs by adding this suffix
const tracingSuffix = "_tracing"

var haveProgramType = features.HaveProgramType

// ExtractTrampolineTemplates separates unbound fentry and fexit wrappers from
// their matching kprobes. The k_func.h macro makes two wrappers per probe, e.g.
//
//	tcp_recvmsg          > kprobe wrapper
//	tcp_recvmsg_tracing  > fentry/fexit wrapper
//
// Conceptually, the transformation that ExtractTrampolineTemplates makes is:
// Before:
//
//	spec.Programs["tcp_recvmsg"]         = kprobe fallback
//	spec.Programs["tcp_recvmsg_tracing"] = unbound fentry template
//
// After:
//
//	spec.Programs["tcp_recvmsg"] = kprobe fallback
//	templates["tcp_recvmsg"]     = fentry template
//
// ExtractTrampolineTemplates does not decide whether fentry works on the
// current kernel or not. It just separates and identifies the preferred
// implementation so attachment code can attempt it later and fall back to the
// kprobe if necessary.
func ExtractTrampolineTemplates(spec *ebpf.CollectionSpec) map[string]*ebpf.ProgramSpec {
	templates := map[string]*ebpf.ProgramSpec{}

	for name, prog := range spec.Programs {
		if prog.Type != ebpf.Tracing || prog.AttachTo != "" ||
			(prog.AttachType != ebpf.AttachTraceFEntry && prog.AttachType != ebpf.AttachTraceFExit) {
			continue
		}

		clean, ok := strings.CutSuffix(name, tracingSuffix)
		if ok && spec.Programs[clean] != nil && spec.Programs[clean].Type == ebpf.Kprobe {
			templates[clean] = prog
			delete(spec.Programs, name)
		}
	}

	return templates
}

// Trampolines holds the specs and data maps only until probe attachment finishes.
type Trampolines struct {
	probes              map[*ebpf.Program]func(string) (io.Closer, error)
	originalCollections []*ebpf.Collection
}

func (t *Trampolines) Close() {
	for _, coll := range t.originalCollections {
		coll.Close()
	}
}

func (t *Trampolines) LoadAndAssign(spec *ebpf.CollectionSpec, objects any, opts *ebpf.CollectionOptions) error {
	templates := ExtractTrampolineTemplates(spec)

	if len(templates) == 0 {
		return ebpfconvenience.LoadAndAssign(spec, objects, opts)
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, *opts)
	if err != nil {
		return err
	}

	t.originalCollections = append(t.originalCollections, coll)
	bMaps := maps.Clone(coll.Maps)
	bProgs := maps.Clone(coll.Programs)

	if t.probes == nil {
		t.probes = map[*ebpf.Program]func(string) (io.Closer, error){}
	}

	unsupported := errors.Is(haveProgramType(ebpf.Tracing), ebpf.ErrNotSupported)

	for name := range templates {
		prog := coll.Programs[name]
		// this assignment is needed to satisfy the bpf2go generated struct, since
		// our macro defines both programs. If it's unsupported then both original name and
		// the _tracing suffixed names get the same kprobe program.
		coll.Programs[name+tracingSuffix] = prog

		if unsupported {
			continue
		}

		t.probes[prog] = func(symbol string) (io.Closer, error) {
			hook, err := tracingSpec(spec, templates, name, symbol)
			if err != nil {
				return nil, err
			}

			return attachTracing(hook, name, bMaps, *opts)
		}
	}

	if err := coll.Assign(objects); err != nil {
		return err
	}

	// As in LoadSpec, exclude unassigned tail-call copies.
	for name := range coll.Programs {
		delete(bProgs, name)
	}

	ebpfconvenience.RecordPrograms(bProgs)

	return nil
}

func (t *Trampolines) Attach(symbol string, program *ebpf.Program, fallback func(string, *ebpf.Program) (io.Closer, error)) (io.Closer, error) {
	attach := t.probes[program]
	if attach == nil {
		return fallback(symbol, program)
	}

	target := symbol
	if strings.HasPrefix(symbol, "sys_") {
		target = syscallPrefix() + symbol
	}

	patches, err := activeLivepatches(kernelProbes.patchDir, target)
	if len(patches) != 0 || (err != nil && !errors.Is(err, os.ErrNotExist)) {
		return fallback(symbol, program)
	}

	link, err := attach(target)

	if err == nil {
		return link, nil
	}

	slog.Debug("trampoline unavailable, falling back to kprobe", "symbol", target, "error", err)
	return fallback(symbol, program)
}

// tracingSpec discovers the root probe complete tail call dependency graph and packages
// it into a separate collection suitable for one tracing attachment.
// We need to do this because the kernel cannot use the original kprobe based tail call, it
// must be of the same fentry/fexit type for things to work.
func tracingSpec(spec *ebpf.CollectionSpec, templates map[string]*ebpf.ProgramSpec, root, symbol string) (*ebpf.CollectionSpec, error) {
	attachmentBundle := &ebpf.CollectionSpec{
		Types:     spec.Types,
		ByteOrder: spec.ByteOrder,
		Maps:      map[string]*ebpf.MapSpec{},
		Programs:  map[string]*ebpf.ProgramSpec{},
	}

	pending := []string{root}

	for len(pending) != 0 {
		name := pending[0]
		pending = pending[1:]

		if attachmentBundle.Programs[name] != nil {
			continue
		}

		p := templates[name]
		if p == nil {
			p = spec.Programs[name]
		}

		if p == nil {
			return nil, fmt.Errorf("missing tail call program %q", name)
		}

		prog := *p
		prog.Type = ebpf.Tracing
		prog.AttachType = templates[root].AttachType
		prog.AttachTo = symbol
		attachmentBundle.Programs[name] = &prog

		for _, ins := range p.Instructions {
			if !ins.IsLoadFromMap() {
				continue
			}

			ref := ins.Reference()
			m := spec.Maps[ref]

			if m == nil || attachmentBundle.Maps[ref] != nil {
				continue
			}

			if m.Type != ebpf.ProgramArray {
				attachmentBundle.Maps[ref] = m
				continue
			}

			table := m.Copy()
			table.Pinning = ebpf.PinNone
			attachmentBundle.Maps[ref] = table

			for _, slot := range table.Contents {
				target, ok := slot.Value.(string)
				if !ok {
					return nil, fmt.Errorf("unexpected target in %s[%v]", ref, slot.Key)
				}
				pending = append(pending, target)
			}
		}
	}

	return attachmentBundle, nil
}

func attachTracing(attachmentBundle *ebpf.CollectionSpec, root string, bMaps map[string]*ebpf.Map, opts ebpf.CollectionOptions) (io.Closer, error) {
	opts.MapReplacements = map[string]*ebpf.Map{}
	for name, m := range attachmentBundle.Maps {
		if m.Type != ebpf.ProgramArray {
			opts.MapReplacements[name] = bMaps[name]
		}
	}

	coll, err := ebpf.NewCollectionWithOptions(attachmentBundle, opts)
	if err != nil {
		return nil, err
	}

	defer coll.Close()

	prog := attachmentBundle.Programs[root]
	l, err := link.AttachTracing(link.TracingOptions{
		Program:    coll.Programs[root],
		AttachType: prog.AttachType,
	})
	if err != nil {
		return nil, err
	}

	slog.Debug("attached BPF trampoline", "symbol", prog.AttachTo, "type", prog.AttachType)
	ebpfconvenience.RecordPrograms(map[string]*ebpf.Program{root: coll.Programs[root]})

	attached := &tracingLink{Link: l}
	for name, m := range coll.Maps {
		if m.Type() == ebpf.ProgramArray {
			attached.tables = append(attached.tables, coll.DetachMap(name))
		}
	}

	return attached, nil
}

type tracingLink struct {
	link.Link
	tables []*ebpf.Map
}

func (l *tracingLink) Close() error {
	err := l.Link.Close()
	for _, table := range l.tables {
		err = errors.Join(err, table.Close())
	}
	return err
}
