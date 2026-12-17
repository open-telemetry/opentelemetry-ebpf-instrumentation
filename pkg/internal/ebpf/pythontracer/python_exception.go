// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pythontracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/pythontracer"

import (
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	cpythonruntime "go.opentelemetry.io/obi/pkg/internal/cpython/runtime"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
)

type pythonExceptionProcess struct {
	service *exec.FileInfo
	links   []io.Closer
}

func (p *Tracer) exceptionsEnabled() bool {
	return p.cfg.ExceptionsEnabled() && p.cfg.Logs.Enabled()
}

// allowExceptions attaches the _PyErr_SetObject probe to each Python process
// that captures exceptions, so other processes sharing libpython never trap.
func (p *Tracer) allowExceptions(pid app.PID, service *exec.FileInfo) {
	if service.SDKLanguage() != svc.InstrumentablePython ||
		!service.ServiceAttrs().Exceptions.Enabled || !service.ServiceAttrs().Exceptions.Python.IsEnabled() {
		return
	}

	p.exceptionsMu.Lock()
	defer p.exceptionsMu.Unlock()
	if p.exceptionProcesses == nil {
		return
	}
	if existing, ok := p.exceptionProcesses[pid]; ok {
		if existing.service == service {
			return
		}
		p.detachExceptionsLocked(pid)
	}

	links, err := p.attachExceptions(pid)
	if err != nil {
		p.log.Debug("Python exception capture unavailable", "pid", pid, "error", err)
		return
	}
	p.exceptionProcesses[pid] = pythonExceptionProcess{service: service, links: links}
}

func (p *Tracer) attachExceptions(pid app.PID) ([]io.Closer, error) {
	if p.bpfObjects.PythonExceptionProcs == nil {
		return nil, errors.New("exception maps are not loaded")
	}
	target, err := p.resolveException(pid)
	if err != nil {
		return nil, err
	}
	defer target.Close()

	if err := p.bpfObjects.PythonExceptionProcs.Put(uint32(pid), pythonExceptionProc(&target.Layout)); err != nil {
		return nil, fmt.Errorf("storing the Python layout: %w", err)
	}
	executable, err := link.OpenExecutable(target.AttachmentPath())
	if err != nil {
		return nil, errors.Join(err, p.bpfObjects.PythonExceptionProcs.Delete(uint32(pid)))
	}

	attached, err := uprobe.Attach(executable, target.AttachmentPath(),
		p.bpfObjects.ObiUprobePythonErrSetObject,
		uprobe.Options{Addresses: []uint64{target.ProbeOffset}, PID: uint32(pid)})
	if err != nil {
		return nil, errors.Join(err, p.bpfObjects.PythonExceptionProcs.Delete(uint32(pid)))
	}
	p.log.Debug("Python exception capture attached", "pid", pid,
		"version", fmt.Sprintf("3.%d", target.Layout.Minor), "offset", fmt.Sprintf("%#x", target.ProbeOffset))
	return []io.Closer{attached}, nil
}

func closePythonExceptionLinks(closers []io.Closer) {
	for _, closer := range closers {
		_ = closer.Close()
	}
}

func (p *Tracer) detachExceptions(pid app.PID) {
	p.exceptionsMu.Lock()
	defer p.exceptionsMu.Unlock()
	p.detachExceptionsLocked(pid)
}

func (p *Tracer) closeExceptions() {
	p.exceptionsMu.Lock()
	defer p.exceptionsMu.Unlock()
	for pid := range p.exceptionProcesses {
		p.detachExceptionsLocked(pid)
	}
	p.exceptionProcesses = nil
}

func (p *Tracer) detachExceptionsLocked(pid app.PID) {
	process, ok := p.exceptionProcesses[pid]
	if !ok {
		return
	}
	closePythonExceptionLinks(process.links)
	_ = p.bpfObjects.PythonExceptionProcs.Delete(uint32(pid))
	delete(p.exceptionProcesses, pid)
}

func pythonExceptionProc(layout *cpythonruntime.ExceptionLayout) BpfPythonExceptionProcT {
	proc := BpfPythonExceptionProcT{
		MainInterp:               layout.MainInterpreter,
		CodeType:                 layout.CodeType,
		UnicodeType:              layout.UnicodeType,
		TupleType:                layout.TupleType,
		StopIteration:            layout.StopIteration,
		StopAsyncIteration:       layout.StopAsyncIteration,
		GeneratorExit:            layout.GeneratorExit,
		LongType:                 layout.LongType,
		BaseExceptionStr:         layout.BaseExceptionStr,
		KeyErrorStr:              layout.KeyErrorStr,
		CodeAdaptive:             layout.CodeAdaptive,
		TypeFlags:                layout.TypeFlags,
		TstateInterp:             layout.TstateInterp,
		TstateFrame:              layout.TstateFrame,
		CframeCurrentFrame:       layout.CFrameCurrentFrame,
		FrameCode:                layout.FrameCode,
		FramePrevious:            layout.FramePrevious,
		FrameInstr:               layout.FrameInstr,
		FrameOwner:               layout.FrameOwner,
		FrameOwnerCstack:         layout.FrameOwnerCStack,
		TupleItems:               layout.TupleItems,
		ExceptionTraceback:       layout.ExceptionTraceback,
		ExceptionContext:         layout.ExceptionContext,
		ExceptionCause:           layout.ExceptionCause,
		ExceptionSuppressContext: layout.ExceptionSuppressContext,
		FrameReadSize:            layout.FrameReadSize,
		FrameObjectFrame:         layout.FrameObjectFrame,
		TstateExcInfo:            layout.TstateExcInfo,
		ErrItemValue:             layout.ErrItemValue,
		ErrItemPrevious:          layout.ErrItemPrevious,
		FrameIsCframe:            boolByte(layout.FrameIsCFrame),
		FrameLastiInt:            boolByte(layout.FrameLastiInt),
		FrameLastiBytes:          boolByte(layout.FrameLastiBytes),
		LongTagged:               boolByte(layout.LongTagged),
	}
	proc.Layout.Minor = layout.Minor
	proc.Layout.CodeFilename = layout.CodeFilename
	proc.Layout.CodeName = layout.CodeName
	proc.Layout.CodeLinetable = layout.CodeLinetable
	proc.Layout.CodeFirstlineno = layout.CodeFirstlineno
	proc.Layout.UnicodeAsciiData = layout.UnicodeASCIIData
	proc.Layout.UnicodeCompactData = layout.UnicodeCompactData
	return proc
}

func boolByte(value bool) uint8 {
	if value {
		return 1
	}
	return 0
}
