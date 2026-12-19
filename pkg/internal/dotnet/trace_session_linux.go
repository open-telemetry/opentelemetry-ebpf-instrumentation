// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/procs"
)

// ErrUnsupportedTracing marks targets whose runtime cannot supply this tracing profile.
var ErrUnsupportedTracing = errors.New("unsupported .NET tracing target")

// These four fields also define the fixed prefix read synchronously by dotnet.c.
const traceProjection = "TraceId=*Activity.TraceId;SpanId=*Activity.SpanId;ParentSpanId=*Activity.ParentSpanId;Id=*Activity.Id"

func encodeTraceSessionStart() ([]byte, error) {
	filters := strings.Join([]string{
		"Microsoft.AspNetCore/Microsoft.AspNetCore.Hosting.HttpRequestIn:-",
		"Microsoft.AspNetCore/Microsoft.AspNetCore.Hosting.HttpRequestIn.Start@Activity1Start:-" + traceProjection + ";Method=Request.Method;Path=Request.Path;Protocol=Request.Protocol;LocalIp=Connection.LocalIpAddress;LocalPort=Connection.LocalPort;RemoteIp=Connection.RemoteIpAddress;RemotePort=Connection.RemotePort",
		"Microsoft.AspNetCore/Microsoft.AspNetCore.Hosting.HttpRequestIn.Stop@Activity1Stop:-" + traceProjection + ";Status=Response.StatusCode;Tags=*Activity.Tags.*Enumerate",
		// .NET 6 checks the base activity name before creating HttpClient activities.
		"HttpHandlerDiagnosticListener/System.Net.Http.HttpRequestOut:-",
		"HttpHandlerDiagnosticListener/System.Net.Http.HttpRequestOut.Start@Activity2Start:-" + traceProjection + ";Method=Request.Method;Uri=Request.RequestUri",
		"HttpHandlerDiagnosticListener/System.Net.Http.HttpRequestOut.Stop@Activity2Stop:-" + traceProjection + ";Status=Response.StatusCode",
		"[AS]Grpc.Net.Client/-Propagate:-TraceId;SpanId;ParentSpanId;Id;DisplayName;Tags=Tags.*Enumerate",
	}, "\n")
	return encodeCollectTracing2(
		eventPipeProvider{name: "Microsoft-Diagnostics-DiagnosticSource", keywords: 0x3, level: 5, arguments: "FilterAndPayloadSpecs=\"" + filters + "\""},
		// TasksFlowActivityIds enables CLR AsyncLocal -> native Activity ID updates.
		eventPipeProvider{name: "System.Threading.Tasks.TplEventSource", keywords: 0x80, level: eventLevelInformational},
	)
}

// CollectTraces owns a tracing session independently of runtime metrics. The
// caller attaches native probes first and must make consume respect ctx.
func CollectTraces(ctx context.Context, process *procs.ProcessHandle, tempDir string, timeout time.Duration, consume func(io.Reader, uint64) error) error {
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target, err := resolveDiagnosticTargetVersions(setup, process, tempDir, 6, 10)
	if err != nil {
		if errors.Is(err, errUnsupportedRuntime) {
			return errors.Join(ErrUnsupportedTracing, err)
		}
		return err
	}
	defer target.directory.Close()
	if (target.info.Architecture != "x64" && target.info.Architecture != "arm64") || target.info.OperatingSystem != "Linux" {
		return errors.Join(ErrUnsupportedTracing, errors.New("CoreCLR tracing requires Linux x64 or arm64"))
	}
	request, err := encodeTraceSessionStart()
	if err != nil {
		return err
	}
	session, err := startEventPipeRequest(setup, target.socketPath, request, "")
	if err != nil {
		return err
	}
	cancel()
	defer session.stream.Close()
	done := make(chan error, 1)
	go func() { done <- consume(session.stream, target.info.PID) }()
	var readErr error
	finished := false
	select {
	case readErr = <-done:
		finished = true
	case <-ctx.Done():
	}
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer stop()
	deadline, _ := cleanup.Deadline()
	_ = session.stream.SetReadDeadline(deadline)
	stopErr := stopEventPipe(cleanup, session)
	if !finished {
		readErr = <-done
	}
	return errors.Join(ctx.Err(), readErr, stopErr)
}
