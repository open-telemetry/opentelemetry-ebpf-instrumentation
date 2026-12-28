// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

// padGenAIBenchmarkBody fills the %s of template with copies of unit until the
// body is about size bytes long.
func padGenAIBenchmarkBody(template, unit string, size int) string {
	n := (size - len(template) + len("%s")) / len(unit)
	return fmt.Sprintf(template, strings.Repeat(unit, max(n, 0)))
}

// truncatedBody returns its bytes and then io.ErrUnexpectedEOF, as a body
// shorter than its Content-Length does.
type truncatedBody struct{ r strings.Reader }

func (t *truncatedBody) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (t *truncatedBody) Close() error { return nil }

func BenchmarkGenAISpan(b *testing.B) {
	require.False(b, slog.Default().Enabled(context.Background(), slog.LevelDebug),
		"debug logging must be off: the benchmark measures the production default")

	const text, vector = "lorem ipsum ", "0.0123456789,"

	providers := []struct {
		name, host, target, header        string
		requestTemplate, responseTemplate string
		responseUnit                      string
		span                              func(*request.Span, *http.Request, *http.Response) (request.Span, bool)
	}{
		{
			name: "openai", host: "api.openai.com", target: "/v1/chat/completions", header: "Openai-Version",
			requestTemplate:  `{"messages":[{"role":"user","content":"%s"}],"model":"gpt-4o-mini"}`,
			responseTemplate: `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"%s"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`,
			responseUnit:     text,
			span:             OpenAISpan,
		},
		{
			name: "anthropic", host: "api.anthropic.com", target: "/v1/messages", header: "Anthropic-Organization-Id",
			requestTemplate:  `{"messages":[{"role":"user","content":"%s"}],"model":"claude-sonnet-4-6","max_tokens":128}`,
			responseTemplate: `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"%s"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`,
			responseUnit:     text,
			span:             AnthropicSpan,
		},
		{
			name: "embedding", host: "api.voyageai.com", target: "/v1/embeddings",
			requestTemplate:  `{"model":"voyage-3","input":["%s"]}`,
			responseTemplate: `{"object":"list","data":[{"object":"embedding","embedding":[%s0.5],"index":0}],"model":"voyage-3","usage":{"total_tokens":1}}`,
			responseUnit:     vector,
			span:             EmbeddingSpan,
		},
	}

	sizes := []struct {
		name      string
		bytes     int
		truncated bool
	}{
		{name: "1KiB", bytes: 1 << 10},
		{name: "16KiB", bytes: 16 << 10},
		{name: "256KiB", bytes: 256 << 10},
		{name: "16KiB-truncated", bytes: 16 << 10, truncated: true},
	}

	for _, p := range providers {
		for _, s := range sizes {
			b.Run(p.name+"/"+s.name, func(b *testing.B) {
				requestBody := padGenAIBenchmarkBody(p.requestTemplate, text, s.bytes)
				responseBody := padGenAIBenchmarkBody(p.responseTemplate, p.responseUnit, s.bytes)
				req, resp := newGenAIHTTP1BenchmarkExchange(b, p.target, requestBody, responseBody)
				req.Host = p.host
				if p.header != "" {
					resp.Header.Set(p.header, "1")
				}
				base := request.Span{Type: request.EventTypeHTTPClient, Method: http.MethodPost, Path: p.target}

				b.ReportAllocs()

				var ok bool
				var truncatedRequest, truncatedResponse truncatedBody
				for b.Loop() {
					if s.truncated {
						truncatedRequest.r.Reset(requestBody)
						truncatedResponse.r.Reset(responseBody)
						req.Body, resp.Body = &truncatedRequest, &truncatedResponse
					}
					span := base
					_, ok = p.span(&span, req, resp)
				}

				require.True(b, ok)
			})
		}
	}
}
