// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen

import (
	"encoding/json"
	"math"
	"strconv"
	"testing"

	expirable2 "github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	trace2 "go.opentelemetry.io/otel/trace"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	obiconv "go.opentelemetry.io/obi/pkg/internal/semconv"
	"go.opentelemetry.io/obi/pkg/metadata"
)

func TestAcceptSpanUsesEventInstrumentation(t *testing.T) {
	selection := instrumentations.NewInstrumentationSelection([]instrumentations.Instrumentation{
		instrumentations.InstrumentationHTTP,
		instrumentations.InstrumentationSQL,
		instrumentations.InstrumentationGPU,
	})

	tests := []struct {
		eventType request.EventType
		accepted  bool
	}{
		{eventType: request.EventTypeHTTP, accepted: true},
		{eventType: request.EventTypeHTTPClient, accepted: true},
		{eventType: request.EventTypeSQLClient, accepted: true},
		{eventType: request.EventTypeRedisClient, accepted: false},
		{eventType: request.EventTypeManualSpan, accepted: true},
		{eventType: request.EventTypeFailedConnect, accepted: true},
		{eventType: request.EventTypeGPUCudaKernelLaunch, accepted: false},
		{eventType: request.EventTypeGPUCudaGraphLaunch, accepted: false},
		{eventType: request.EventTypeGPUCudaMalloc, accepted: false},
		{eventType: request.EventTypeGPUCudaMemcpy, accepted: false},
		{eventType: request.EventTypeProcessAlive, accepted: false},
		{eventType: request.EventType(255), accepted: false},
	}

	for _, test := range tests {
		span := request.Span{Type: test.eventType}
		assert.Equal(t, test.accepted, acceptSpan(selection, &span), test.eventType)
	}
}

func TestTraceAttributesSelector_DNSQuestionName(t *testing.T) {
	span := &request.Span{
		Type:   request.EventTypeDNS,
		Method: "A",
		Path:   "example.com",
	}

	// When optionalAttrs is empty, DNSQuestionName is not emitted
	emptyAttrs := TraceAttributesSelector(span, map[attr.Name]struct{}{})
	assert.NotEmpty(t, emptyAttrs)
	assert.NotContains(t, emptyAttrs, semconv.DNSQuestionName("example.com"))

	// With default config (no explicit user selection), DNSQuestionName defaults
	// to true for traces, so it should be present in the selected attributes.
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)
	assert.Contains(t, defaultAttrs, attr.DNSQuestionName)

	optInAttrs := TraceAttributesSelector(span, defaultAttrs)
	assert.Contains(t, optInAttrs, semconv.DNSQuestionName("example.com"))
}

func TestTraceAttributesSelector_DNSAnswers(t *testing.T) {
	dnsSpan := func(statement string) *request.Span {
		return &request.Span{
			Type:      request.EventTypeDNS,
			Method:    "A",
			Path:      "example.com",
			Statement: statement,
		}
	}

	t.Run("emitted as a string array", func(t *testing.T) {
		attrs := TraceAttributesSelector(dnsSpan("10.0.0.1,10.0.0.2"), map[attr.Name]struct{}{})
		assert.Contains(t, attrs, attribute.StringSlice(string(attr.DNSAnswers), []string{"10.0.0.1", "10.0.0.2"}))
	})

	t.Run("single answer is still an array", func(t *testing.T) {
		attrs := TraceAttributesSelector(dnsSpan("10.0.0.1"), map[attr.Name]struct{}{})
		assert.Contains(t, attrs, attribute.StringSlice(string(attr.DNSAnswers), []string{"10.0.0.1"}))
	})

	t.Run("omitted when the lookup resolved nothing", func(t *testing.T) {
		attrs := TraceAttributesSelector(dnsSpan(""), map[attr.Name]struct{}{})
		for _, kv := range attrs {
			assert.NotEqual(t, attr.DNSAnswers, attr.Name(kv.Key))
		}
	})
}

func TestTraceAttributesSelector_GraphQLDocumentSelection(t *testing.T) {
	const document = `mutation ChangeEmail { updateUser(email: "secret@example.com") { id } }`

	span := &request.Span{
		Type:    request.EventTypeHTTP,
		SubType: request.HTTPSubtypeGraphQL,
		Method:  "POST",
		Path:    "/graphql",
		Status:  200,
		GraphQL: &request.GraphQL{
			Document:      document,
			OperationName: "ChangeEmail",
			OperationType: "mutation",
		},
	}

	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)
	assert.NotContains(t, defaultAttrs, attr.GraphQLDocument)

	defaultSelected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
	_, ok := defaultSelected.Get(string(semconv.GraphQLDocumentKey))
	assert.False(t, ok)

	operationName, ok := defaultSelected.Get(string(semconv.GraphQLOperationNameKey))
	require.True(t, ok)
	assert.Equal(t, "ChangeEmail", operationName.Str())

	operationType, ok := defaultSelected.Get(string(semconv.GraphQLOperationTypeKey))
	require.True(t, ok)
	assert.Equal(t, "mutation", operationType.Str())

	optInAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{
		SelectionCfg: attributes.Selection{
			attributes.Traces.Section: attributes.InclusionLists{
				Include: []string{string(attr.GraphQLDocument)},
			},
		},
	})
	require.NoError(t, err)
	assert.Contains(t, optInAttrs, attr.GraphQLDocument)

	optInSelected := AttrsToMap(TraceAttributesSelector(span, optInAttrs))
	selectedDocument, ok := optInSelected.Get(string(semconv.GraphQLDocumentKey))
	require.True(t, ok)
	assert.Equal(t, document, selectedDocument.Str())
}

func TestTraceAttributesSelector_MCPToolCallPayloadSelection(t *testing.T) {
	span := &request.Span{
		Type:    request.EventTypeHTTP,
		SubType: request.HTTPSubtypeMCP,
		GenAI: &request.GenAI{
			MCP: &request.MCPCall{
				Method:            "tools/call",
				ToolName:          "read_secret",
				ToolCallArguments: `{"path":"/etc/secrets/api_key"}`,
				ToolCallResult:    `[{"type":"text","text":"api_key=SECRET123"}]`,
			},
		},
	}

	inputOutputAttrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{
		attr.GenAIInput:  {},
		attr.GenAIOutput: {},
	}))
	_, ok := inputOutputAttrs.Get(string(attr.GenAIToolCallArguments))
	assert.False(t, ok)
	_, ok = inputOutputAttrs.Get(string(attr.GenAIToolCallResult))
	assert.False(t, ok)

	toolCallAttrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{
		attr.GenAIToolCallArguments: {},
		attr.GenAIToolCallResult:    {},
	}))
	arguments, ok := toolCallAttrs.Get(string(attr.GenAIToolCallArguments))
	require.True(t, ok)
	assert.JSONEq(t, `{"path":"/etc/secrets/api_key"}`, arguments.Str())
	result, ok := toolCallAttrs.Get(string(attr.GenAIToolCallResult))
	require.True(t, ok)
	assert.JSONEq(t, `[{"type":"text","text":"api_key=SECRET123"}]`, result.Str())
}

func TestHTTPClientSpanURLQueryCompatibility(t *testing.T) {
	span := &request.Span{
		Type: request.EventTypeHTTPClient, Method: "GET", Path: "/search",
		FullPath: "/search?q=otel&token=secret", Statement: "https;example.com", Host: "example.com", HostPort: 443,
	}
	for _, excluded := range []bool{false, true} {
		cfg := &attributes.SelectorConfig{}
		if excluded {
			cfg.SelectionCfg = attributes.Selection{"traces": {Exclude: []string{"url.query"}}}
		}
		attrs, err := UserSelectedAttributes(cfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, attrs, attributes.DefaultSensitiveQueryParams...))
		query, exists := selected.Get("url.query")
		require.Equal(t, !excluded, exists)
		if exists {
			assert.Contains(t, query.Str(), "q=otel")
			assert.NotContains(t, query.Str(), "secret")
		}
		full, exists := selected.Get("url.full")
		require.True(t, exists)
		assert.NotContains(t, full.Str(), "secret")
	}
}

func TestHTTPServerSpanURLQuery(t *testing.T) {
	optInCfg := &attributes.SelectorConfig{
		SelectionCfg: attributes.Selection{
			attributes.Traces.Section: attributes.InclusionLists{
				Include: []string{string(attr.HTTPUrlQuery)},
			},
		},
	}

	t.Run("url.query present by default", func(t *testing.T) {
		// url.query is Conditionally Required per OTel semconv, so it is on by default.
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", FullPath: "/?cmd=BLABLA", Status: 200}
		defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
		val, ok := selected.Get("url.query")
		require.True(t, ok)
		assert.Equal(t, "cmd=BLABLA", val.Str())
	})

	t.Run("url.query absent when no query string", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/health", FullPath: "/health", Status: 200}
		defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
		_, ok := selected.Get("url.query")
		assert.False(t, ok)
	})

	t.Run("sensitive key redacted in url.query", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", FullPath: "/?cmd=OBIWANKENOBI&signature=abc123", Status: 200}
		optInAttrs, err := UserSelectedAttributes(optInCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, optInAttrs, "signature"))
		val, ok := selected.Get("url.query")
		require.True(t, ok)
		assert.Equal(t, "cmd=OBIWANKENOBI&signature=REDACTED", val.Str())
	})

	t.Run("sensitive key also scrubbed from url.full on client span", func(t *testing.T) {
		// url.full is a client-span attribute; server spans use url.path instead.
		span := &request.Span{
			Type: request.EventTypeHTTPClient, Method: "GET", Path: "/", FullPath: "/?cmd=OBIWANKENOBI&sig=abc123",
			Host: "example.com", HostPort: 80, Status: 200,
		}
		optInAttrs, err := UserSelectedAttributes(optInCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, optInAttrs, "sig"))
		val, ok := selected.Get("url.full")
		require.True(t, ok)
		assert.Contains(t, val.Str(), "cmd=OBIWANKENOBI")
		assert.Contains(t, val.Str(), "sig=REDACTED")
		assert.NotContains(t, val.Str(), "abc123")
	})

	t.Run("legacy AWS signed URL keys redacted by default list", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", FullPath: "/?AWSAccessKeyId=AKID&Signature=secret&SecurityToken=session&cmd=ok", Status: 200}
		optInAttrs, err := UserSelectedAttributes(optInCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, optInAttrs, attributes.DefaultSensitiveQueryParams...))
		val, ok := selected.Get("url.query")
		require.True(t, ok)
		assert.Equal(t, "AWSAccessKeyId=REDACTED&Signature=REDACTED&SecurityToken=REDACTED&cmd=ok", val.Str())
	})

	t.Run("no redaction when no sensitive params passed to TraceAttributesSelector", func(t *testing.T) {
		// TraceAttributesSelector is the single-span public API; callers must pass
		// sensitive params explicitly. The default list flows through GroupSpans via
		// SensitiveQueryParams in DefaultConfig.
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", FullPath: "/?sig=abc123", Status: 200}
		optInAttrs, err := UserSelectedAttributes(optInCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, optInAttrs))
		val, ok := selected.Get("url.query")
		require.True(t, ok)
		assert.Equal(t, "sig=abc123", val.Str())
	})

	t.Run("url.query suppressed when explicitly excluded", func(t *testing.T) {
		// Operators can opt out of url.query via:
		//   attributes.select.traces.exclude: [url.query]
		excludeCfg := &attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.Traces.Section: attributes.InclusionLists{
					Exclude: []string{string(attr.HTTPUrlQuery)},
				},
			},
		}
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", FullPath: "/?cmd=BLABLA", Status: 200}
		excludeAttrs, err := UserSelectedAttributes(excludeCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, excludeAttrs))
		_, ok := selected.Get("url.query")
		assert.False(t, ok, "url.query should be absent when explicitly excluded")
	})

	t.Run("url.full keeps scrubbed query even when url.query is excluded", func(t *testing.T) {
		excludeCfg := &attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.Traces.Section: attributes.InclusionLists{
					Exclude: []string{string(attr.HTTPUrlQuery)},
				},
			},
		}
		span := &request.Span{
			Type: request.EventTypeHTTPClient, Method: "GET", Path: "/", FullPath: "/?cmd=BLABLA&sig=secret",
			Host: "example.com", HostPort: 80, Status: 200,
		}
		excludeAttrs, err := UserSelectedAttributes(excludeCfg)
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, excludeAttrs, "sig"))
		_, ok := selected.Get("url.query")
		assert.False(t, ok, "url.query should be absent when excluded")
		urlFull, ok := selected.Get("url.full")
		require.True(t, ok, "url.full should be present")
		assert.Contains(t, urlFull.Str(), "cmd=BLABLA")
		assert.Contains(t, urlFull.Str(), "sig=REDACTED")
		assert.NotContains(t, urlFull.Str(), "secret")
	})

	t.Run("url.path omitted when path is unobservable", func(t *testing.T) {
		// FastCGI spans with no REQUEST_URI (truncated buffer or older nginx config)
		// produce Path="". OTel semconv says omit the attribute rather than emit "".
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "", FullPath: "", Status: 200}
		defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
		_, ok := selected.Get("url.path")
		assert.False(t, ok, "url.path must be omitted when path is unobservable")
	})

	t.Run("url.query absent when FullPath is empty", func(t *testing.T) {
		// Same truncation scenario: FullPath="" means there is no query string to emit.
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "", FullPath: "", Status: 200}
		defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
		require.NoError(t, err)
		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
		_, ok := selected.Get("url.query")
		assert.False(t, ok, "url.query must be absent when FullPath is empty")
	})
}

func TestHTTPRequestMethodClampedWhenEmpty(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)

	for _, tt := range []struct {
		name      string
		spanType  request.EventType
		method    string
		wantValue string
		wantOK    bool
	}{
		{name: "server span with known method", spanType: request.EventTypeHTTP, method: "GET", wantValue: "GET", wantOK: true},
		{name: "server span with empty method", spanType: request.EventTypeHTTP, method: "", wantValue: request.HTTPMethodOther, wantOK: true},
		{name: "client span with known method", spanType: request.EventTypeHTTPClient, method: "GET", wantValue: "GET", wantOK: true},
		{name: "client span with empty method", spanType: request.EventTypeHTTPClient, method: "", wantValue: request.HTTPMethodOther, wantOK: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			span := &request.Span{Type: tt.spanType, Method: tt.method, Path: "/", Host: "example.com", HostPort: 80, Status: 200}
			selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
			val, ok := selected.Get("http.request.method")
			assert.Equal(t, tt.wantOK, ok, "http.request.method is required, so it is always present")
			if tt.wantOK {
				assert.Equal(t, tt.wantValue, val.Str())
			}
		})
	}
}

func TestTraceAttributesSelector_OpenAICompatible(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)

	t.Run("chat completions with configured provider", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAICompatible,
			GenAI: &request.GenAI{
				OpenAICompatible: &request.VendorOpenAI{
					ID:            "chatcmpl-gw-001",
					OperationName: request.ChatOperationName,
					ResponseModel: "gpt-4o-mini-2024-07-18",
					ProviderName:  "litellm",
					Request: request.OpenAIInput{
						Model: "gpt-4o-mini",
					},
					Usage: request.OpenAIUsage{
						PromptTokens:     request.NewTokenCount(10),
						CompletionTokens: request.NewTokenCount(8),
						TotalTokens:      request.NewTokenCount(18),
					},
					Choices: []byte(`[{"index":0,"message":{"role":"assistant","content":"Hello!"},"finish_reason":"stop"}]`),
				},
			},
		}

		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))

		provider, ok := selected.Get("gen_ai.provider.name")
		require.True(t, ok)
		assert.Equal(t, "litellm", provider.Str())

		opName, ok := selected.Get("gen_ai.operation.name")
		require.True(t, ok)
		assert.Equal(t, request.ChatOperationName, opName.Str())

		respModel, ok := selected.Get("gen_ai.response.model")
		require.True(t, ok)
		assert.Equal(t, "gpt-4o-mini-2024-07-18", respModel.Str())

		inputTokens, ok := selected.Get("gen_ai.usage.input_tokens")
		require.True(t, ok)
		assert.Equal(t, int64(10), inputTokens.Int())

		outputTokens, ok := selected.Get("gen_ai.usage.output_tokens")
		require.True(t, ok)
		assert.Equal(t, int64(8), outputTokens.Int())

		// openai.* attributes must NOT be present for OpenAI-compatible spans
		_, ok = selected.Get("openai.request.service_tier")
		assert.False(t, ok, "openai.request.service_tier should not be present")
		_, ok = selected.Get("openai.response.service_tier")
		assert.False(t, ok, "openai.response.service_tier should not be present")
		_, ok = selected.Get("openai.response.system_fingerprint")
		assert.False(t, ok, "openai.response.system_fingerprint should not be present")
		_, ok = selected.Get("openai.api.type")
		assert.False(t, ok, "openai.api.type should not be present")
	})

	t.Run("empty provider falls back to custom", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAICompatible,
			GenAI: &request.GenAI{
				OpenAICompatible: &request.VendorOpenAI{
					OperationName: request.ChatOperationName,
					Request: request.OpenAIInput{
						Model: "gpt-4o-mini",
					},
				},
			},
		}

		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))

		provider, ok := selected.Get("gen_ai.provider.name")
		require.True(t, ok)
		assert.Equal(t, "custom", provider.Str())
	})

	t.Run("embeddings with dimensions", func(t *testing.T) {
		// NOTE: OperationName is set manually here because this test verifies
		// the tracesgen attribute emission logic (gen_ai.embeddings.dimension.count,
		// gen_ai.operation.name, etc.), not the HTTP response parsing path.
		// In production, OpenAICompatibleSpan derives OperationName from the URL
		// path (/v1/embeddings -> request.EmbeddingOperationName).
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAICompatible,
			GenAI: &request.GenAI{
				OpenAICompatible: &request.VendorOpenAI{
					OperationName: request.EmbeddingOperationName,
					ResponseModel: "text-embedding-3-small",
					ProviderName:  "litellm",
					Request: request.OpenAIInput{
						Model:      "text-embedding-3-small",
						Dimensions: 256,
					},
					Usage: request.OpenAIUsage{
						PromptTokens: request.NewTokenCount(5),
						TotalTokens:  request.NewTokenCount(5),
					},
					Data: []byte(`[{"object":"embedding","embedding":[0.1,0.2],"index":0}]`),
				},
			},
		}

		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))

		dims, ok := selected.Get("gen_ai.embeddings.dimension.count")
		require.True(t, ok)
		assert.Equal(t, int64(256), dims.Int())

		opName, ok := selected.Get("gen_ai.operation.name")
		require.True(t, ok)
		assert.Equal(t, request.EmbeddingOperationName, opName.Str())
	})

	t.Run("text completions operation name", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAICompatible,
			GenAI: &request.GenAI{
				OpenAICompatible: &request.VendorOpenAI{
					OperationName: request.CompletionOperationName,
					ProviderName:  "litellm",
					Request: request.OpenAIInput{
						Model: "gpt-3.5-turbo-instruct",
					},
				},
			},
		}

		selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))

		opName, ok := selected.Get("gen_ai.operation.name")
		require.True(t, ok)
		assert.Equal(t, request.CompletionOperationName, opName.Str())
	})
}

func TestGenAIResponseErrorStatusMessage(t *testing.T) {
	const rawMessage = "  api_key=sk-secret\nprompt=\"private input\" account=acct_123 🧪  "

	tests := []struct {
		name      string
		subType   int
		genAI     *request.GenAI
		errorType string
	}{
		{
			name:    "OpenAI",
			subType: request.HTTPSubtypeOpenAI,
			genAI: &request.GenAI{OpenAI: &request.VendorOpenAI{
				Error: request.OpenAIError{Type: "rate_limit_error", Message: rawMessage},
			}},
			errorType: "rate_limit_error",
		},
		{
			name:    "OpenAI compatible",
			subType: request.HTTPSubtypeOpenAICompatible,
			genAI: &request.GenAI{OpenAICompatible: &request.VendorOpenAI{
				Error: request.OpenAIError{Type: "gateway_error", Message: rawMessage},
			}},
			errorType: "gateway_error",
		},
		{
			name:    "Anthropic",
			subType: request.HTTPSubtypeAnthropic,
			genAI: &request.GenAI{Anthropic: &request.VendorAnthropic{
				Output: request.AnthropicResponse{
					Error: &request.AnthropicError{Type: "authentication_error", Message: rawMessage},
				},
			}},
			errorType: "authentication_error",
		},
		{
			name:    "Gemini",
			subType: request.HTTPSubtypeGemini,
			genAI: &request.GenAI{Gemini: &request.VendorGemini{
				Output: request.GeminiResponse{
					Error: &request.GeminiError{Status: "PERMISSION_DENIED", Message: rawMessage},
				},
			}},
			errorType: "PERMISSION_DENIED",
		},
		{
			name:    "Qwen",
			subType: request.HTTPSubtypeQwen,
			genAI: &request.GenAI{Qwen: &request.VendorOpenAI{
				Error: request.OpenAIError{Type: "invalid_request_error", Message: rawMessage},
			}},
			errorType: "invalid_request_error",
		},
		{
			name:    "AWS Bedrock",
			subType: request.HTTPSubtypeAWSBedrock,
			genAI: &request.GenAI{Bedrock: &request.VendorBedrock{
				Output: request.BedrockResponse{
					ErrorType:    "ValidationException",
					ErrorMessage: rawMessage,
				},
			}},
			errorType: "ValidationException",
		},
		{
			name:    "Rerank",
			subType: request.HTTPSubtypeRerank,
			genAI: &request.GenAI{Rerank: &request.VendorRerank{
				Output: request.RerankResponse{
					Error: &request.RerankError{Type: "invalid_request", Message: rawMessage},
				},
			}},
			errorType: "invalid_request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			span := &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: tt.subType,
				Method:  "POST",
				Status:  429,
				GenAI:   tt.genAI,
			}

			defaultSpan := generateSingleTraceSpan(t, span, defaultTraceAttrs(t))
			assert.Equal(t, ptrace.StatusCodeError, defaultSpan.Status().Code())
			assert.Empty(t, defaultSpan.Status().Message())
			assertSpanStringAttribute(t, defaultSpan, semconv.ErrorTypeKey, tt.errorType)
			assertSpanAttributeAbsent(t, defaultSpan, string(attr.GenAIResponseError))
			assertSpanAttributeAbsent(t, defaultSpan, "error.message")

			selectedSpan := generateSingleTraceSpan(t, span, map[attr.Name]struct{}{
				attr.GenAIResponseError: {},
				attr.ErrorType:          {},
			})
			assert.Equal(t, ptrace.StatusCodeError, selectedSpan.Status().Code())
			assert.Equal(t, rawMessage, selectedSpan.Status().Message())
			assertSpanStringAttribute(t, selectedSpan, semconv.ErrorTypeKey, tt.errorType)
			assertSpanAttributeAbsent(t, selectedSpan, string(attr.GenAIResponseError))
			assertSpanAttributeAbsent(t, selectedSpan, "error.message")
		})
	}
}

func TestGenAIResponseErrorSelectionToStatusMessage(t *testing.T) {
	const rawMessage = "provider request failed"

	tests := []struct {
		name     string
		include  []string
		expected string
	}{
		{
			name: "default",
		},
		{
			name:    "all attributes wildcard",
			include: []string{"*"},
		},
		{
			name:    "GenAI wildcard",
			include: []string{"gen_ai.*"},
		},
		{
			name:     "exact name",
			include:  []string{"gen_ai.response.error"},
			expected: rawMessage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &attributes.SelectorConfig{}
			if tt.include != nil {
				cfg.SelectionCfg = attributes.Selection{
					attributes.Traces.Section: attributes.InclusionLists{
						Include: tt.include,
					},
				}
			}
			selectedAttrs, err := UserSelectedAttributes(cfg)
			require.NoError(t, err)

			span := request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeOpenAI,
				Method:  "POST",
				Status:  429,
				GenAI: &request.GenAI{OpenAI: &request.VendorOpenAI{
					Error: request.OpenAIError{
						Type:    "rate_limit_error",
						Message: rawMessage,
					},
				}},
			}
			sampler := &recordingSampler{}
			groups := GroupSpans(
				t.Context(),
				[]request.Span{span},
				selectedAttrs,
				sampler,
				instrumentations.NewInstrumentationSelection(
					[]instrumentations.Instrumentation{instrumentations.InstrumentationALL},
				),
			)
			group := groups[span.Service.UID]
			require.Len(t, group, 1)
			assertAttributeKeyAbsent(t, sampler.attributes, string(attr.GenAIResponseError))
			assertAttributeKeyAbsent(t, sampler.attributes, string(genAIResponseErrorControlKey))
			assertAttributeKeyAbsent(t, group[0].Attributes, string(attr.GenAIResponseError))

			exported := generateTraceSpan(t, group[0])
			assert.Equal(t, ptrace.StatusCodeError, exported.Status().Code())
			assert.Equal(t, tt.expected, exported.Status().Message())
			assertSpanAttributeAbsent(t, exported, string(attr.GenAIResponseError))
			assertSpanAttributeAbsent(t, exported, string(genAIResponseErrorControlKey))
		})
	}
}

func TestGenAIResponseErrorStatusMessageEdgeCases(t *testing.T) {
	t.Run("empty provider message", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAI,
			Method:  "POST",
			Status:  429,
			GenAI: &request.GenAI{OpenAI: &request.VendorOpenAI{
				Error: request.OpenAIError{Type: "rate_limit_error"},
			}},
		}

		exported := generateSingleTraceSpan(t, span, map[attr.Name]struct{}{
			attr.GenAIResponseError: {},
		})
		assert.Equal(t, ptrace.StatusCodeError, exported.Status().Code())
		assert.Empty(t, exported.Status().Message())
		assertSpanAttributeAbsent(t, exported, string(attr.GenAIResponseError))
	})

	t.Run("non-error status", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeOpenAI,
			Method:  "POST",
			Status:  200,
			GenAI: &request.GenAI{OpenAI: &request.VendorOpenAI{
				Error: request.OpenAIError{Message: "message without an error"},
			}},
		}

		exported := generateSingleTraceSpan(t, span, map[attr.Name]struct{}{
			attr.GenAIResponseError: {},
		})
		assert.Equal(t, ptrace.StatusCodeUnset, exported.Status().Code())
		assert.Empty(t, exported.Status().Message())
		assertSpanAttributeAbsent(t, exported, string(attr.GenAIResponseError))
	})
}

func TestGenAIResponseErrorPreservesProtocolStatusMessages(t *testing.T) {
	tests := []struct {
		name    string
		span    *request.Span
		message string
	}{
		{
			name: "JSON-RPC",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeJSONRPC,
				Method:  "POST",
				Status:  200,
				JSONRPC: &request.JSONRPC{
					ErrorCode:    -32600,
					ErrorMessage: "Invalid Request",
				},
			},
			message: "Invalid Request",
		},
		{
			name: "MCP",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeMCP,
				Method:  "POST",
				Status:  200,
				GenAI: &request.GenAI{MCP: &request.MCPCall{
					ErrorCode:    -32602,
					ErrorMessage: "Unknown tool",
				}},
			},
			message: "Unknown tool",
		},
		{
			name: "JSON-RPC without native message",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeJSONRPC,
				Method:  "POST",
				Status:  200,
				JSONRPC: &request.JSONRPC{
					ErrorCode: -32600,
				},
			},
		},
		{
			name: "MCP without native message",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeMCP,
				Method:  "POST",
				Status:  200,
				GenAI: &request.GenAI{MCP: &request.MCPCall{
					ErrorCode: -32602,
				}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exported := generateSingleTraceSpan(t, tt.span, map[attr.Name]struct{}{
				attr.GenAIResponseError: {},
				attr.ErrorType:          {},
			})
			assert.Equal(t, ptrace.StatusCodeError, exported.Status().Code())
			assert.Equal(t, tt.message, exported.Status().Message())
			assertSpanAttributeAbsent(t, exported, string(attr.GenAIResponseError))
		})
	}
}

func TestGenAIResponseErrorAttributeCollision(t *testing.T) {
	const ordinaryValue = "ordinary application attribute"

	tests := []struct {
		name string
		span *request.Span
	}{
		{
			name: "manual span",
			span: &request.Span{
				Type:   request.EventTypeManualSpan,
				Method: "manual",
				Status: int(codes.Error),
			},
		},
		{
			name: "MCP without native message",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeMCP,
				Method:  "POST",
				Status:  200,
				GenAI: &request.GenAI{MCP: &request.MCPCall{
					ErrorCode: -32602,
				}},
			},
		},
		{
			name: "supported provider without selection metadata",
			span: &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeOpenAI,
				Method:  "POST",
				Status:  429,
				GenAI: &request.GenAI{OpenAI: &request.VendorOpenAI{
					Error: request.OpenAIError{Message: ordinaryValue},
				}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exported := generateTraceSpan(t, TraceSpanAndAttributes{
				Span: tt.span,
				Attributes: []attribute.KeyValue{
					attribute.String(string(attr.GenAIResponseError), ordinaryValue),
				},
			})
			assert.Equal(t, ptrace.StatusCodeError, exported.Status().Code())
			assert.Empty(t, exported.Status().Message())
			assertSpanStringAttribute(
				t,
				exported,
				attribute.Key(attr.GenAIResponseError),
				ordinaryValue,
			)
		})
	}
}

func TestGroupSpansSamplingFollowsParentDecision(t *testing.T) {
	traceID := trace2.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	parentSpanID := trace2.SpanID{1, 2, 3, 4, 5, 6, 7, 8}

	tests := []struct {
		name              string
		sampler           sdktrace.Sampler
		parentSpanID      trace2.SpanID
		parentConditional bool
		traceFlags        uint8
		sampled           bool
	}{
		{
			name:         "parent based drops a span whose parent is not sampled",
			sampler:      sdktrace.ParentBased(sdktrace.AlwaysSample()),
			parentSpanID: parentSpanID,
			traceFlags:   0,
			sampled:      false,
		},
		{
			name:         "parent based keeps a span whose parent is sampled",
			sampler:      sdktrace.ParentBased(sdktrace.AlwaysSample()),
			parentSpanID: parentSpanID,
			traceFlags:   1,
			sampled:      true,
		},
		{
			name:         "parent based keeps a root span regardless of its flags",
			sampler:      sdktrace.ParentBased(sdktrace.AlwaysSample()),
			parentSpanID: trace2.SpanID{},
			traceFlags:   0,
			sampled:      true,
		},
		{
			name:         "parent based keeps a span whose parent is sampled over its root sampler",
			sampler:      sdktrace.ParentBased(sdktrace.TraceIDRatioBased(0)),
			parentSpanID: parentSpanID,
			traceFlags:   1,
			sampled:      true,
		},
		{
			name:         "parent based applies its root sampler to a root span",
			sampler:      sdktrace.ParentBased(sdktrace.TraceIDRatioBased(0)),
			parentSpanID: trace2.SpanID{},
			traceFlags:   1,
			sampled:      false,
		},
		{
			name:         "a sampler that is not parent based ignores the parent",
			sampler:      sdktrace.AlwaysSample(),
			parentSpanID: parentSpanID,
			traceFlags:   0,
			sampled:      true,
		},
		{
			name:              "parent based drops a span whose detached conditional parent is not sampled",
			sampler:           sdktrace.ParentBased(sdktrace.AlwaysSample()),
			parentSpanID:      trace2.SpanID{},
			parentConditional: true,
			traceFlags:        0,
			sampled:           false,
		},
		{
			name:              "parent based keeps a span whose detached conditional parent is sampled over its root sampler",
			sampler:           sdktrace.ParentBased(sdktrace.TraceIDRatioBased(0)),
			parentSpanID:      trace2.SpanID{},
			parentConditional: true,
			traceFlags:        1,
			sampled:           true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			span := request.Span{
				Type:              request.EventTypeHTTP,
				Method:            "GET",
				Path:              "/",
				TraceID:           traceID,
				SpanID:            trace2.SpanID{8, 7, 6, 5, 4, 3, 2, 1},
				ParentSpanID:      tt.parentSpanID,
				ParentConditional: tt.parentConditional,
				TraceFlags:        tt.traceFlags,
			}

			groups := GroupSpans(
				t.Context(),
				[]request.Span{span},
				map[attr.Name]struct{}{},
				tt.sampler,
				instrumentations.NewInstrumentationSelection(
					[]instrumentations.Instrumentation{instrumentations.InstrumentationALL},
				),
			)

			if tt.sampled {
				assert.Len(t, groups[span.Service.UID], 1)
			} else {
				assert.Empty(t, groups[span.Service.UID])
			}
		})
	}
}

type recordingSampler struct {
	attributes []attribute.KeyValue
}

func (s *recordingSampler) ShouldSample(parameters sdktrace.SamplingParameters) sdktrace.SamplingResult {
	s.attributes = append([]attribute.KeyValue(nil), parameters.Attributes...)
	return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample}
}

func (*recordingSampler) Description() string {
	return "recording sampler"
}

func TestMCPGenAIOperationNameOnlyForToolCalls(t *testing.T) {
	tests := []struct {
		method string
		want   string
	}{
		{method: "tools/call", want: "execute_tool"},
		{method: "tools/list"},
		{method: "initialize"},
		{method: "resources/read"},
		{method: "prompts/get"},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			exported := generateSingleTraceSpan(t, &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: request.HTTPSubtypeMCP,
				Method:  "POST",
				Status:  200,
				GenAI:   &request.GenAI{MCP: &request.MCPCall{Method: tt.method}},
			}, map[attr.Name]struct{}{})

			if tt.want == "" {
				// Semantic conventions require the attribute to be absent
				// rather than empty for anything but a tool call.
				assertSpanAttributeAbsent(t, exported, string(attr.GenAIOperationName))
				return
			}

			value, ok := exported.Attributes().Get(string(attr.GenAIOperationName))
			require.True(t, ok)
			assert.Equal(t, tt.want, value.Str())
		})
	}
}

func generateSingleTraceSpan(
	t *testing.T,
	span *request.Span,
	optionalAttrs map[attr.Name]struct{},
) ptrace.Span {
	t.Helper()

	return generateTraceSpan(t, TraceSpanAndAttributes{
		Span:       span,
		Attributes: TraceAttributesSelector(span, optionalAttrs),
	})
}

func generateTraceSpan(t *testing.T, spanWithAttributes TraceSpanAndAttributes) ptrace.Span {
	t.Helper()

	span := spanWithAttributes.Span
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)
	traces := GenerateTracesWithAttributes(
		cache,
		&span.Service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{spanWithAttributes},
		"obi",
	)

	require.Equal(t, 1, traces.ResourceSpans().Len())
	require.Equal(t, 1, traces.ResourceSpans().At(0).ScopeSpans().Len())
	spans := traces.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	require.Equal(t, 1, spans.Len())
	return spans.At(0)
}

// a single invalid UTF-8 string makes an OTLP receiver reject the whole export
func TestGenerateTracesSanitizesInvalidUTF8(t *testing.T) {
	span := &request.Span{
		Type:              request.EventTypeHTTP,
		SubType:           request.HTTPSubtypeJSONRPC,
		OverrideTraceName: "GET /orders\xff",
		JSONRPC:           &request.JSONRPC{ErrorMessage: "bad \xc3\x28request"},
		Service:           svc.Attrs{UID: svc.UID{Name: "checkout\xfe"}},
	}
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)
	traces := GenerateTracesWithAttributes(
		cache,
		&span.Service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{{
			Span: span,
			Attributes: []attribute.KeyValue{
				attribute.String("url.path", "/orders/\xff1"),
				attribute.StringSlice("http.request.header.x-id\xff", []string{"a\xffb"}),
			},
		}},
		"obi",
	)

	data, err := ptraceotlp.NewExportRequestFromTraces(traces).MarshalProto()
	require.NoError(t, err)
	require.NoError(t, proto.Unmarshal(data, &coltracepb.ExportTraceServiceRequest{}))

	serviceName, ok := traces.ResourceSpans().At(0).Resource().Attributes().Get(string(semconv.ServiceNameKey))
	require.True(t, ok)
	assert.Equal(t, "checkout", serviceName.Str())

	generated := traces.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	assert.Equal(t, "GET /orders", generated.Name())
	assert.Equal(t, "bad (request", generated.Status().Message())
	assertSpanStringAttribute(t, generated, "url.path", "/orders/1")
	header, ok := generated.Attributes().Get("http.request.header.x-id")
	require.True(t, ok)
	assert.Equal(t, "ab", header.Slice().At(0).Str())
}

func assertAttributeKeyAbsent(t *testing.T, attrs []attribute.KeyValue, key string) {
	t.Helper()

	for i := range attrs {
		assert.NotEqual(t, key, string(attrs[i].Key))
	}
}

func assertSpanStringAttribute(
	t *testing.T,
	span ptrace.Span,
	key attribute.Key,
	expected string,
) {
	t.Helper()

	value, ok := span.Attributes().Get(string(key))
	require.True(t, ok)
	assert.Equal(t, expected, value.Str())
}

func assertSpanAttributeAbsent(t *testing.T, span ptrace.Span, key string) {
	t.Helper()

	_, ok := span.Attributes().Get(key)
	assert.False(t, ok)
}

func TestGenerateTracesWithAttributesManualOTelJSON(t *testing.T) {
	payload := manualOTelPayload(t)
	service := &svc.Attrs{
		UID:         svc.UID{Name: "checkout"},
		SDKLanguage: svc.InstrumentableGolang,
	}
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)

	traces := GenerateTracesWithAttributes(
		cache,
		service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{{
			Span: &request.Span{
				Type:           request.EventTypeManualSpan,
				SpanKind:       trace2.SpanKindServer,
				Method:         "manual-json",
				ManualOTelJSON: payload,
			},
		}},
		"obi",
	)

	require.Equal(t, 1, traces.ResourceSpans().Len())
	rs := traces.ResourceSpans().At(0)
	serviceName, ok := rs.Resource().Attributes().Get(string(semconv.ServiceNameKey))
	require.True(t, ok)
	assert.Equal(t, "checkout", serviceName.Str())
	_, ok = rs.Resource().Attributes().Get("payload.resource")
	assert.False(t, ok)

	require.Equal(t, 1, rs.ScopeSpans().Len())
	ss := rs.ScopeSpans().At(0)
	assert.Equal(t, "manual-scope", ss.Scope().Name())
	assert.Equal(t, "v1.0.0", ss.Scope().Version())
	assert.Equal(t, "https://opentelemetry.io/schemas/1.30.0", ss.SchemaUrl())
	scopeAttr, ok := ss.Scope().Attributes().Get("scope.foo")
	require.True(t, ok)
	assert.Equal(t, "scope-bar", scopeAttr.Str())
	assert.Equal(t, uint32(6), ss.Scope().DroppedAttributesCount())

	require.Equal(t, 1, ss.Spans().Len())
	span := ss.Spans().At(0)
	assert.Equal(t, "manual-json", span.Name())
	assert.Equal(t, ptrace.SpanKindServer, span.Kind())
	assert.Equal(t, "00000000000000000000000000000001", span.TraceID().String())
	assert.Equal(t, "0000000000000002", span.SpanID().String())
	assert.Equal(t, "0000000000000003", span.ParentSpanID().String())
	assert.Equal(t, "tenant=a", span.TraceState().AsRaw())
	assert.Equal(t, uint32(1), span.Flags())
	assert.Equal(t, pcommon.Timestamp(946684800000000000), span.StartTimestamp())
	assert.Equal(t, pcommon.Timestamp(946684801000000000), span.EndTimestamp())
	assert.Equal(t, ptrace.StatusCodeError, span.Status().Code())
	assert.Equal(t, "boom", span.Status().Message())
	assert.Equal(t, uint32(7), span.DroppedAttributesCount())
	assert.Equal(t, uint32(8), span.DroppedEventsCount())
	assert.Equal(t, uint32(9), span.DroppedLinksCount())

	foo, ok := span.Attributes().Get("foo")
	require.True(t, ok)
	assert.Equal(t, "bar", foo.Str())

	require.Equal(t, 1, span.Events().Len())
	event := span.Events().At(0)
	assert.Equal(t, "event-a", event.Name())
	assert.Equal(t, pcommon.Timestamp(946684800100000000), event.Timestamp())
	eventFoo, ok := event.Attributes().Get("event.foo")
	require.True(t, ok)
	assert.Equal(t, "event-bar", eventFoo.Str())
	assert.Equal(t, uint32(10), event.DroppedAttributesCount())

	require.Equal(t, 1, span.Links().Len())
	link := span.Links().At(0)
	assert.Equal(t, "00000000000000000000000000000004", link.TraceID().String())
	assert.Equal(t, "0000000000000005", link.SpanID().String())
	assert.Equal(t, "link=b", link.TraceState().AsRaw())
	assert.Equal(t, uint32(1), link.Flags())
	linkFoo, ok := link.Attributes().Get("link.foo")
	require.True(t, ok)
	assert.Equal(t, "link-bar", linkFoo.Str())
	assert.Equal(t, uint32(11), link.DroppedAttributesCount())
}

func TestGenerateTracesWithAttributesDropsInvalidManualOTelJSON(t *testing.T) {
	service := &svc.Attrs{UID: svc.UID{Name: "checkout"}}
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)

	traces := GenerateTracesWithAttributes(
		cache,
		service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{{
			Span: &request.Span{
				Type:           request.EventTypeManualSpan,
				Method:         "fallback",
				RequestStart:   1,
				Start:          1,
				End:            2,
				TraceID:        trace2.TraceID{1},
				SpanID:         trace2.SpanID{2},
				ManualOTelJSON: []byte("{"),
			},
		}},
		"obi",
	)

	require.Equal(t, 1, traces.ResourceSpans().Len())
	ss := traces.ResourceSpans().At(0).ScopeSpans()
	assert.Equal(t, 0, ss.Len())
}

func TestGenerateTracesWithAttributesSharesScopeSpansAmongOBISpans(t *testing.T) {
	service := &svc.Attrs{UID: svc.UID{Name: "checkout"}}
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)
	obiSpan := func(id byte) TraceSpanAndAttributes {
		return TraceSpanAndAttributes{Span: &request.Span{
			Type:         request.EventTypeHTTP,
			Method:       "GET",
			Route:        "/test",
			Status:       200,
			RequestStart: 1,
			Start:        1,
			End:          2,
			TraceID:      trace2.TraceID{1},
			SpanID:       trace2.SpanID{id},
		}}
	}
	manualSpan := TraceSpanAndAttributes{Span: &request.Span{
		Type:           request.EventTypeManualSpan,
		ManualOTelJSON: manualOTelPayload(t),
	}}

	traces := GenerateTracesWithAttributes(
		cache,
		service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{obiSpan(1), manualSpan, obiSpan(2), obiSpan(3)},
		"obi",
	)

	require.Equal(t, 1, traces.ResourceSpans().Len())
	scopes := traces.ResourceSpans().At(0).ScopeSpans()
	require.Equal(t, 2, scopes.Len())

	obiScope := scopes.At(0)
	assert.Equal(t, "obi", obiScope.Scope().Name())
	assert.Equal(t, attr.TelemetryDistroVersion(), obiScope.Scope().Version())
	assert.Equal(t, attr.OBISchemaURL, obiScope.SchemaUrl())
	assert.Equal(t, 3, obiScope.Spans().Len())

	manualScope := scopes.At(1)
	assert.Equal(t, "manual-scope", manualScope.Scope().Name())
	require.Equal(t, 1, manualScope.Spans().Len())
	assert.Equal(t, "manual-json", manualScope.Spans().At(0).Name())
}

func TestAppendManualOTelJSONRejectsInvalidShape(t *testing.T) {
	tests := []struct {
		name    string
		payload func() []byte
	}{
		{name: "empty", payload: func() []byte { return nil }},
		{name: "invalid JSON", payload: func() []byte { return []byte("{") }},
		{
			name: "no resource spans",
			payload: func() []byte {
				return marshalTracesJSON(t, ptrace.NewTraces())
			},
		},
		{
			name: "multiple resource spans",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				traces.ResourceSpans().AppendEmpty()
				traces.ResourceSpans().AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "no scope spans",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				traces.ResourceSpans().AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "multiple scope spans",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				scopes := traces.ResourceSpans().AppendEmpty().ScopeSpans()
				scopes.AppendEmpty().Spans().AppendEmpty()
				scopes.AppendEmpty().Spans().AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "no spans",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "multiple spans",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				spans := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
				spans.AppendEmpty()
				spans.AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "invalid span metadata",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "invalid timestamps",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				span.SetTraceID(pcommon.TraceID{1})
				span.SetSpanID(pcommon.SpanID{1})
				span.SetStartTimestamp(1)
				span.SetEndTimestamp(pcommon.Timestamp(math.MaxUint64))
				return marshalTracesJSON(t, traces)
			},
		},
		{
			name: "invalid status",
			payload: func() []byte {
				traces := ptrace.NewTraces()
				span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				span.SetTraceID(pcommon.TraceID{1})
				span.SetSpanID(pcommon.SpanID{1})
				span.SetStartTimestamp(1)
				span.SetEndTimestamp(2)
				span.Status().SetCode(99)
				return marshalTracesJSON(t, traces)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := ptrace.NewResourceSpans()
			require.Error(t, appendManualOTelJSON(rs, tt.payload()))
			assert.Equal(t, 0, rs.ScopeSpans().Len())
		})
	}
}

func TestAppendManualOTelJSONNormalizesSpanKind(t *testing.T) {
	tests := []struct {
		name string
		kind ptrace.SpanKind
		want ptrace.SpanKind
	}{
		{name: "unspecified", kind: ptrace.SpanKindUnspecified, want: ptrace.SpanKindInternal},
		{name: "unknown", kind: ptrace.SpanKind(99), want: ptrace.SpanKindInternal},
		{name: "client", kind: ptrace.SpanKindClient, want: ptrace.SpanKindClient},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			traces := ptrace.NewTraces()
			span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			span.SetTraceID(pcommon.TraceID{1})
			span.SetSpanID(pcommon.SpanID{1})
			span.SetStartTimestamp(1)
			span.SetEndTimestamp(2)
			span.SetKind(tt.kind)

			rs := ptrace.NewResourceSpans()
			require.NoError(t, appendManualOTelJSON(rs, marshalTracesJSON(t, traces)))
			require.Equal(t, 1, rs.ScopeSpans().Len())
			assert.Equal(t, tt.want, rs.ScopeSpans().At(0).Spans().At(0).Kind())
		})
	}
}

func TestManualSpanKind(t *testing.T) {
	assert.Equal(t, trace2.SpanKindServer, spanKind(&request.Span{
		Type:     request.EventTypeManualSpan,
		SpanKind: trace2.SpanKindServer,
	}))
	assert.Equal(t, trace2.SpanKindInternal, spanKind(&request.Span{
		Type: request.EventTypeManualSpan,
	}))
}

func TestMessagingSpanKindFollowsTheOperationNotTheDirection(t *testing.T) {
	tests := []struct {
		name      string
		eventType request.EventType
		operation string
		want      trace2.SpanKind
	}{
		{"kafka send", request.EventTypeKafkaClient, request.MessagingSend, trace2.SpanKindProducer},
		{"kafka publish", request.EventTypeKafkaClient, request.MessagingPublish, trace2.SpanKindProducer},
		{"kafka process", request.EventTypeKafkaClient, request.MessagingProcess, trace2.SpanKindConsumer},
		{"kafka receive", request.EventTypeKafkaClient, request.MessagingReceive, trace2.SpanKindClient},
		{"kafka settle", request.EventTypeKafkaClient, request.MessagingSettle, trace2.SpanKindClient},
		{"kafka receive observed from the receiving side", request.EventTypeKafkaServer, request.MessagingReceive, trace2.SpanKindClient},
		{"kafka send observed from the receiving side", request.EventTypeKafkaServer, request.MessagingSend, trace2.SpanKindProducer},
		{"kafka process observed from the receiving side", request.EventTypeKafkaServer, request.MessagingProcess, trace2.SpanKindConsumer},
		{"nats send observed from the receiving side", request.EventTypeNATSServer, request.MessagingSend, trace2.SpanKindProducer},
		{"mqtt process observed from the receiving side", request.EventTypeMQTTServer, request.MessagingProcess, trace2.SpanKindConsumer},
		{"amqp send", request.EventTypeAMQPClient, request.MessagingSend, trace2.SpanKindProducer},
		{"an unmapped operation stays internal", request.EventTypeKafkaServer, "Metadata", trace2.SpanKindInternal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, spanKind(&request.Span{Type: tt.eventType, Method: tt.operation}))
		})
	}
}

func TestNoMessagingSpanIsReportedAsServerKind(t *testing.T) {
	messaging := []request.EventType{
		request.EventTypeKafkaClient, request.EventTypeKafkaServer,
		request.EventTypeMQTTClient, request.EventTypeMQTTServer,
		request.EventTypeNATSClient, request.EventTypeNATSServer,
		request.EventTypeAMQPClient,
	}
	operations := []string{
		request.MessagingSend, request.MessagingPublish,
		request.MessagingReceive, request.MessagingProcess,
		request.MessagingSettle, "",
	}

	for _, et := range messaging {
		for _, op := range operations {
			kind := spanKind(&request.Span{Type: et, Method: op})
			assert.NotEqualf(t, trace2.SpanKindServer, kind,
				"%v with operation %q reported server kind; semantic conventions define no server-kind messaging span", et, op)
		}
	}
}

func TestSQSSpanKindWithoutMessageContext(t *testing.T) {
	sqsSpan := func(operationType string) *request.Span {
		return &request.Span{
			Type:    request.EventTypeHTTPClient,
			SubType: request.HTTPSubtypeAWSSQS,
			AWS:     &request.AWS{SQS: request.AWSSQS{OperationType: operationType}},
		}
	}

	// OBI does not inject the span context into SQS messages, so the observed
	// exchanges remain client spans regardless of their messaging operation.
	assert.Equal(t, trace2.SpanKindClient, spanKind(sqsSpan(request.MessagingSend)))
	assert.Equal(t, trace2.SpanKindClient, spanKind(sqsSpan(request.MessagingReceive)))
	assert.Equal(t, trace2.SpanKindClient, spanKind(sqsSpan(request.MessagingSettle)))
	assert.Equal(t, trace2.SpanKindClient, spanKind(sqsSpan("")))

	assert.Equal(t, trace2.SpanKindClient, spanKind(&request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeAWSSQS,
	}))
	assert.Equal(t, trace2.SpanKindClient, spanKind(&request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeAWSS3,
	}))
}

func manualOTelPayload(t *testing.T) []byte {
	t.Helper()

	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr(string(semconv.ServiceNameKey), "payload-service")
	rs.Resource().Attributes().PutStr("payload.resource", "discarded")

	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("manual-scope")
	ss.Scope().SetVersion("v1.0.0")
	ss.Scope().Attributes().PutStr("scope.foo", "scope-bar")
	ss.Scope().SetDroppedAttributesCount(6)
	ss.SetSchemaUrl("https://opentelemetry.io/schemas/1.30.0")

	span := ss.Spans().AppendEmpty()
	span.SetTraceID(pcommon.TraceID{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	span.SetSpanID(pcommon.SpanID{0, 0, 0, 0, 0, 0, 0, 2})
	span.SetParentSpanID(pcommon.SpanID{0, 0, 0, 0, 0, 0, 0, 3})
	span.TraceState().FromRaw("tenant=a")
	span.SetFlags(1)
	span.SetName("manual-json")
	span.SetKind(ptrace.SpanKindServer)
	span.SetStartTimestamp(946684800000000000)
	span.SetEndTimestamp(946684801000000000)
	span.Attributes().PutStr("foo", "bar")
	span.SetDroppedAttributesCount(7)
	span.SetDroppedEventsCount(8)
	span.SetDroppedLinksCount(9)
	span.Status().SetCode(ptrace.StatusCodeError)
	span.Status().SetMessage("boom")

	event := span.Events().AppendEmpty()
	event.SetTimestamp(946684800100000000)
	event.SetName("event-a")
	event.Attributes().PutStr("event.foo", "event-bar")
	event.SetDroppedAttributesCount(10)

	link := span.Links().AppendEmpty()
	link.SetTraceID(pcommon.TraceID{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4})
	link.SetSpanID(pcommon.SpanID{0, 0, 0, 0, 0, 0, 0, 5})
	link.TraceState().FromRaw("link=b")
	link.SetFlags(1)
	link.Attributes().PutStr("link.foo", "link-bar")
	link.SetDroppedAttributesCount(11)

	return marshalTracesJSON(t, traces)
}

func marshalTracesJSON(t *testing.T, traces ptrace.Traces) []byte {
	t.Helper()

	var marshaler ptrace.JSONMarshaler
	payload, err := marshaler.MarshalTraces(traces)
	require.NoError(t, err)
	return payload
}

func TestTraceAttributesSelector_GenAIUsageAvailability(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)

	var usage request.OpenAIUsage
	require.NoError(t, json.Unmarshal([]byte(`{"prompt_tokens":0,"completion_tokens":0}`), &usage))
	span := &request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeOpenAI,
		GenAI:   &request.GenAI{OpenAI: &request.VendorOpenAI{Usage: usage}},
	}

	selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
	input, ok := selected.Get("gen_ai.usage.input_tokens")
	require.True(t, ok)
	assert.Zero(t, input.Int())
	output, ok := selected.Get("gen_ai.usage.output_tokens")
	require.True(t, ok)
	assert.Zero(t, output.Int())

	require.NoError(t, json.Unmarshal([]byte(`{}`), &usage))
	span.GenAI.OpenAI.Usage = usage
	selected = AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
	_, ok = selected.Get("gen_ai.usage.input_tokens")
	assert.False(t, ok)
	_, ok = selected.Get("gen_ai.usage.output_tokens")
	assert.False(t, ok)
}

func TestTraceAttributesSelector_GenAITokenDetailAvailability(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)

	const (
		reasoningKey     = "gen_ai.usage.reasoning.output_tokens"
		cacheReadKey     = "gen_ai.usage.cache_read.input_tokens"
		cacheCreationKey = "gen_ai.usage.cache_creation.input_tokens"
	)

	for _, tt := range []struct {
		name    string
		subType int
		genAI   func(request.TokenCount) *request.GenAI
		keys    []string
	}{
		{
			name:    "OpenAI",
			subType: request.HTTPSubtypeOpenAI,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{OpenAI: &request.VendorOpenAI{Usage: request.OpenAIUsage{
					OutputDetails: &request.OpenAIOutputTokensDetails{ReasoningTokens: count},
					InputDetails: &request.OpenAIInputTokensDetails{
						CachedTokens:        count,
						CacheCreationTokens: count,
					},
				}}}
			},
			keys: []string{reasoningKey, cacheReadKey, cacheCreationKey},
		},
		{
			name:    "Anthropic",
			subType: request.HTTPSubtypeAnthropic,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{Anthropic: &request.VendorAnthropic{Output: request.AnthropicResponse{
					Usage: request.AnthropicUsage{
						CacheCreationInputTokens: count,
						CacheReadInputTokens:     count,
						ReasoningOutputTokens:    count,
					},
				}}}
			},
			keys: []string{reasoningKey, cacheReadKey, cacheCreationKey},
		},
		{
			name:    "Qwen",
			subType: request.HTTPSubtypeQwen,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{Qwen: &request.VendorOpenAI{Usage: request.OpenAIUsage{
					OutputDetails: &request.OpenAIOutputTokensDetails{ReasoningTokens: count},
					InputDetails: &request.OpenAIInputTokensDetails{
						CachedTokens:        count,
						CacheCreationTokens: count,
					},
				}}}
			},
			keys: []string{reasoningKey, cacheReadKey, cacheCreationKey},
		},
		{
			name:    "OpenAI compatible",
			subType: request.HTTPSubtypeOpenAICompatible,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{OpenAICompatible: &request.VendorOpenAI{Usage: request.OpenAIUsage{
					OutputDetails: &request.OpenAIOutputTokensDetails{ReasoningTokens: count},
					InputDetails: &request.OpenAIInputTokensDetails{
						CachedTokens:        count,
						CacheCreationTokens: count,
					},
				}}}
			},
			keys: []string{reasoningKey, cacheReadKey, cacheCreationKey},
		},
		{
			name:    "Gemini",
			subType: request.HTTPSubtypeGemini,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{Gemini: &request.VendorGemini{Output: request.GeminiResponse{
					UsageMetadata: request.GeminiUsage{
						CachedContentTokenCount: count,
						ThoughtsTokenCount:      count,
					},
				}}}
			},
			keys: []string{reasoningKey, cacheReadKey},
		},
		{
			name:    "Bedrock",
			subType: request.HTTPSubtypeAWSBedrock,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{Bedrock: &request.VendorBedrock{Output: request.BedrockResponse{
					Usage: request.BedrockUsage{
						CacheReadInputTokens:  count,
						CacheWriteInputTokens: count,
					},
				}}}
			},
			keys: []string{cacheReadKey, cacheCreationKey},
		},
		{
			name:    "Ollama",
			subType: request.HTTPSubtypeOllama,
			genAI: func(count request.TokenCount) *request.GenAI {
				return &request.GenAI{Ollama: &request.VendorOpenAI{Usage: request.OpenAIUsage{
					InputDetails: &request.OpenAIInputTokensDetails{CachedTokens: count},
				}}}
			},
			keys: []string{cacheReadKey},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			span := &request.Span{
				Type:    request.EventTypeHTTPClient,
				SubType: tt.subType,
				GenAI:   tt.genAI(request.NewTokenCount(0)),
			}

			selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
			for _, key := range tt.keys {
				value, ok := selected.Get(key)
				require.True(t, ok, key)
				assert.Zero(t, value.Int(), key)
			}

			span.GenAI = tt.genAI(request.TokenCount{})
			selected = AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
			for _, key := range tt.keys {
				_, ok := selected.Get(key)
				assert.False(t, ok, key)
			}
		})
	}
}

// PeerServiceFromSpan reports nothing for a server span, so service.peer.name
// is absent there rather than emitted empty.
func TestAerospikeServerSpanOmitsPeerService(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event request.EventType
		want  bool
	}{
		{name: "client", event: request.EventTypeAerospikeClient, want: true},
		{name: "server", event: request.EventTypeAerospikeServer, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			span := &request.Span{
				Type:     tc.event,
				Method:   "Get",
				Host:     "10.0.0.1",
				HostPort: 3000,
				HostName: "aerospike-1",
				Peer:     "10.0.0.2",
			}

			attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{attr.ServicePeerName: {}}))

			_, ok := attrs.Get(string(attr.ServicePeerName))
			assert.Equal(t, tc.want, ok)
		})
	}
}

// Kafka carries the client id in every request header, so an empty one was
// sent by the client. MQTT and NATS only see it on CONNECT, so an empty one
// was not observed.
func TestEmptyMessagingClientID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event request.EventType
		want  bool
	}{
		{name: "kafka", event: request.EventTypeKafkaClient, want: true},
		{name: "mqtt", event: request.EventTypeMQTTClient, want: false},
		{name: "nats", event: request.EventTypeNATSClient, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			span := &request.Span{Type: tc.event, Method: request.MessagingPublish, Path: "topic"}

			attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))

			v, ok := attrs.Get(string(semconv.MessagingClientIDKey))
			require.Equal(t, tc.want, ok)
			if ok {
				assert.Empty(t, v.AsString())
			}
		})
	}
}

func TestOllamaEmbeddingAttributes(t *testing.T) {
	const vector = `[{"embedding":[0.1,0.2,0.3,0.4]}]`
	span := &request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeOllama,
		Method:  "POST",
		Path:    "/api/embed",
		Status:  200,
		GenAI: &request.GenAI{Ollama: &request.VendorOpenAI{
			OperationName: request.EmbeddingOperationName,
			ResponseModel: "all-minilm:l6-v2",
			Usage:         request.OpenAIUsage{InputTokens: request.NewTokenCount(8)},
			Dimensions:    4,
			Data:          json.RawMessage(vector),
			Request:       request.OpenAIInput{Model: "all-minilm:l6-v2", Input: "why is the sky blue?"},
		}},
	}

	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{
		attr.GenAIInput:  {},
		attr.GenAIOutput: {},
	}))

	for key, expected := range map[attribute.Key]any{
		attr.GenAIProviderName.OTEL():            "ollama",
		attr.GenAIOperationName.OTEL():           "embeddings",
		attr.GenAIRequestModel.OTEL():            "all-minilm:l6-v2",
		attr.GenAIResponseModel.OTEL():           "all-minilm:l6-v2",
		obiconv.GenAIUsageInputTokensKey:         int64(8),
		obiconv.GenAIEmbeddingsDimensionCountKey: int64(4),
	} {
		v, ok := attrs.Get(string(key))
		require.True(t, ok, "missing %s", key)
		assert.Equal(t, expected, v.AsRaw(), "attribute %s", key)
	}

	input, ok := attrs.Get(string(attr.GenAIInput))
	require.True(t, ok)
	assert.Contains(t, input.Str(), "why is the sky blue?")

	for _, key := range []attribute.Key{
		attr.GenAIOutput.OTEL(),
		obiconv.GenAIUsageOutputTokensKey,
		obiconv.GenAIResponseFinishReasonsKey,
		genAIRequestStreamKey,
	} {
		_, ok := attrs.Get(string(key))
		assert.False(t, ok, "unexpected %s", key)
	}
}

func TestOllamaChatKeepsOutputWithoutDimensions(t *testing.T) {
	span := &request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeOllama,
		GenAI: &request.GenAI{Ollama: &request.VendorOpenAI{
			OperationName: request.ChatOperationName,
			Choices:       json.RawMessage(`[{"message":{"role":"assistant","content":"Hi"},"finish_reason":"stop"}]`),
			Request:       request.OpenAIInput{Model: "llama3.2", Dimensions: 128},
		}},
	}

	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{attr.GenAIOutput: {}}))

	_, ok := attrs.Get(string(attr.GenAIOutput))
	assert.True(t, ok)
	_, ok = attrs.Get(string(obiconv.GenAIEmbeddingsDimensionCountKey))
	assert.False(t, ok)
}

func TestCohereChatAttributes(t *testing.T) {
	seed := 42
	span := &request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeCohere,
		Method:  "POST",
		Path:    "/v2/chat",
		Host:    "api.cohere.com",
		Status:  200,
		GenAI: &request.GenAI{Cohere: &request.VendorOpenAI{
			OperationName: request.ChatOperationName,
			ID:            "c14c80c3",
			TopP:          0.75,
			Choices:       json.RawMessage(`[{"message":{"role":"assistant","content":[{"type":"text","text":"Hi"}]},"finish_reason":"COMPLETE"}]`),
			Request: request.OpenAIInput{
				Model:            "command-a-03-2025",
				MaxTokens:        256,
				Temperature:      0.3,
				TopK:             40,
				FrequencyPenalty: 0.1,
				PresencePenalty:  0.2,
				Seed:             &seed,
				Stop:             json.RawMessage(`["END"]`),
				Stream:           true,
			},
		}},
	}

	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))

	for key, expected := range map[attribute.Key]any{
		attr.GenAIProviderName.OTEL():           "cohere",
		attr.GenAIOperationName.OTEL():          "chat",
		obiconv.GenAIResponseIDKey:              "c14c80c3",
		attr.GenAIRequestModel.OTEL():           "command-a-03-2025",
		attr.GenAIResponseModel.OTEL():          "command-a-03-2025",
		obiconv.GenAIRequestMaxTokensKey:        int64(256),
		obiconv.GenAIRequestTemperatureKey:      0.3,
		obiconv.GenAIRequestTopPKey:             0.75,
		obiconv.GenAIRequestTopKKey:             40.0,
		obiconv.GenAIRequestFrequencyPenaltyKey: 0.1,
		obiconv.GenAIRequestPresencePenaltyKey:  0.2,
		obiconv.GenAIRequestSeedKey:             int64(42),
		genAIRequestStreamKey:                   true,
	} {
		v, ok := attrs.Get(string(key))
		require.True(t, ok, "missing %s", key)
		assert.Equal(t, expected, v.AsRaw(), "attribute %s", key)
	}

	reasons, ok := attrs.Get(string(obiconv.GenAIResponseFinishReasonsKey))
	require.True(t, ok)
	assert.Equal(t, []any{"COMPLETE"}, reasons.Slice().AsRaw())

	stops, ok := attrs.Get(string(obiconv.GenAIRequestStopSequencesKey))
	require.True(t, ok)
	assert.Equal(t, []any{"END"}, stops.Slice().AsRaw())
}

func TestCohereChatErrorStatusMessage(t *testing.T) {
	const message = "invalid request: model 'unknown' not found"
	span := &request.Span{
		Type:    request.EventTypeHTTPClient,
		SubType: request.HTTPSubtypeCohere,
		Method:  "POST",
		Status:  404,
		GenAI: &request.GenAI{Cohere: &request.VendorOpenAI{
			OperationName: request.ChatOperationName,
			Error:         request.OpenAIError{Message: message},
		}},
	}

	selectedSpan := generateSingleTraceSpan(t, span, map[attr.Name]struct{}{
		attr.GenAIResponseError: {},
	})
	assert.Equal(t, ptrace.StatusCodeError, selectedSpan.Status().Code())
	assert.Equal(t, message, selectedSpan.Status().Message())
}

// The response model falls back to the request model, which is itself reported
// only when the parser recovered one, so neither is emitted when both are empty.
func TestGenAIResponseModelFallbackIsGuarded(t *testing.T) {
	span := &request.Span{
		Type:     request.EventTypeHTTPClient,
		SubType:  request.HTTPSubtypeQwen,
		Method:   "POST",
		Path:     "/compatible-mode/v1/chat/completions",
		Host:     "dashscope.aliyuncs.com",
		HostPort: 443,
		Status:   200,
		GenAI:    &request.GenAI{Qwen: &request.VendorOpenAI{OperationName: "chat"}},
	}

	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))

	_, ok := attrs.Get(string(attr.GenAIResponseModel))
	assert.False(t, ok, "gen_ai.response.model must be absent when neither model was parsed")

	span.GenAI.Qwen.Request.Model = "qwen-max"
	attrs = AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))
	model, ok := attrs.Get(string(attr.GenAIResponseModel))
	require.True(t, ok, "the fallback must still report the request model when one was parsed")
	assert.Equal(t, "qwen-max", model.Str())
}

// url.scheme comes from the connection, so it is reported whenever one was
// captured and omitted when none was.
func TestHTTPClientSchemeFollowsTheCapturedScheme(t *testing.T) {
	span := &request.Span{
		Type:      request.EventTypeHTTPClient,
		Method:    "GET",
		Path:      "/v1/things",
		FullPath:  "/v1/things",
		Host:      "api.example.com",
		HostPort:  443,
		Statement: "https;api.example.com",
		Status:    200,
	}

	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))

	scheme, ok := attrs.Get(string(semconv.URLSchemeKey))
	require.True(t, ok, "url.scheme must be reported when a scheme was captured")
	assert.Equal(t, "https", scheme.Str())

	span.Statement = ""
	attrs = AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))
	_, ok = attrs.Get(string(semconv.URLSchemeKey))
	assert.False(t, ok, "url.scheme must be absent when no scheme was captured")
}

func TestHTTPClientTransportAttributesBySubtype(t *testing.T) {
	selectedAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)
	for _, name := range []attr.Name{attr.HTTPRequestBodySize, attr.HTTPResponseBodySize, attr.ServicePeerName} {
		selectedAttrs[name] = struct{}{}
	}

	transportKeys := []string{
		"url.full", "url.scheme", "http.request.method",
		"http.response.status_code", "http.request.body.size", "http.response.body.size",
	}

	for _, tt := range []struct {
		name    string
		subType int
		payload func(*request.Span)
		present []string
	}{
		{
			name:    "plain http client keeps the full transport surface",
			subType: request.HTTPSubtypeNone,
			present: transportKeys,
		},
		{
			name:    "elasticsearch keeps the db conventions plus the response size",
			subType: request.HTTPSubtypeElasticsearch,
			payload: func(s *request.Span) {
				s.Elasticsearch = &request.Elasticsearch{DBSystemName: "elasticsearch", DBOperationName: "search"}
			},
			present: []string{"url.full", "http.request.method", "http.response.body.size"},
		},
		{
			name:    "aws s3 carries no http transport attributes",
			subType: request.HTTPSubtypeAWSS3,
			payload: func(s *request.Span) { s.AWS = &request.AWS{} },
		},
		{
			name:    "aws sqs carries no http transport attributes",
			subType: request.HTTPSubtypeAWSSQS,
			payload: func(s *request.Span) { s.AWS = &request.AWS{} },
		},
		{
			name:    "openai carries no http transport attributes",
			subType: request.HTTPSubtypeOpenAI,
			payload: func(s *request.Span) { s.GenAI = &request.GenAI{OpenAI: &request.VendorOpenAI{ID: "chatcmpl-1"}} },
		},
		{
			name:    "mcp carries no http transport attributes",
			subType: request.HTTPSubtypeMCP,
			payload: func(s *request.Span) { s.GenAI = &request.GenAI{MCP: &request.MCPCall{Method: "tools/call"}} },
		},
		{
			name:    "json-rpc carries no http transport attributes",
			subType: request.HTTPSubtypeJSONRPC,
			payload: func(s *request.Span) { s.JSONRPC = &request.JSONRPC{Method: "subtract", Version: "2.0"} },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			span := &request.Span{
				Type:      request.EventTypeHTTPClient,
				SubType:   tt.subType,
				Method:    "POST",
				Path:      "/v1/things",
				FullPath:  "/v1/things?q=1",
				Host:      "api.example.com",
				HostPort:  443,
				HostName:  "api",
				Statement: "https;api.example.com",
				Status:    200,
			}
			if tt.payload != nil {
				tt.payload(span)
			}

			selected := AttrsToMap(TraceAttributesSelector(span, selectedAttrs))

			expected := map[string]bool{}
			for _, k := range tt.present {
				expected[k] = true
			}
			for _, key := range transportKeys {
				_, ok := selected.Get(key)
				assert.Equal(t, expected[key], ok, key)
			}

			_, ok := selected.Get("url.query")
			assert.Equal(t, tt.subType == request.HTTPSubtypeNone, ok, "plain HTTP client spans preserve url.query")

			for _, key := range []string{"server.address", "server.port", "service.peer.name"} {
				_, ok := selected.Get(key)
				assert.True(t, ok, "%s must survive on every http client subtype when the span carries a value for it", key)
			}
		})
	}
}

func TestOptInSpanAttributesOffByDefault(t *testing.T) {
	optIn := []string{"service.peer.name", "http.request.body.size", "http.response.body.size"}

	for _, span := range []*request.Span{
		{Type: request.EventTypeHTTP, Method: "GET", Path: "/r", Host: "10.0.0.1", HostPort: 80, Status: 200},
		{Type: request.EventTypeHTTPClient, Method: "GET", Path: "/r", Host: "10.0.0.1", HostPort: 80, Status: 200},
		{
			Type: request.EventTypeHTTPClient, SubType: request.HTTPSubtypeElasticsearch,
			Method: "POST", Path: "/_search", Host: "10.0.0.1", HostPort: 9200, Status: 200,
			Elasticsearch: &request.Elasticsearch{DBSystemName: "elasticsearch", DBOperationName: "search"},
		},
		{Type: request.EventTypeGRPCClient, Path: "/pkg.Service/Method", Host: "10.0.0.1", HostPort: 50051},
		{Type: request.EventTypeSQLClient, Method: "SELECT", Path: "users", Host: "10.0.0.1", HostPort: 5432},
		{Type: request.EventTypeRedisClient, Method: "GET", Host: "10.0.0.1", HostPort: 6379},
	} {
		selected := AttrsToMap(TraceAttributesSelector(span, defaultTraceAttrs(t)))
		for _, key := range optIn {
			_, ok := selected.Get(key)
			assert.False(t, ok, "%s: %s is opt-in", span.Type, key)
		}
	}
}

func TestAerospikePeerServiceOnlyOnClientSpans(t *testing.T) {
	selected := map[attr.Name]struct{}{attr.ServicePeerName: {}}

	for _, tc := range []struct {
		event request.EventType
		want  bool
	}{
		{event: request.EventTypeAerospikeClient, want: true},
		{event: request.EventTypeAerospikeServer, want: false},
	} {
		span := &request.Span{
			Type: tc.event, Method: "GET", Path: "test.demo",
			Host: "10.0.0.1", HostPort: 3000, HostName: "aerospike-1", Peer: "10.0.0.2",
		}

		_, ok := AttrsToMap(TraceAttributesSelector(span, selected)).Get("service.peer.name")
		assert.Equal(t, tc.want, ok, "%s", tc.event)
	}
}

func defaultTraceAttrs(t *testing.T) map[attr.Name]struct{} {
	t.Helper()
	selected, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)
	return selected
}

func errorTypeValue(attrs []attribute.KeyValue) (attribute.Value, bool) {
	for _, kv := range attrs {
		if kv.Key == semconv.ErrorTypeKey {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func attrValue(attrs []attribute.KeyValue, key string) (attribute.Value, bool) {
	for _, kv := range attrs {
		if string(kv.Key) == key {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func countAttr(attrs []attribute.KeyValue, key string) int {
	n := 0
	for _, kv := range attrs {
		if string(kv.Key) == key {
			n++
		}
	}
	return n
}

func TestTraceAttributesSelector_HTTPRequestMethod(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	for _, method := range []string{"GET", "POST", "QUERY", "CONNECT", "TRACE"} {
		t.Run("enum member "+method+" passes through", func(t *testing.T) {
			span := &request.Span{Type: request.EventTypeHTTP, Method: method, Path: "/x", Status: 200}
			attrs := TraceAttributesSelector(span, noOpts)

			v, ok := attrValue(attrs, "http.request.method")
			require.True(t, ok)
			assert.Equal(t, method, v.AsString())
			_, hasOriginal := attrValue(attrs, "http.request.method_original")
			assert.False(t, hasOriginal)
		})
	}

	for _, method := range []string{"get", "PROPFIND", "\x16\x03\x01", "GET /x HTTP/1.1"} {
		t.Run("outside the enum is clamped", func(t *testing.T) {
			span := &request.Span{Type: request.EventTypeHTTP, Method: method, Path: "/x", Status: 200}
			attrs := TraceAttributesSelector(span, noOpts)

			v, ok := attrValue(attrs, "http.request.method")
			require.True(t, ok)
			assert.Equal(t, "_OTHER", v.AsString())

			orig, ok := attrValue(attrs, "http.request.method_original")
			require.True(t, ok)
			assert.Equal(t, method, orig.AsString())
		})
	}

	t.Run("applies to client spans too", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTPClient, Method: "frobnicate", Path: "/x", Status: 200}
		attrs := TraceAttributesSelector(span, noOpts)

		v, _ := attrValue(attrs, "http.request.method")
		assert.Equal(t, "_OTHER", v.AsString())
		orig, ok := attrValue(attrs, "http.request.method_original")
		require.True(t, ok)
		assert.Equal(t, "frobnicate", orig.AsString())
	})
}

func TestTraceAttributesSelector_DBQuerySummary(t *testing.T) {
	span := &request.Span{
		Type:           request.EventTypeSQLClient,
		Method:         "SELECT",
		Path:           "orders",
		DBQuerySummary: "SELECT orders",
	}
	v, ok := attrValue(TraceAttributesSelector(span, defaultTraceAttrs(t)), "db.query.summary")
	require.True(t, ok)
	assert.Equal(t, "SELECT orders", v.AsString())
}

func TestTraceAttributesSelector_UserAgentOriginal(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	// The attribute is recommended by semconv, so it comes off the parsed
	// request rather than requiring User-Agent in the header allowlist.
	t.Run("reported without header capture", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200,
			UserAgent: "curl/8.4.0",
		}
		attrs := TraceAttributesSelector(span, noOpts)

		v, ok := attrValue(attrs, "user_agent.original")
		require.True(t, ok)
		assert.Equal(t, "curl/8.4.0", v.AsString())
		assert.Equal(t, 1, countAttr(attrs, "user_agent.original"))

		_, ok = attrValue(attrs, "http.request.header.user-agent")
		assert.False(t, ok)
	})

	t.Run("not duplicated when the header is also captured", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200,
			UserAgent:      "curl/8.4.0",
			RequestHeaders: map[string][]string{"User-Agent": {"curl/8.4.0"}},
		}
		attrs := TraceAttributesSelector(span, noOpts)

		assert.Equal(t, 1, countAttr(attrs, "user_agent.original"))
		_, ok := attrValue(attrs, "http.request.header.user-agent")
		assert.True(t, ok, "the generic header attribute is still emitted")
	})

	t.Run("omitted when absent", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200}
		_, ok := attrValue(TraceAttributesSelector(span, noOpts), "user_agent.original")
		assert.False(t, ok)
	})
}

func TestTraceAttributesSelector_ErrorType(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	t.Run("omitted when the span did not fail", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200}
		_, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
		assert.False(t, ok)
	})

	t.Run("http carries the status code", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 503}
		v, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
		require.True(t, ok)
		assert.Equal(t, "503", v.AsString())
	})

	t.Run("grpc carries the status code name", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeGRPC, Path: "/pkg.Svc/M", Status: 14}
		v, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
		require.True(t, ok)
		assert.Equal(t, "UNAVAILABLE", v.AsString())
	})

	t.Run("db carries the server error code", func(t *testing.T) {
		span := &request.Span{
			Type:    request.EventTypeRedisClient,
			Method:  "GET",
			Status:  1,
			DBError: request.DBError{ErrorCode: "WRONGTYPE"},
		}
		v, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
		require.True(t, ok)
		assert.Equal(t, "WRONGTYPE", v.AsString())
	})

	t.Run("falls back to _OTHER with no classification", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeRedisClient, Method: "GET", Status: 1}
		v, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
		require.True(t, ok)
		assert.Equal(t, "_OTHER", v.AsString())
	})

	// A subtype is a different protocol over HTTP, so the HTTP status is not
	// its error. With nothing parsed, it reports nothing.
	// These subtypes keep the full HTTP attribute set, so they are HTTP spans and
	// the status code classifies a failure semconv requires a value for.
	t.Run("http subtypes fall back to the status code", func(t *testing.T) {
		for _, sub := range []int{
			request.HTTPSubtypeAWSSQS,
			request.HTTPSubtypeAWSS3,
			request.HTTPSubtypeGraphQL,
			request.HTTPSubtypeMCP,
			request.HTTPSubtypeElasticsearch,
		} {
			span := &request.Span{
				Type: request.EventTypeHTTPClient, SubType: sub,
				Method: "POST", Path: "/", Status: 503,
			}
			v, ok := errorTypeValue(TraceAttributesSelector(span, noOpts))
			require.True(t, ok, "subtype %d reported no error.type", sub)
			assert.Equal(t, "503", v.AsString(), "subtype %d", sub)
		}
	})

	// A parsed error is reported wherever it was parsed into DBError, without
	// SpanErrorType needing a case for the subtype.
	t.Run("http subtype reports its parsed error", func(t *testing.T) {
		for _, sub := range []int{
			request.HTTPSubtypeSQLPP,
			request.HTTPSubtypeElasticsearch,
			request.HTTPSubtypeAWSSQS,
		} {
			span := &request.Span{
				Type: request.EventTypeHTTPClient, SubType: sub,
				Method: "POST", Path: "/", Status: 503,
				DBError: request.DBError{ErrorCode: "index_not_found_exception"},
			}
			attrs := TraceAttributesSelector(span, noOpts)
			v, ok := errorTypeValue(attrs)
			require.True(t, ok, "subtype %d", sub)
			assert.Equal(t, "index_not_found_exception", v.AsString())
			assert.Equal(t, 1, countAttr(attrs, "error.type"))
		}
	})

	t.Run("not duplicated when the protocol branch already set it", func(t *testing.T) {
		span := &request.Span{
			Type:     request.EventTypeSQLClient,
			Method:   "SELECT",
			Status:   1,
			SQLError: &request.SQLError{Code: 1064, SQLState: "42000"},
		}
		attrs := TraceAttributesSelector(span, noOpts)
		assert.Equal(t, 1, countAttr(attrs, "error.type"))
		v, _ := errorTypeValue(attrs)
		assert.Equal(t, "42000", v.AsString())
	})
}

func TestTraceAttributesSelector_NetworkPeer(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	t.Run("server span reports the client socket", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200,
			Peer: "10.0.0.5", PeerPort: 54321,
			Host: "10.0.0.9", HostPort: 8080,
			PeerName: "frontend",
		}
		attrs := TraceAttributesSelector(span, noOpts)
		addr, ok := attrValue(attrs, "network.peer.address")
		require.True(t, ok)
		assert.Equal(t, "10.0.0.5", addr.AsString())
		port, ok := attrValue(attrs, "network.peer.port")
		require.True(t, ok)
		assert.Equal(t, int64(54321), port.AsInt64())
	})

	t.Run("client span reports the server socket", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeHTTPClient, Method: "GET", Path: "/x", Status: 200,
			Peer: "10.0.0.5", PeerPort: 54321,
			Host: "10.0.0.9", HostPort: 8080,
		}
		attrs := TraceAttributesSelector(span, noOpts)
		addr, ok := attrValue(attrs, "network.peer.address")
		require.True(t, ok)
		assert.Equal(t, "10.0.0.9", addr.AsString())
		port, ok := attrValue(attrs, "network.peer.port")
		require.True(t, ok)
		assert.Equal(t, int64(8080), port.AsInt64())
	})

	// semconv defines the attribute as an IP or Unix socket address, but some
	// paths fall back to the Host header, which is a name.
	t.Run("omitted when the address is not an IP", func(t *testing.T) {
		for _, addr := range []string{"localhost", "api.example.com", "svc.default.svc.cluster.local"} {
			span := &request.Span{
				Type: request.EventTypeHTTPClient, Method: "GET", Path: "/x", Status: 200,
				Host: addr, HostPort: 8443,
			}
			attrs := TraceAttributesSelector(span, noOpts)
			_, ok := attrValue(attrs, "network.peer.address")
			assert.False(t, ok, "addr %q", addr)
			_, ok = attrValue(attrs, "network.peer.port")
			assert.False(t, ok, "port must not survive without the address (addr %q)", addr)
		}
	})

	t.Run("reported for IPv6", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeHTTPClient, Method: "GET", Path: "/x", Status: 200,
			Host: "2001:db8::1", HostPort: 443,
		}
		v, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.peer.address")
		require.True(t, ok)
		assert.Equal(t, "2001:db8::1", v.AsString())
	})

	t.Run("omitted where the client/server mapping is ambiguous", func(t *testing.T) {
		for _, et := range []request.EventType{request.EventTypeDNS, request.EventTypeFailedConnect} {
			span := &request.Span{Type: et, Peer: "10.0.0.5", PeerPort: 5, Host: "10.0.0.9", HostPort: 53}
			_, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.peer.address")
			assert.False(t, ok, "event type %v", et)
		}
	})

	t.Run("omitted with no socket address", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTPClient, Method: "GET", Status: 200}
		_, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.peer.address")
		assert.False(t, ok)
	})
}

func TestTraceAttributesSelector_NetworkProtocolVersion(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	t.Run("reported for every protocol that carries a version", func(t *testing.T) {
		cases := []struct {
			et      request.EventType
			version request.ProtoVersion
			want    string
		}{
			{request.EventTypeHTTP, request.ProtoVersionHTTP11, "1.1"},
			{request.EventTypeHTTP, request.ProtoVersionHTTP10, "1.0"},
			{request.EventTypeHTTP, request.ProtoVersionHTTP2, "2"},
			{request.EventTypeHTTPClient, request.ProtoVersionHTTP11, "1.1"},
			{request.EventTypeGRPC, request.ProtoVersionHTTP2, "2"},
			{request.EventTypeGRPCClient, request.ProtoVersionHTTP2, "2"},
		}
		for _, c := range cases {
			span := &request.Span{Type: c.et, ProtoVersion: c.version, Method: "GET", Path: "/x", Status: 200}
			v, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.protocol.version")
			require.True(t, ok, "event type %v", c.et)
			assert.Equal(t, c.want, v.AsString())
		}
	})

	t.Run("omitted when the version was never determined", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/x", Status: 200}
		_, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.protocol.version")
		assert.False(t, ok)
	})

	t.Run("protocol name is not reported", func(t *testing.T) {
		span := &request.Span{Type: request.EventTypeHTTP, ProtoVersion: request.ProtoVersionHTTP11, Method: "GET", Path: "/x", Status: 200}
		_, ok := attrValue(TraceAttributesSelector(span, noOpts), "network.protocol.name")
		assert.False(t, ok)
	})
}

func TestTraceAttributesSelector_DBResponseStatusCode(t *testing.T) {
	noOpts := defaultTraceAttrs(t)

	t.Run("mysql failure reports the vendor error code", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeSQLClient, Method: "SELECT", Status: 1,
			SQLError: &request.SQLError{Code: 1146, SQLState: "#42S02"},
		}
		attrs := TraceAttributesSelector(span, noOpts)
		v, ok := attrValue(attrs, "db.response.status_code")
		require.True(t, ok)
		assert.Equal(t, "1146", v.AsString())
	})

	t.Run("elasticsearch reports the HTTP status code whenever a response was received", func(t *testing.T) {
		for _, status := range []int{200, 404} {
			span := &request.Span{
				Type: request.EventTypeHTTPClient, SubType: request.HTTPSubtypeElasticsearch,
				Method: "GET", Path: "/products/_search", Status: status,
				Elasticsearch: &request.Elasticsearch{DBSystemName: "elasticsearch"},
			}
			attrs := TraceAttributesSelector(span, noOpts)
			v, ok := attrValue(attrs, "db.response.status_code")
			require.True(t, ok, "status %d", status)
			assert.Equal(t, strconv.Itoa(status), v.AsString())
		}
	})

	t.Run("postgres failure reports the SQLSTATE (protocol has no vendor code)", func(t *testing.T) {
		span := &request.Span{
			Type: request.EventTypeSQLClient, Method: "SELECT", Status: 1,
			SQLError: &request.SQLError{SQLState: "42P01"},
		}
		attrs := TraceAttributesSelector(span, noOpts)
		v, ok := attrValue(attrs, "db.response.status_code")
		require.True(t, ok)
		assert.Equal(t, "42P01", v.AsString())
	})
}

func TestGenerateTracesSetsOBISchemaURLAndScope(t *testing.T) {
	cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)
	span := request.Span{Type: request.EventTypeHTTP, Method: "GET", Path: "/", Status: 200}

	traces := GenerateTracesWithAttributes(
		cache,
		&span.Service,
		nil,
		&metadata.NodeMeta{},
		[]TraceSpanAndAttributes{{Span: &span, Attributes: TraceAttributesSelector(&span, map[attr.Name]struct{}{})}},
		"obi",
	)

	require.Equal(t, 1, traces.ResourceSpans().Len())
	rs := traces.ResourceSpans().At(0)
	assert.Equal(t, attr.OBISchemaURL, rs.SchemaUrl())
	_, ok := rs.Resource().Attributes().Get("otel.scope.name")
	assert.False(t, ok)

	require.Equal(t, 1, rs.ScopeSpans().Len())
	ss := rs.ScopeSpans().At(0)
	assert.Equal(t, attr.OBISchemaURL, ss.SchemaUrl())
	assert.Equal(t, "obi", ss.Scope().Name())
	assert.Equal(t, attr.TelemetryDistroVersion(), ss.Scope().Version())
}

func TestGenAISpanNameMatchesEmittedAttributes(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		subType  int
		genAI    *request.GenAI
		target   attribute.Key
		expected string
	}{
		{
			name:     "OpenAI chat",
			subType:  request.HTTPSubtypeOpenAI,
			genAI:    &request.GenAI{OpenAI: &request.VendorOpenAI{OperationName: request.ChatOperationName, Request: request.OpenAIInput{Model: "gpt-4o"}, ResponseModel: "gpt-4o-2024-08-06"}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat gpt-4o",
		},
		{
			name:     "OpenAI unrecognized endpoint",
			subType:  request.HTTPSubtypeOpenAI,
			genAI:    &request.GenAI{OpenAI: &request.VendorOpenAI{OperationName: request.OtherOperationName, Request: request.OpenAIInput{Model: "gpt-4o"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "_OTHER gpt-4o",
		},
		{
			name:     "OpenAI-compatible chat",
			subType:  request.HTTPSubtypeOpenAICompatible,
			genAI:    &request.GenAI{OpenAICompatible: &request.VendorOpenAI{OperationName: request.ChatOperationName, ProviderName: "litellm", Request: request.OpenAIInput{Model: "gpt-4o-mini"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat gpt-4o-mini",
		},
		{
			name:     "Anthropic messages",
			subType:  request.HTTPSubtypeAnthropic,
			genAI:    &request.GenAI{Anthropic: &request.VendorAnthropic{Input: request.AnthropicRequest{Model: "claude-sonnet-4-6"}, Output: request.AnthropicResponse{Type: request.ChatOperationName, Model: "claude-sonnet-4-6"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat claude-sonnet-4-6",
		},
		{
			name:     "Anthropic without request model",
			subType:  request.HTTPSubtypeAnthropic,
			genAI:    &request.GenAI{Anthropic: &request.VendorAnthropic{Output: request.AnthropicResponse{Type: request.ChatOperationName, Model: "claude-sonnet-4-6"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat",
		},
		{
			name:     "Gemini without request model",
			subType:  request.HTTPSubtypeGemini,
			genAI:    &request.GenAI{Gemini: &request.VendorGemini{Output: request.GeminiResponse{ModelVersion: "gemini-2.0-flash-001"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "generate_content",
		},
		{
			name:     "Qwen empty operation",
			subType:  request.HTTPSubtypeQwen,
			genAI:    &request.GenAI{Qwen: &request.VendorOpenAI{Request: request.OpenAIInput{Model: "qwen-plus"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "_OTHER qwen-plus",
		},
		{
			name:     "Ollama",
			subType:  request.HTTPSubtypeOllama,
			genAI:    &request.GenAI{Ollama: &request.VendorOpenAI{OperationName: request.ChatOperationName, Request: request.OpenAIInput{Model: "llama3.2"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat llama3.2",
		},
		{
			name:     "Cohere",
			subType:  request.HTTPSubtypeCohere,
			genAI:    &request.GenAI{Cohere: &request.VendorOpenAI{OperationName: request.ChatOperationName, Request: request.OpenAIInput{Model: "command-a-03-2025"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "chat command-a-03-2025",
		},
		{
			name:     "Bedrock",
			subType:  request.HTTPSubtypeAWSBedrock,
			genAI:    &request.GenAI{Bedrock: &request.VendorBedrock{Model: "amazon.titan-text-premier-v1:0"}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "invoke_model amazon.titan-text-premier-v1:0",
		},
		{
			name:     "Embedding",
			subType:  request.HTTPSubtypeEmbedding,
			genAI:    &request.GenAI{Embedding: &request.VendorEmbedding{Provider: "voyage", Model: "voyage-3"}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "embeddings voyage-3",
		},
		{
			name:     "Rerank without request model",
			subType:  request.HTTPSubtypeRerank,
			genAI:    &request.GenAI{Rerank: &request.VendorRerank{Provider: "cohere", Output: request.RerankResponse{Model: "rerank-v3.5"}}},
			target:   attr.GenAIRequestModel.OTEL(),
			expected: "rerank",
		},
		{
			name:     "Retrieval with data source",
			subType:  request.HTTPSubtypeRetrieval,
			genAI:    &request.GenAI{Retrieval: &request.VendorRetrieval{Provider: "pinecone", Input: request.RetrievalRequest{Namespace: "docs"}}},
			target:   obiconv.GenAIDataSourceIDKey,
			expected: "retrieval docs",
		},
		{
			name:     "Retrieval without data source",
			subType:  request.HTTPSubtypeRetrieval,
			genAI:    &request.GenAI{Retrieval: &request.VendorRetrieval{Provider: "qdrant"}},
			target:   obiconv.GenAIDataSourceIDKey,
			expected: "retrieval",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			span := &request.Span{Type: request.EventTypeHTTPClient, SubType: tc.subType, Method: "POST", Route: "/v1/any", GenAI: tc.genAI}
			selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))

			operation, ok := selected.Get(string(attr.GenAIOperationName))
			require.True(t, ok)

			fromAttributes := operation.Str()
			if target, ok := selected.Get(string(tc.target)); ok {
				fromAttributes += " " + target.Str()
			}

			assert.Equal(t, tc.expected, span.TraceName())
			assert.Equal(t, fromAttributes, span.TraceName())
		})
	}
}

func TestExportedSpansCarrySampledFlag(t *testing.T) {
	span := request.Span{
		Type:         request.EventTypeHTTP,
		Method:       "GET",
		Path:         "/",
		TraceID:      trace2.TraceID{1},
		SpanID:       trace2.SpanID{1},
		ParentSpanID: trace2.SpanID{2},
	}

	exported := generateTraceSpan(t, TraceSpanAndAttributes{Span: &span})

	assert.Equal(t, uint32(trace2.FlagsSampled), exported.Flags())
}

type decisionSampler struct {
	decision sdktrace.SamplingDecision
}

func (s decisionSampler) ShouldSample(sdktrace.SamplingParameters) sdktrace.SamplingResult {
	return sdktrace.SamplingResult{Decision: s.decision}
}

func (decisionSampler) Description() string {
	return "decision sampler"
}

func TestExportedSpansCarryTheSamplerDecision(t *testing.T) {
	tests := []struct {
		name     string
		decision sdktrace.SamplingDecision
		flags    uint32
	}{
		{name: "record and sample", decision: sdktrace.RecordAndSample, flags: uint32(trace2.FlagsSampled)},
		{name: "record only", decision: sdktrace.RecordOnly, flags: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			span := request.Span{
				Type:         request.EventTypeHTTP,
				Method:       "GET",
				Path:         "/",
				RequestStart: 1,
				Start:        2,
				End:          3,
				TraceID:      trace2.TraceID{1},
				SpanID:       trace2.SpanID{1},
				TraceFlags:   uint8(trace2.FlagsSampled),
			}

			groups := GroupSpans(
				t.Context(),
				[]request.Span{span},
				map[attr.Name]struct{}{},
				decisionSampler{decision: tt.decision},
				instrumentations.NewInstrumentationSelection(
					[]instrumentations.Instrumentation{instrumentations.InstrumentationALL},
				),
			)
			group := groups[span.Service.UID]
			require.Len(t, group, 1)

			cache := expirable2.NewLRU[svc.UID, []attribute.KeyValue](10, nil, 0)
			traces := GenerateTracesWithAttributes(cache, &span.Service, nil, &metadata.NodeMeta{}, group, "obi")

			// the request span and its queue and processing subspans
			spans := traces.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
			require.Equal(t, 3, spans.Len())
			for i := range spans.Len() {
				assert.Equal(t, tt.flags, spans.At(i).Flags(), spans.At(i).Name())
			}
		})
	}
}

func TestHTTPServerAddressFromRequestHost(t *testing.T) {
	defaultAttrs, err := UserSelectedAttributes(&attributes.SelectorConfig{})
	require.NoError(t, err)
	tests := []struct {
		statement string
		authority string
		want      string
	}{
		{"http;api.example.com:8080", "", "api.example.com"},
		{"https;api.example.com", "", "api.example.com"},
		{"http;127.0.0.1", "", "127.0.0.1"},
		{"http;[2001:db8::1]:8080", "", "2001:db8::1"},
		{"", "api.example.com:8443", "api.example.com"},
		{"http;other.example.com", "api.example.com:8443", "api.example.com"},
		{"", "[2001:db8::1]:8443", "2001:db8::1"},
		{"http;", "", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.statement, func(t *testing.T) {
			span := &request.Span{
				Type:             request.EventTypeHTTP,
				Method:           "GET",
				Path:             "/",
				Status:           200,
				Statement:        tt.statement,
				RequestAuthority: tt.authority,
				HostName:         "service-name",
				HostPort:         8080,
				Host:             "10.0.0.1",
			}
			selected := AttrsToMap(TraceAttributesSelector(span, defaultAttrs))
			got, ok := selected.Get("server.address")
			assert.Equal(t, tt.want != "", ok)
			if ok {
				assert.Equal(t, tt.want, got.Str())
				port, ok := selected.Get("server.port")
				require.True(t, ok)
				assert.Equal(t, int64(8080), port.Int())
			}
		})
	}
}

func TestRedisPubSubReceiveConventions(t *testing.T) {
	span := &request.Span{Type: request.EventTypeRedisPubSub, Method: request.MessagingReceive, Path: "orders.eu", ContentLength: 7}
	assert.Equal(t, trace2.SpanKindClient, spanKind(span))
	assert.Equal(t, "receive orders.eu", span.TraceName())
	assert.Equal(t, "SPAN_KIND_CLIENT", span.ServiceGraphKind())
	assert.Equal(t, "messaging_system", span.ServiceGraphConnectionType())
	assert.True(t, span.IsClientSpan())
	assert.False(t, span.IsDBSpan())
	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))
	for key, want := range map[string]string{
		"messaging.system":           "redis",
		"messaging.operation.name":   "receive",
		"messaging.operation.type":   "receive",
		"messaging.destination.name": "orders.eu",
	} {
		value, ok := attrs.Get(key)
		require.True(t, ok, key)
		assert.Equal(t, want, value.Str(), key)
	}
	size, ok := attrs.Get("messaging.message.body.size")
	require.True(t, ok)
	assert.Equal(t, int64(7), size.Int())
	for _, key := range []string{"db.system.name", "db.operation.name", "db.query.text", "server.address", "server.port"} {
		_, ok := attrs.Get(key)
		assert.False(t, ok, key)
	}
}

func TestRedisPubSubCallbackKind(t *testing.T) {
	span := &request.Span{Type: request.EventTypeRedisPubSub, Method: request.MessagingProcess, Path: "orders.eu"}
	assert.Equal(t, trace2.SpanKindConsumer, spanKind(span))
	assert.Equal(t, "process orders.eu", span.TraceName())
	assert.Equal(t, "SPAN_KIND_CONSUMER", span.ServiceGraphKind())
	assert.False(t, span.IsClientSpan())
	attrs := AttrsToMap(TraceAttributesSelector(span, map[attr.Name]struct{}{}))
	op, ok := attrs.Get("messaging.operation.type")
	require.True(t, ok)
	assert.Equal(t, "process", op.Str())
	_, ok = attrs.Get("error.type")
	assert.False(t, ok)

	span.Status = 1
	for _, optional := range []map[attr.Name]struct{}{nil, {attr.ErrorType: {}}} {
		attrs := TraceAttributesSelector(span, optional)
		count := 0
		for _, kv := range attrs {
			if kv.Key == semconv.ErrorTypeKey {
				assert.Equal(t, request.ErrorTypeOther, kv.Value.AsString())
				count++
			}
		}
		assert.Equal(t, 1, count)
	}
}
