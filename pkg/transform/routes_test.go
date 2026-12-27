// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/internal/transform/route"
	"go.opentelemetry.io/obi/pkg/internal/transform/route/clusterurl"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const testTimeout = 5 * time.Second

func TestUnmatchedWildcard(t *testing.T) {
	for _, tc := range []UnmatchType{"", UnmatchWildcard, "invalid_value"} {
		t.Run(string(tc), func(t *testing.T) {
			input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			router, err := RoutesProvider(&RoutesConfig{Unmatch: tc, Patterns: []string{"/user/:id"}},
				input, output)(t.Context())
			require.NoError(t, err)
			out := output.Subscribe()
			defer input.Close()
			go router(t.Context())
			input.Send([]request.Span{{Path: "/user/1234"}})
			assert.Equal(t, []request.Span{{
				Path:  "/user/1234",
				Route: "/user/:id",
			}}, testutil.ReadChannel(t, out, testTimeout))
			input.Send([]request.Span{{Path: "/some/path"}})
			assert.Equal(t, []request.Span{{
				Path:  "/some/path",
				Route: "/**",
			}}, testutil.ReadChannel(t, out, testTimeout))
		})
	}
}

func TestUnmatchedPath(t *testing.T) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Unmatch: UnmatchPath, Patterns: []string{"/user/:id"}},
		input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())
	input.Send([]request.Span{{Path: "/user/1234"}})
	assert.Equal(t, []request.Span{{
		Path:  "/user/1234",
		Route: "/user/:id",
	}}, testutil.ReadChannel(t, out, testTimeout))
	input.Send([]request.Span{{Path: "/some/path"}})
	assert.Equal(t, []request.Span{{
		Path:  "/some/path",
		Route: "/some/path",
	}}, testutil.ReadChannel(t, out, testTimeout))
}

func TestUnmatchedEmpty(t *testing.T) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Unmatch: UnmatchUnset, Patterns: []string{"/user/:id"}},
		input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())
	input.Send([]request.Span{{Path: "/user/1234"}})
	assert.Equal(t, []request.Span{{
		Path:  "/user/1234",
		Route: "/user/:id",
	}}, testutil.ReadChannel(t, out, testTimeout))
	input.Send([]request.Span{{Path: "/some/path"}})
	assert.Equal(t, []request.Span{{
		Path: "/some/path",
	}}, testutil.ReadChannel(t, out, testTimeout))
}

func TestUnmatchedAuto(t *testing.T) {
	for _, tc := range []UnmatchType{UnmatchHeuristic} {
		t.Run(string(tc), func(t *testing.T) {
			input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			router, err := RoutesProvider(&RoutesConfig{Unmatch: tc, Patterns: []string{"/user/:id"}, WildcardChar: "*"},
				input, output)(t.Context())
			require.NoError(t, err)
			out := output.Subscribe()
			defer input.Close()
			go router(t.Context())
			input.Send([]request.Span{{Path: "/user/1234"}})
			assert.Equal(t, []request.Span{{
				Path:  "/user/1234",
				Route: "/user/:id",
			}}, testutil.ReadChannel(t, out, testTimeout))
			input.Send([]request.Span{{Path: "/some/path", Type: request.EventTypeHTTP}})
			assert.Equal(t, []request.Span{{
				Path:  "/some/path",
				Route: "/some/path",
				Type:  request.EventTypeHTTP,
			}}, testutil.ReadChannel(t, out, testTimeout))
			input.Send([]request.Span{{Path: "/customer/1/job/2", Type: request.EventTypeHTTP}})
			assert.Equal(t, []request.Span{{
				Path:  "/customer/1/job/2",
				Route: "/customer/*/job/*",
				Type:  request.EventTypeHTTP,
			}}, testutil.ReadChannel(t, out, testTimeout))
			input.Send([]request.Span{{Path: "/customer/lfdsjd/job/erwejre", Type: request.EventTypeHTTPClient}})
			assert.Equal(t, []request.Span{{
				Path:  "/customer/lfdsjd/job/erwejre",
				Route: "/customer/*/job/*",
				Type:  request.EventTypeHTTPClient,
			}}, testutil.ReadChannel(t, out, testTimeout))
		})
	}
}

func TestUnmatchedAutoLowCardinality(t *testing.T) {
	trie := clusterurl.NewPathTrie(3, '*')
	for _, tc := range []UnmatchType{UnmatchLowCardinality} {
		t.Run(string(tc), func(t *testing.T) {
			input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			router, err := RoutesProvider(&RoutesConfig{Unmatch: tc, WildcardChar: "*"},
				input, output)(t.Context())
			require.NoError(t, err)
			out := output.Subscribe()
			defer input.Close()
			go router(t.Context())
			input.Send([]request.Span{{Path: "/v1/user/1234", Type: request.EventTypeHTTP, Service: svc.Attrs{PathTrie: trie}}})
			s := testutil.ReadChannel(t, out, testTimeout)
			// Heuristic only detects the last component as an ID, 1234 -> *
			assert.Equal(t, "/v1/user/1234", s[0].Path)
			assert.Equal(t, "/v1/user/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v2/user/1234", Type: request.EventTypeHTTP, Service: svc.Attrs{PathTrie: trie}}})
			// Heuristic only detects the last component as an ID, 1234 -> *
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v2/user/1234", s[0].Path)
			assert.Equal(t, "/v2/user/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v3/user/1234", Type: request.EventTypeHTTP, Service: svc.Attrs{PathTrie: trie}}})
			// Heuristic only detects the last component as an ID, 1234 -> *
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v3/user/1234", s[0].Path)
			assert.Equal(t, "/v3/user/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v4/user/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			// We finally blow the cardinality of the first path segment, v4 -> *
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v4/user/1234", s[0].Path)
			assert.Equal(t, "/*/user/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v1/user/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			// From now on, even previously matched routes are collapsed
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v1/user/1234", s[0].Path)
			assert.Equal(t, "/*/user/*", s[0].Route)
			// let's blow cardinality of the second path component, "user"
			input.Send([]request.Span{{Path: "/v1/user-one/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v1/user-one/1234", s[0].Path)
			assert.Equal(t, "/*/user-one/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v1/user-two/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v1/user-two/1234", s[0].Path)
			assert.Equal(t, "/*/user-two/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v1/user-three/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v1/user-three/1234", s[0].Path)
			assert.Equal(t, "/*/*/*", s[0].Route)
			input.Send([]request.Span{{Path: "/v1/user/1234", Type: request.EventTypeHTTPClient, Service: svc.Attrs{PathTrie: trie}}})
			// From now on, even previously matched routes are collapsed
			s = testutil.ReadChannel(t, out, testTimeout)
			assert.Equal(t, "/v1/user/1234", s[0].Path)
			assert.Equal(t, "/*/*/*", s[0].Route)
		})
	}
}

func TestIgnoreRoutes(t *testing.T) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{
		Unmatch: UnmatchPath, Patterns: []string{"/user/:id", "/v1/metrics"},
		IgnorePatterns: []string{"/v1/metrics/*", "/v1/traces/*", "/exact"},
	}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())
	input.Send([]request.Span{{Path: "/user/1234"}})
	input.Send([]request.Span{{Path: "/v1/metrics"}}) // this is in routes and ignore, ignore takes precedence
	input.Send([]request.Span{{Path: "/v1/traces/1234/test"}})
	input.Send([]request.Span{{Path: "/v1/metrics/1234/test"}}) // this is in routes and ignore, ignore takes precedence
	input.Send([]request.Span{{Path: "/v1/traces"}})
	input.Send([]request.Span{{Path: "/exact"}})
	input.Send([]request.Span{{Path: "/some/path"}})
	assert.Equal(t, []request.Span{{
		Path:  "/user/1234",
		Route: "/user/:id",
	}}, filterIgnored(func() []request.Span { return testutil.ReadChannel(t, out, testTimeout) }))
	assert.Equal(t, []request.Span{{
		Path:  "/some/path",
		Route: "/some/path",
	}}, filterIgnored(func() []request.Span { return testutil.ReadChannel(t, out, testTimeout) }))
}

func TestIgnoreMode(t *testing.T) {
	s := request.Span{Path: "/user/1234"}
	setSpanIgnoreMode(IgnoreTraces, &s)
	assert.True(t, request.IgnoreTraces(&s))
	setSpanIgnoreMode(IgnoreMetrics, &s)
	assert.True(t, request.IgnoreMetrics(&s))
}

func TestDirectionalRoutes(t *testing.T) {
	incoming := services.RoutePolicy{
		Unmatch:        services.UnmatchPath,
		Patterns:       []string{"/incoming/{id}"},
		IgnorePatterns: []string{"/incoming/ignore"},
		IgnoredEvents:  services.IgnoreTraces,
	}
	outgoing := services.RoutePolicy{
		Unmatch:        services.UnmatchWildcard,
		Patterns:       []string{"/outgoing/{id}"},
		IgnorePatterns: []string{"/outgoing/ignore"},
		IgnoredEvents:  services.IgnoreMetrics,
	}
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: incoming,
		Outgoing: outgoing,
	}}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/incoming/123"},
		{Type: request.EventTypeHTTPClient, Path: "/outgoing/123"},
		{Type: request.EventTypeHTTP, Path: "/other"},
		{Type: request.EventTypeHTTPClient, Path: "/other"},
		{Type: request.EventTypeHTTP, Path: "/incoming/ignore"},
		{Type: request.EventTypeHTTPClient, Path: "/outgoing/ignore"},
		{Type: request.EventTypeGRPC, Path: "/incoming/ignore"},
		{Type: request.EventTypeSQLClient, Path: "/outgoing/ignore"},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 8)
	assert.Equal(t, "/incoming/{id}", spans[0].Route)
	assert.Equal(t, "/outgoing/{id}", spans[1].Route)
	assert.Equal(t, "/other", spans[2].Route)
	assert.Equal(t, wildCard, spans[3].Route)
	assert.True(t, request.IgnoreTraces(&spans[4]))
	assert.False(t, request.IgnoreMetrics(&spans[4]))
	assert.True(t, request.IgnoreMetrics(&spans[5]))
	assert.False(t, request.IgnoreTraces(&spans[5]))
	assert.Empty(t, spans[6].Route)
	assert.False(t, request.IgnoreMetrics(&spans[6]))
	assert.False(t, request.IgnoreTraces(&spans[6]))
	assert.Empty(t, spans[7].Route)
	assert.False(t, request.IgnoreMetrics(&spans[7]))
	assert.False(t, request.IgnoreTraces(&spans[7]))
}

func TestDirectionalRoutesPerServiceOverrides(t *testing.T) {
	global := services.DirectionalRoutePolicies{
		Incoming: services.RoutePolicy{
			Unmatch:  services.UnmatchPath,
			Patterns: []string{"/global/{id}"},
		},
		Outgoing: services.RoutePolicy{
			Unmatch:  services.UnmatchWildcard,
			Patterns: []string{"/outgoing/{id}"},
		},
	}
	emptyPatterns := []string{}
	servicePatterns := []string{"/service/{id}"}
	serviceUnmatched := services.UnmatchUnset
	outgoingUnmatched := services.UnmatchPath
	effective := (&services.DirectionalRoutePolicyOverrides{
		Incoming: &services.RoutePolicyOverride{
			Patterns: &servicePatterns,
			Unmatch:  &serviceUnmatched,
		},
		Outgoing: &services.RoutePolicyOverride{
			Patterns: &emptyPatterns,
			Unmatch:  &outgoingUnmatched,
		},
	}).Apply(global)
	service := svc.Attrs{HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"})}
	service.SetDirectionalRoutes(effective)

	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Directional: &global}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/service/123", Service: service},
		{Type: request.EventTypeHTTP, Path: "/global/123", Service: service},
		{Type: request.EventTypeHTTPClient, Path: "/outgoing/123", Service: service},
		{Type: request.EventTypeHTTPClient, Path: "/harvested/123", Service: service},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 4)
	assert.Equal(t, "/service/{id}", spans[0].Route)
	assert.Empty(t, spans[1].Route)
	assert.Equal(t, "/outgoing/123", spans[2].Route)
	assert.Equal(t, "/harvested/123", spans[3].Route)
}

func TestHarvestedRoutesOnlyApplyToServerSpans(t *testing.T) {
	service := svc.Attrs{HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"})}
	heuristic := services.RoutePolicy{Unmatch: services.UnmatchHeuristic, WildcardChar: "*"}

	for name, config := range map[string]*RoutesConfig{
		"legacy": {Unmatch: UnmatchHeuristic, WildcardChar: "*"},
		"directional": {Directional: &services.DirectionalRoutePolicies{
			Incoming: heuristic,
			Outgoing: heuristic,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			router, err := RoutesProvider(config, input, output)(t.Context())
			require.NoError(t, err)
			out := output.Subscribe()
			defer input.Close()
			go router(t.Context())

			input.Send([]request.Span{
				{Type: request.EventTypeHTTP, Path: "/harvested/123", Service: service},
				{Type: request.EventTypeHTTPClient, Path: "/harvested/123", Service: service},
			})
			spans := testutil.ReadChannel(t, out, testTimeout)
			require.Len(t, spans, 2)
			assert.Equal(t, "/harvested/{id}", spans[0].Route)
			assert.Equal(t, "/harvested/*", spans[1].Route)
		})
	}
}

func TestDirectionalRoutesRuleOnlyPolicyScope(t *testing.T) {
	baseline := services.DirectionalRoutePolicies{
		Incoming: services.RoutePolicy{Unmatch: services.UnmatchUnset},
		Outgoing: services.RoutePolicy{Unmatch: services.UnmatchUnset},
	}
	patterns := []string{"/service/{id}"}
	matchedService := svc.Attrs{HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"})}
	matchedService.IncomingRoutePolicy = svc.NewRoutePolicy(
		(&services.RoutePolicyOverride{Patterns: &patterns}).Apply(baseline.Incoming))
	unmatchedService := svc.Attrs{HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"})}

	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{
		Directional:         &baseline,
		DirectionalRuleOnly: true,
	}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/service/123", Service: matchedService},
		{Type: request.EventTypeHTTP, Path: "/harvested/123", Service: unmatchedService},
		{Type: request.EventTypeHTTPClient, Path: "/harvested/123", Service: matchedService},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 3)
	assert.Equal(t, "/service/{id}", spans[0].Route)
	assert.Empty(t, spans[1].Route)
	assert.Empty(t, spans[2].Route)
}

func TestDirectionalRoutesSkipAbsentGlobalDirection(t *testing.T) {
	policies := services.DirectionalRoutePolicies{
		Incoming: services.RoutePolicy{Unmatch: services.UnmatchPath},
		Outgoing: services.RoutePolicy{Unmatch: services.UnmatchHeuristic},
	}
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{
		Directional: &policies,
		DirectionalPolicyPresence: &DirectionalRoutePolicyPresence{
			Incoming: true,
		},
	}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	service := svc.Attrs{HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"})}
	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/incoming/123", Service: service},
		{Type: request.EventTypeHTTPClient, Path: "/harvested/123", Service: service},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 2)
	assert.Equal(t, "/incoming/123", spans[0].Route)
	assert.Empty(t, spans[1].Route)
}

func TestDirectionalRoutesUseDirectionalWildcards(t *testing.T) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: services.RoutePolicy{Unmatch: services.UnmatchHeuristic, WildcardChar: "#"},
		Outgoing: services.RoutePolicy{Unmatch: services.UnmatchHeuristic, WildcardChar: "%"},
	}}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/customer/1234"},
		{Type: request.EventTypeHTTPClient, Path: "/customer/1234"},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 2)
	assert.Equal(t, "/customer/#", spans[0].Route)
	assert.Equal(t, "/customer/%", spans[1].Route)
}

func TestDirectionalRoutesDisableLowCardinality(t *testing.T) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: services.RoutePolicy{Unmatch: services.UnmatchLowCardinality},
	}}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{Type: request.EventTypeHTTP, Path: "/orders/checkout"},
		{Type: request.EventTypeHTTP, Path: "/customers/profile"},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 2)
	assert.Equal(t, "/orders/checkout", spans[0].Route)
	assert.Equal(t, "/customers/profile", spans[1].Route)
}

func TestDirectionalRoutesKeepCardinalityPerService(t *testing.T) {
	policy := services.RoutePolicy{
		Unmatch:                   services.UnmatchLowCardinality,
		MaxPathSegmentCardinality: 1,
	}
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: policy,
	}}, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())

	input.Send([]request.Span{
		{
			Type: request.EventTypeHTTP,
			Path: "/orders/checkout",
			Service: svc.Attrs{
				IncomingPathTrie: svc.NewRoutePathTrie(policy),
			},
		},
		{
			Type: request.EventTypeHTTP,
			Path: "/customers/profile",
			Service: svc.Attrs{
				IncomingPathTrie: svc.NewRoutePathTrie(policy),
			},
		},
	})
	spans := testutil.ReadChannel(t, out, testTimeout)
	require.Len(t, spans, 2)
	assert.Equal(t, "/orders/checkout", spans[0].Route)
	assert.Equal(t, "/customers/profile", spans[1].Route)
}

func BenchmarkRoutesProvider_Wildcard(b *testing.B) {
	benchProvider(b, UnmatchWildcard)
}

func BenchmarkRoutesProvider_Heuristic(b *testing.B) {
	benchProvider(b, UnmatchHeuristic)
}

func benchProvider(b *testing.B, unmatch UnmatchType) {
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(&RoutesConfig{Unmatch: unmatch, Patterns: []string{
		"/users/{id}",
		"/users/{id}/product/{pid}",
	}}, input, output)(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	out := output.Subscribe()
	// 60% of unmatched routes
	benchmarkInput := []request.Span{
		{Type: request.EventTypeHTTP, Path: "/users/123"},
		{Type: request.EventTypeHTTP, Path: "/users/123/product/456"},
		{Type: request.EventTypeHTTP, Path: "/users"},
		{Type: request.EventTypeHTTP, Path: "/products/34322"},
		{Type: request.EventTypeHTTP, Path: "/users/123/delete"},
	}
	go router(b.Context())
	for b.Loop() {
		// the router sets Route in place and skips spans that already have one
		for i := range benchmarkInput {
			benchmarkInput[i].Route = ""
		}
		input.SendCtx(b.Context(), benchmarkInput)
		<-out
	}
	if benchmarkInput[0].Route != "/users/{id}" {
		b.Fatalf("last round was not routed: got %q", benchmarkInput[0].Route)
	}
}

func filterIgnored(reader func() []request.Span) []request.Span {
	for {
		input := reader()
		output := make([]request.Span, 0, len(input))
		for i := range input {
			s := &input[i]

			if request.IgnoreMetrics(s) {
				continue
			}

			if request.IgnoreTraces(s) {
				continue
			}

			output = append(output, *s)
		}

		if len(output) > 0 {
			return output
		}
	}
}
