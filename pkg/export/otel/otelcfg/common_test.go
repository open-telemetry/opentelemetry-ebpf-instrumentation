// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otelcfg

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/buildinfo"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/metadata"
)

func TestReporterPoolDoesNotReuseExpiredLastReporter(t *testing.T) {
	now := time.Unix(0, 0)
	service := &svc.Attrs{UID: svc.UID{Name: "svc"}}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Second,
		func() time.Time { return now },
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(service)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	now = now.Add(time.Second)
	second, err := reporters.For(service)
	require.NoError(t, err)

	assert.Equal(t, 2, second)
	assert.Equal(t, []int{1}, evicted)
	assert.Equal(t, 2, constructed)
}

func TestReporterPoolRemoveDoesNotReuseLastReporter(t *testing.T) {
	service := &svc.Attrs{UID: svc.UID{Name: "svc"}}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Minute,
		time.Now,
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(service)
	require.NoError(t, err)
	require.True(t, reporters.Remove(service.UID))

	second, err := reporters.For(service)
	require.NoError(t, err)

	assert.Equal(t, 1, first)
	assert.Equal(t, 2, second)
	assert.Equal(t, []int{1}, evicted)
	assert.Equal(t, 2, constructed)
}

func TestReporterPoolReusesReporterWhenPodUIDBecomesEmpty(t *testing.T) {
	withPod := &svc.Attrs{
		UID:      svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{attr.K8sPodUID: "uid-pod-1"},
	}
	// e.g. final snapshot of a terminated process: same svc.UID, metadata already reset
	withoutPod := &svc.Attrs{
		UID:      withPod.UID,
		Metadata: map[attr.Name]string{},
	}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Minute,
		time.Now,
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(withPod)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	// fast path (lastReporter is set)
	second, err := reporters.For(withoutPod)
	require.NoError(t, err)
	assert.Equal(t, 1, second)

	// slow path (another service in between resets the fast path)
	other := &svc.Attrs{UID: svc.UID{Name: "other"}}
	_, err = reporters.For(other)
	require.NoError(t, err)
	third, err := reporters.For(withoutPod)
	require.NoError(t, err)
	assert.Equal(t, 1, third)

	assert.Equal(t, 2, constructed) // only "web" and "other"
	assert.Empty(t, evicted)
}

func TestReporterPoolRefreshesWhenPodUIDArrivesAfterEmpty(t *testing.T) {
	withoutPod := &svc.Attrs{
		UID:      svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{},
	}
	// e.g. the pod metadata is decorated after the service was first seen
	withPod := &svc.Attrs{
		UID:      withoutPod.UID,
		Metadata: map[attr.Name]string{attr.K8sPodUID: "uid-pod-1"},
	}

	newPool := func(constructed *int, evicted *[]int) *ReporterPool[*svc.Attrs, int] {
		reporters, err := NewReporterPool[*svc.Attrs, int](
			10,
			time.Minute,
			time.Now,
			func(_ svc.UID, value int) {
				*evicted = append(*evicted, value)
			},
			func(_ *svc.Attrs) (int, error) {
				*constructed++
				return *constructed, nil
			},
		)
		require.NoError(t, err)
		return &reporters
	}

	t.Run("fast path", func(t *testing.T) {
		constructed := 0
		evicted := []int{}
		reporters := newPool(&constructed, &evicted)

		first, err := reporters.For(withoutPod)
		require.NoError(t, err)
		assert.Equal(t, 1, first)

		// the pod UID arrives while lastReporter is still set: evict and rebuild
		second, err := reporters.For(withPod)
		require.NoError(t, err)
		assert.Equal(t, 2, second)
		assert.Equal(t, []int{1}, evicted)
		assert.Equal(t, 2, constructed)

		// the rebuilt reporter is then reused
		again, err := reporters.For(withPod)
		require.NoError(t, err)
		assert.Equal(t, 2, again)
		assert.Equal(t, 2, constructed)
	})

	t.Run("slow path", func(t *testing.T) {
		constructed := 0
		evicted := []int{}
		reporters := newPool(&constructed, &evicted)

		first, err := reporters.For(withoutPod)
		require.NoError(t, err)
		assert.Equal(t, 1, first)

		// another service in between resets the fast path
		_, err = reporters.For(&svc.Attrs{UID: svc.UID{Name: "other"}})
		require.NoError(t, err)
		assert.Equal(t, 2, constructed)

		rebuilt, err := reporters.For(withPod)
		require.NoError(t, err)
		assert.Equal(t, 3, rebuilt)
		assert.Equal(t, []int{1}, evicted)
		assert.Equal(t, 3, constructed)
	})
}

func TestReporterPoolRefreshesWhenPodUIDChanges(t *testing.T) {
	service1 := &svc.Attrs{
		UID: svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{
			attr.K8sPodUID: "uid-pod-1",
		},
	}
	service2 := &svc.Attrs{
		UID: svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{
			attr.K8sPodUID: "uid-pod-2",
		},
	}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Minute,
		time.Now,
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(service1)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	// Same service1 again (should reuse cached reporter without re-constructing)
	firstAgain, err := reporters.For(service1)
	require.NoError(t, err)
	assert.Equal(t, 1, firstAgain)
	assert.Equal(t, 1, constructed)

	// StatefulSet pod is recreated with the same UID (name/namespace/instance) but a new pod UID
	second, err := reporters.For(service2)
	require.NoError(t, err)
	assert.Equal(t, 2, second)
	assert.Equal(t, []int{1}, evicted)
	assert.Equal(t, 2, constructed)

	// Accessing service2 again reuses the new reporter
	secondAgain, err := reporters.For(service2)
	require.NoError(t, err)
	assert.Equal(t, 2, secondAgain)
	assert.Equal(t, 2, constructed)

	// Asking for service1 again (with old pod UID) replaces the entry: evicts reporter 2 and constructs 3
	firstRebuilt, err := reporters.For(service1)
	require.NoError(t, err)
	assert.Equal(t, 3, firstRebuilt)
	assert.Equal(t, []int{1, 2}, evicted)
	assert.Equal(t, 3, constructed)
}

func TestReporterPoolPodUIDChangeAfterOtherService(t *testing.T) {
	service1 := &svc.Attrs{
		UID: svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{
			attr.K8sPodUID: "uid-pod-1",
		},
	}
	otherService := &svc.Attrs{
		UID: svc.UID{Name: "other", Namespace: "default", Instance: "default.other-0.other"},
		Metadata: map[attr.Name]string{
			attr.K8sPodUID: "uid-other-1",
		},
	}
	service2 := &svc.Attrs{
		UID: svc.UID{Name: "web", Namespace: "default", Instance: "default.web-0.web"},
		Metadata: map[attr.Name]string{
			attr.K8sPodUID: "uid-pod-2",
		},
	}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Minute,
		time.Now,
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(service1)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	// Interleave with another service
	other, err := reporters.For(otherService)
	require.NoError(t, err)
	assert.Equal(t, 2, other)
	assert.Equal(t, 2, constructed)

	// Pod UID changes for web service - exercises the get() path (not lastReporter fast path)
	second, err := reporters.For(service2)
	require.NoError(t, err)
	assert.Equal(t, 3, second)
	assert.Equal(t, 3, constructed)
	assert.Equal(t, []int{1}, evicted)

	// Query service2 again
	secondAgain, err := reporters.For(service2)
	require.NoError(t, err)
	assert.Equal(t, 3, secondAgain)
	assert.Equal(t, 3, constructed)

	// Querying service1 (old pod UID) again replaces the entry: evicts reporter 3 and constructs 4
	firstRebuilt, err := reporters.For(service1)
	require.NoError(t, err)
	assert.Equal(t, 4, firstRebuilt)
	assert.Equal(t, 4, constructed)
	assert.Equal(t, []int{1, 3}, evicted)
}

func TestReporterPoolServiceWithNoMetadata(t *testing.T) {
	now := time.Unix(0, 0)
	serviceNoMeta := &svc.Attrs{
		UID: svc.UID{Name: "bare-svc", Namespace: "default"},
	}
	constructed := 0
	evicted := []int{}

	reporters, err := NewReporterPool[*svc.Attrs, int](
		10,
		time.Minute,
		func() time.Time { return now },
		func(_ svc.UID, value int) {
			evicted = append(evicted, value)
		},
		func(_ *svc.Attrs) (int, error) {
			constructed++
			return constructed, nil
		},
	)
	require.NoError(t, err)

	first, err := reporters.For(serviceNoMeta)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	// Repeated access uses fast path
	firstAgain, err := reporters.For(serviceNoMeta)
	require.NoError(t, err)
	assert.Equal(t, 1, firstAgain)
	assert.Equal(t, 1, constructed)

	// Service with no metadata never gets evicted prematurely
	assert.Empty(t, evicted)

	val, found := reporters.Lookup(serviceNoMeta.UID)
	assert.True(t, found)
	assert.Equal(t, 1, val)

	// Explicit remove works
	require.True(t, reporters.Remove(serviceNoMeta.UID))
	assert.Equal(t, []int{1}, evicted)
	_, found = reporters.Lookup(serviceNoMeta.UID)
	assert.False(t, found)
}

func TestOtlpOptions_AsMetricHTTP(t *testing.T) {
	type testCase struct {
		in  OTLPOptions
		len int
	}
	testCases := []testCase{
		{in: OTLPOptions{Endpoint: "foo"}, len: 1},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo"}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", SkipTLSVerify: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true, SkipTLSVerify: true}, len: 3},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo", SkipTLSVerify: true}, len: 3},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo", Insecure: true, SkipTLSVerify: true}, len: 4},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			assert.Len(t, tc.in.AsMetricHTTP(), tc.len)
		})
	}
}

func TestOtlpOptions_AsMetricGRPC(t *testing.T) {
	type testCase struct {
		in  OTLPOptions
		len int
	}
	testCases := []testCase{
		{in: OTLPOptions{Endpoint: "foo"}, len: 1},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", SkipTLSVerify: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true, SkipTLSVerify: true}, len: 3},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			assert.Len(t, tc.in.AsMetricGRPC(), tc.len)
		})
	}
}

func TestOtlpOptions_AsTraceHTTP(t *testing.T) {
	type testCase struct {
		in  OTLPOptions
		len int
	}
	testCases := []testCase{
		{in: OTLPOptions{Endpoint: "foo"}, len: 1},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo"}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", SkipTLSVerify: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true, SkipTLSVerify: true}, len: 3},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo", SkipTLSVerify: true}, len: 3},
		{in: OTLPOptions{Endpoint: "foo", URLPath: "/foo", Insecure: true, SkipTLSVerify: true}, len: 4},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			assert.Len(t, tc.in.AsTraceHTTP(), tc.len)
		})
	}
}

func TestOtlpOptions_AsTraceGRPC(t *testing.T) {
	type testCase struct {
		in  OTLPOptions
		len int
	}
	testCases := []testCase{
		{in: OTLPOptions{Endpoint: "foo"}, len: 1},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", SkipTLSVerify: true}, len: 2},
		{in: OTLPOptions{Endpoint: "foo", Insecure: true, SkipTLSVerify: true}, len: 3},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			assert.Len(t, tc.in.AsTraceGRPC(), tc.len)
		})
	}
}

func TestParseProcessOTELEnvVar(t *testing.T) {
	type testCase struct {
		envVar   string
		expected map[string]string
	}

	testCases := []testCase{
		{envVar: "foo=bar", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,baz", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,baz=baz", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "foo=bar,baz=baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo=bar, baz=baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo = bar , baz =baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo = bar , baz =baz= ", expected: map[string]string{"foo": "bar", "baz": "baz="}},
		{envVar: ",a=b , c=d,=", expected: map[string]string{"a": "b", "c": "d"}},
		{envVar: "=", expected: map[string]string{}},
		{envVar: "====", expected: map[string]string{}},
		{envVar: "a====b", expected: map[string]string{"a": "===b"}},
		{envVar: "", expected: map[string]string{}},
	}

	const dummyVar = "foo"

	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			actual := map[string]string{}

			apply := func(k string, v string) {
				actual[k] = v
			}

			t.Setenv(dummyVar, tc.envVar)

			parseProcessOTELEnvVar(dummyVar, apply)

			assert.True(t, reflect.DeepEqual(actual, tc.expected))
		})
	}
}

func TestParseServiceOTELEnvVar(t *testing.T) {
	type testCase struct {
		envVar   string
		expected map[string]string
	}

	testCases := []testCase{
		{envVar: "foo=bar", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,baz", expected: map[string]string{"foo": "bar"}},
		{envVar: "foo=bar,baz=baz", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "foo=bar,baz=baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo=bar, baz=baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo = bar , baz =baz ", expected: map[string]string{"foo": "bar", "baz": "baz"}},
		{envVar: "  foo = bar , baz =baz= ", expected: map[string]string{"foo": "bar", "baz": "baz="}},
		{envVar: ",a=b , c=d,=", expected: map[string]string{"a": "b", "c": "d"}},
		{envVar: "=", expected: map[string]string{}},
		{envVar: "====", expected: map[string]string{}},
		{envVar: "a====b", expected: map[string]string{"a": "===b"}},
		{envVar: "", expected: map[string]string{}},
	}

	const dummyVar = "foo"

	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			actual := map[string]string{}

			apply := func(k string, v string) {
				actual[k] = v
			}

			parseServiceOTELEnvVar(&svc.Attrs{EnvVars: map[string]string{dummyVar: tc.envVar}}, dummyVar, apply)

			assert.True(t, reflect.DeepEqual(actual, tc.expected))
		})
	}
}

func TestParseProcessOTELEnvVar_notSet(t *testing.T) {
	actual := map[string]string{}

	apply := func(k string, v string) {
		actual[k] = v
	}

	parseProcessOTELEnvVar("NOT_SET_VAR", apply)

	assert.True(t, reflect.DeepEqual(actual, map[string]string{}))
}

func TestParseServiceOTELEnvVar_doesNotFallBackToProcessEnv(t *testing.T) {
	const dummyVar = "foo"

	t.Setenv(dummyVar, "from=process")

	for _, service := range []*svc.Attrs{nil, {}, {EnvVars: map[string]string{}}} {
		actual := map[string]string{}

		apply := func(k string, v string) {
			actual[k] = v
		}

		parseServiceOTELEnvVar(service, dummyVar, apply)

		assert.Empty(t, actual)
	}
}

func TestResolveOTLPEndpoint(t *testing.T) {
	type expected struct {
		e      string
		common bool
	}

	type testCase struct {
		endpoint string
		common   string
		expected expected
	}

	testCases := []testCase{
		{endpoint: "e1", common: "c1", expected: expected{e: "e1", common: false}},
		{endpoint: "e1", common: "", expected: expected{e: "e1", common: false}},
		{endpoint: "", common: "c1", expected: expected{e: "c1", common: true}},
		{endpoint: "", common: "", expected: expected{e: "", common: false}},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			ep, common := ResolveOTLPEndpoint(tc.endpoint, tc.common)

			assert.Equal(t, ep, tc.expected.e)
			assert.Equal(t, common, tc.expected.common)
		})
	}
}

func TestGetFilteredResourceAttrs(t *testing.T) {
	type testCase struct {
		name            string
		baseAttrs       []attribute.KeyValue
		attrSelector    attributes.Selection
		extraAttrs      []attribute.KeyValue
		prefixPatterns  []string
		expectedAttrs   []string
		unexpectedAttrs []string
	}

	testMetric := attributes.Name{
		Section: "test.metric",
	}

	testCases := []testCase{
		{
			name: "No filtering configuration",
			baseAttrs: []attribute.KeyValue{
				attribute.String("service.name", "test-service"),
				attribute.String("telemetry.sdk.name", "opentelemetry"),
				attribute.String("telemetry.distro.name", "opentelemetry-ebpf-instrumentation"),
			},
			attrSelector: attributes.Selection{},
			extraAttrs: []attribute.KeyValue{
				attribute.String("process.command_args", "/bin/test --arg1 --arg2"),
				attribute.String("process.pid", "12345"),
			},
			prefixPatterns: []string{"process."},
			expectedAttrs: []string{
				"service.name",
				"telemetry.sdk.name",
				"process.command_args",
				"process.pid",
			},
			unexpectedAttrs: []string{},
		},
		{
			name: "With filtering configuration excluding process.command_args",
			baseAttrs: []attribute.KeyValue{
				attribute.String("service.name", "test-service"),
				attribute.String("telemetry.sdk.name", "opentelemetry"),
				attribute.String("telemetry.distro.name", "opentelemetry-ebpf-instrumentation"),
			},
			attrSelector: attributes.Selection{
				testMetric.Section: attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"process.command_args"},
				},
			},
			extraAttrs: []attribute.KeyValue{
				attribute.String("process.command_args", "/bin/test --arg1 --arg2"),
				attribute.String("process.pid", "12345"),
			},
			prefixPatterns: []string{"test."},
			expectedAttrs: []string{
				"service.name",
				"telemetry.sdk.name",
				"process.pid",
			},
			unexpectedAttrs: []string{
				"process.command_args",
			},
		},
		{
			name: "With filtering configuration using glob patterns",
			baseAttrs: []attribute.KeyValue{
				attribute.String("service.name", "test-service"),
				attribute.String("telemetry.sdk.name", "opentelemetry"),
				attribute.String("telemetry.distro.name", "opentelemetry-ebpf-instrumentation"),
			},
			attrSelector: attributes.Selection{
				testMetric.Section: attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"process.*"},
				},
			},
			extraAttrs: []attribute.KeyValue{
				attribute.String("process.command_args", "/bin/test --arg1 --arg2"),
				attribute.String("process.pid", "12345"),
				attribute.String("host.name", "test-host"),
			},
			prefixPatterns: []string{"test."},
			expectedAttrs: []string{
				"service.name",
				"telemetry.sdk.name",
				"host.name",
			},
			unexpectedAttrs: []string{
				"process.command_args",
				"process.pid",
			},
		},
		{
			name: "With different exclusion patterns",
			baseAttrs: []attribute.KeyValue{
				attribute.String("service.name", "test-service"),
				attribute.String("telemetry.sdk.name", "opentelemetry"),
				attribute.String("telemetry.distro.name", "opentelemetry-ebpf-instrumentation"),
			},
			attrSelector: attributes.Selection{
				testMetric.Section: attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"process.command_args", "host.*"},
				},
			},
			extraAttrs: []attribute.KeyValue{
				attribute.String("process.command_args", "/bin/test --arg1 --arg2"),
				attribute.String("process.pid", "12345"),
				attribute.String("host.name", "test-host"),
			},
			prefixPatterns: []string{"test."},
			expectedAttrs: []string{
				"service.name",
				"telemetry.sdk.name",
				"process.pid",
			},
			unexpectedAttrs: []string{
				"process.command_args",
				"host.name",
			},
		},
		{
			name: "Testing selector order - specific patterns override general ones",
			baseAttrs: []attribute.KeyValue{
				attribute.String("service.name", "test-service"),
				attribute.String("telemetry.sdk.name", "opentelemetry"),
				attribute.String("telemetry.distro.name", "opentelemetry-ebpf-instrumentation"),
			},
			attrSelector: attributes.Selection{
				"*": attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"process.*", "host.*"},
				},
				"test.*": attributes.InclusionLists{
					Exclude: []string{"container.*"},
				},
				"test.metric": attributes.InclusionLists{
					Include: []string{"process.pid", "host.name"},
				},
			},
			extraAttrs: []attribute.KeyValue{
				attribute.String("process.command_args", "/bin/test --arg1 --arg2"),
				attribute.String("process.pid", "12345"),
				attribute.String("host.name", "test-host"),
				attribute.String("container.id", "container123"),
			},
			prefixPatterns: []string{"test."},
			expectedAttrs: []string{
				"service.name",
				"telemetry.sdk.name",
				"process.pid",
				"host.name",
			},
			unexpectedAttrs: []string{
				"process.command_args",
				"container.id",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := GetFilteredAttributesByPrefix(tc.baseAttrs, tc.attrSelector, tc.extraAttrs, tc.prefixPatterns)

			attrMap := make(map[string]attribute.Value)
			for _, attr := range result {
				attrMap[string(attr.Key)] = attr.Value
			}

			for _, attrName := range tc.expectedAttrs {
				_, ok := attrMap[attrName]
				assert.True(t, ok, "Expected attribute %s not found in result", attrName)
			}

			for _, attrName := range tc.unexpectedAttrs {
				_, ok := attrMap[attrName]
				assert.False(t, ok, "Unexpected attribute %s found in result", attrName)
			}
		})
	}
}

func resourceAttrsMap(attrs []attribute.KeyValue) map[string]string {
	attrMap := make(map[string]string, len(attrs))
	for _, attr := range attrs {
		attrMap[string(attr.Key)] = attr.Value.Emit()
	}
	return attrMap
}

func TestFilterResourceAttrs_DefaultPreservesResourceAttributes(t *testing.T) {
	nodeMeta := metadata.NodeMeta{
		HostID: "host-id",
		Metadata: []metadata.Entry{
			{Key: "cloud.account.id", Value: "account-id"},
			{Key: "cloud.availability_zone", Value: "us-east-1a"},
			{Key: "cloud.platform", Value: "aws_ec2"},
			{Key: "cloud.provider", Value: "aws"},
			{Key: "cloud.region", Value: "us-east-1"},
			{Key: "gcp.gce.instance.name", Value: "instance-name"},
			{Key: "host.image.id", Value: "ami-id"},
			{Key: "host.type", Value: "m4.xlarge"},
		},
	}
	service := svc.Attrs{
		UID:      svc.UID{Name: "test-app", Namespace: "default", Instance: "test-app-1"},
		HostName: "test-host",
		Metadata: map[attr.Name]string{
			attr.K8sPodName: "pod-1",
		},
	}

	attrs := resourceAttrsMap(GetAppResourceAttrs(&nodeMeta, &service))

	assert.Equal(t, "host-id", attrs["host.id"])
	assert.Equal(t, "test-host", attrs["host.name"])
	assert.Equal(t, "account-id", attrs["cloud.account.id"])
	assert.Equal(t, "us-east-1", attrs["cloud.region"])
	assert.Equal(t, "ami-id", attrs["host.image.id"])
	assert.Equal(t, "pod-1", attrs["k8s.pod.name"])
	assert.Equal(t, "test-app-1", attrs["service.instance.id"])
}

func TestFilterResourceAttrs_ResourceSelectionExcludesResourceAttributes(t *testing.T) {
	nodeMeta := metadata.NodeMeta{
		HostID: "host-id",
		Metadata: []metadata.Entry{
			{Key: "cloud.account.id", Value: "account-id"},
			{Key: "cloud.availability_zone", Value: "us-east-1a"},
			{Key: "cloud.platform", Value: "aws_ec2"},
			{Key: "cloud.provider", Value: "aws"},
			{Key: "cloud.region", Value: "us-east-1"},
			{Key: "host.type", Value: "m4.xlarge"},
		},
	}
	service := svc.Attrs{
		UID:      svc.UID{Name: "test-app", Namespace: "default", Instance: "test-app-1"},
		HostName: "test-host",
		Metadata: map[attr.Name]string{
			attr.K8sNamespaceName: "default",
			attr.K8sPodName:       "pod-1",
		},
	}
	selection := attributes.Selection{
		"resource": attributes.InclusionLists{
			Exclude: []string{"cloud.account.id", "k8s.pod.name", "service.instance.id"},
		},
	}
	selection.Normalize()

	attrs := resourceAttrsMap(GetAppResourceAttrs(&nodeMeta, &service, selection))

	assert.Equal(t, "host-id", attrs["host.id"])
	assert.Equal(t, "us-east-1", attrs["cloud.region"])
	assert.Equal(t, "default", attrs["k8s.namespace.name"])
	assert.NotContains(t, attrs, "cloud.account.id")
	assert.NotContains(t, attrs, "k8s.pod.name")
	assert.NotContains(t, attrs, "service.instance.id")
}

func TestFilterResourceAttrs_ResourceSelectionIncludesResourceAttributes(t *testing.T) {
	attrs := []attribute.KeyValue{
		attribute.String("cloud.account.id", "account-id"),
		attribute.String("cloud.region", "us-east-1"),
		attribute.String("host.type", "m4.xlarge"),
		attribute.String("k8s.pod.name", "pod-1"),
	}
	selection := attributes.Selection{
		attributes.Resource.Section: attributes.InclusionLists{
			Include: []string{"cloud.*", "k8s.pod.name"},
			Exclude: []string{"cloud.account.id"},
		},
	}

	filtered := resourceAttrsMap(FilterResourceAttrs(attrs, selection))

	assert.Equal(t, map[string]string{
		"cloud.region": "us-east-1",
		"k8s.pod.name": "pod-1",
	}, filtered)
}

func TestResourceAttrsFromEnv_ResourceSelection(t *testing.T) {
	service := svc.Attrs{
		EnvVars: map[string]string{
			envResourceAttrs: "deployment.environment=prod,cloud.account.id=account-id",
		},
	}
	selection := attributes.Selection{
		attributes.Resource.Section: attributes.InclusionLists{
			Exclude: []string{"cloud.account.id"},
		},
	}

	attrs := resourceAttrsMap(ResourceAttrsFromEnv(&service, selection))

	assert.Equal(t, map[string]string{"deployment.environment": "prod"}, attrs)
}

func TestProcessResourceAttrsFromEnv(t *testing.T) {
	tests := []struct {
		name          string
		resourceAttrs string
		envVars       map[string]string
		expectedAttrs map[string]string
	}{
		{
			name:          "Simple key-value pairs without variables",
			resourceAttrs: "service.name=test-service,service.version=1.0.0",
			envVars:       map[string]string{},
			expectedAttrs: map[string]string{
				"service.name":    "test-service",
				"service.version": "1.0.0",
			},
		},
		{
			name:          "Environment variables with ${VAR} syntax",
			resourceAttrs: "k8s.pod.name=${POD_NAME},k8s.node.name=${NODE_NAME}",
			envVars: map[string]string{
				"POD_NAME":  "test-pod-123",
				"NODE_NAME": "test-node-456",
			},
			expectedAttrs: map[string]string{
				"k8s.pod.name":  "test-pod-123",
				"k8s.node.name": "test-node-456",
			},
		},
		{
			name:          "Environment variables with $(VAR) syntax",
			resourceAttrs: "k8s.pod.name=$(OTEL_RESOURCE_ATTRIBUTES_POD_NAME),k8s.node.name=$(OTEL_RESOURCE_ATTRIBUTES_NODE_NAME)",
			envVars: map[string]string{
				"OTEL_RESOURCE_ATTRIBUTES_POD_NAME":  "test-pod-789",
				"OTEL_RESOURCE_ATTRIBUTES_NODE_NAME": "test-node-012",
			},
			expectedAttrs: map[string]string{
				"k8s.pod.name":  "test-pod-789",
				"k8s.node.name": "test-node-012",
			},
		},
		{
			name:          "Mixed syntax with default values",
			resourceAttrs: "k8s.pod.name=$(POD_NAME:-default-pod),k8s.node.name=${NODE_NAME:-default-node}",
			envVars:       map[string]string{},
			expectedAttrs: map[string]string{
				"k8s.pod.name":  "default-pod",
				"k8s.node.name": "default-node",
			},
		},
		{
			name:          "Complex real-world example",
			resourceAttrs: "service.name=my-service,k8s.pod.name=$(OTEL_RESOURCE_ATTRIBUTES_POD_NAME),k8s.node.name=$(OTEL_RESOURCE_ATTRIBUTES_NODE_NAME),k8s.namespace.name=${K8S_NAMESPACE:-default}",
			envVars: map[string]string{
				"OTEL_RESOURCE_ATTRIBUTES_POD_NAME":  "web-server-pod-abc123",
				"OTEL_RESOURCE_ATTRIBUTES_NODE_NAME": "worker-node-xyz789",
				"K8S_NAMESPACE":                      "production",
			},
			expectedAttrs: map[string]string{
				"service.name":       "my-service",
				"k8s.pod.name":       "web-server-pod-abc123",
				"k8s.node.name":      "worker-node-xyz789",
				"k8s.namespace.name": "production",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.envVars {
				t.Setenv(k, v)
			}

			t.Setenv(envResourceAttrs, tt.resourceAttrs)

			attrs := processResourceAttrsFromEnv()

			attrMap := make(map[string]string)
			for _, attr := range attrs {
				attrMap[string(attr.Key)] = attr.Value.Emit()
			}

			assert.Len(t, attrMap, len(tt.expectedAttrs), "Number of attributes should match")
			for k, v := range tt.expectedAttrs {
				assert.Equal(t, v, attrMap[k], "Attribute %s should have value %s", k, v)
			}
		})
	}
}

// A component that vendors OBI sets buildinfo.Version at runtime (see the package comment on
// pkg/buildinfo), which happens after OBI's own package initialization. The distro version must
// therefore be read when the resource is built, not snapshotted into a package-level variable.
func TestResourceAttrsHonourRuntimeBuildinfoVersion(t *testing.T) {
	original := buildinfo.Version
	t.Cleanup(func() { buildinfo.Version = original })
	buildinfo.Version = "v9.9.9-vendored"

	attrs := resourceAttrs(&metadata.NodeMeta{}, &svc.Attrs{UID: svc.UID{Name: "svc"}})

	for _, kv := range attrs {
		if kv.Key == semconv.TelemetryDistroVersionKey {
			assert.Equal(t, "v9.9.9-vendored", kv.Value.AsString())
			return
		}
	}
	t.Fatalf("%s not found in resource attributes", semconv.TelemetryDistroVersionKey)
}

// OBI's own OTEL_RESOURCE_ATTRIBUTES provides deployment-wide defaults, so it must not
// override the per-target metadata OBI resolved.
func TestGetAppResourceAttrs_ProcessEnvRanksBelowResolvedMetadata(t *testing.T) {
	t.Setenv(envResourceAttrs, "k8s.pod.name=obi-collector-marker,deployment.environment=prod")

	nodeMeta := metadata.NodeMeta{HostID: "host-id"}
	service := svc.Attrs{
		UID: svc.UID{Name: "frontend", Namespace: "otel-demo", Instance: "frontend-5d76d69658-fhp4h"},
		Metadata: map[attr.Name]string{
			attr.K8sPodName: "frontend-5d76d69658-fhp4h",
		},
	}

	attrs := attribute.NewSet(GetAppResourceAttrs(&nodeMeta, &service)...)

	podName, ok := attrs.Value("k8s.pod.name")
	require.True(t, ok)
	assert.Equal(t, "frontend-5d76d69658-fhp4h", podName.Emit())

	// a key that no other source declares still reaches the target
	environment, ok := attrs.Value("deployment.environment")
	require.True(t, ok)
	assert.Equal(t, "prod", environment.Emit())
}

// Lying at the bottom of the precedence order does not exempt OBI's own
// OTEL_RESOURCE_ATTRIBUTES from the resource selection: an operator who excludes a key
// must not get it back through the agent environment.
func TestGetAppResourceAttrs_ProcessEnvObeysResourceSelection(t *testing.T) {
	t.Setenv(envResourceAttrs, "deployment.environment=prod,cloud.account.id=account-id")

	nodeMeta := metadata.NodeMeta{HostID: "host-id"}
	service := svc.Attrs{UID: svc.UID{Name: "frontend"}}
	selection := attributes.Selection{
		attributes.Resource.Section: attributes.InclusionLists{
			Exclude: []string{"cloud.account.id"},
		},
	}
	selection.Normalize()

	attrs := resourceAttrsMap(GetAppResourceAttrs(&nodeMeta, &service, selection))

	assert.Equal(t, "prod", attrs["deployment.environment"])
	assert.NotContains(t, attrs, "cloud.account.id")
}

// The full precedence order, as the exporters assemble it: the target's own
// OTEL_RESOURCE_ATTRIBUTES, then the metadata OBI resolved, then OBI's own environment.
func TestResourceAttrs_PrecedenceOrder(t *testing.T) {
	t.Setenv(envResourceAttrs, "deployment.environment=prod,k8s.pod.name=obi-collector-marker,test.marker=obi-env-probe")

	nodeMeta := metadata.NodeMeta{HostID: "host-id"}
	service := svc.Attrs{
		UID: svc.UID{Name: "frontend", Namespace: "otel-demo", Instance: "frontend-5d76d69658-fhp4h"},
		Metadata: map[attr.Name]string{
			attr.K8sPodName: "frontend-5d76d69658-fhp4h",
		},
		EnvVars: map[string]string{envResourceAttrs: "deployment.environment=canary"},
	}

	merged := append(GetAppResourceAttrs(&nodeMeta, &service), ResourceAttrsFromEnv(&service)...)
	attrs := attribute.NewSet(merged...)

	environment, ok := attrs.Value("deployment.environment")
	require.True(t, ok)
	assert.Equal(t, "canary", environment.Emit())

	podName, ok := attrs.Value("k8s.pod.name")
	require.True(t, ok)
	assert.Equal(t, "frontend-5d76d69658-fhp4h", podName.Emit())

	// the target declaring attributes of its own no longer discards the whole
	// deployment-wide default layer: it only overrides the keys it declares
	marker, ok := attrs.Value("test.marker")
	require.True(t, ok)
	assert.Equal(t, "obi-env-probe", marker.Emit())
}
