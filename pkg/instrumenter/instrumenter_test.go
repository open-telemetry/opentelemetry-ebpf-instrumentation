// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package instrumenter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/sdk/resource"

	"go.opentelemetry.io/obi/internal/config/convert"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/transform"
)

func TestServiceNameTemplate(t *testing.T) {
	cfg := &obi.Config{
		Attributes: obi.Attributes{
			Kubernetes: transform.KubernetesDecorator{
				ServiceNameTemplate: "{{asdf}}",
			},
		},
	}

	temp, err := buildServiceNameTemplate(cfg)
	assert.Nil(t, temp)
	if assert.Error(t, err) {
		assert.Equal(t, `unable to parse service name template: template: serviceNameTemplate:1: function "asdf" not defined`, err.Error())
	}

	cfg.Attributes.Kubernetes.ServiceNameTemplate = `{{- if eq .Meta.Pod nil }}{{.Meta.Name}}{{ else }}{{- .Meta.Namespace }}/{{ index .Meta.Labels "app.kubernetes.io/name" }}/{{ index .Meta.Labels "app.kubernetes.io/component" -}}{{ if .ContainerName }}/{{ .ContainerName -}}{{ end -}}{{ end -}}`
	temp, err = buildServiceNameTemplate(cfg)

	require.NoError(t, err)
	assert.NotNil(t, temp)

	cfg.Attributes.Kubernetes.ServiceNameTemplate = ""
	temp, err = buildServiceNameTemplate(cfg)
	require.NoError(t, err)
	assert.Nil(t, temp)
}

// TestRun_WithDynamicSelector verifies that when the caller passes a selector via
// WithDynamicSelector, Run uses it and the caller can add/remove PIDs on it directly—
// no callback or reference to the instrumenter is needed.
func TestRun_WithDynamicSelector(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sel := discover.NewDynamicSelector()
	cfg := &obi.Config{
		ChannelBufferLen: 1,
		Traces:           otelcfg.TracesConfig{TracesEndpoint: "http://localhost:0"},
		Discovery: services.DiscoveryConfig{
			Instrument: services.GlobDefinitionCriteria{
				services.GlobAttributes{Name: "test-svc", OpenPorts: services.IntEnum{Ranges: []services.IntRange{{Start: 8080}}}},
			},
		},
	}
	require.True(t, cfg.Enabled(obi.FeatureAppO11y), "test config must enable App O11y")

	opts := []Option{WithDynamicSelector(sel)}
	done := make(chan struct{})
	go func() {
		_ = Run(ctx, cfg, opts...)
		close(done)
	}()

	time.Sleep(2 * time.Second)
	sel.AddPIDs(42, 100)
	sel.AddPIDs(42, 200)
	sel.RemovePIDs(42)
	sel.RemovePIDs(999)
	pids, ok := sel.GetPIDs()
	require.True(t, ok)
	assert.Equal(t, []app.PID{100, 200}, pids)
	cancel()
	<-done
}

func TestRunWithContextInfo_ExternalSpanExport(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
		want bool
	}{
		{name: "default export queue", want: false},
		{
			name: "overridden export queue",
			opts: []Option{OverrideAppExportQueue(msg.NewQueue[[]request.Span]())},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// no features enabled: Run applies the options and returns without starting a pipeline
			cfg := &obi.Config{}
			require.False(t, cfg.Enabled(obi.FeatureAppO11y))
			ctxInfo := &global.ContextInfo{}

			require.NoError(t, RunWithContextInfo(t.Context(), cfg, ctxInfo, tc.opts...))

			assert.Equal(t, tc.want, ctxInfo.ExternalSpanExport)
		})
	}
}

func TestBuildCommonContextInfo_EBPFReverseDNS(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.Attributes.MetadataRetry = metadata.RetryConfig{Timeout: time.Millisecond}
	cfg.Attributes.Kubernetes.Enable = kubeflags.EnabledFalse

	ctxInfo, err := BuildCommonContextInfo(t.Context(), &cfg)
	require.NoError(t, err)
	assert.NotNil(t, ctxInfo.EBPFReverseDNS)
}

func TestBuildCommonContextInfo_ResourceDetectors(t *testing.T) {
	expected, err := resource.New(t.Context(), resource.WithOSDescription())
	require.NoError(t, err)
	description, ok := expected.Set().Value("os.description")
	require.True(t, ok)
	require.NotEmpty(t, description.AsString())

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"Cluster":"test","TaskARN":"arn:aws:ecs:us-west-2:123456789012:task/test/task-1"}`)
	}))
	t.Cleanup(server.Close)
	t.Setenv("ECS_CONTAINER_METADATA_URI_V4", server.URL)
	t.Setenv("ECS_CONTAINER_METADATA_URI", "")

	for _, tc := range []struct {
		name      string
		selection string
		os        bool
		ecs       bool
	}{
		{name: "none", selection: "{}"},
		{name: "OS only", selection: "{detectors: [{os.description: {}}]}", os: true},
		{name: "cloud and OS", selection: "{detectors: [{aws.ecs: {}}, {os.description: {}}]}", os: true, ecs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests.Store(0)
			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
resource:
  detection/development: %s
extensions:
  obi:
    version: "2.0"
`, tc.selection)))
			require.NoError(t, err)
			cfg, err := convert.DocumentToRuntime(doc)
			require.NoError(t, err)
			cfg.Attributes.Kubernetes.Enable = kubeflags.EnabledFalse
			cfg.Attributes.HostID.Override = "host-override"

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctxInfo, err := BuildCommonContextInfo(ctx, cfg)
			require.NoError(t, err)
			assert.Equal(t, "host-override", ctxInfo.NodeMeta.HostID)
			assert.Equal(t, tc.ecs, ctxInfo.NodeMeta.Features.Has(metadata.ClusterECS))
			assert.Equal(t, tc.ecs, requests.Load() > 0)
			osEntry := metadata.Entry{Key: "os.description", Value: description.AsString()}
			if tc.os {
				assert.Contains(t, ctxInfo.NodeMeta.Metadata, osEntry)
			} else {
				assert.NotContains(t, ctxInfo.NodeMeta.Metadata, osEntry)
			}
		})
	}
}
