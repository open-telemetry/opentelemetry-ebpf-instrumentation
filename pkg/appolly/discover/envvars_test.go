// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
)

func TestKeepEnvVar(t *testing.T) {
	for _, name := range []string{
		"OTEL_SERVICE_NAME",
		"OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"TMPDIR",
		"CLASSPATH",
		"SPRING_APPLICATION_NAME",
		"PYTHONPATH",
		"GEM_HOME",
		"npm_package_json",
		"DENO_NO_PACKAGE_JSON",
		"APP_NAME",
	} {
		assert.True(t, keepEnvVar(name), name)
	}

	for _, name := range []string{
		"PATH",
		"HOME",
		"KUBERNETES_SERVICE_HOST",
		"ORDERS_PORT_8080_TCP_ADDR",
		"ORDERS_SERVICE_PORT",
		"otel_service_name",
	} {
		assert.False(t, keepEnvVar(name), name)
	}
}

func TestKeptEnvVarsServeOTelReads(t *testing.T) {
	service := svc.Attrs{EnvVars: keptEnv(map[string]string{
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector:4319",
		"OTEL_EXPORTER_OTLP_PROTOCOL":        "grpc",
		"OTEL_RESOURCE_ATTRIBUTES":           "deployment.environment=prod",
		"ORDERS_PORT_8080_TCP_ADDR":          "10.0.0.1",
	})}
	assert.Equal(t, map[string]string{
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector:4319",
		"OTEL_EXPORTER_OTLP_PROTOCOL":        "grpc",
		"OTEL_RESOURCE_ATTRIBUTES":           "deployment.environment=prod",
	}, service.EnvVars)

	span := request.Span{
		Type:     request.EventTypeGRPCClient,
		Path:     "/custom.Exporter/Export",
		HostPort: 4319,
		Service:  service,
	}
	assert.True(t, span.IsExportTracesSpan(4317))
	assert.False(t, span.IsExportMetricsSpan(4317))

	assert.Equal(t,
		[]attribute.KeyValue{attribute.String("deployment.environment", "prod")},
		otelcfg.ResourceAttrsFromEnv(&service))
}

func keptEnv(environ map[string]string) map[string]string {
	kept := map[string]string{}
	for name, value := range environ {
		if keepEnvVar(name) {
			kept[name] = value
		}
	}
	return kept
}
