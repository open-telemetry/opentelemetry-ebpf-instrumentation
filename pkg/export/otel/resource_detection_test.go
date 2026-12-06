// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/metadata"
)

func TestDetectedClusterNamePrecedence(t *testing.T) {
	node := metadata.NodeMeta{
		KubernetesClusterName: "detected-cluster",
		Metadata:              []metadata.Entry{{Key: attr.K8sClusterName, Value: "detected-cluster"}},
	}
	for _, tc := range []struct {
		name     string
		metadata map[attr.Name]string
		want     string
	}{
		{name: "undecorated", want: "detected-cluster"},
		{name: "configured", metadata: map[attr.Name]string{attr.K8sClusterName: "configured-cluster"}, want: "configured-cluster"},
		{name: "empty decoration", metadata: map[attr.Name]string{attr.K8sClusterName: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &svc.Attrs{Metadata: tc.metadata}
			traceAttrs := (&MetricsReporter{nodeMeta: node}).tracesResourceAttributes(service)
			for _, attrs := range [][]attribute.KeyValue{
				otelcfg.GetAppResourceAttrs(&node, service),
				otelcfg.GetResourceAttrs(&node, service),
				traceAttrs.ToSlice(),
			} {
				var values []string
				for _, kv := range attrs {
					if kv.Key == attr.K8sClusterName.OTEL() {
						values = append(values, kv.Value.AsString())
					}
				}
				require.Equal(t, []string{tc.want}, values)
			}
		})
	}
}
