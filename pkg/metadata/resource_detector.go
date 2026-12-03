// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metadata // import "go.opentelemetry.io/obi/pkg/metadata"

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.opentelemetry.io/contrib/detectors/autodetect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

// ValidateResourceDetector rejects detectors whose identity describes the OBI
// process or container rather than the host shared by instrumented services.
func ValidateResourceDetector(name string) error {
	switch name {
	case "process", "service", "container", "docker", "telemetry.sdk", "aws.lambda", "azure.container_apps":
		return errors.New("detector describes the OBI process or container, not the instrumented applications")
	}
	if strings.HasPrefix(name, "process.") {
		return errors.New("detector describes the OBI process, not the instrumented applications")
	}
	if !slices.Contains(autodetect.Registered(), autodetect.ID(name)) {
		return fmt.Errorf("unknown resource detector %q", name)
	}
	return nil
}

// Shared detectors can also return attributes about the agent's workload, such
// as EKS container.id. Keep only host, cloud, and cluster metadata here.
type sharedResourceDetector struct {
	resource.Detector
}

func (d sharedResourceDetector) Detect(ctx context.Context) (*resource.Resource, error) {
	detected, err := d.Detector.Detect(ctx)
	if detected == nil {
		return nil, err
	}
	attrs := detected.Attributes()
	attrs = slices.DeleteFunc(attrs, func(kv attribute.KeyValue) bool {
		name := string(kv.Key)
		return !strings.HasPrefix(name, "cloud.") && !strings.HasPrefix(name, "host.") &&
			!strings.HasPrefix(name, "os.") && !strings.HasPrefix(name, "k8s.cluster.")
	})
	return resource.NewWithAttributes(detected.SchemaURL(), attrs...), err
}

type hostResourceDetector struct{}

func (hostResourceDetector) Detect(ctx context.Context) (*resource.Resource, error) {
	return resource.New(ctx, resource.WithHost(), resource.WithOS())
}
