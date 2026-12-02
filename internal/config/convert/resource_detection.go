// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"

	otelconfx "go.opentelemetry.io/contrib/otelconf/x"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/metadata"
)

func cloudDetectors(src *otelconfx.ExperimentalResourceDetection) ([]metadata.CloudDetector, error) {
	if src == nil {
		return nil, nil
	}
	if src.Attributes != nil {
		return nil, unsupportedV2Field("resource.detection/development.attributes")
	}

	detectors := make([]metadata.CloudDetector, 0, len(src.Detectors))
	for i, entry := range src.Detectors {
		path := fmt.Sprintf("resource.detection/development.detectors[%d]", i)
		options, err := schema.ResourceDetectorOptions(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(options) != 1 {
			return nil, fmt.Errorf("%s must contain exactly one named detector", path)
		}
		for name, raw := range options {
			detectorPath := path + "." + name
			if err := metadata.ValidateResourceDetector(name); err != nil {
				return nil, fmt.Errorf("%s: %w", detectorPath, err)
			}
			if raw != nil {
				values, ok := raw.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%s options must be a mapping", detectorPath)
				}
				if err := rejectAdditionalProperties(detectorPath, values); err != nil {
					return nil, err
				}
			}
			detectors = append(detectors, metadata.CloudDetector(name))
		}
	}
	return detectors, nil
}

func resourceDetection(detectors []metadata.CloudDetector) *otelconfx.ExperimentalResourceDetection {
	if detectors == nil {
		return nil
	}
	detection := &otelconfx.ExperimentalResourceDetection{}
	for _, detector := range detectors {
		detection.Detectors = append(detection.Detectors, otelconfx.ExperimentalResourceDetector{
			AdditionalProperties: map[string]any{string(detector): map[string]any{}},
		})
	}
	return detection
}
