// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"

	otelconfx "go.opentelemetry.io/contrib/otelconf/x"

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
		if !zeroValue(entry.AdditionalProperties) {
			return nil, unsupportedV2Field(path)
		}
		count := 0
		for _, detector := range []struct {
			name    metadata.CloudDetector
			options map[string]any
		}{
			{metadata.CloudDetectorEC2, entry.AWSEC2},
			{metadata.CloudDetectorECS, entry.AWSECS},
			{metadata.CloudDetectorAzureVM, entry.AzureVM},
			{metadata.CloudDetectorGCP, entry.GCP},
			{"aws.eks", entry.AWSEKS},
			{"container", entry.Container},
			{"host", entry.Host},
			{"process", entry.Process},
			{"service", entry.Service},
		} {
			if detector.options == nil {
				continue
			}
			count++
			detectorPath := path + "." + string(detector.name)
			switch detector.name {
			case metadata.CloudDetectorEC2, metadata.CloudDetectorECS, metadata.CloudDetectorAzureVM, metadata.CloudDetectorGCP:
			default:
				return nil, unsupportedV2Field(detectorPath)
			}
			if err := rejectAdditionalProperties(detectorPath, detector.options); err != nil {
				return nil, err
			}
			detectors = append(detectors, detector.name)
		}
		if count != 1 {
			return nil, fmt.Errorf("%s must contain exactly one named detector", path)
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
		entry := otelconfx.ExperimentalResourceDetector{}
		switch detector {
		case metadata.CloudDetectorEC2:
			entry.AWSEC2 = otelconfx.ExperimentalAWSEC2ResourceDetector{}
		case metadata.CloudDetectorECS:
			entry.AWSECS = otelconfx.ExperimentalAWSECSResourceDetector{}
		case metadata.CloudDetectorAzureVM:
			entry.AzureVM = otelconfx.ExperimentalAzureVMResourceDetector{}
		case metadata.CloudDetectorGCP:
			entry.GCP = otelconfx.ExperimentalGCPResourceDetector{}
		}
		detection.Detectors = append(detection.Detectors, entry)
	}
	return detection
}
