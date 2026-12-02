// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"
	"strings"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"
)

func v2KubernetesMode(mode kubeflags.EnableFlag) schema.KubernetesMode {
	switch mode {
	case kubeflags.EnabledTrue:
		return schema.KubernetesModeEnabled
	case kubeflags.EnabledFalse:
		return schema.KubernetesModeDisabled
	case kubeflags.EnabledAutodetect, "":
		return schema.KubernetesModeAutodetect
	default:
		return schema.KubernetesMode(mode)
	}
}

func applyV2CloudServiceNameSources(cfg *obi.Config, sourcesOmitted bool) error {
	var sources []transform.Source
	for _, source := range cfg.NameResolver.Sources {
		var detector metadata.CloudDetector
		switch transform.Source(strings.ToLower(string(source))) {
		case transform.SourceECS:
			detector = metadata.CloudDetectorECS
		case transform.SourceRoute53:
			detector = metadata.CloudDetectorEC2
		case transform.SourceGCE:
			detector = metadata.CloudDetectorGCP
		case transform.SourceAzure:
			detector = metadata.CloudDetectorAzureVM
		}
		if detector != "" && !cfg.CloudMetadata.Detects(detector) {
			if sourcesOmitted {
				continue
			}
			return fmt.Errorf(
				"enrich.service_name.sources: %q requires enrich.enrichers.cloud.detection.detectors to include %q",
				source, detector,
			)
		}
		if sourcesOmitted {
			sources = append(sources, source)
		}
	}
	if sourcesOmitted {
		cfg.NameResolver.Sources = sources
	}
	return nil
}

func runtimeKubernetesMode(mode schema.KubernetesMode) kubeflags.EnableFlag {
	switch mode {
	case schema.KubernetesModeEnabled:
		return kubeflags.EnabledTrue
	case schema.KubernetesModeDisabled:
		return kubeflags.EnabledFalse
	case schema.KubernetesModeAutodetect:
		return kubeflags.EnabledAutodetect
	default:
		return kubeflags.EnableFlag(mode)
	}
}
