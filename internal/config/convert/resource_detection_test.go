// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestResourceDetectionRoundTrip(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		resource  string
		detectors []metadata.CloudDetector
	}{
		{name: "resource absent"},
		{name: "resource null", resource: "resource: null"},
		{name: "detection absent", resource: "resource: {}"},
		{name: "detection null", resource: "resource: {detection/development: null}"},
		{name: "empty block", resource: "resource: {detection/development: {}}", detectors: []metadata.CloudDetector{}},
		{name: "empty list", resource: "resource: {detection/development: {detectors: []}}", detectors: []metadata.CloudDetector{}},
		{name: "null list", resource: "resource: {detection/development: {detectors: null}}", detectors: []metadata.CloudDetector{}},
		{name: "EC2", resource: "resource: {detection/development: {detectors: [{aws.ec2: {}}]}}", detectors: []metadata.CloudDetector{metadata.CloudDetectorEC2}},
		{name: "ECS", resource: "resource: {detection/development: {detectors: [{aws.ecs: null}]}}", detectors: []metadata.CloudDetector{metadata.CloudDetectorECS}},
		{name: "Azure", resource: "resource: {detection/development: {detectors: [{azure.vm: {}}]}}", detectors: []metadata.CloudDetector{metadata.CloudDetectorAzureVM}},
		{name: "GCP", resource: "resource: {detection/development: {detectors: [{gcp: {}}]}}", detectors: []metadata.CloudDetector{metadata.CloudDetectorGCP}},
		{name: "EKS", resource: "resource: {detection/development: {detectors: [{aws.eks: {}}]}}", detectors: []metadata.CloudDetector{"aws.eks"}},
		{name: "Hetzner", resource: "resource: {detection/development: {detectors: [{hetzner: {}}]}}", detectors: []metadata.CloudDetector{"hetzner"}},
		{name: "Vultr null options", resource: "resource: {detection/development: {detectors: [{vultr: null}]}}", detectors: []metadata.CloudDetector{"vultr"}},
		{name: "host", resource: "resource: {detection/development: {detectors: [{host: {}}]}}", detectors: []metadata.CloudDetector{"host"}},
		{name: "OS description", resource: "resource: {detection/development: {detectors: [{os.description: {}}]}}", detectors: []metadata.CloudDetector{"os.description"}},
		{name: "aliased null options", resource: "resource: {detection/development: {detectors: [ &platform {aws.ec2: null}, *platform ]}}", detectors: []metadata.CloudDetector{metadata.CloudDetectorEC2, metadata.CloudDetectorEC2}},
		{name: "aliased entries", resource: "resource: {detection/development: {detectors: [ &platform {hetzner: {}}, *platform ]}}", detectors: []metadata.CloudDetector{"hetzner", "hetzner"}},
		{name: "mixed model fields", resource: "resource: {detection/development: {detectors: [{hetzner: {}}, {aws.ec2: {}}]}}", detectors: []metadata.CloudDetector{"hetzner", metadata.CloudDetectorEC2}},
		{
			name:      "ordered selection",
			resource:  "resource: {detection/development: {detectors: [{aws.ecs: {}}, {aws.ec2: {}}]}}",
			detectors: []metadata.CloudDetector{metadata.CloudDetectorECS, metadata.CloudDetectorEC2},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, _, err := schema.ParseStandaloneYAML([]byte("file_format: '1.0'\n" + tc.resource + "\nextensions:\n  obi:\n    version: '2.0'\n"))
			require.NoError(t, err)
			cfg, err := DocumentToRuntime(doc)
			require.NoError(t, err)
			require.Equal(t, tc.detectors, cfg.CloudMetadata.Detectors)

			exported, _ := RuntimeToV2(cfg)
			if tc.detectors == nil {
				require.Nil(t, exported.Resource.DetectionDevelopment)
			} else {
				require.NotNil(t, exported.Resource.DetectionDevelopment)
				for i, source := range doc.Resource.DetectionDevelopment.Detectors {
					if source.AdditionalProperties == nil {
						require.Nil(t, exported.Resource.DetectionDevelopment.Detectors[i].AdditionalProperties,
							"export must preserve upstream typed detector fields")
					}
				}
			}
			data, err := yaml.Marshal(exported)
			require.NoError(t, err)
			for _, detector := range tc.detectors {
				require.Contains(t, string(data), string(detector)+": {}")
			}
			doc, _, err = schema.ParseStandaloneYAML(data)
			require.NoError(t, err)
			roundTrip, err := DocumentToRuntime(doc)
			require.NoError(t, err)
			require.Equal(t, cfg.CloudMetadata, roundTrip.CloudMetadata)
			require.Equal(t, cfg.NameResolver.Sources, roundTrip.NameResolver.Sources)
		})
	}
}

func TestResourceDetectionRejectsUnsupportedConfiguration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		detection string
		wantError string
	}{
		{"{detectors: [{}]}", "must contain exactly one named detector"},
		{"{detectors: [{aws.ec2: {}, gcp: {}}]}", "must contain exactly one named detector"},
		{"{detectors: [{unknown: {}}]}", "resource.detection/development.detectors[0].unknown"},
		{"{detectors: [{aws.ec2: {timeout: 1s}}]}", "resource.detection/development.detectors[0].aws.ec2.timeout"},
		{"{detectors: [{aws.ecs: {timeout: 1s}}]}", "resource.detection/development.detectors[0].aws.ecs.timeout"},
		{"{detectors: [{azure.vm: {timeout: 1s}}]}", "resource.detection/development.detectors[0].azure.vm.timeout"},
		{"{detectors: [{gcp: {timeout: 1s}}]}", "resource.detection/development.detectors[0].gcp.timeout"},
		{"{detectors: [{container: {}}]}", "resource.detection/development.detectors[0].container"},
		{"{detectors: [{process: {}}]}", "resource.detection/development.detectors[0].process"},
		{"{detectors: [{service: {}}]}", "resource.detection/development.detectors[0].service"},
		{"{detectors: [{hetzner: {timeout: 1s}}]}", "resource.detection/development.detectors[0].hetzner.timeout"},
		{"{detectors: [{hetzner: true}]}", "options must be a mapping"},
		{"{detectors: [{hetzner: []}]}", "options must be a mapping"},
		{"{detectors: [{hetzner: {}, aws.ec2: {}}]}", "must contain exactly one named detector"},
		{"{detectors: [{process.pid: {}}]}", "describes the OBI process"},
		{"{detectors: [{docker: {}}]}", "describes the OBI process or container"},
		{"{detectors: [{telemetry.sdk: {}}]}", "describes the OBI process or container"},
		{"{detectors: [{aws.lambda: {}}]}", "describes the OBI process or container"},
		{"{detectors: [{azure.container_apps: {}}]}", "describes the OBI process or container"},
		{"{attributes: {included: ['cloud.*']}}", "resource.detection/development.attributes"},
	} {
		t.Run(tc.detection, func(t *testing.T) {
			t.Parallel()
			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
resource:
  detection/development: %s
extensions:
  obi:
    version: "2.0"
`, tc.detection)))
			require.NoError(t, err)
			_, err = DocumentToRuntime(doc)
			require.ErrorContains(t, err, tc.wantError)
		})
	}
}

func TestCloudEnricherRejectsDetectorControls(t *testing.T) {
	t.Parallel()

	for _, control := range []string{"enabled", "detectors", "detection"} {
		t.Run(control, func(t *testing.T) {
			t.Parallel()
			_, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Enrich: &schema.Enrich{Enrichers: schema.Enrichers{Cloud: schema.CloudEnricher{
					AdditionalProperties: map[string]any{control: []any{}},
				}}},
			})
			require.ErrorContains(t, err, "enrich.enrichers.cloud."+control)
		})
	}
}

func TestMigratedV1PreservesAutomaticDetection(t *testing.T) {
	cfg, err := obi.LoadConfig(strings.NewReader("{}"))
	require.NoError(t, err)
	doc, _ := RuntimeToV2(cfg)
	require.Nil(t, doc.Resource.DetectionDevelopment)
	data, err := yaml.Marshal(doc)
	require.NoError(t, err)
	parsed, _, err := schema.ParseStandaloneYAML(data)
	require.NoError(t, err)
	got, err := DocumentToRuntime(parsed)
	require.NoError(t, err)
	require.Nil(t, got.CloudMetadata.Detectors)
}
