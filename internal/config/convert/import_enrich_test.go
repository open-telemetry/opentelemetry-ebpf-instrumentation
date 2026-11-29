// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/kube/kubecache"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/transform"
)

func TestV2GCEServiceNameRoundTrip(t *testing.T) {
	cfg := defaultRuntimeConfig()
	cfg.NameResolver.Sources = []transform.Source{transform.SourceGCE}
	cfg.NameResolver.GCE = transform.GCENameResolverConfig{
		ProjectID: "project", Zone: "us-central1-a",
		Endpoint: "http://compute-mock/",
	}
	_, ext := RuntimeToV2(&cfg)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, cfg.NameResolver.GCE, got.NameResolver.GCE)
	require.Equal(t, cfg.NameResolver.Sources, got.NameResolver.Sources)
}

func TestV2ToRuntimeEnrichAttributesAndKubernetesRoundTrip(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.Attributes.Kubernetes.Enable = kubeflags.EnabledTrue
	cfg.Attributes.Kubernetes.ClusterName = "cluster-a"
	cfg.Attributes.Kubernetes.KubeconfigPath = "/etc/kube/config"
	cfg.Attributes.Kubernetes.InformersSyncTimeout = 42 * time.Second
	cfg.Attributes.Kubernetes.ReconnectInitialInterval = 43 * time.Second
	cfg.Attributes.Kubernetes.InformersResyncPeriod = 0
	cfg.Attributes.Kubernetes.DropExternal = true
	cfg.Attributes.Kubernetes.DisableInformers = []string{"node", "service"}
	cfg.Attributes.Kubernetes.MetaCacheAddress = "kube-cache:8999"
	cfg.Attributes.Kubernetes.MetaCacheTLS = kubecache.ClientTLSConfig{
		CAFile: "/tls/ca.crt", CertFile: "/tls/client.crt", KeyFile: "/tls/client.key", ServerName: "k8s-cache",
	}
	cfg.Attributes.Kubernetes.MetaRestrictLocalNode = true
	cfg.Attributes.Kubernetes.MetaSourceLabels.ServiceName = "app.kubernetes.io/name"
	cfg.Attributes.Kubernetes.MetaSourceLabels.ServiceNamespace = "app.kubernetes.io/part-of"
	cfg.Attributes.Kubernetes.ResourceLabels = map[string][]string{
		"service.name":    {"app"},
		"service.version": {"version", "release"},
	}
	cfg.Attributes.Kubernetes.ServiceNameTemplate = "{{ .Meta.Name }}"
	cfg.Attributes.MetadataRetry = metadata.RetryConfig{
		Timeout:       0,
		StartInterval: 46 * time.Millisecond,
		MaxInterval:   47 * time.Second,
	}
	cfg.Attributes.Select = attributes.Selection{
		"traces": attributes.InclusionLists{
			Include: []string{"http.route"},
			Exclude: []string{"url.full"},
		},
		"http.server.duration": attributes.InclusionLists{
			Include: []string{"k8s.*"},
			Exclude: []string{"k8s.pod.uid"},
		},
	}
	cfg.Attributes.Select.Normalize()
	cfg.Attributes.ExtraGroupAttributes = obi.ExtraGroupAttributesMap{
		"k8s_app_meta": []attr.Name{attr.K8sPodName, attr.K8sNamespaceName},
	}

	_, ext := RuntimeToV2(&cfg)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, cfg.Attributes.Kubernetes, got.Attributes.Kubernetes)
	require.Equal(t, cfg.Attributes.MetadataRetry, got.Attributes.MetadataRetry)
	require.Equal(t, cfg.Attributes.Select, got.Attributes.Select)
	require.Equal(t, cfg.Attributes.ExtraGroupAttributes, got.Attributes.ExtraGroupAttributes)
}

func TestV2ToRuntimeKubernetesMetadataCacheTLSOverride(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Enrich: &schema.Enrich{Enrichers: schema.Enrichers{Kubernetes: schema.KubernetesEnricher{
			MetadataCache: schema.KubernetesMetadataCache{
				Address: "k8s-cache:50055",
				TLS:     schema.KubernetesMetadataCacheTLS{CAFile: "/tls/ca.crt"},
			},
		}}},
	})
	require.NoError(t, err)
	require.Equal(t, "k8s-cache:50055", got.Attributes.Kubernetes.MetaCacheAddress)
	require.Equal(t, kubecache.ClientTLSConfig{CAFile: "/tls/ca.crt"}, got.Attributes.Kubernetes.MetaCacheTLS)
}

func TestV2ToRuntimeCloudEnricherRoundTrip(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.CloudMetadata.DetectionEnabled = false
	cfg.CloudMetadata.ClusterName = "cluster-a"
	cfg.CloudMetadata.Region = "us-gov-west-1"
	cfg.CloudMetadata.RefreshInterval = 45 * time.Second
	cfg.CloudMetadata.Route53.RefreshInterval = 7 * time.Minute
	cfg.CloudMetadata.Route53.HostedZoneIDs = []string{"Z123", "/hostedzone/Z456"}
	cfg.NameResolver.Sources = []transform.Source{transform.SourceK8s}

	_, ext := RuntimeToV2(&cfg)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, cfg.CloudMetadata, got.CloudMetadata)
}

func TestDocumentToRuntimeCloudEnricher(t *testing.T) {
	t.Parallel()

	doc, _, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          region: us-gov-west-1
          route53:
            refresh_interval: 2m
            hosted_zone_ids: [Z123, Z456]
      service_name:
        sources: [route53]
`))
	require.NoError(t, err)

	got, err := DocumentToRuntime(doc)
	require.NoError(t, err)

	require.Equal(t, transform.CloudMetadataConfig{
		DetectionEnabled: true,
		Region:           "us-gov-west-1",
		RefreshInterval:  obi.DefaultConfig.CloudMetadata.RefreshInterval,
		Route53:          transform.Route53MetadataConfig{RefreshInterval: 2 * time.Minute, HostedZoneIDs: []string{"Z123", "Z456"}},
	}, got.CloudMetadata)
	require.Equal(t, []transform.Source{transform.SourceRoute53}, got.NameResolver.Sources)
}

func TestDocumentToRuntimeCloudDetectionDisabled(t *testing.T) {
	t.Parallel()

	doc, _, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection:
            enabled: false
`))
	require.NoError(t, err)

	got, err := DocumentToRuntime(doc)
	require.NoError(t, err)

	require.False(t, got.CloudMetadata.DetectionEnabled)
	require.False(t, got.CloudMetadata.Route53.DiscoverHostedZones)
	require.Equal(t, []transform.Source{transform.SourceK8s}, got.NameResolver.Sources)
}

func TestDocumentToRuntimeCloudDetectorSelection(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name          string
		detection     string
		wantDetectors []metadata.CloudDetector
		wantSources   []transform.Source
		wantEnabled   []metadata.CloudDetector
	}{
		{
			name:        "omitted list",
			detection:   "{}",
			wantSources: []transform.Source{transform.SourceK8s, transform.SourceECS, transform.SourceRoute53},
			wantEnabled: []metadata.CloudDetector{metadata.CloudDetectorAzureVM, metadata.CloudDetectorGCP, metadata.CloudDetectorEC2, metadata.CloudDetectorECS},
		},
		{
			name:          "empty list",
			detection:     "{detectors: []}",
			wantDetectors: []metadata.CloudDetector{},
			wantSources:   []transform.Source{transform.SourceK8s},
		},
		{
			name:          "ECS only",
			detection:     "{detectors: [ecs]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorECS},
			wantSources:   []transform.Source{transform.SourceK8s, transform.SourceECS},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorECS},
		},
		{
			name:          "EC2 only",
			detection:     "{detectors: [ec2]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorEC2},
			wantSources:   []transform.Source{transform.SourceK8s, transform.SourceRoute53},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorEC2},
		},
		{
			name:          "EC2 and ECS",
			detection:     "{detectors: [ec2, ecs]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorEC2, metadata.CloudDetectorECS},
			wantSources:   []transform.Source{transform.SourceK8s, transform.SourceECS, transform.SourceRoute53},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorEC2, metadata.CloudDetectorECS},
		},
		{
			name:          "GCP only",
			detection:     "{detectors: [gcp]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorGCP},
			wantSources:   []transform.Source{transform.SourceK8s},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorGCP},
		},
		{
			name:          "Azure VM only",
			detection:     "{detectors: [azure_vm]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorAzureVM},
			wantSources:   []transform.Source{transform.SourceK8s},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorAzureVM},
		},
		{
			name:          "duplicate detector is idempotent",
			detection:     "{detectors: [ecs, ecs]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorECS, metadata.CloudDetectorECS},
			wantSources:   []transform.Source{transform.SourceK8s, transform.SourceECS},
			wantEnabled:   []metadata.CloudDetector{metadata.CloudDetectorECS},
		},
		{
			name:          "disabled overrides list",
			detection:     "{enabled: false, detectors: [ecs, ec2]}",
			wantDetectors: []metadata.CloudDetector{metadata.CloudDetectorECS, metadata.CloudDetectorEC2},
			wantSources:   []transform.Source{transform.SourceK8s},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection: %s
`, test.detection)))
			require.NoError(t, err)

			got, err := DocumentToRuntime(doc)
			require.NoError(t, err)
			require.Equal(t, test.wantDetectors, got.CloudMetadata.Detectors)
			require.Equal(t, test.wantSources, got.NameResolver.Sources)
			for _, detector := range []metadata.CloudDetector{
				metadata.CloudDetectorAzureVM, metadata.CloudDetectorGCP,
				metadata.CloudDetectorEC2, metadata.CloudDetectorECS,
			} {
				require.Equal(t, slices.Contains(test.wantEnabled, detector), got.CloudMetadata.Detects(detector), detector)
			}
		})
	}
}

func TestDocumentToRuntimeRejectsUnsupportedCloudDetector(t *testing.T) {
	t.Parallel()

	_, _, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection:
            detectors: [ec2, unknown]
`))
	require.ErrorContains(t, err, `invalid detector "unknown"`)

	invalid := []schema.CloudDetector{"unknown"}
	_, err = V2ToRuntime(&schema.Extension{
		Version: schema.SupportedVersion,
		Enrich: &schema.Enrich{Enrichers: schema.Enrichers{Cloud: schema.CloudEnricher{
			Detection: schema.CloudDetection{Detectors: &invalid},
		}}},
	})
	require.ErrorContains(t, err, `enrich.enrichers.cloud.detection.detectors: invalid detector "unknown"`)
}

func TestDocumentToRuntimeRejectsServiceNameSourceWithoutDetector(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		detectors string
		source    string
		required  metadata.CloudDetector
	}{
		{detectors: "[ec2]", source: "ecs", required: metadata.CloudDetectorECS},
		{detectors: "[ecs]", source: "route53", required: metadata.CloudDetectorEC2},
		{detectors: "[ecs]", source: "gce", required: metadata.CloudDetectorGCP},
		{detectors: "[ec2]", source: "azure", required: metadata.CloudDetectorAzureVM},
		{detectors: "[]", source: "ECS", required: metadata.CloudDetectorECS},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection:
            detectors: %s
      service_name:
        sources: [%s]
`, test.detectors, test.source)))
			require.NoError(t, err)

			_, err = DocumentToRuntime(doc)
			require.ErrorContains(t, err, fmt.Sprintf(
				`enrich.service_name.sources: %q requires enrich.enrichers.cloud.detection.detectors to include %q`,
				test.source, test.required,
			))
		})
	}
}

func TestCloudDetectorListV2RoundTrip(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		detectors []metadata.CloudDetector
	}{
		{name: "omitted"},
		{name: "empty", detectors: []metadata.CloudDetector{}},
		{name: "selected", detectors: []metadata.CloudDetector{metadata.CloudDetectorEC2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := defaultRuntimeConfig()
			cfg.CloudMetadata.Detectors = test.detectors
			cfg.NameResolver.Sources = []transform.Source{transform.SourceK8s}
			doc, ext := RuntimeToV2(&cfg)
			if test.detectors == nil {
				require.Nil(t, ext.Enrich.Enrichers.Cloud.Detection.Detectors)
			} else {
				require.NotNil(t, ext.Enrich.Enrichers.Cloud.Detection.Detectors)
			}

			data, err := yaml.Marshal(doc)
			require.NoError(t, err)
			if test.detectors == nil {
				require.NotContains(t, string(data), "detectors:")
			} else if len(test.detectors) == 0 {
				require.Contains(t, string(data), "detectors: []")
			}

			parsed, _, err := schema.ParseStandaloneYAML(data)
			require.NoError(t, err)
			got, err := DocumentToRuntime(parsed)
			require.NoError(t, err)
			require.Equal(t, test.detectors, got.CloudMetadata.Detectors)
		})
	}
}

func TestDocumentToRuntimeRejectsCloudSourcesWhenDetectionDisabled(t *testing.T) {
	t.Parallel()

	for _, source := range []string{"ecs", "route53", "gce", "azure", "ECS"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection:
            enabled: false
      service_name:
        sources: [%s]
`, source)))
			require.NoError(t, err)

			_, err = DocumentToRuntime(doc)

			require.ErrorContains(t, err, fmt.Sprintf(
				"enrich.service_name.sources: %q requires enrich.enrichers.cloud.detection.enabled to be true",
				source,
			))
		})
	}
}

func TestDocumentToRuntimePreservesNonCloudSourcesWhenDetectionDisabled(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sources     string
		wantSources []transform.Source
	}{
		{
			name:    "explicit non-cloud sources",
			sources: "[k8s, dns, rdns]",
			wantSources: []transform.Source{
				transform.SourceK8s,
				transform.SourceDNS,
				transform.SourceRDNS,
			},
		},
		{
			name:    "empty sources",
			sources: "[]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud:
          detection:
            enabled: false
      service_name:
        sources: %s
`, tt.sources)))
			require.NoError(t, err)

			got, err := DocumentToRuntime(doc)
			require.NoError(t, err)

			if len(tt.wantSources) == 0 {
				require.Empty(t, got.NameResolver.Sources)
			} else {
				require.Equal(t, tt.wantSources, got.NameResolver.Sources)
			}
		})
	}
}

func TestV2ToRuntimeKubernetesMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mode schema.KubernetesMode
		want kubeflags.EnableFlag
	}{
		{
			name: "enabled",
			mode: schema.KubernetesModeEnabled,
			want: kubeflags.EnabledTrue,
		},
		{
			name: "disabled",
			mode: schema.KubernetesModeDisabled,
			want: kubeflags.EnabledFalse,
		},
		{
			name: "autodetect",
			mode: schema.KubernetesModeAutodetect,
			want: kubeflags.EnabledAutodetect,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ext := &schema.Extension{
				Version: schema.SupportedVersion,
				Enrich: &schema.Enrich{
					Enrichers: schema.Enrichers{
						Kubernetes: schema.KubernetesEnricher{
							Mode: test.mode,
						},
					},
				},
			}

			got, err := V2ToRuntime(ext)
			require.NoError(t, err)
			require.Equal(t, test.want, got.Attributes.Kubernetes.Enable)
		})
	}
}

func TestV2ToRuntimeEmptyEnrichPreservesDefaults(t *testing.T) {
	t.Parallel()

	ext := &schema.Extension{
		Version: schema.SupportedVersion,
		Enrich: &schema.Enrich{
			Enrichers:  schema.Enrichers{},
			Attributes: schema.EnrichmentAttributes{},
		},
	}

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)

	require.Equal(t, obi.DefaultConfig.Attributes.Kubernetes, got.Attributes.Kubernetes)
	require.Equal(t, obi.DefaultConfig.CloudMetadata, got.CloudMetadata)
	require.Equal(t, obi.DefaultConfig.Attributes.MetadataRetry, got.Attributes.MetadataRetry)
	require.Equal(t, obi.DefaultConfig.Attributes.Select, got.Attributes.Select)
	require.Equal(t, obi.DefaultConfig.Attributes.ExtraGroupAttributes, got.Attributes.ExtraGroupAttributes)
}

func TestV2ToRuntimeRejectsUnsupportedEnrichment(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		path   string
		mutate func(*schema.Enrich)
	}{
		{
			name: "enrich root",
			path: "enrich.custom",
			mutate: func(enrich *schema.Enrich) {
				enrich.AdditionalProperties = map[string]any{"custom": true}
			},
		},
		{
			name: "DNS enricher",
			path: "enrich.enrichers.dns",
			mutate: func(enrich *schema.Enrich) {
				enrich.Enrichers.AdditionalProperties = map[string]any{
					"dns": map[string]any{"enabled": true},
				}
			},
		},
		{
			name: "Kubernetes enricher",
			path: "enrich.enrichers.kubernetes.custom",
			mutate: func(enrich *schema.Enrich) {
				enrich.Enrichers.Kubernetes.AdditionalProperties = map[string]any{"custom": true}
			},
		},
		{
			name: "cloud enricher",
			path: "enrich.enrichers.cloud.custom",
			mutate: func(enrich *schema.Enrich) {
				enrich.Enrichers.Cloud.AdditionalProperties = map[string]any{"custom": true}
			},
		},
		{
			name: "cloud detection",
			path: "enrich.enrichers.cloud.detection.enable",
			mutate: func(enrich *schema.Enrich) {
				enrich.Enrichers.Cloud.Detection.AdditionalProperties = map[string]any{"enable": false}
			},
		},
		{
			name: "Route53 enricher",
			path: "enrich.enrichers.cloud.route53.custom",
			mutate: func(enrich *schema.Enrich) {
				enrich.Enrichers.Cloud.Route53.AdditionalProperties = map[string]any{"custom": true}
			},
		},
		{
			name: "service name rules",
			path: "enrich.service_name.rules",
			mutate: func(enrich *schema.Enrich) {
				enrich.ServiceName.AdditionalProperties = map[string]any{"rules": []any{}}
			},
		},
		{
			name: "attribute rules",
			path: "enrich.attributes.rules",
			mutate: func(enrich *schema.Enrich) {
				enrich.Attributes.AdditionalProperties = map[string]any{"rules": []any{}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			enrich := &schema.Enrich{}
			tc.mutate(enrich)
			_, err := V2ToRuntime(&schema.Extension{
				Version: schema.SupportedVersion,
				Enrich:  enrich,
			})
			require.ErrorContains(t, err, tc.path)
		})
	}
}

func TestAzureServiceNameRoundTrip(t *testing.T) {
	doc, _, err := schema.ParseStandaloneYAML([]byte(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      service_name:
        sources: [azure]
        azure:
          subscription_id: subscription
          resource_group: applications
`))
	require.NoError(t, err)
	cfg, err := DocumentToRuntime(doc)
	require.NoError(t, err)
	require.Equal(t, []transform.Source{transform.SourceAzure}, cfg.NameResolver.Sources)
	require.Equal(t, transform.AzureNameResolverConfig{SubscriptionID: "subscription", ResourceGroup: "applications"}, cfg.NameResolver.Azure)
	_, ext := RuntimeToV2(cfg)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, cfg.NameResolver.Azure, got.NameResolver.Azure)
	ext.Enrich.ServiceName.Azure.AdditionalProperties = map[string]any{"typo": true}
	_, err = V2ToRuntime(ext)
	require.ErrorContains(t, err, "enrich.service_name.azure.typo")
}

func TestRoute53DiscoveryIsV2Only(t *testing.T) {
	for _, test := range []struct {
		name, enrich string
		discovery    bool
	}{
		{name: "omitted resolver sources", discovery: true},
		{name: "explicit non-Route53 sources", enrich: `enrich:
  service_name:
    sources: [k8s, ecs]`},
		{name: "empty sources", enrich: `enrich:
  service_name:
    sources: []`},
		{name: "default sources with explicit zones", enrich: `enrich:
  enrichers:
    cloud:
      route53:
        hosted_zone_ids: [Z123]`},
		{name: "case insensitive source", discovery: true, enrich: `enrich:
  service_name:
    sources: [RoUtE53]`},
		{name: "explicit zones", enrich: `enrich:
  service_name:
    sources: [route53]
  enrichers:
    cloud:
      route53:
        hosted_zone_ids: [Z123]`},
		{name: "discover zones", discovery: true, enrich: `enrich:
  service_name:
    sources: [route53]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := "file_format: '1.0'\nextensions:\n  obi:\n    version: '2.0'\n"
			if test.enrich != "" {
				data += "    " + strings.ReplaceAll(test.enrich, "\n", "\n    ") + "\n"
			}
			doc, _, err := schema.ParseStandaloneYAML([]byte(data))
			require.NoError(t, err)
			cfg, err := DocumentToRuntime(doc)
			require.NoError(t, err)
			require.Equal(t, test.discovery, cfg.CloudMetadata.Route53.DiscoverHostedZones)
			if test.enrich == "" {
				require.Equal(t, []transform.Source{transform.SourceK8s, transform.SourceECS, transform.SourceRoute53}, cfg.NameResolver.Sources)
			}
		})
	}
	cfg, err := obi.LoadConfig(strings.NewReader("name_resolver:\n  sources: [route53]\n"))
	require.NoError(t, err)
	require.False(t, cfg.CloudMetadata.Route53.DiscoverHostedZones)
	require.ErrorContains(t, cfg.ValidateStatic(), "hosted_zone_ids is required")
}

func TestRoute53DiscoveryPreservesMigratedV1Defaults(t *testing.T) {
	cfg, err := obi.LoadConfig(strings.NewReader("{}"))
	require.NoError(t, err)
	doc, _ := RuntimeToV2(cfg)
	got, err := DocumentToRuntime(doc)
	require.NoError(t, err)
	require.Equal(t, []transform.Source{transform.SourceK8s, transform.SourceECS}, got.NameResolver.Sources)
	require.False(t, got.CloudMetadata.Route53.DiscoverHostedZones)
}
