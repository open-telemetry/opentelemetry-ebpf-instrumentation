// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/convert"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/cloud"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/transform"
)

func TestV2CloudSourcesWithoutDetectedPlatform(t *testing.T) {
	credentials := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"test","client_secret":"test","refresh_token":"test"}`), 0o600))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	for _, tc := range []struct {
		source   string
		cloud    string
		settings string
	}{
		{"ecs", "{detectors: [], cluster_name: cluster, region: us-east-1}", ""},
		{"route53", "{detectors: [], route53: {hosted_zone_ids: [test-zone]}}", ""},
		{"gce", "{detectors: []}", "gce: {project_id: project, zone: us-central1-a}"},
		{"azure", "{detectors: []}", "azure: {subscription_id: subscription, resource_group: group}"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			doc, _, err := schema.ParseStandaloneYAML([]byte(fmt.Sprintf(`
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        cloud: %s
      service_name:
        sources: [%s]
        %s
`, tc.cloud, tc.source, tc.settings)))
			require.NoError(t, err)
			cfg, err := convert.DocumentToRuntime(doc)
			require.NoError(t, err)
			require.NotNil(t, cfg.CloudMetadata.Detectors)
			require.Empty(t, cfg.CloudMetadata.Detectors)

			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.source == "ecs" {
					assert.Equal(t, "AmazonEC2ContainerServiceV20141113.ListTasks", r.Header.Get("X-Amz-Target"))
					w.Header().Set("Content-Type", "application/x-amz-json-1.1")
					fmt.Fprint(w, `{"taskArns":[]}`)
				} else {
					assert.Equal(t, "/2013-04-01/hostedzone/test-zone/rrset", r.URL.Path)
					assert.Contains(t, r.Header.Get("Authorization"), "/us-east-1/route53/aws4_request")
					w.Header().Set("Content-Type", "text/xml")
					fmt.Fprint(w, `<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets/><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
				}
			}))
			t.Cleanup(server.Close)
			t.Setenv("AWS_ENDPOINT_URL_ECS", server.URL)
			t.Setenv("AWS_ENDPOINT_URL_ROUTE_53", server.URL)

			node := &metadata.NodeMeta{Region: "foreign-region", Cluster: "foreign-cluster"}
			legacy := *cfg.NameResolver
			legacy.UseV2CloudSources = false
			require.Empty(t, transform.CloudMetadataRefreshersWithConfig(t.Context(), node, &legacy, cfg.CloudMetadata))
			refreshers := transform.CloudMetadataRefreshersWithConfig(t.Context(), node, cfg.NameResolver, cfg.CloudMetadata)
			require.Len(t, refreshers, 1)
			require.Equal(t, tc.source, refreshers[0].Name())
			if tc.source == "ecs" || tc.source == "route53" {
				require.NoError(t, refreshers[0].Refresh(t.Context(), &cloud.MetadataSnapshot{}))
				require.Positive(t, requests.Load())
			}
			require.Empty(t, node.Features)
			require.Empty(t, cfg.CloudMetadata.Detectors)
			cfg.NameResolver.Sources = nil
			require.Empty(t, transform.CloudMetadataRefreshersWithConfig(t.Context(), node, cfg.NameResolver, cfg.CloudMetadata))
		})
	}
}

func TestV2CloudSourcesReportMissingScope(t *testing.T) {
	for _, tc := range []struct {
		source transform.Source
		cloud  transform.CloudMetadataConfig
		gce    transform.GCENameResolverConfig
		azure  transform.AzureNameResolverConfig
		want   string
		node   metadata.NodeMeta
	}{
		{
			source: transform.SourceECS,
			cloud:  transform.CloudMetadataConfig{ClusterName: "cluster"},
			want:   "region",
			node:   metadata.NodeMeta{Region: "foreign-region"},
		},
		{
			source: transform.SourceGCE,
			gce:    transform.GCENameResolverConfig{ProjectID: "project"},
			want:   "service_name.gce.zone",
			node: metadata.NodeMeta{Metadata: []metadata.Entry{
				{Key: "cloud.platform", Value: "aws_ec2"},
				{Key: "cloud.availability_zone", Value: "us-east-1a"},
			}},
		},
		{
			source: transform.SourceAzure,
			azure:  transform.AzureNameResolverConfig{SubscriptionID: "sub"},
			want:   "resource_group",
		},
	} {
		t.Run(string(tc.source), func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			cfg := &transform.NameResolverConfig{
				UseV2CloudSources: true, Sources: []transform.Source{tc.source}, GCE: tc.gce, Azure: tc.azure,
			}
			tc.cloud.RefreshInterval = time.Second
			require.Empty(t, transform.CloudMetadataRefreshersWithConfig(t.Context(), &tc.node, cfg, tc.cloud))
			require.Contains(t, logs.String(), tc.want)
			require.NotContains(t, logs.String(), "cloud.detectors")
		})
	}
}

func TestCloudAPIsWithoutCloudMetadata(t *testing.T) {
	refreshers := transform.CloudMetadataRefreshers(t.Context(), &metadata.NodeMeta{}, []transform.Source(nil), transform.CloudMetadataConfig{})
	require.Empty(t, refreshers)
	cfg, err := convert.V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion})
	require.NoError(t, err)
	require.Empty(t, transform.CloudMetadataRefreshersWithConfig(t.Context(), &metadata.NodeMeta{}, cfg.NameResolver, cfg.CloudMetadata))
	input, output := msg.NewQueue[exec.ProcessEvent](), msg.NewQueue[exec.ProcessEvent]()
	provider := transform.CloudProcessEventDecoratorProvider(&global.ContextInfo{}, input, output)
	run, err := provider(t.Context())
	require.NoError(t, err)
	require.NotNil(t, run)
}
