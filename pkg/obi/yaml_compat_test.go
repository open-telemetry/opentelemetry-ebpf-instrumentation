// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obi

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	// Go module consumers may still decode OBI configuration types with the
	// original library, whose Node type differs from go.yaml.in/yaml/v3.
	legacyyaml "gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
)

type yamlCompatConfig struct {
	Features      export.Features         `yaml:"features"`
	EmptyFeatures export.Features         `yaml:"empty_features"`
	Exports       services.ExportModes    `yaml:"exports"`
	NoExports     services.ExportModes    `yaml:"no_exports"`
	PortRanges    services.IntEnum        `yaml:"port_ranges"`
	PortList      services.IntEnum        `yaml:"port_list"`
	Glob          services.GlobAttr       `yaml:"glob"`
	Regex         services.RegexpAttr     `yaml:"regex"`
	CIDRs         cidr.Definitions        `yaml:"cidrs"`
	Match         config.HTTPParsingMatch `yaml:"match"`
}

const yamlCompatInput = `
features: [application, network]
empty_features: []
exports: [traces, metrics]
no_exports: []
port_ranges: "80,443,8000-8999"
port_list: [80, 443]
glob: "/srv/*"
regex: "^java$"
cidrs:
  - 10.0.0.0/8
  - {cidr: 192.168.0.0/16, name: internal}
  - {cidr: 172.16.0.0/12}
match:
  patterns: [X-Foo-*]
  url_path_patterns: [/api/*]
`

// Public configuration types must not depend on a specific YAML library's Node
// type, so they decode and encode the same with every go-yaml v3 variant.
func TestConfigTypesYAMLLibraryCompatibility(t *testing.T) {
	libraries := []struct {
		name      string
		unmarshal func([]byte, any) error
		marshal   func(any) ([]byte, error)
	}{
		{name: "go.yaml.in/yaml/v3", unmarshal: yaml.Unmarshal, marshal: yaml.Marshal},
		{name: "gopkg.in/yaml.v3", unmarshal: legacyyaml.Unmarshal, marshal: legacyyaml.Marshal},
	}

	encoded := map[string]string{}
	for _, lib := range libraries {
		t.Run(lib.name, func(t *testing.T) {
			var cfg yamlCompatConfig
			require.NoError(t, lib.unmarshal([]byte(yamlCompatInput), &cfg))
			assertYAMLCompatConfig(t, &cfg)

			out, err := lib.marshal(cfg)
			require.NoError(t, err)
			encoded[lib.name] = string(out)

			var roundTripped yamlCompatConfig
			require.NoError(t, lib.unmarshal(out, &roundTripped), string(out))
			assertYAMLCompatConfig(t, &roundTripped)
			reencoded, err := lib.marshal(roundTripped)
			require.NoError(t, err)
			assert.Equal(t, string(out), string(reencoded))
		})
	}

	assert.Equal(t, encoded["go.yaml.in/yaml/v3"], encoded["gopkg.in/yaml.v3"])
}

func assertYAMLCompatConfig(t *testing.T, cfg *yamlCompatConfig) {
	t.Helper()

	assert.Equal(t, []string{"application", "network"}, cfg.Features.Names())
	assert.True(t, cfg.EmptyFeatures.Empty())

	assert.True(t, cfg.Exports.CanExportTraces())
	assert.True(t, cfg.Exports.CanExportMetrics())
	assert.False(t, cfg.Exports.CanExportLogs())
	assert.False(t, cfg.NoExports.CanExportTraces())
	assert.False(t, cfg.NoExports.CanExportMetrics())

	assert.Equal(t, 3, cfg.PortRanges.Len())
	assert.True(t, cfg.PortRanges.Matches(8500))
	assert.Equal(t, 2, cfg.PortList.Len())
	assert.True(t, cfg.PortList.Matches(443))

	assert.True(t, cfg.Glob.MatchString("/srv/app"))
	assert.True(t, cfg.Regex.MatchString("java"))

	assert.Equal(t, cidr.Definitions{
		{CIDR: "10.0.0.0/8"},
		{CIDR: "192.168.0.0/16", Name: "internal"},
		{CIDR: "172.16.0.0/12", Mapping: true},
	}, cfg.CIDRs)

	require.Len(t, cfg.Match.Patterns, 1)
	assert.True(t, cfg.Match.Patterns[0].MatchString("x-foo-bar"))
	require.Len(t, cfg.Match.URLPathPatterns, 1)
	assert.True(t, cfg.Match.URLPathPatterns[0].MatchString("/api/users"))
}
