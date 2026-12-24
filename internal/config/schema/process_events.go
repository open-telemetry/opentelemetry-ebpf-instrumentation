// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package schema

// ProcessEvents controls process event capture for workloads selected by capture.rules.
type ProcessEvents struct {
	Enabled          bool `yaml:"enabled"`
	IncludeArguments bool `yaml:"include_arguments"`
}
