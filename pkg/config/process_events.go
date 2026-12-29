// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package config

// ProcessEventsConfig configures process event capture through Config v2.
type ProcessEventsConfig struct {
	Enabled          bool
	IncludeArguments bool
}
