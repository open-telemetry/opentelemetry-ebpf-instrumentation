// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package instrumenter starts OBI from another Go program. Run,
// RunWithContextInfo and RunWithProtocolMetricSelection block until the
// enabled observability components stop, and Option values such as
// WithDynamicSelector change how that run is set up. This is the embedding
// path: the obi command reads its settings from a configuration file and then
// calls this package, while an embedding program builds the obi.Config and
// options in code.
package instrumenter
