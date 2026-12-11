// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package global_test

import "go.opentelemetry.io/obi/pkg/pipe/global"

// Compile an external consumer without importing the internal stats types.
var _ = func(info *global.ContextInfo) *uint32 {
	stats := <-info.OverrideStatsExportQueue.Subscribe()
	return &stats[0].TCPIo.Bytes
}
