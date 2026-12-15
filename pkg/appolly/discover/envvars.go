// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover // import "go.opentelemetry.io/obi/pkg/appolly/discover"

import (
	"slices"
	"strings"

	"go.opentelemetry.io/obi/pkg/internal/denotools"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	"go.opentelemetry.io/obi/pkg/internal/jvmtools"
	"go.opentelemetry.io/obi/pkg/internal/nodejstools"
	"go.opentelemetry.io/obi/pkg/internal/phptools"
	"go.opentelemetry.io/obi/pkg/internal/pythontools"
	"go.opentelemetry.io/obi/pkg/internal/rubytools"
)

const otelEnvVarPrefix = "OTEL_"

// keptEnvVarNames are the variables, besides OTEL_*, that OBI reads from a process
// environment. Discovery drops the rest, as an environment can be large: Kubernetes
// adds variables for every Service in the namespace.
var keptEnvVarNames = maps.SliceToSet(slices.Concat(
	// read by the .NET and Java agent injection
	[]string{"TMPDIR"},
	denotools.EnvVarNames,
	jvmtools.EnvVarNames,
	nodejstools.EnvVarNames,
	phptools.EnvVarNames,
	pythontools.EnvVarNames,
	rubytools.EnvVarNames,
))

func keepEnvVar(name string) bool {
	if strings.HasPrefix(name, otelEnvVarPrefix) {
		return true
	}
	_, ok := keptEnvVarNames[name]
	return ok
}
