// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/obi"
)

// asyncio context propagation has no switch of its own, so the Python tracer
// is part of the group whichever Python features are enabled.
func TestGenericTracersGroupIncludesPythonTracer(t *testing.T) {
	cfg := obi.DefaultConfig

	var got []string
	for _, tracer := range newGenericTracersGroup(nil, &cfg, nil) {
		got = append(got, fmt.Sprintf("%T", tracer))
	}
	assert.Equal(t, []string{"*pythontracer.Tracer", "*generictracer.Tracer"}, got)
}
