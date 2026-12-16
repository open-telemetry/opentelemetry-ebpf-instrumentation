// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package procs

import (
	"math"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

func TestStartTimeAndTermination(t *testing.T) {
	self := app.PID(os.Getpid())

	startTime, err := StartTime(self)
	require.NoError(t, err)

	gotStartTime, terminated, err := StartTimeAndTermination(self)
	require.NoError(t, err)
	assert.Equal(t, startTime, gotStartTime)
	assert.False(t, terminated)
}

func TestStartTimeAndTerminationReadFailure(t *testing.T) {
	missing := app.PID(math.MaxInt32)

	startTime, terminated, err := StartTimeAndTermination(missing)
	require.Error(t, err)
	assert.Zero(t, startTime)
	assert.False(t, terminated, "a failed read must not report termination")

	_, err = StartTime(missing)
	require.Error(t, err)
}
