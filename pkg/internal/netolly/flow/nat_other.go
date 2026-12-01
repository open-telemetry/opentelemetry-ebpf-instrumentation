// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import "errors"

func listConntrack() ([]conntrackEntry, error) {
	return nil, errors.New("conntrack is only available on Linux")
}
