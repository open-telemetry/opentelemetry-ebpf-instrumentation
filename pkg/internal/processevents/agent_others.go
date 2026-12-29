// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package processevents

import (
	"context"
	"errors"

	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

func Run(_ context.Context, _ *global.ContextInfo, cfg *obi.Config) error {
	if cfg.ProcessEvents.Enabled {
		return errors.New("process event capture requires Linux")
	}
	return nil
}
