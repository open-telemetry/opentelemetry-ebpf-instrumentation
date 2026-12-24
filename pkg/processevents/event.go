// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package processevents defines observe-only process lifecycle events.
package processevents // import "go.opentelemetry.io/obi/pkg/processevents"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

const (
	Exec = "obi.process.exec"
	Exit = "obi.process.exit"
)

// Event records a captured observation; StartTime uses the clock ticks reported by /proc.
type Event struct {
	Name                string
	Timestamp           time.Time
	ObservedTimestamp   time.Time
	PID                 uint32
	ParentPID           uint32
	StartTime           uint64
	OwnerID             uint32
	Command             string
	Executable          string
	ExecutableTruncated bool
	// Flags records where the process image came from:
	// "clone" when it was forked, "execve" when it replaced its image,
	// "procFS" when it was already running and selected from /proc.
	Flags              string
	Arguments          []string
	ArgumentsTruncated bool
	RawExitStatus      int32
	Service            svc.Attrs
}
