// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package timing bridges kernel monotonic timestamps from eBPF programs and Go wall-clock time.
// eBPF helpers such as ktime_get_ns read CLOCK_MONOTONIC (nanoseconds since boot),
// which belongs to a different clock domain from Go's wall-clock time.Time.
// Use MonoTimeNow to read the current CLOCK_MONOTONIC value directly, or
// KernelTime to convert an eBPF timestamp into a wall-clock time.Time.
package timing
