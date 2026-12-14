// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/expire"
	"go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	otelinternal "go.opentelemetry.io/obi/pkg/internal/export/otel"
)

var timeNow = time.Now

func plog() *slog.Logger { return slog.With("component", "otel.Expirer") }

type removableMetric[VT any] interface {
	Remove(context.Context, ...metric.RemoveOption)
}

// Expirer drops metrics from labels that have not been updated within their TTL.
// A distinct named type keeps internal helper methods out of the public API.
type Expirer[Record any, Metric removableMetric[ValType], ValType any] otelinternal.Expirer[Record, Metric, ValType]

func (ex *Expirer[Record, Metric, ValType]) cache() *otelinternal.Expirer[Record, Metric, ValType] {
	return (*otelinternal.Expirer[Record, Metric, ValType])(ex)
}

// NewExpirer caches metric series by their attributes and expires them after ttl.
func NewExpirer[Record any, Metric removableMetric[ValType], ValType any](
	ctx context.Context,
	metric Metric,
	attrs []attributes.Field[Record, attribute.KeyValue],
	clock expire.Clock,
	ttl time.Duration,
) *Expirer[Record, Metric, ValType] {
	return (*Expirer[Record, Metric, ValType])(otelinternal.NewExpirer[Record, Metric, ValType](ctx, metric, attrs, clock, ttl))
}

// ForRecord refreshes the record's series and returns its metric and attributes.
func (ex *Expirer[Record, Metric, ValType]) ForRecord(r Record, extraAttrs ...attribute.KeyValue) (Metric, attribute.Set) {
	return ex.cache().ForRecord(r, extraAttrs...)
}

// Expire removes expired data points even when no new records arrive.
func (ex *Expirer[Record, Metric, ValType]) Expire() { ex.cache().Expire() }

// RemoveAllMetrics removes the cached series when their owner shuts down.
func (ex *Expirer[Record, Metric, ValType]) RemoveAllMetrics(ctx context.Context) {
	ex.cache().RemoveAllMetrics(ctx)
}

func sanitizeKeyValue(kv attribute.KeyValue) attribute.KeyValue {
	return otelinternal.SanitizeKeyValue(kv)
}
