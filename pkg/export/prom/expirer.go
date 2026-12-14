// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom // import "go.opentelemetry.io/obi/pkg/export/prom"

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	prominternal "go.opentelemetry.io/obi/pkg/internal/export/prom"
)

// Expirer drops metric series that have not been updated within their TTL.
// A distinct named type keeps internal helper methods out of the public API.
type Expirer[T prometheus.Metric] prominternal.Expirer[T]

func (ex *Expirer[T]) cache() *prominternal.Expirer[T] { return (*prominternal.Expirer[T])(ex) }

// MetricEntry pairs a metric with the label values identifying its series.
type MetricEntry[T prometheus.Metric] struct {
	Metric    T
	LabelVals []string
}

// NewExpirer expires labeled series after they have not been updated for expireTime.
func NewExpirer[T prometheus.Metric](wrapped *prometheus.MetricVec, clock func() time.Time, expireTime time.Duration) *Expirer[T] {
	return (*Expirer[T])(prominternal.NewExpirer[T](wrapped, clock, expireTime))
}

// WithLabelValues returns the metric and refreshes its expiration time.
func (ex *Expirer[T]) WithLabelValues(lbls ...string) *MetricEntry[T] {
	return (*MetricEntry[T])(ex.cache().WithLabelValues(lbls...))
}

// DeleteLabelValues removes the matching series immediately.
func (ex *Expirer[T]) DeleteLabelValues(lbls ...string) bool {
	return ex.cache().DeleteLabelValues(lbls...)
}

// Describe implements prometheus.Collector.
func (ex *Expirer[T]) Describe(descs chan<- *prometheus.Desc) { ex.cache().Describe(descs) }

// Collect implements prometheus.Collector and removes expired series.
func (ex *Expirer[T]) Collect(metrics chan<- prometheus.Metric) { ex.cache().Collect(metrics) }
