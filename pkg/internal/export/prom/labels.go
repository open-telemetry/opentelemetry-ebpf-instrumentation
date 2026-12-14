// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"slices"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func LabelNames[T any](getters []attributes.Field[T, string]) []string {
	labels := make([]string, 0, len(getters))
	for _, label := range getters {
		labels = append(labels, label.ExposedName)
	}
	return labels
}

func LabelValues[T any](s T, getters []attributes.Field[T, string]) []string {
	values := make([]string, 0, len(getters))
	for _, getter := range getters {
		values = append(values, getter.Get(s))
	}
	return SanitizeValues(values)
}

func ReportsDstName[T any](labels []attributes.Field[T, string]) bool {
	return slices.ContainsFunc(labels, func(label attributes.Field[T, string]) bool {
		return label.ExposedName == attr.DstName.Prom()
	})
}

func SanitizeValues(values []string) []string {
	for i := range values {
		values[i] = attributes.SanitizeUTF8(values[i])
	}
	return values
}
