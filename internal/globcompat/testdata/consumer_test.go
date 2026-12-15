// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"testing"

	"go.opentelemetry.io/collector/confmap"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/filter"
)

type customGlob struct{}

func (customGlob) Match(value string) bool { return value == "app" }

func TestCompatibility(t *testing.T) {
	if confmap.New() == nil {
		t.Fatal("missing Collector configuration")
	}
	pattern := services.NewGlob("{app,worker}-*")
	if !pattern.MatchString("app-server") || pattern.MatchString("other-server") {
		t.Fatal("unexpected glob matching behavior")
	}
	matcher := filter.Matcher[string]{Glob: customGlob{}, Getter: func(value string) string { return value }}
	if !matcher.Matches("app") || matcher.Matches("worker") {
		t.Fatal("custom glob implementation no longer works")
	}
}
