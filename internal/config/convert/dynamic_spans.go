// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"

	"go.opentelemetry.io/obi/internal/config/dynamicspan"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

func validateV2DynamicSpans(ruleIndex int, rule schema.Rule) error {
	if len(rule.Refine.Spans) == 0 {
		return nil
	}
	if err := validateDynamicSpanLanguages(ruleIndex, rule.Match.Process.LanguageGlob, rule.Match.Process.LanguageRegex); err != nil {
		return err
	}

	spans := make([]dynamicspan.V2SpanTarget, 0, len(rule.Refine.Spans))
	for _, span := range rule.Refine.Spans {
		spans = append(spans, dynamicspan.V2SpanTarget{
			Function:            span.On.Function,
			FunctionNoRet:       span.On.FunctionNoRet,
			USDTSpan:            span.On.USDTSpan,
			USDTNoRet:           span.On.USDTNoRet,
			HasAttributes:       len(span.Attributes) != 0,
			AutomaticAttributes: span.AutomaticAttributes,
		})
	}
	return dynamicspan.ValidateV2(ruleIndex, spans)
}

func validateDynamicSpanLanguages(ruleIndex int, globs []string, regex string) error {
	glob := globAttr(globs)
	re := regexpAttr(regex)
	for _, language := range []string{svc.InstrumentableJava.String(), svc.InstrumentableNodejs.String()} {
		if glob.MatchString(language) && re.MatchString(language) {
			return nil
		}
	}
	return fmt.Errorf("capture.rules[%d].match.process language selector must match java or nodejs when spans/development is non-empty", ruleIndex)
}
