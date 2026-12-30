// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package route // import "go.opentelemetry.io/obi/pkg/internal/transform/route"

import (
	"regexp"
	"strings"
)

// PartialRouteMatcher allows matching a given URL path towards a set of framework-like provided
// patterns.
type PartialRouteMatcher struct {
	roots           []*node
	catchAllRoots   []string
	hasAbsoluteRoot bool
}

// NewPartialRouteMatcher creates a new Matcher that would allow validating given URL paths towards
// the provided set of routes
func NewPartialRouteMatcher(routes []string) *PartialRouteMatcher {
	m := PartialRouteMatcher{roots: []*node{}}

	// Deduplicate single parameter routes of type /{something}
	routes = deduplicateSingleParamRoutes(routes)

	for _, route := range routes {
		if route == "/" {
			m.hasAbsoluteRoot = true
			continue
		}
		if isRootCatchAll(route) {
			m.catchAllRoots = append(m.catchAllRoots, route)
			continue
		}
		n := &node{Child: map[string]*node{}}
		parts := tokenize(route)
		if validPartialRoute(parts) {
			m.roots = append(m.roots, n)
			appendRoute(route, parts, n)
		}
	}
	return &m
}

// Find the router pattern that would match a given URL path, or empty if no pattern
// matches it. Uses partial matching across multiple root trees.
func (rm *PartialRouteMatcher) Find(path string) string {
	if path == "/" && rm.hasAbsoluteRoot {
		return path
	}

	tokens := tokenize(path)
	if len(tokens) == 0 {
		return ""
	}

	result, specific := rm.findCombinedMatch(tokens, 0, make([]string, len(tokens)), 0, false)
	if len(rm.catchAllRoots) > 0 && (result == "" || !specific) {
		return rm.catchAllRoots[0]
	}
	return result
}

// findCombined tries to match the full path using combinations of partial matches from different roots
func (rm *PartialRouteMatcher) findCombined(tokens []string, startIdx int, matchedParts []string, matchedLen int) string {
	result, _ := rm.findCombinedMatch(tokens, startIdx, matchedParts, matchedLen, false)
	return result
}

func (rm *PartialRouteMatcher) findCombinedMatch(tokens []string, startIdx int, matchedParts []string, matchedLen int, specific bool) (string, bool) {
	// If we've consumed all tokens, we found a complete match
	if startIdx >= len(tokens) {
		if matchedLen > 0 {
			return strings.Join(matchedParts[:matchedLen], ""), specific
		}
		return "", false
	}

	newMatchedParts := matchedParts

	// This check is here for ensuring that we don't run into unexpected condition where
	// the original tokens slice is shorter than the parts slice. In practice, this should
	// never happen, the tokens will always be >= to the number of parts. However, if we
	// encounter unexpected pattern and we don't expand the array we'll hit a panic.
	if matchedLen == len(matchedParts) {
		newMatchedParts = make([]string, len(matchedParts)+1)
		copy(newMatchedParts, matchedParts)
	}

	// Try each root tree for partial matching from current position
	for _, root := range rm.roots {
		if partialMatch, consumed := rm.findPartial(tokens[startIdx:], root); partialMatch != "" && consumed > 0 {
			// Found a partial match, try to match the rest
			newMatchedParts[matchedLen] = partialMatch

			if result, usedSpecific := rm.findCombinedMatch(tokens, startIdx+consumed, newMatchedParts, matchedLen+1, specific || !isSingleParamRoute(partialMatch)); result != "" {
				return result, usedSpecific
			}
		}
	}

	return "", false
}

// findPartial attempts to match as many tokens as possible from a single root, returns the matched route and tokens consumed
func (rm *PartialRouteMatcher) findPartial(tokens []string, root *node) (string, int) {
	return rm.findPartialRecursive(tokens, root, 0)
}

func (rm *PartialRouteMatcher) findPartialRecursive(tokens []string, node *node, consumed int) (string, int) {
	if node.AnyPath != nil && node.AnyPath.FullRoute != "" {
		return node.AnyPath.FullRoute, len(tokens)
	}
	// If we have a valid route at this point, it's a potential partial match
	if node.FullRoute != "" {
		// Return this match and how many tokens we consumed
		return node.FullRoute, consumed
	}

	// If no more tokens to consume, return empty
	if consumed >= len(tokens) {
		return "", 0
	}

	currentToken := tokens[consumed]

	// Try exact match first
	if child, ok := node.Child[currentToken]; ok {
		return rm.findPartialRecursive(tokens, child, consumed+1)
	}

	// Try pattern match in definition order; the first matching pattern wins
	for _, w := range node.Patterns {
		if w.matches(currentToken) {
			return rm.findPartialRecursive(tokens, w.node, consumed+1)
		}
	}

	// No match found
	return "", 0
}

// deduplicateSingleParamRoutes processes routes to find patterns of type /{something}
// (routes with single parameter prefixed with /) and if there are multiple such patterns,
// removes them all and replaces with /{id}
func deduplicateSingleParamRoutes(routes []string) []string {
	singleParamPattern := regexp.MustCompile(`^/\{[^/}]+\}$`)
	var singleParamRoutes []string
	var otherRoutes []string

	// Separate single parameter routes from others; catch-alls match across segments
	for _, route := range routes {
		if singleParamPattern.MatchString(route) && !isRootCatchAll(route) {
			singleParamRoutes = append(singleParamRoutes, route)
		} else {
			otherRoutes = append(otherRoutes, route)
		}
	}

	// If we have more than one single parameter route, replace them all with /{id}
	if len(singleParamRoutes) > 1 {
		otherRoutes = append(otherRoutes, "/{id}")
	} else if len(singleParamRoutes) == 1 {
		// Keep the single one as is
		otherRoutes = append(otherRoutes, singleParamRoutes[0])
	}

	return otherRoutes
}

func isRootCatchAll(route string) bool {
	tail, ok := rootParam(route)
	return ok && tail
}

func isSingleParamRoute(route string) bool {
	tail, ok := rootParam(route)
	return ok && !tail
}

func rootParam(route string) (tail, ok bool) {
	parts := tokenize(route)
	if len(parts) != 1 {
		return false, false
	}
	return routeParam(parts[0])
}
