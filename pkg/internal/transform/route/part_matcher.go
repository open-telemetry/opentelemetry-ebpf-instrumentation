// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package route // import "go.opentelemetry.io/obi/pkg/internal/transform/route"

import "regexp"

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

	memo := make([]*matchCandidate, len(tokens))
	done := make([]bool, len(tokens))
	normal := rm.matchSuffix(tokens, 0, memo, done)
	if normal != nil && (normal.specific || normal.fragments == 1) {
		return normal.route
	}
	if len(rm.catchAllRoots) > 0 {
		if result := rm.findCatchAll(tokens); result != "" {
			return result
		}
	}
	if normal != nil {
		return normal.route
	}
	return ""
}

type matchCandidate struct {
	route     string
	specific  bool
	fragments int
}

// matchSuffix finds the first combination of partial matches covering tokens[startIdx:].
// Results and failures are memoized by start index so failed partitions are not re-explored.
func (rm *PartialRouteMatcher) matchSuffix(tokens []string, startIdx int, memo []*matchCandidate, done []bool) *matchCandidate {
	if startIdx >= len(tokens) {
		return &matchCandidate{}
	}
	if done[startIdx] {
		return memo[startIdx]
	}
	done[startIdx] = true

	for _, root := range rm.roots {
		partialMatch, consumed := rm.findPartial(tokens[startIdx:], root)
		if partialMatch == "" || consumed <= 0 {
			continue
		}
		next := startIdx + consumed
		if next > len(tokens) {
			continue
		}
		suffix := rm.matchSuffix(tokens, next, memo, done)
		if suffix == nil {
			continue
		}
		memo[startIdx] = &matchCandidate{
			route:     partialMatch + suffix.route,
			specific:  !isSingleParamRoute(partialMatch) || suffix.specific,
			fragments: suffix.fragments + 1,
		}
		return memo[startIdx]
	}
	return nil
}

func betterMatch(a, b *matchCandidate) bool {
	if b == nil {
		return true
	}
	if a.specific != b.specific {
		return a.specific
	}
	return a.fragments < b.fragments
}

// matchPrefixes finds the best combination of partial matches reaching each token position.
func (rm *PartialRouteMatcher) matchPrefixes(tokens []string) []*matchCandidate {
	matches := make([]*matchCandidate, len(tokens)+1)
	matches[0] = &matchCandidate{}

	for i := 0; i < len(tokens); i++ {
		prefix := matches[i]
		if prefix == nil {
			continue
		}
		for _, root := range rm.roots {
			partialMatch, consumed := rm.findPartial(tokens[i:], root)
			if partialMatch == "" || consumed <= 0 {
				continue
			}
			next := i + consumed
			if next > len(tokens) {
				continue
			}
			candidate := &matchCandidate{
				route:     prefix.route + partialMatch,
				specific:  prefix.specific || !isSingleParamRoute(partialMatch),
				fragments: prefix.fragments + 1,
			}
			if betterMatch(candidate, matches[next]) {
				matches[next] = candidate
			}
		}
	}
	return matches
}

// findCatchAll replaces the remaining tokens from the deepest specific prefix with the catch-all.
// A complete specific match covering all tokens takes precedence over the catch-all.
func (rm *PartialRouteMatcher) findCatchAll(tokens []string) string {
	matches := rm.matchPrefixes(tokens)
	if complete := matches[len(tokens)]; complete != nil && complete.specific {
		return complete.route
	}
	prefix := ""
	for i := 1; i < len(tokens); i++ {
		if match := matches[i]; match != nil && match.specific {
			prefix = match.route
		}
	}
	return prefix + rm.catchAllRoots[0]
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
