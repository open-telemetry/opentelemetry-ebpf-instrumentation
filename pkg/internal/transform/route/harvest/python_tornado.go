// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest // import "go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"

import (
	"math"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"go.opentelemetry.io/obi/pkg/internal/transform/route"
)

const (
	tornadoPackage     = "tornado"
	tornadoWeb         = tornadoPackage + ".web"
	tornadoApplication = "Application"
	tornadoAddHandlers = "add_handlers"
	tornadoURL         = "url"
	tornadoURLSpec     = "URLSpec"

	tornadoName          = `[A-Za-z_]\w*`
	tornadoQualifiedCall = pyObj + `(?:` + tornadoApplication + `|` + tornadoAddHandlers + `)`
)

var (
	tornadoImport      = regexp.MustCompile(`^(?:from\s+([\w.]+)\s+)?import\b\s*(.*)$`)
	tornadoImportItem  = regexp.MustCompile(`^([^\s.]+(?:\s*\.\s*[^\s.]+)*)(?:\s+as\s+(\S+))?$`)
	tornadoImportStart = regexp.MustCompile(`^from\s+[\w.]+\s+import\s*\(`)
	tornadoStart       = regexp.MustCompile(`\b(?:` + tornadoQualifiedCall + `|` + tornadoApplication + `)\s*\(`)
	tornadoAliasStart  = regexp.MustCompile(`\b(?:` + tornadoQualifiedCall + `|` + tornadoName + `)\s*\(`)
	tornadoHandler     = regexp.MustCompile(`^(?:` + pyObj + `)?` + tornadoName + `$`)
)

type tornadoFile struct {
	aliases     map[string]string
	callPattern *regexp.Regexp
}

type tornadoRoutes struct {
	rulesByTemplate map[string][]tornadoRule
	nextOrder       int
}

type tornadoRule struct {
	pattern     string
	order       int
	hostHandler bool
}

type tornadoPattern struct {
	template string
	re       *regexp.Regexp
	order    int
}

type tornadoMatcher struct {
	literals map[string]int
	byPrefix map[string][]tornadoPattern
	other    route.Matcher
}

func (routes *tornadoRoutes) add(template, pattern string, hostHandler bool) {
	if routes.rulesByTemplate == nil {
		routes.rulesByTemplate = map[string][]tornadoRule{}
	}
	for _, rule := range routes.rulesByTemplate[template] {
		if rule.pattern == pattern && rule.hostHandler == hostHandler {
			return
		}
	}
	routes.rulesByTemplate[template] = append(routes.rulesByTemplate[template], tornadoRule{pattern: pattern, order: routes.nextOrder, hostHandler: hostHandler})
	routes.nextOrder++
}

func (f *tornadoFile) recordImports(module, imports string) {
	for item := range strings.SplitSeq(strings.Trim(imports, "() \t"), ",") {
		match := tornadoImportItem.FindStringSubmatch(strings.TrimSpace(item))
		if match == nil {
			continue
		}
		name := strings.Join(strings.Fields(match[1]), "")
		local := name
		if module != "" {
			name = module + "." + name
		}
		webImport := name == tornadoWeb || module == tornadoWeb
		if alias := match[2]; alias != "" {
			local = alias
		} else if module == "" {
			// An unaliased dotted import binds only the package root.
			name, _, _ = strings.Cut(name, ".")
			local = name
		}
		if !webImport && (name != tornadoPackage || f.callPattern == nil) {
			delete(f.aliases, local)
			continue
		}
		if f.callPattern == nil {
			f.callPattern = tornadoStart
			f.aliases = map[string]string{}
		}
		if name == tornadoWeb+"."+tornadoApplication && local != tornadoApplication {
			f.callPattern = tornadoAliasStart
		}
		if local == "*" {
			for _, symbol := range []string{tornadoApplication, tornadoURL, tornadoURLSpec} {
				f.aliases[symbol] = tornadoWeb + "." + symbol
			}
		} else {
			f.aliases[local] = name
		}
	}
}

func (f *tornadoFile) symbol(name string) string {
	root, member, qualified := strings.Cut(name, ".")
	binding := f.aliases[root]
	if qualified {
		binding += "." + member
	}
	return strings.TrimPrefix(binding, tornadoWeb+".")
}

func (f *tornadoFile) starts(line string) bool {
	if tornadoImportStart.MatchString(line) {
		return f.callPattern != nil || strings.Contains(line, tornadoPackage)
	}
	if f.callPattern == nil {
		return false
	}
	if f.callPattern.MatchString(line) {
		return true
	}
	name, _, ok := pyKeywordArg(line)
	return ok && f.aliases[name] != ""
}

func (f *tornadoFile) scan(stmt string, routes *tornadoRoutes) {
	if match := tornadoImport.FindStringSubmatch(stmt); match != nil {
		if f.callPattern != nil || strings.Contains(stmt, tornadoPackage) {
			f.recordImports(match[1], match[2])
		}
		return
	}
	if f.callPattern == nil {
		return
	}
	for _, call := range f.callPattern.FindAllStringIndex(stmt, -1) {
		open := call[1] - 1
		method := strings.TrimSpace(stmt[call[0]:open])
		position, keyword := 0, "handlers"
		hostHandler := strings.HasSuffix(method, "."+tornadoAddHandlers)
		if hostHandler {
			position, keyword = 1, "host_handlers"
		} else if f.symbol(method) != tornadoApplication {
			continue
		}
		if call[0] > 0 && stmt[call[0]-1] == '.' || !pyInCode(stmt, call[0]) {
			continue
		}
		end := pyDelimitedEnd(stmt, open)
		if end < 0 {
			continue
		}
		args, ok := pyTopLevelArgs(stmt[open+1 : end])
		if !ok {
			continue
		}
		for _, entry := range pyListArg(args, position, keyword) {
			pattern, ok := f.entryPattern(entry)
			if !ok {
				continue
			}
			template, ok := tornadoRoute(pattern)
			if !ok {
				continue
			}
			routes.add(template, pattern, hostHandler)
		}
	}
	if name, _, ok := pyKeywordArg(stmt); ok {
		delete(f.aliases, name)
	}
}

func pyListArg(args []string, position int, keyword string) []string {
	var list string
	for i, arg := range args {
		if i == position && strings.HasPrefix(arg, "[") {
			list = arg
			break
		}
		if key, value, ok := pyKeywordArg(arg); ok && key == keyword {
			list = value
			break
		}
	}
	if !strings.HasPrefix(list, "[") || pyDelimitedEnd(list, 0) != len(list)-1 {
		return nil
	}
	entries, _ := pyTopLevelArgs(list[1 : len(list)-1])
	return entries
}

func (f *tornadoFile) entryPattern(entry string) (string, bool) {
	open := strings.IndexByte(entry, '(')
	if open < 0 || pyDelimitedEnd(entry, open) != len(entry)-1 {
		return "", false
	}
	if open > 0 {
		symbol := f.symbol(strings.TrimSpace(entry[:open]))
		if symbol != tornadoURL && symbol != tornadoURLSpec {
			return "", false
		}
	}
	args, ok := pyTopLevelArgs(entry[open+1 : len(entry)-1])
	if !ok || len(args) < 2 || !tornadoHandler.MatchString(args[1]) {
		return "", false
	}
	return pyStringLiteral(args[0])
}

func tornadoRoute(pattern string) (string, bool) {
	pattern = strings.TrimPrefix(pattern, "^")
	if !strings.HasPrefix(pattern, "/") || tornadoHasAlternation(pattern) {
		return "", false
	}
	expr, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	parts := []*syntax.Regexp{expr}
	if expr.Op == syntax.OpConcat {
		parts = expr.Sub
	}

	var route strings.Builder
	var positional bool
	for i, part := range parts {
		switch part.Op {
		case syntax.OpLiteral:
			literal := string(part.Rune)
			// These characters have special meaning in the route matcher.
			if part.Flags&syntax.FoldCase != 0 || strings.ContainsAny(literal, ":*{}<>") {
				return "", false
			}
			route.WriteString(literal)
		case syntax.OpCapture:
			if !tornadoSegmentCapture(part.Sub[0], route.String(), parts[i+1:]) {
				return "", false
			}
			name := part.Name
			// Tornado requires the captures in a rule to be all named or all positional.
			if part.Cap == 1 {
				positional = name == ""
			} else if positional != (name == "") {
				return "", false
			}
			if name == "" {
				name = "arg" + strconv.Itoa(part.Cap)
			}
			route.WriteString("{" + name + "}")
		case syntax.OpEndText:
			if i != len(parts)-1 {
				return "", false
			}
		default:
			return "", false
		}
	}
	return route.String(), true
}

func tornadoSegmentCapture(body *syntax.Regexp, prefix string, rest []*syntax.Regexp) bool {
	if !strings.HasSuffix(prefix, "/") {
		return false
	}
	if len(rest) > 0 {
		next := rest[0]
		if next.Op != syntax.OpEndText && (next.Op != syntax.OpLiteral || next.Rune[0] != '/') {
			return false
		}
	}

	return pythonSegmentPattern(body)
}

// Check the source because syntax.Parse can fold alternatives such as a|b into [ab].
func tornadoHasAlternation(pattern string) bool {
	if !strings.Contains(pattern, "|") {
		return false
	}
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '[':
			if !inClass {
				inClass = true
				if i+1 < len(pattern) && pattern[i+1] == '^' {
					i++
				}
				// A closing bracket at the start of a class is literal.
				if i+1 < len(pattern) && pattern[i+1] == ']' {
					i++
				}
			}
		case ']':
			inClass = false
		case '|':
			if !inClass {
				return true
			}
		}
	}
	return false
}

func (routes tornadoRoutes) matcher(templates []string) route.Matcher {
	m := &tornadoMatcher{literals: map[string]int{}, byPrefix: map[string][]tornadoPattern{}}
	var other []string
	for _, template := range templates {
		rules := routes.rulesByTemplate[template]
		if len(rules) == 0 {
			other = append(other, template)
			continue
		}
		prefix, _, capture := strings.Cut(template, "{")
		for _, rule := range rules {
			// Tornado tries add_handlers host rules in registration order before the application's default rules.
			order := rule.order
			if !rule.hostHandler {
				order += routes.nextOrder
			}
			if !capture {
				if previous, ok := m.literals[template]; !ok || order < previous {
					m.literals[template] = order
				}
				continue
			}
			if re, err := regexp.Compile(`\A(?:` + rule.pattern + `)\z`); err == nil {
				m.byPrefix[prefix] = append(m.byPrefix[prefix], tornadoPattern{template, re, order})
			}
		}
	}
	if len(other) > 0 {
		m.other = route.NewMatcher(other)
	}
	return m
}

func (m *tornadoMatcher) Find(path string) string {
	best := math.MaxInt
	var matched string
	if order, ok := m.literals[path]; ok {
		best, matched = order, path
	}
	// Prefix buckets narrow the search; the first registered matching rule wins across buckets.
	for i := strings.LastIndexByte(path, '/'); len(m.byPrefix) > 0 && i >= 0; i = strings.LastIndexByte(path[:i], '/') {
		for _, candidate := range m.byPrefix[path[:i+1]] {
			if candidate.order < best && candidate.re.MatchString(path) {
				best, matched = candidate.order, candidate.template
			}
		}
	}
	if matched != path && m.other != nil {
		if other := m.other.Find(path); other != "" {
			return other
		}
	}
	return matched
}
