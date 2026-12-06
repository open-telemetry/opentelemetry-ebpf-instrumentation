// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest // import "go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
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
	tornadoImportStart = regexp.MustCompile(`^from\s+[\w.]+\s+import\s*\(`)
	tornadoStart       = regexp.MustCompile(`\b(?:` + tornadoQualifiedCall + `|` + tornadoApplication + `)\s*\(`)
	tornadoAliasStart  = regexp.MustCompile(`\b(?:` + tornadoQualifiedCall + `|` + tornadoName + `)\s*\(`)
	tornadoHandler     = regexp.MustCompile(`^(?:` + pyObj + `)?` + tornadoName + `$`)
	tornadoLiteral     = regexp.MustCompile("^" + pyLit + "$")
)

type tornadoFile struct {
	aliases     map[string]string
	callPattern *regexp.Regexp
}

func (f *tornadoFile) recordImports(module, imports string) {
	for item := range strings.SplitSeq(strings.Trim(imports, "() \t"), ",") {
		words := strings.Fields(item)
		if len(words) == 0 {
			continue
		}
		name, local := words[0], words[0]
		if len(words) == 3 && words[1] == "as" {
			local = words[2]
		}
		if module != "" {
			name = module + "." + name
		}
		if name != tornadoWeb && module != tornadoWeb {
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
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 && f.aliases[name[:dot]] == tornadoWeb {
		return name[dot+1:]
	}
	return strings.TrimPrefix(f.aliases[name], tornadoWeb+".")
}

func (f *tornadoFile) starts(line string) bool {
	if tornadoImportStart.MatchString(line) {
		return f.callPattern != nil || strings.Contains(line, tornadoPackage)
	}
	return f.callPattern != nil && f.callPattern.MatchString(line)
}

func (f *tornadoFile) scan(stmt string, routes map[string]struct{}) {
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
		if call[0] > 0 && stmt[call[0]-1] == '.' ||
			!strings.HasSuffix(method, "."+tornadoAddHandlers) && f.symbol(method) != tornadoApplication {
			continue
		}
		if !tornadoInCode(stmt, call[0]) {
			continue
		}
		end := pyDelimitedEnd(stmt, open)
		if end < 0 {
			continue
		}
		for _, entry := range tornadoHandlerEntries(method, tornadoArgs(stmt[open+1:end])) {
			if route, ok := f.entryRoute(entry); ok {
				routes[route] = struct{}{}
			}
		}
	}
}

func tornadoInCode(stmt string, pos int) bool {
	for i := 0; i < pos; i++ {
		if stmt[i] == '"' || stmt[i] == '\'' {
			i = tornadoStringEnd(stmt, i)
			if i >= pos {
				return false
			}
		}
	}
	return true
}

func tornadoHandlerEntries(method string, args []string) []string {
	position, keyword := 0, "handlers"
	if strings.HasSuffix(method, "."+tornadoAddHandlers) {
		position, keyword = 1, "host_handlers"
	}
	for i, arg := range args {
		if !strings.HasPrefix(arg, "[") {
			name, value, ok := strings.Cut(arg, "=")
			if !ok || strings.TrimSpace(name) != keyword {
				continue
			}
			arg = strings.TrimSpace(value)
		} else if i != position {
			continue
		}
		if !strings.HasPrefix(arg, "[") || pyDelimitedEnd(arg, 0) != len(arg)-1 {
			return nil
		}
		return tornadoArgs(arg[1 : len(arg)-1])
	}
	return nil
}

func tornadoArgs(src string) []string {
	var args []string
	start, depth := 0, 0
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '\'', '"':
			i = tornadoStringEnd(src, i)
			if i == len(src) {
				return nil
			}
		case '#':
			return nil
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(src[start:i]))
				start = i + 1
			}
		}
	}
	return append(args, strings.TrimSpace(src[start:]))
}

func tornadoStringEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case s[start]:
			return i
		}
	}
	return len(s)
}

func (f *tornadoFile) entryRoute(entry string) (string, bool) {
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
	args := tornadoArgs(entry[open+1 : len(entry)-1])
	if len(args) < 2 || !tornadoHandler.MatchString(args[1]) {
		return "", false
	}
	literal := args[0]
	match := tornadoLiteral.FindStringSubmatch(literal)
	if match == nil {
		return "", false
	}
	pattern := match[1] + match[2]
	if literal[0] != 'r' && literal[0] != 'R' {
		var ok bool
		if pattern, ok = unescapePython(pattern); !ok {
			return "", false
		}
	}
	return tornadoRoute(pattern)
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

	fixedCount := body.Op == syntax.OpRepeat && body.Min > 0 && body.Min == body.Max
	if body.Op != syntax.OpPlus && !fixedCount {
		return false
	}
	class := body.Sub[0]
	if class.Op != syntax.OpCharClass {
		return false
	}
	// Rune holds inclusive ranges. None may include the path separator.
	for i := 0; i < len(class.Rune); i += 2 {
		if class.Rune[i] <= '/' && '/' <= class.Rune[i+1] {
			return false
		}
	}
	return true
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
