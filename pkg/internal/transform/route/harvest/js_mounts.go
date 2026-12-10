// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest // import "go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"

import (
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	defaultExport = "default"

	// glob and regex characters cannot be joined into a route template
	unsupportedMountPrefixChars = "*()?+\\"

	// modules an import is followed through when they re-export it, which also
	// ends import cycles
	maxModuleHops = 32

	// routers walked, mounts followed and prefixes joined by the expansion of
	// all the mounts
	maxMountPrefixWork = 1 << 16
	// bytes of the prefixes the expansion of all the mounts may build
	maxMountPrefixBytes = 1 << 20

	// levels of nested callback arrays flattened in a mount call
	maxJSArrayDepth = 8
)

// extensions of the sources the scan reads, in module resolution order
var jsModuleExtensions = []string{".js", ".mjs", ".cjs", ".ts"}

var declarationKeywords = []string{"const ", "let ", "var "}

// directories that hold the tests of a Node.js project
var jsTestDirs = map[string]struct{}{"test": {}, "tests": {}, "__tests__": {}, "spec": {}}

var (
	// app.use(...), app.route(...), new Hono().basePath(...)
	mountCallPattern = regexp.MustCompile(`\.(route|use|basePath)\s*\(`)
	// router, require('./router'), router.member, require('./routes').member
	mountChildPattern = regexp.MustCompile(`^(?:require\(\s*['"]([^'"]+)['"]\s*\)|([\w$]+))(?:\.([\w$]+))?$`)

	// one entry of an import/export/destructuring list: name, name as alias, name: alias
	bindingNamePattern = regexp.MustCompile(`^([\w$]+)(?:\s*(?:as|:)\s*([\w$]+))?$`)

	// import book from './book', import { a, b as c } from './x', import * as x from './x'
	importStatementPattern = regexp.MustCompile(`(?s)^import\s+(?:type\s+)?(.+?)\s+from\s*['"]([^'"]+)['"]`)
	// const book = require('./book'), const router = require('./routes').router,
	// but not a call of what require returns: require('express')()
	requireDefaultPattern = regexp.MustCompile(`^(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)(?:\.([\w$]+))?\s*;?$`)
	// const { a, b: c } = require('./x')
	requireNamedPattern = regexp.MustCompile(`^(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)\s*;?$`)

	// export default book
	exportDefaultPattern = regexp.MustCompile(`^export\s+default\s+([\w$]+)\s*;?\s*$`)
	// module.exports = book
	moduleExportsPattern = regexp.MustCompile(`^module\.exports\s*=\s*([\w$]+)\s*;?\s*$`)
	// module.exports = { a, b: c }
	moduleExportsObjectPattern = regexp.MustCompile(`^module\.exports\s*=\s*\{([^}]*)\}`)
	// exports.book = book, module.exports.book = book
	exportsMemberPattern = regexp.MustCompile(`^(?:module\.)?exports\.([\w$]+)\s*=\s*([\w$]+)\s*;?\s*$`)
	// export { a, b as c }, but not the re-export export { a } from './x'
	exportListPattern = regexp.MustCompile(`^export\s*(?:type\s+)?\{([^}]*)\}\s*(from\b)?`)
	// const API = '/api'. A let or var may be reassigned before the mount.
	stringConstantPattern = regexp.MustCompile("^(?:export\\s+)?const\\s+([\\w$]+)\\s*=\\s*(['\"`].*?)\\s*;?\\s*$")

	// the first line of an import/export/destructuring list that continues on
	// the following lines
	bindingListOpenPattern = regexp.MustCompile(`^(?:import\s*(?:type\s+)?(?:[\w$]+\s*,\s*)?|export\s*(?:type\s+)?|(?:const|let|var)\s*|module\.exports\s*=\s*)\{[^}]*$`)

	// methods that return their receiver, on Hono and Express routers
	receiverLinkPattern = regexp.MustCompile(`^\.(?:get|post|put|patch|delete|head|options|all|on|use|route|mount|param|notFound|onError)\s*\(`)
	// new Hono(), new Hono<Env>({ strict: false }), factory.createApp()
	newRouterPattern = regexp.MustCompile(`^(?:new\s+[\w$.]+|(?:[\w$]+\.)?createApp)\s*(?:<[^()]*>)?\s*\([^()]*\)\s*;?$`)
)

// moduleNode is a variable of a scanned file, such as a router or an app
type moduleNode struct {
	file string
	name string
}

type importRef struct {
	spec string
	// exported name read from the module, defaultExport for a default import
	// or a whole-module require
	name string
}

type moduleExports struct {
	// local name exported as default (export default x, module.exports = x),
	// defaultExport itself for an expression (export default new Hono())
	def string
	// exported name to local name; a name that is not listed is exported as is
	named map[string]string
}

// jsModule holds what a scanned file says about how its variables are
// imported, exported and named
type jsModule struct {
	imports map[string]importRef
	exports moduleExports
	consts  map[string]string
}

// mountChild is a router argument of a mount call: a variable (local), a
// member of it, or an inline require('spec') (with an optional member)
type mountChild struct {
	spec   string
	local  string
	member string
}

// routeMount is a router mounted under a path prefix:
// parent.use('/prefix', child) or parent.route('/prefix', child). The prefix
// is kept as written and resolved once every file is scanned.
type routeMount struct {
	file   string
	parent string
	child  mountChild
	prefix string
}

type chainFrame struct {
	indent int
	// the router the links of the chain apply to
	name string
	// the variable the statement declares, if any
	declares string
	// no link is chained yet on the new router or the alias (const X = Y) the
	// statement declares
	unchained bool
}

// openMountCall is a mount call whose closing parenthesis is not read yet
type openMountCall struct {
	// parenthesis depth of its arguments
	depth int
	// offset of its arguments in mountScan.callText
	start int
	// the router the call returns: route() and use() return their receiver
	returns string
	record  func(args []string)
}

// mountScan collects, while the sources are scanned, what is needed to join
// the routes of mounted routers with their prefixes once every file is read.
type mountScan struct {
	modules map[string]*jsModule
	mounts  []routeMount
	// own prefix of a router declared as new Hono().basePath(p), empty when
	// basePath is called later in its chain
	basePaths map[moduleNode]string
	// router a basePath alias is made from: const v1 = base.basePath(p)
	basePathAliases map[moduleNode]string
	// router a variable holds as is: const routes = router.get(...)
	routerAliases map[moduleNode]string
	// names bound more than once in a file (declared, imported or taken as a
	// parameter): they may hold several routers, which cannot be told apart
	ambiguous map[moduleNode]bool

	// directory the scan started from
	root string

	// state of the file being scanned
	file           string
	bound          map[string]struct{}
	chain          []chainFrame
	pendingBinding string
	// what the last physical line ended inside of
	text jsText
	// a test mounts the app under a prefix of its own, which the app is not
	// served under: the mounts of test files are not recorded
	inTestFile bool
	// formatters break a long mount call with one argument per line: the calls
	// left open, innermost last, and the text since the outermost one opened
	calls    []openMountCall
	callText strings.Builder
	// parentheses left open by the lines read, mount calls or not
	depth int
}

func newMountScan() *mountScan {
	return &mountScan{
		modules:         map[string]*jsModule{},
		basePaths:       map[moduleNode]string{},
		basePathAliases: map[moduleNode]string{},
		routerAliases:   map[moduleNode]string{},
		ambiguous:       map[moduleNode]bool{},
		bound:           map[string]struct{}{},
	}
}

func (s *mountScan) beginFile(file string) {
	s.file = file
	s.inTestFile = isJSTestFile(s.root, file)
	s.modules[file] = &jsModule{}
	clear(s.bound)
	s.text = jsText{}
	s.chain = s.chain[:0]
	s.pendingBinding = ""
	s.dropOpenCalls()
}

// isJSTestFile reports whether a file is a test: named *.test.* or *.spec.*,
// or under a test directory of the scanned tree
func isJSTestFile(root, file string) bool {
	stem := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	if strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
		return true
	}
	if root == "" {
		return false
	}

	rel, err := filepath.Rel(root, filepath.Dir(file))
	if err != nil {
		return false
	}
	for dir := range strings.SplitSeq(filepath.ToSlash(rel), "/") {
		if _, ok := jsTestDirs[dir]; ok {
			return true
		}
	}
	return false
}

// collect reads the mounts and module bindings of a line, and returns the
// router the chained calls of the line apply to. fresh is the offset of the
// physical line in line, the statement the scanner buffered.
func (s *mountScan) collect(line string, fresh int) string {
	// a mount in a comment or in a multi-line string is not made
	code, text := blankJSText(line[fresh:], s.text)
	s.text = text
	if strings.TrimSpace(code) == "" {
		return ""
	}
	if code != line[fresh:] {
		line = line[:fresh] + code
	}

	start := jsStatementStart(line)
	trimmed := strings.TrimLeft(start, " \t")
	frame := s.chainOwner(len(start)-len(trimmed), trimmed)

	physical := strings.TrimLeft(line[fresh:], " \t")
	if physical == line[fresh:] && startsJSStatement(physical) {
		// a top-level statement closes whatever a stray parenthesis left open
		s.dropOpenCalls()
	}
	if s.depth > 0 && isJSChainLink(physical) {
		// a link in the arguments of a call left open is made on another
		// router than the statement's
		frame = -1
	}

	for _, keyword := range declarationKeywords {
		forEachDeclaredName(physical, keyword, s.bind)
	}
	forEachParameterName(physical, s.bind)
	s.recordModuleBindings(strings.TrimSpace(physical))
	s.collectMountLine(physical, frame)

	if frame < 0 {
		return ""
	}
	if isJSChainLink(physical) {
		s.followLink(frame, physical)
	}
	return s.chain[frame].name
}

// followLink updates a chain for the link that opens a physical line. The chain
// of an alias (const X = Y) stays on Y while its links return their receiver;
// any other link (factory.createApp()) returns the router X holds.
func (s *mountScan) followLink(frame int, link string) {
	f := &s.chain[frame]
	if f.declares != "" && !receiverLinkPattern.MatchString(link) {
		s.chainOnDeclared(f)
	}
	f.unchained = false
}

// chainOnDeclared makes the rest of a chain apply to the router the statement
// declares, which then holds another router than its alias
func (s *mountScan) chainOnDeclared(f *chainFrame) {
	f.name = f.declares
	delete(s.routerAliases, moduleNode{s.file, f.declares})
}

// chainOwner tracks method chains by indentation: formatters indent the links
// of a chain one step below its statement, and handler bodies further, so a
// line starting with a dot continues the closest less indented statement. It
// returns the index of the frame in s.chain, or -1.
func (s *mountScan) chainOwner(indent int, trimmed string) int {
	if isJSChainLink(trimmed) {
		for i, frame := range slices.Backward(s.chain) {
			if frame.indent < indent {
				return i
			}
		}
		return -1
	}

	for len(s.chain) > 0 && s.chain[len(s.chain)-1].indent >= indent {
		s.chain = s.chain[:len(s.chain)-1]
	}

	name, declared := jsStatementSubject(trimmed)
	if name == "" {
		return -1
	}
	frame := chainFrame{indent: indent, name: name}
	if declared {
		alias, unchained := jsChainHead(trimmed)
		frame.declares, frame.unchained = name, unchained
		if alias != "" {
			// route methods return their receiver, so the chain of
			// const route = app declares app's routes
			frame.name = alias
			s.routerAliases[moduleNode{s.file, name}] = alias
		}
	}
	s.chain = append(s.chain, frame)
	return len(s.chain) - 1
}

// jsText is what a physical line of JavaScript ends inside of
type jsText struct {
	comment, template bool
}

// blankJSText replaces with spaces the comments and multi-line template
// literals of a physical line, which hold text and not code, and keeps the
// offsets of the code. Strings closed on the line are kept: they hold the
// paths of the mounts.
func blankJSText(line string, in jsText) (string, jsText) {
	if in == (jsText{}) && !strings.ContainsAny(line, "/`") {
		return line, in
	}

	code := []byte(line)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			code[i] = ' '
		}
	}

	start := 0
	switch {
	case in.comment:
		start = strings.Index(line, "*/")
		if start >= 0 {
			start += len("*/")
		}
	case in.template:
		start = closingJSQuote(line, 0, '`') + 1
	}
	if start < 0 || start > len(line) {
		blank(0, len(line))
		return string(code), in
	}
	blank(0, start)

	for i := start; i < len(line); i++ {
		switch {
		case strings.HasPrefix(line[i:], "//"):
			blank(i, len(line))
			return string(code), jsText{}
		case strings.HasPrefix(line[i:], "/*"):
			// the slash of /*/ does not close the comment
			end := strings.Index(line[i+len("/*"):], "*/")
			if end < 0 {
				blank(i, len(line))
				return string(code), jsText{comment: true}
			}
			end += i + len("/*") + len("*/")
			blank(i, end)
			i = end - 1
		case isJSQuote(line[i]):
			end := endOfJSString(line, i)
			if line[i] == '`' && end == len(line) {
				blank(i, len(line))
				return string(code), jsText{template: true}
			}
			i = end
		case line[i] == '/' && jsRegexMayStart(string(code[:i])):
			// a regular expression such as /\/*$/ holds no comment
			if end := endOfJSRegex(line, i); end > 0 {
				i = end
			}
		}
	}
	return string(code), jsText{}
}

// jsRegexMayStart tells a slash that starts a regular expression from a
// division by the token before it
func jsRegexMayStart(code string) bool {
	before := strings.TrimRight(code, " \t")
	if before == "" {
		return true
	}

	last := before[len(before)-1]
	switch {
	case last == ')' || last == ']' || isJSQuote(last):
		return false
	case isURLPatternNameChar(last):
		_, keyword := jsRegexKeywords[jsReceiverBefore(before, len(before))]
		return keyword
	}
	return true
}

// keywords a regular expression may follow, unlike a name it would divide
var jsRegexKeywords = map[string]struct{}{
	"return": {}, "typeof": {}, "instanceof": {}, "in": {}, "of": {}, "new": {}, "delete": {},
	"void": {}, "throw": {}, "case": {}, "do": {}, "else": {}, "yield": {}, "await": {},
}

// endOfJSRegex returns the offset of the slash that closes the regular
// expression opened at open, or -1 when the line does not close it
func endOfJSRegex(line string, open int) int {
	inClass := false
	for i := open + 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				return i
			}
		}
	}
	return -1
}

// forEachParameterName calls fn for each parameter of the functions, methods,
// arrow functions and catch clauses of code. Inside the function, the name
// holds whatever it is called with, not the router declared under that name.
func forEachParameterName(code string, fn func(string)) {
	for i := strings.IndexByte(code, ')'); i >= 0; i = nextIndex(code, ")", i) {
		body := skipJSReturnType(code[i+1:])
		if !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "=>") {
			continue
		}
		open := startOfJSCall(code, i)
		if open < 0 {
			continue
		}
		head := strings.TrimRight(code[:open], " \t")
		if _, statement := jsBlockStatements[jsReceiverBefore(head, len(head))]; !statement {
			forEachJSParameter(code[open+1:i], fn)
		}
	}

	// a single parameter without parentheses: router => ...
	for i := strings.Index(code, "=>"); i >= 0; i = nextIndex(code, "=>", i) {
		before := strings.TrimRight(code[:i], " \t")
		if name := jsReceiverBefore(before, len(before)); name != "" {
			fn(name)
		}
	}
}

func nextIndex(s, substr string, i int) int {
	next := strings.Index(s[i+len(substr):], substr)
	if next < 0 {
		return -1
	}
	return i + len(substr) + next
}

// statements whose parenthesis, followed by a block, holds no parameters
var jsBlockStatements = map[string]struct{}{"if": {}, "for": {}, "while": {}, "switch": {}, "with": {}}

// skipJSReturnType skips the TypeScript return type that may follow the
// parameters of a function: (router: Router): Router {
func skipJSReturnType(after string) string {
	after = strings.TrimLeft(after, " \t")
	typ, typed := strings.CutPrefix(after, ":")
	if !typed {
		return after
	}
	end := strings.IndexAny(typ, "{=")
	if end < 0 || strings.ContainsAny(typ[:end], "()?;,") {
		return after
	}
	return typ[end:]
}

// startOfJSCall is endOfJSCall backwards, from the closing parenthesis at end
func startOfJSCall(s string, end int) int {
	depth := 0
	for i := end; i >= 0; i-- {
		switch s[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// forEachJSParameter calls fn for each name a parameter list binds,
// destructuring patterns included: {router, app: server} binds router and server
func forEachJSParameter(list string, fn func(string)) {
	for _, param := range splitJSArguments(list) {
		param = strings.TrimPrefix(param, "...")
		if param == "" || (param[0] != '{' && param[0] != '[') {
			if name, _ := jsIdentifierPrefix(param); name != "" {
				fn(name)
			}
			continue
		}

		inner := param[1:]
		if end := strings.LastIndexAny(inner, "}]"); end >= 0 {
			inner = inner[:end]
		}
		for _, element := range splitJSArguments(inner) {
			if _, value, renamed := strings.Cut(element, ":"); renamed && param[0] == '{' {
				element = value
			}
			forEachJSParameter(element, fn)
		}
	}
}

// jsReceiverChain returns Y when expr is Y followed by links that all return
// their receiver: router.get('/', h).post('/', h)
func jsReceiverChain(expr string) string {
	name, rest := jsIdentifierPrefix(expr)
	if name == "" || rest == "" || !jsReceiverLinks(rest) {
		return ""
	}
	return name
}

// jsReceiverLinks reports whether links holds only links that return their
// receiver
func jsReceiverLinks(links string) bool {
	for links != "" && links != ";" {
		if !receiverLinkPattern.MatchString(links) {
			return false
		}
		end := endOfJSCall(links, strings.IndexByte(links, '('))
		if end < 0 {
			return false
		}
		links = strings.TrimLeft(links[end+1:], " \t")
	}
	return true
}

// endOfJSCall returns the offset of the parenthesis that closes the one at
// open, outside strings, or -1
func endOfJSCall(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', '`':
			i = endOfJSString(s, i)
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isJSChainLink(trimmed string) bool {
	return strings.HasPrefix(trimmed, ".") && !strings.HasPrefix(trimmed, "...")
}

// jsChainHead classifies the initializer of a declaration: a lone identifier
// (const X = Y) is an alias of Y, and so is Y with links that return their
// receiver (const X = Y.get(...)); a constructor call (new Hono()) creates a
// router, and anything else already has links chained on it.
func jsChainHead(statement string) (alias string, unchained bool) {
	init := jsInitializer(statement)
	if len(init) > maxJSStatementBytes {
		return "", false
	}
	if name := strings.TrimSuffix(init, ";"); isJSIdentifier(name) {
		return name, true
	}
	if name := jsReceiverChain(init); name != "" {
		return name, false
	}
	if !strings.HasPrefix(init, "new") && !strings.Contains(init, "createApp") {
		return "", false
	}
	return "", newRouterPattern.MatchString(init)
}

// jsInitializer returns the expression a declaration or a default export
// assigns
func jsInitializer(statement string) string {
	if expr, ok := strings.CutPrefix(statement, "export default "); ok {
		return strings.TrimSpace(expr)
	}
	if name, _ := jsDeclaration(statement); name == "" {
		return ""
	}
	_, expr, _ := strings.Cut(statement, "=")
	return strings.TrimSpace(expr)
}

// jsStatementStart returns the logical line from its last physical line that
// starts a statement. The scanner buffers any line with an unclosed
// parenthesis, but a declaration, an import or an export never continues an
// argument list.
func jsStatementStart(line string) string {
	for i := strings.LastIndexByte(line, '\n'); i >= 0; i = strings.LastIndexByte(line[:i], '\n') {
		if startsJSStatement(strings.TrimLeft(line[i+1:], " \t")) {
			return line[i+1:]
		}
	}
	return line
}

func startsJSStatement(trimmed string) bool {
	if _, declared := jsStatementSubject(trimmed); declared {
		return true
	}
	return strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "module.exports")
}

// jsStatementSubject returns the variable a statement declares, or the
// receiver it starts with (app.get(...), or app alone before a chain)
func jsStatementSubject(trimmed string) (string, bool) {
	if expr, ok := strings.CutPrefix(trimmed, "export default "); ok {
		if isJSIdentifierStatement(expr) {
			// export default app: an export of a router declared elsewhere
			return "", false
		}
		return defaultExport, true
	}

	if name, ok := jsDeclaration(trimmed); ok {
		return name, name != ""
	}

	name, rest := jsIdentifierPrefix(strings.TrimPrefix(trimmed, "export "))
	if strings.HasPrefix(rest, ".") || isJSIdentifierStatement(trimmed) {
		return name, false
	}
	return "", false
}

// jsDeclaration splits `(export) const|let|var X =`. The name is empty when
// the statement declares something else (a destructuring pattern, a variable
// without initializer).
func jsDeclaration(trimmed string) (string, bool) {
	s := strings.TrimPrefix(trimmed, "export ")
	for _, keyword := range declarationKeywords {
		if rest, ok := strings.CutPrefix(s, keyword); ok {
			name, rest := jsIdentifierPrefix(strings.TrimLeft(rest, " "))
			rest = strings.TrimLeft(rest, " ")
			if name == "" || !strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "==") {
				return "", true
			}
			return name, true
		}
	}
	return "", false
}

// collectMountLine reads each physical line once, so that a call left open
// does not make the following lines rescan it
func (s *mountScan) collectMountLine(physical string, frame int) {
	var matches [][]int
	if strings.Contains(physical, ".route") || strings.Contains(physical, ".use") || strings.Contains(physical, ".basePath") {
		matches = mountCallPattern.FindAllStringSubmatchIndex(physical, -1)
	}
	if len(matches) == 0 && len(s.calls) == 0 {
		s.depth = jsParenDepth(physical, s.depth)
		return
	}
	if len(s.calls) > 0 {
		s.callText.WriteByte('\n')
	}
	offset := s.callText.Len()
	s.callText.WriteString(physical)
	text := s.callText.String()

	// end and returned router of the last call closed on this line, which a
	// chained call (app.route(...).route(...)) is made on
	chainEnd, chainRouter := -1, ""
	for i := 0; i < len(physical); i++ {
		if len(matches) > 0 && i == matches[0][1]-1 {
			call := s.openMountCall(physical, matches[0], frame, chainEnd, chainRouter)
			if s.inTestFile {
				call.record = nil
			}
			s.depth++
			call.depth, call.start = s.depth, offset+i+1
			s.calls = append(s.calls, call)
			matches = matches[1:]
			continue
		}

		switch physical[i] {
		case '\'', '"', '`':
			i = endOfJSString(physical, i)
			for len(matches) > 0 && matches[0][1]-1 <= i {
				matches = matches[1:]
			}
		case '(':
			s.depth++
		case ')':
			if n := len(s.calls); n > 0 && s.calls[n-1].depth == s.depth {
				call := s.calls[n-1]
				s.calls = s.calls[:n-1]
				call.close(text[call.start : offset+i])
				chainEnd, chainRouter = i+1, call.returns
			}
			s.depth = max(s.depth-1, 0)
		}
	}

	s.keepOpenCalls()
}

func (s *mountScan) bind(name string) {
	if _, ok := s.bound[name]; ok {
		s.ambiguous[moduleNode{s.file, name}] = true
		return
	}
	s.bound[name] = struct{}{}
}

// forEachDeclaredName calls fn for each `keyword name =` of code. It runs on
// every line, so it avoids a regular expression.
func forEachDeclaredName(code, keyword string, fn func(string)) {
	for i := strings.Index(code, keyword); i >= 0; {
		if i == 0 || !isURLPatternNameChar(code[i-1]) {
			name, rest := jsIdentifierPrefix(strings.TrimLeft(code[i+len(keyword):], " \t"))
			rest = strings.TrimLeft(rest, " \t")
			if name != "" && strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") {
				fn(name)
			}
		}
		next := strings.Index(code[i+len(keyword):], keyword)
		if next < 0 {
			return
		}
		i += len(keyword) + next
	}
}

// keepOpenCalls keeps the text of the calls still open for the next line, up
// to maxJSStatementBytes
func (s *mountScan) keepOpenCalls() {
	if len(s.calls) == 0 {
		s.callText.Reset()
		return
	}
	if s.callText.Len()-s.calls[0].start > maxJSStatementBytes {
		s.dropOpenCalls()
		return
	}

	start := s.calls[0].start
	if start == 0 {
		return
	}
	kept := s.callText.String()[start:]
	s.callText.Reset()
	s.callText.WriteString(kept)
	for i := range s.calls {
		s.calls[i].start -= start
	}
}

func (s *mountScan) dropOpenCalls() {
	s.calls = s.calls[:0]
	s.callText.Reset()
	s.depth = 0
}

// close records the call. Arguments longer than a statement are skipped, which
// bounds the work of calls nested on one long line.
func (c openMountCall) close(args string) {
	if c.record == nil || len(args) > maxJSStatementBytes {
		return
	}
	list := splitJSArguments(args)
	if len(list) > 1 && list[len(list)-1] == "" {
		// trailing comma of a call broken over several lines
		list = list[:len(list)-1]
	}
	c.record(list)
}

// openMountCall finds the router a mount call is made on: the identifier
// before its dot, the chain the line continues when the call opens the line,
// the router a call closed just before it returns, or the new router a
// declaration creates just before it. Anything else (a router created in an
// argument, the router basePath returns) is unknown: the child is then
// recorded with no parent, so that its routes are dropped rather than
// published under a wrong prefix.
func (s *mountScan) openMountCall(physical string, m []int, frame, chainEnd int, chainRouter string) openMountCall {
	method := physical[m[2]:m[3]]
	if method == "basePath" {
		return openMountCall{record: s.openBasePath(physical[:m[0]], frame)}
	}

	parent := jsReceiverBefore(physical, m[0])
	switch {
	case parent != "":
	case m[0] == 0 && frame >= 0:
		parent = s.chain[frame].name
	case m[0] == chainEnd:
		parent = chainRouter
	default:
		parent = s.chainedReceiver(strings.TrimSpace(physical[:m[0]]), frame)
	}

	file := s.file
	if method == "route" {
		return openMountCall{returns: parent, record: func(args []string) { s.addRoute(file, parent, args) }}
	}
	return openMountCall{returns: parent, record: func(args []string) { s.addUse(file, parent, args) }}
}

// chainedReceiver returns the router of a mount call chained after other
// links: the new router a declaration creates (const app = new
// Hono().route(...)), or the router that links returning their receiver keep
// (app.get(...).use(...)), on a line of its own or continuing a chain.
func (s *mountScan) chainedReceiver(head string, frame int) string {
	alias, unchained := jsChainHead(head)
	switch {
	case unchained:
		name, _ := jsStatementSubject(head)
		return name
	case alias != "":
		return alias
	case isJSChainLink(head) && frame >= 0 && jsReceiverLinks(head):
		return s.chain[frame].name
	default:
		return jsReceiverChain(head)
	}
}

// openBasePath handles Hono's basePath(prefix) in a declaration. It sets X's
// own prefix, which on an existing router (const X = Y.basePath(p)) adds to
// Y's, as X shares the routes and mounts of Y. Later in a
// chain, the prefix applies only to the links after it, while Hono shares the
// router across basePath: X's routes cannot be split, so they are dropped.
// Outside a declaration, the links after it are made on a router nothing names.
func (s *mountScan) openBasePath(head string, frame int) func([]string) {
	var declares, alias string
	var unchained bool
	if name, declared := jsStatementSubject(head); declared {
		declares = name
		alias, unchained = jsChainHead(head)
	} else {
		if frame < 0 {
			return nil
		}
		f := &s.chain[frame]
		declares, unchained = f.declares, head == "" && f.unchained
		if f.name != f.declares {
			alias = f.name
		}
		s.chainOnDeclared(f)
	}
	if declares == "" {
		return nil
	}

	file := s.file
	node := moduleNode{file, declares}
	if !unchained {
		s.basePaths[node] = ""
		return nil
	}
	return func(args []string) {
		if len(args) != 1 {
			s.basePaths[node] = ""
			return
		}

		s.basePaths[node] = args[0]
		if alias != "" {
			s.basePathAliases[node] = alias
		}
	}
}

// addRoute records Hono's parent.route(prefix, child). The one-argument form
// is Express route chaining, which declares a route rather than a mount.
func (s *mountScan) addRoute(file, parent string, args []string) {
	if len(args) != 2 {
		return
	}
	if child, ok := parseMountChild(args[1]); ok {
		s.mounts = append(s.mounts, routeMount{file: file, parent: parent, child: child, prefix: args[0]})
	}
}

// addUse records Express's parent.use([path], callbacks...), where an array
// of callbacks stands for its elements. Whether a callback is a router or a
// middleware is only known after the scan. Without a path, the first argument
// is kept as the prefix: it mounts at the root only when it is a router.
func (s *mountScan) addUse(file, parent string, args []string) {
	prefix := args[0]
	if prefix == "" {
		return
	}
	if isJSQuote(prefix[0]) || prefix[0] == '/' || isJSPathArray(prefix) {
		args = args[1:]
	}
	for _, arg := range args {
		for _, callback := range jsArrayElements(arg) {
			if child, ok := parseMountChild(callback); ok {
				s.mounts = append(s.mounts, routeMount{file: file, parent: parent, child: child, prefix: prefix})
			}
		}
	}
}

// isJSPathArray reports whether an array argument lists paths rather than
// callbacks, by its first element
func isJSPathArray(arg string) bool {
	if !strings.HasPrefix(arg, "[") {
		return false
	}
	first := jsArrayElements(arg)[0]
	return first != "" && isJSQuote(first[0])
}

// jsArrayElements returns the elements of an array argument, flattening the
// arrays nested in it as Express does, up to maxJSArrayDepth levels
func jsArrayElements(arg string) []string {
	return appendJSArrayElements(nil, arg, maxJSArrayDepth)
}

func appendJSArrayElements(elements []string, arg string, depth int) []string {
	if depth == 0 || !strings.HasPrefix(arg, "[") || !strings.HasSuffix(arg, "]") {
		return append(elements, arg)
	}
	for _, element := range splitJSArguments(arg[1 : len(arg)-1]) {
		elements = appendJSArrayElements(elements, element, depth-1)
	}
	return elements
}

func parseMountChild(arg string) (mountChild, bool) {
	match := mountChildPattern.FindStringSubmatch(arg)
	if match == nil {
		return mountChild{}, false
	}

	return mountChild{spec: match[1], local: match[2], member: match[3]}, true
}

func jsIdentifierPrefix(s string) (string, string) {
	end := 0
	for end < len(s) && isURLPatternNameChar(s[end]) {
		end++
	}
	if end == 0 || (s[0] >= '0' && s[0] <= '9') {
		return "", s
	}
	return s[:end], s[end:]
}

func isJSIdentifier(s string) bool {
	name, rest := jsIdentifierPrefix(s)
	return name != "" && rest == ""
}

// isJSIdentifierStatement reports whether s is a lone identifier, as in
// `export default app;` or a chain receiver on a line of its own
func isJSIdentifierStatement(s string) bool {
	return isJSIdentifier(strings.TrimSuffix(strings.TrimSpace(s), ";"))
}

// jsReceiverBefore returns the identifier that ends at offset end, the
// receiver of the call whose dot starts there
func jsReceiverBefore(line string, end int) string {
	start := end
	for start > 0 && isURLPatternNameChar(line[start-1]) {
		start--
	}
	name, _ := jsIdentifierPrefix(line[start:end])
	return name
}

// recordModuleBindings reads the imports, exports and string constants of a
// statement. A list that spans several lines is buffered until it closes.
func (s *mountScan) recordModuleBindings(statement string) {
	if s.pendingBinding != "" {
		statement = s.pendingBinding + "\n" + statement
		s.pendingBinding = ""
	}

	if bindingListOpenPattern.MatchString(statement) {
		if len(statement) <= maxJSStatementBytes {
			s.pendingBinding = statement
		}
		return
	}

	module := s.modules[s.file]
	s.recordImports(module, statement)
	module.recordExports(statement)
	module.recordConstant(statement)
}

func (m *jsModule) importOf(name string) (importRef, bool) {
	if m == nil {
		return importRef{}, false
	}

	imported, ok := m.imports[name]
	return imported, ok
}

func (m *jsModule) addImport(local string, imported importRef) {
	if m.imports == nil {
		m.imports = map[string]importRef{}
	}
	m.imports[local] = imported
}

// recordImports binds the names an import declares. A require is a
// declaration, which collect binds already.
func (s *mountScan) recordImports(m *jsModule, statement string) {
	if match := importStatementPattern.FindStringSubmatch(statement); match != nil {
		s.addImportClause(m, match[1], match[2])
		return
	}

	if match := requireDefaultPattern.FindStringSubmatch(statement); match != nil {
		name := defaultExport
		if match[3] != "" {
			name = match[3]
		}
		m.addImport(match[1], importRef{spec: match[2], name: name})
		return
	}

	if match := requireNamedPattern.FindStringSubmatch(statement); match != nil {
		s.addNamedImports(m, match[1], match[2])
	}
}

func (s *mountScan) addImportClause(m *jsModule, clause, spec string) {
	clause = strings.TrimSpace(clause)

	if open := strings.Index(clause, "{"); open >= 0 {
		end := strings.LastIndex(clause, "}")
		if end < open {
			end = len(clause)
		}
		s.addNamedImports(m, clause[open+1:end], spec)
		clause = strings.TrimSuffix(strings.TrimSpace(clause[:open]), ",")
	}

	if namespace, ok := strings.CutPrefix(clause, "*"); ok {
		clause = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(namespace), "as"))
	}

	if isJSIdentifier(clause) {
		m.addImport(clause, importRef{spec: spec, name: defaultExport})
		s.bind(clause)
	}
}

func (s *mountScan) addNamedImports(m *jsModule, list, spec string) {
	for item := range strings.SplitSeq(list, ",") {
		match := bindingNamePattern.FindStringSubmatch(strings.TrimSpace(item))
		if match == nil {
			continue
		}

		local := match[2]
		if local == "" {
			local = match[1]
		}
		m.addImport(local, importRef{spec: spec, name: match[1]})
		s.bind(local)
	}
}

func (m *jsModule) recordExports(statement string) {
	if match := exportDefaultPattern.FindStringSubmatch(statement); match != nil {
		m.exports.def = match[1]
		return
	}

	if strings.HasPrefix(statement, "export default ") {
		// an expression (export default new Hono().get(...)), whose routes the
		// scan attributes to defaultExport
		m.exports.def = defaultExport
		return
	}

	if match := moduleExportsPattern.FindStringSubmatch(statement); match != nil {
		m.exports.def = match[1]
		return
	}

	if match := moduleExportsObjectPattern.FindStringSubmatch(statement); match != nil {
		for item := range strings.SplitSeq(match[1], ",") {
			if entry := bindingNamePattern.FindStringSubmatch(strings.TrimSpace(item)); entry != nil {
				m.setNamedExport(entry[1], entry[2])
			}
		}
		return
	}

	if match := exportsMemberPattern.FindStringSubmatch(statement); match != nil {
		m.setNamedExport(match[1], match[2])
		return
	}

	match := exportListPattern.FindStringSubmatch(statement)
	if match == nil || match[2] != "" {
		return
	}

	for item := range strings.SplitSeq(match[1], ",") {
		entry := bindingNamePattern.FindStringSubmatch(strings.TrimSpace(item))
		if entry == nil {
			continue
		}

		// export { local as exported }
		if entry[2] == "" {
			m.setNamedExport(entry[1], entry[1])
			continue
		}
		m.setNamedExport(entry[2], entry[1])
	}
}

// setNamedExport records that the variable local is exported as name; an empty
// local means the variable has the name it is exported as.
func (m *jsModule) setNamedExport(name, local string) {
	if local == "" {
		local = name
	}

	if name == defaultExport {
		m.exports.def = local
		return
	}

	if m.exports.named == nil {
		m.exports.named = map[string]string{}
	}
	m.exports.named[name] = local
}

func (m *jsModule) recordConstant(statement string) {
	match := stringConstantPattern.FindStringSubmatch(statement)
	if match == nil {
		return
	}

	value := jsStringLiteral(match[2])
	if value == "" && !isEmptyJSString(match[2]) {
		return
	}

	if m.consts == nil {
		m.consts = map[string]string{}
	}
	m.consts[match[1]] = value
}

// tagRouteOwner attributes the route just harvested to the router the chain
// of its line applies to, when the call names no receiver
func (e *RouteExtractor) tagRouteOwner(owner string) {
	if r := &e.routes[len(e.routes)-1]; r.Receiver == "" {
		r.Receiver = owner
	}
}

type mountEdge struct {
	parent   moduleNode
	prefixes []string
	// false when the prefix, or the router it is mounted on, cannot be
	// resolved, or the router mounted is ambiguous
	known bool
}

// mountGraph links the routers of the scanned files to the routers they are
// mounted on, following imports across files.
type mountGraph struct {
	*mountScan
	// variables that declare routes, mount routers or have a base path: an
	// argument of use() that is none of them is a middleware
	routers  map[moduleNode]bool
	incoming map[moduleNode][]mountEdge
	// files mounted through an export that cannot be resolved, so none of
	// their routes can be placed under a prefix
	unresolvedFiles map[string]struct{}
	basedOn         map[moduleNode]moduleNode
	// prefixes of the routers whose walk met no mount cycle
	memo  map[moduleNode][]string
	work  int
	bytes int
	// every route and mount naming an import takes the same walk
	followed map[followedImport]followResult
}

// prefixWalk is the state of the walk of the prefixes of one router
type prefixWalk struct {
	visiting map[moduleNode]struct{}
	// prefixes of the routers whose walk was cut
	cut map[moduleNode][]string
}

type followedImport struct {
	file string
	ref  importRef
}

type followResult struct {
	node   moduleNode
	target string
	found  bool
}

func (e *RouteExtractor) newMountGraph() *mountGraph {
	g := &mountGraph{
		mountScan:       e.mounts,
		routers:         map[moduleNode]bool{},
		incoming:        map[moduleNode][]mountEdge{},
		unresolvedFiles: map[string]struct{}{},
		basedOn:         map[moduleNode]moduleNode{},
		memo:            map[moduleNode][]string{},
		followed:        map[followedImport]followResult{},
	}

	for _, r := range e.routes {
		// paths without a leading slash are not routes (map.get('key'))
		if r.Receiver == "" || !strings.HasPrefix(r.Path, "/") {
			continue
		}
		if node, _, ok := g.resolve(r.File, "", r.Receiver, ""); ok {
			g.routers[node] = true
		}
	}
	for node := range g.basePaths {
		g.routers[node] = true
	}
	for node, alias := range g.basePathAliases {
		if base, _, ok := g.resolve(node.file, "", alias, ""); ok {
			g.basedOn[node] = base
			g.routers[base] = true
		}
	}
	for _, m := range g.mounts {
		if parent, _, ok := g.resolve(m.file, "", m.parent, ""); ok {
			g.routers[parent] = true
		}
	}

	for _, m := range g.mounts {
		g.addMount(m)
	}

	return g
}

func (g *mountGraph) addMount(m routeMount) {
	child, file, found := g.resolve(m.file, m.child.spec, m.child.local, m.child.member)
	if !found {
		if file != "" {
			g.unresolvedFiles[file] = struct{}{}
		}
		return
	}
	if !g.routers[child] {
		return
	}

	parent, _, parentFound := g.resolve(m.file, "", m.parent, "")
	prefixes, prefixKnown := g.mountPrefixes(m.file, m.prefix)

	base, _, _ := g.baseRouter(child)
	g.incoming[base] = append(g.incoming[base], mountEdge{
		parent:   parent,
		prefixes: prefixes,
		known:    parentFound && prefixKnown && !g.ambiguous[child],
	})
}

// resolve returns the variable that a reference made in file stands for: a
// local variable, or the export of the module that the variable (or the inline
// require) is imported from. When the module is scanned but the export cannot
// be identified, found is false and target is the module.
func (g *mountGraph) resolve(file, spec, ident, member string) (node moduleNode, target string, found bool) {
	name := member

	if spec == "" {
		if ident == "" {
			return moduleNode{}, "", false
		}

		local := g.unalias(moduleNode{file, ident})
		imported, ok := g.modules[file].importOf(local.name)
		if !ok || g.ambiguous[local] {
			if member != "" {
				return moduleNode{}, "", false
			}
			return local, file, true
		}

		spec = imported.spec
		if name == "" {
			name = imported.name
		}
	}

	if name == "" {
		name = defaultExport
	}

	return g.follow(file, importRef{spec: spec, name: name})
}

func (g *mountGraph) follow(file string, ref importRef) (moduleNode, string, bool) {
	key := followedImport{file, ref}
	result, ok := g.followed[key]
	if !ok {
		result.node, result.target, result.found = g.walkImport(file, ref)
		g.followed[key] = result
	}
	return result.node, result.target, result.found
}

// walkImport goes through the modules that import and export a name again, up
// to the module that declares it
func (g *mountGraph) walkImport(file string, ref importRef) (moduleNode, string, bool) {
	for range maxModuleHops {
		target, ok := g.resolveModule(file, ref.spec)
		if !ok {
			return moduleNode{}, "", false
		}

		node, found := g.exportedNode(target, ref.name)
		if !found {
			return moduleNode{}, target, false
		}
		node = g.unalias(node)

		next, imported := g.modules[target].importOf(node.name)
		if !imported || g.ambiguous[node] {
			return node, target, true
		}
		file, ref = target, next
	}

	return moduleNode{}, "", false
}

// unalias returns the variable that holds the router an alias holds
func (g *mountGraph) unalias(node moduleNode) moduleNode {
	for range maxModuleHops {
		name, ok := g.routerAliases[node]
		if !ok || g.ambiguous[node] {
			return node
		}
		node.name = name
	}
	return node
}

func (g *mountGraph) exportedNode(file, name string) (moduleNode, bool) {
	exports := g.modules[file].exports

	if name == defaultExport {
		if exports.def == "" {
			return moduleNode{}, false
		}
		return moduleNode{file: file, name: exports.def}, true
	}

	if local, ok := exports.named[name]; ok {
		return moduleNode{file: file, name: local}, true
	}

	return moduleNode{file: file, name: name}, true
}

// resolveModule returns the scanned file that a relative module specifier
// imported from the file from points to. Packages and path aliases are not
// resolved.
func (g *mountGraph) resolveModule(from, spec string) (string, bool) {
	if !strings.HasPrefix(spec, ".") {
		return "", false
	}

	for _, candidate := range moduleCandidates(filepath.Join(filepath.Dir(from), spec)) {
		if _, ok := g.modules[candidate]; ok {
			return candidate, true
		}
	}

	return "", false
}

func moduleCandidates(base string) []string {
	candidates := []string{base}

	// TypeScript sources are imported with the extension of their output
	switch filepath.Ext(base) {
	case ".js", ".mjs", ".cjs":
		candidates = append(candidates, strings.TrimSuffix(base, filepath.Ext(base))+".ts")
	}

	for _, ext := range jsModuleExtensions {
		candidates = append(candidates, base+ext, filepath.Join(base, "index"+ext))
	}

	return candidates
}

// mountPrefixes resolves the prefix argument of a mount: a path, an array of
// paths, or a string constant of the file. A router passed first to use(),
// alone or in an array of callbacks, mounts at the root, but any other name
// may hold any path, or be a middleware, and no route is safer than a wrong
// one.
func (g *mountGraph) mountPrefixes(file, arg string) ([]string, bool) {
	if prefixes, ok := g.pathPrefixes(file, arg); ok {
		return prefixes, true
	}

	for _, callback := range jsArrayElements(arg) {
		child, ok := parseMountChild(callback)
		if !ok {
			continue
		}
		if node, _, found := g.resolve(file, child.spec, child.local, child.member); found && g.routers[node] {
			return []string{""}, true
		}
	}

	return nil, false
}

// pathPrefixes resolves a path argument written as a literal, an array of
// them, or a string constant of the file
func (g *mountGraph) pathPrefixes(file, arg string) ([]string, bool) {
	if prefixes, ok := literalMountPrefixes(arg); ok {
		return prefixes, true
	}

	if value, ok := g.modules[file].consts[arg]; ok && !g.ambiguous[moduleNode{file, arg}] {
		return literalMountPrefixes(`'` + value + `'`)
	}

	return nil, false
}

func literalMountPrefixes(arg string) ([]string, bool) {
	elements := jsArrayElements(arg)
	prefixes := make([]string, 0, len(elements))
	for _, element := range elements {
		path := jsStringLiteral(element)
		if (path == "" && !isEmptyJSString(element)) || strings.ContainsAny(path, unsupportedMountPrefixChars) {
			return nil, false
		}
		prefixes = append(prefixes, path)
	}

	return prefixes, true
}

// isEmptyJSString tells an empty string literal, a root path for Express,
// from an expression jsStringLiteral cannot read
func isEmptyJSString(arg string) bool {
	return arg == `''` || arg == `""` || arg == "``"
}

// basePath returns the own prefix of a router. It fails for a base path that
// cannot be read, or a name that may hold a router without it.
func (g *mountGraph) basePath(node moduleNode) (string, bool) {
	arg, ok := g.basePaths[node]
	if !ok {
		return "", true
	}

	prefixes, resolved := g.pathPrefixes(node.file, arg)
	if !resolved || len(prefixes) != 1 || g.ambiguous[node] {
		return "", false
	}

	return prefixes[0], true
}

// baseRouter returns the router that a basePath alias (const v1 =
// base.basePath('/v1')) is made from, and the base path of the alias joined to
// the one of that router. Hono shares the routes of a router with its aliases,
// so mounting any of them mounts them all.
func (g *mountGraph) baseRouter(node moduleNode) (moduleNode, string, bool) {
	own, ok := g.basePath(node)
	for range maxModuleHops {
		base, aliased := g.basedOn[node]
		if !ok || !aliased {
			return node, own, ok
		}

		var prefix string
		prefix, ok = g.basePath(base)
		own = joinNestPaths(prefix, own)
		node = base
	}

	return node, "", false
}

// prefixes returns the prefixes a router is served under, following the
// mounts up to the router that is not mounted anywhere. A router that is
// mounted, but not under any prefix that can be resolved, has none: its routes
// are better left unmatched than reported under a wrong template. A mount
// cycle ends the walk. complete is false when the walk was cut, by a cycle or
// the work budget: the result then depends on where the walk started, so it is
// kept for this walk only, which still visits each router once. A router that
// is not mounted spends no budget, so that mounts elsewhere cannot drop it.
func (g *mountGraph) prefixes(ctx context.Context, node moduleNode, walk *prefixWalk) (prefixes []string, complete bool) {
	if memo, ok := g.memo[node]; ok {
		return memo, true
	}
	if cut, ok := walk.cut[node]; ok {
		return cut, false
	}

	base, own, ok := g.baseRouter(node)
	if !ok {
		return nil, true
	}
	edges := g.incoming[base]
	if len(edges) == 0 {
		return g.unmountedPrefixes(node, own), true
	}

	if _, ok := walk.visiting[node]; ok || g.exhausted(ctx) {
		return nil, false
	}
	g.work++

	prefixes, complete = g.walkPrefixes(ctx, node, own, edges, walk)
	if complete {
		g.memo[node] = prefixes
	} else {
		walk.cut[node] = prefixes
	}
	return prefixes, complete
}

func (g *mountGraph) unmountedPrefixes(node moduleNode, own string) []string {
	if _, unresolved := g.unresolvedFiles[node.file]; unresolved {
		return nil
	}
	return []string{own}
}

func (g *mountGraph) walkPrefixes(ctx context.Context, node moduleNode, own string, edges []mountEdge, walk *prefixWalk) (prefixes []string, complete bool) {
	walk.visiting[node] = struct{}{}
	defer delete(walk.visiting, node)

	complete = true
	for _, edge := range edges {
		// a walk cut by a cycle is repeated for each route, so each mount
		// it reads is charged
		if g.exhausted(ctx) {
			return prefixes, false
		}
		g.work++
		if !edge.known {
			continue
		}

		parents, parentsComplete := g.prefixes(ctx, edge.parent, walk)
		complete = complete && parentsComplete
		prefixes = g.appendJoined(prefixes, parents, edge.prefixes, own)
	}
	return prefixes, complete
}

func (g *mountGraph) appendJoined(prefixes, parents, mounts []string, own string) []string {
	for _, parent := range parents {
		for _, mount := range mounts {
			if len(prefixes) >= maxMountPrefixVariants {
				return prefixes
			}
			size := len(parent) + len(mount) + len(own) + len("//")
			if g.work >= maxMountPrefixWork || g.bytes+size > maxMountPrefixBytes {
				return prefixes
			}
			g.work++
			g.bytes += size
			prefixes = append(prefixes, joinNestPaths(joinNestPaths(parent, mount), own))
		}
	}
	return prefixes
}

func (g *mountGraph) exhausted(ctx context.Context) bool {
	return g.work >= maxMountPrefixWork || g.bytes >= maxMountPrefixBytes || ctx.Err() != nil
}

// mountedRoutes returns the full paths of a route once the prefixes of the
// routers it is mounted under are applied
func (g *mountGraph) mountedRoutes(ctx context.Context, r RoutePattern, route string) []string {
	if r.Receiver == "" {
		return []string{route}
	}

	node, _, found := g.resolve(r.File, "", r.Receiver, "")
	if !found {
		node = moduleNode{file: r.File, name: r.Receiver}
	}

	prefixes, _ := g.prefixes(ctx, node, &prefixWalk{visiting: map[moduleNode]struct{}{}, cut: map[moduleNode][]string{}})
	routes := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		routes = append(routes, joinNestPaths(prefix, route))
	}

	return routes
}
