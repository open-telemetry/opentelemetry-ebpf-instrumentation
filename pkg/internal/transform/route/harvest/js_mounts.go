// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest // import "go.opentelemetry.io/obi/pkg/internal/transform/route/harvest"

import (
	"path/filepath"
	"regexp"
	"strings"
)

const (
	defaultExport = "default"

	// glob and regex characters cannot be joined into a route template
	unsupportedMountPrefixChars = "*()?+\\"
)

// extensions of the sources the scan reads, in module resolution order
var jsModuleExtensions = []string{".js", ".mjs", ".cjs", ".ts"}

var (
	// app.use('/prefix', router), app.route('/prefix', subApp)
	mountCallPattern = regexp.MustCompile(`([\w$]+)\s*\.(use|route)\s*\(`)
	// router, require('./router'), router.member, require('./routes').member
	mountChildPattern = regexp.MustCompile(`^(?:require\(\s*['"]([^'"]+)['"]\s*\)|([\w$]+))(?:\.([\w$]+))?$`)

	jsIdentifierPattern = regexp.MustCompile(`^[\w$]+$`)
	jsMemberPattern     = regexp.MustCompile(`^[\w$]+(?:\.[\w$]+)+$`)
	// one entry of an import/export/destructuring list: name, name as alias, name: alias
	bindingNamePattern = regexp.MustCompile(`^([\w$]+)(?:\s*(?:as|:)\s*([\w$]+))?$`)

	// import book from './book', import { a, b as c } from './x', import * as x from './x'
	importStatementPattern = regexp.MustCompile(`(?s)^import\s+(?:type\s+)?(.+?)\s+from\s*['"]([^'"]+)['"]`)
	// const book = require('./book'), const router = require('./routes').router
	requireDefaultPattern = regexp.MustCompile(`^(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)(?:\.([\w$]+))?`)
	// const { a, b: c } = require('./x')
	requireNamedPattern = regexp.MustCompile(`^(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)`)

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
	// const API = '/api'
	stringConstantPattern = regexp.MustCompile("^(?:export\\s+)?(?:const|let|var)\\s+([\\w$]+)\\s*=\\s*(['\"`].*?)\\s*;?\\s*$")

	// the first line of an import/export/destructuring list that continues on
	// the following lines
	bindingListOpenPattern = regexp.MustCompile(`^(?:import\s*(?:type\s+)?(?:[\w$]+\s*,\s*)?|export\s*(?:type\s+)?|(?:const|let|var)\s*|module\.exports\s*=\s*)\{[^}]*$`)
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
	// local name exported as default (export default x, module.exports = x)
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

// mountChild is the sub-app argument of a mount call: a variable (local), a
// member of it, or an inline require('spec') (with an optional member)
type mountChild struct {
	spec   string
	local  string
	member string
}

// mountPrefix is the path argument of a mount call. A prefix that is none of
// a literal, a constant of the file or a middleware-only call (which mounts at
// the root) is unknown.
type mountPrefix struct {
	value    string
	constant string
	unknown  bool
}

// routeMount is a sub-app mounted under a path prefix:
// parent.use('/prefix', child) or parent.route('/prefix', child).
type routeMount struct {
	file   string
	parent string
	child  mountChild
	prefix mountPrefix
}

func (e *RouteExtractor) module(file string) *jsModule {
	if e.modules == nil {
		e.modules = map[string]*jsModule{}
	}

	m, ok := e.modules[file]
	if !ok {
		m = &jsModule{}
		e.modules[file] = m
	}

	return m
}

func (e *RouteExtractor) recordMounts(file, line string) {
	if !strings.Contains(line, ".use") && !strings.Contains(line, ".route") {
		return
	}

	for _, loc := range mountCallPattern.FindAllStringSubmatchIndex(line, -1) {
		args, ok := jsCallArguments(line, loc[1]-1)
		if !ok {
			continue
		}

		parsed := splitJSArguments(args)
		if len(parsed) < 2 {
			continue
		}

		child, ok := parseMountChild(parsed[len(parsed)-1])
		if !ok {
			continue
		}

		e.mounts = append(e.mounts, routeMount{
			file:   file,
			parent: line[loc[2]:loc[3]],
			child:  child,
			prefix: classifyMountPrefix(line[loc[4]:loc[5]], parsed[0]),
		})
	}
}

// jsCallArguments returns the text between the parenthesis opening at text[open]
// and its closing one, when the call closes in text.
func jsCallArguments(text string, open int) (string, bool) {
	depth := 0
	for i := open; i < len(text); i++ {
		switch text[i] {
		case '\'', '"', '`':
			i = endOfJSString(text, i)
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return text[open+1 : i], true
			}
		}
	}

	return "", false
}

func parseMountChild(arg string) (mountChild, bool) {
	match := mountChildPattern.FindStringSubmatch(arg)
	if match == nil {
		return mountChild{}, false
	}

	return mountChild{spec: match[1], local: match[2], member: match[3]}, true
}

func classifyMountPrefix(method, arg string) mountPrefix {
	if value := jsStringLiteral(arg); value != "" {
		return mountPrefix{value: value}
	}

	switch {
	case jsIdentifierPattern.MatchString(arg):
		return mountPrefix{constant: arg}
	case method == "route" || looksLikeMountPath(arg):
		return mountPrefix{unknown: true}
	default:
		// app.use(cors(), router): the first argument is a middleware
		return mountPrefix{}
	}
}

func looksLikeMountPath(arg string) bool {
	return arg == "" || isJSQuote(arg[0]) || arg[0] == '[' || arg[0] == '/' || jsMemberPattern.MatchString(arg)
}

// recordModuleBindings reads the imports, exports and string constants of a
// file. A list that spans several lines is buffered until it closes.
func (e *RouteExtractor) recordModuleBindings(file, statement string) {
	if e.pendingBinding != "" {
		statement = e.pendingBinding + "\n" + statement
		e.pendingBinding = ""
	}

	if bindingListOpenPattern.MatchString(statement) {
		if len(statement) <= maxJSStatementBytes {
			e.pendingBinding = statement
		}
		return
	}

	module := e.module(file)
	module.recordImports(statement)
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

func (m *jsModule) recordImports(statement string) {
	if match := importStatementPattern.FindStringSubmatch(statement); match != nil {
		m.addImportClause(match[1], match[2])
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
		m.addNamedImports(match[1], match[2])
	}
}

func (m *jsModule) addImportClause(clause, spec string) {
	clause = strings.TrimSpace(clause)

	if open := strings.Index(clause, "{"); open >= 0 {
		end := strings.LastIndex(clause, "}")
		if end < open {
			end = len(clause)
		}
		m.addNamedImports(clause[open+1:end], spec)
		clause = strings.TrimSuffix(strings.TrimSpace(clause[:open]), ",")
	}

	if namespace, ok := strings.CutPrefix(clause, "*"); ok {
		clause = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(namespace), "as"))
	}

	if jsIdentifierPattern.MatchString(clause) {
		m.addImport(clause, importRef{spec: spec, name: defaultExport})
	}
}

func (m *jsModule) addNamedImports(list, spec string) {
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
	}
}

func (m *jsModule) recordExports(statement string) {
	if match := exportDefaultPattern.FindStringSubmatch(statement); match != nil {
		m.exports.def = match[1]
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
	if value == "" {
		return
	}

	if m.consts == nil {
		m.consts = map[string]string{}
	}
	m.consts[match[1]] = value
}

type mountEdge struct {
	parent moduleNode
	prefix string
	// false when the prefix, or the app it is mounted on, cannot be resolved
	known bool
}

// mountGraph links the sub-apps of the scanned files to the apps they are
// mounted on, following imports across files.
type mountGraph struct {
	modules  map[string]*jsModule
	incoming map[moduleNode][]mountEdge
	// files mounted through an export that cannot be resolved, so none of
	// their routes can be placed under a prefix
	unresolvedFiles map[string]struct{}
}

func (e *RouteExtractor) newMountGraph() *mountGraph {
	g := &mountGraph{
		modules:         e.modules,
		incoming:        map[moduleNode][]mountEdge{},
		unresolvedFiles: map[string]struct{}{},
	}

	for _, m := range e.mounts {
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

	parent, _, parentFound := g.resolve(m.file, "", m.parent, "")
	prefix, prefixKnown := g.mountPrefix(m.file, m.prefix)

	g.incoming[child] = append(g.incoming[child], mountEdge{
		parent: parent,
		prefix: prefix,
		known:  parentFound && prefixKnown,
	})
}

// resolve returns the variable that a reference made in file stands for: a
// local variable, or the export of the module that the variable (or the inline
// require) is imported from. When the module is scanned but the export cannot
// be identified, found is false and file is the module.
func (g *mountGraph) resolve(file, spec, ident, member string) (node moduleNode, target string, found bool) {
	name := member

	if spec == "" {
		imported, ok := g.modules[file].importOf(ident)
		if !ok {
			if member != "" {
				return moduleNode{}, "", false
			}
			return moduleNode{file: file, name: ident}, file, true
		}

		spec = imported.spec
		if name == "" {
			name = imported.name
		}
	}

	if name == "" {
		name = defaultExport
	}

	target, ok := g.resolveModule(file, spec)
	if !ok {
		return moduleNode{}, "", false
	}

	node, found = g.exportedNode(target, name)
	return node, target, found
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

func (g *mountGraph) mountPrefix(file string, prefix mountPrefix) (string, bool) {
	if prefix.unknown {
		return "", false
	}

	value := prefix.value
	if prefix.constant != "" {
		constant, ok := g.modules[file].consts[prefix.constant]
		if !ok {
			return "", false
		}
		value = constant
	}

	if strings.ContainsAny(value, unsupportedMountPrefixChars) {
		return "", false
	}

	return value, true
}

// prefixes returns the prefixes a variable is served under, following the
// mounts up to the app that is not mounted anywhere (which yields the empty
// prefix). A sub-app that is mounted, but not under any prefix that can be
// resolved, has none: its routes are better left unmatched than reported
// under a wrong template. Mount cycles resolve to no prefix either.
func (g *mountGraph) prefixes(node moduleNode, visiting map[moduleNode]struct{}) []string {
	if _, ok := visiting[node]; ok {
		return nil
	}

	edges := g.incoming[node]
	if _, unresolved := g.unresolvedFiles[node.file]; len(edges) == 0 && !unresolved {
		return []string{""}
	}

	visiting[node] = struct{}{}
	defer delete(visiting, node)

	var prefixes []string
	for _, edge := range edges {
		if !edge.known {
			continue
		}

		for _, parentPrefix := range g.prefixes(edge.parent, visiting) {
			if len(prefixes) >= maxMountPrefixVariants {
				return prefixes
			}
			prefixes = append(prefixes, joinNestPaths(parentPrefix, edge.prefix))
		}
	}

	return prefixes
}

// mountedRoutes returns the full paths of a route once the prefixes of the
// sub-apps it is mounted under are applied.
func (g *mountGraph) mountedRoutes(r RoutePattern, route string) []string {
	if r.Receiver == "" {
		return []string{route}
	}

	node, _, found := g.resolve(r.File, "", r.Receiver, "")
	if !found {
		node = moduleNode{file: r.File, name: r.Receiver}
	}

	prefixes := g.prefixes(node, map[moduleNode]struct{}{})
	routes := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		routes = append(routes, joinNestPaths(prefix, route))
	}

	return routes
}
