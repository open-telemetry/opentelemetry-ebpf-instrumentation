// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"
)

type commandInput struct {
	owner, command, name, kind, value, location string
}

type inputCapture struct {
	Baseline  string `json:"baseline"`
	Platform  string `json:"platform"`
	Released  int    `json:"released"`
	Target    int    `json:"target"`
	Candidate int    `json:"candidate"`
}

func checkCommandInputs(ctx context.Context, client *releaseClient, releases []release, root, targetRoot, arch, cache, temp string, r *report, progress io.Writer) ([]apiChange, []apiChange, error) {
	platform := "linux/" + arch
	fmt.Fprintln(progress, "Loading command inputs for", platform)
	candidate, err := loadCommandInputs(ctx, root, arch)
	if err != nil {
		return nil, nil, fmt.Errorf("candidate %s: %w", platform, err)
	}
	target, err := loadCommandInputs(ctx, targetRoot, arch)
	if err != nil {
		return nil, nil, fmt.Errorf("target %s: %w", platform, err)
	}
	var introduced, existing []apiChange
	for _, release := range releases {
		source, info, err := client.source(ctx, release, cache, temp)
		if err != nil {
			return nil, nil, fmt.Errorf("baseline %s: %w", release.Tag, err)
		}
		old, err := loadCommandInputs(ctx, source, arch)
		if err != nil {
			return nil, nil, fmt.Errorf("baseline %s %s: %w", release.Tag, platform, err)
		}
		info.Inputs, info.Platform = len(old), platform
		r.Baselines = append(r.Baselines, info)
		r.InputCaptures = append(r.InputCaptures, inputCapture{release.Tag, platform, len(old), len(target), len(candidate)})
		headChanges := compareCommandInputs(old, candidate, release.Tag, platform)
		baseChanges := compareCommandInputs(old, target, release.Tag, platform)
		added, inherited := attributeChanges(headChanges, baseChanges)
		introduced = append(introduced, added...)
		existing = append(existing, inherited...)
	}
	return introduced, existing, nil
}

// Only the two shipped command trees are roots. Config-backed environment tags
// and imported library inputs need their own extraction and are not captured here.
func loadCommandInputs(ctx context.Context, root, arch string) (map[string]commandInput, error) {
	module, err := modulePath(root)
	if err != nil {
		return nil, err
	}
	commands := []string{"obi", "k8s-cache"}
	cfg := &packages.Config{
		Context: ctx, Dir: root, Env: goEnvironment(arch),
		Mode: packages.NeedName | packages.NeedImports | packages.NeedDeps | packages.NeedModule,
	}
	listed, err := packages.Load(cfg, "./cmd/obi", "./cmd/k8s-cache")
	if err != nil {
		return nil, err
	}
	var paths []string
	owners := map[string]string{}
	packages.Visit(listed, func(pkg *packages.Package) bool {
		for _, command := range commands {
			prefix := module + "/cmd/" + command
			if pkg.PkgPath == prefix || strings.HasPrefix(pkg.PkgPath, prefix+"/") {
				paths = append(paths, pkg.PkgPath)
				owners[pkg.PkgPath] = command
			}
		}
		return true
	}, nil)
	if len(paths) == 0 {
		return nil, errors.New("no shipped command packages found")
	}
	cfg.Mode = packages.LoadSyntax | packages.NeedModule
	loaded, err := packages.Load(cfg, paths...)
	if err != nil {
		return nil, err
	}
	result := map[string]commandInput{}
	captures := map[string]int{}
	foundMain := map[string]bool{}
	var errs []error
	for _, pkg := range loaded {
		for _, err := range pkg.Errors {
			errs = append(errs, err)
		}
		if len(pkg.Errors) > 0 {
			continue
		}
		if pkg.IllTyped || pkg.TypesInfo == nil {
			errs = append(errs, fmt.Errorf("incomplete command type information for %s", pkg.PkgPath))
			continue
		}
		command := owners[pkg.PkgPath]
		foundMain[command] = foundMain[command] || pkg.Name == "main"
		count := len(result)
		if err := extractCommandInputs(pkg, root, command, result); err != nil {
			errs = append(errs, err)
		}
		captures[command] += len(result) - count
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	for _, command := range commands {
		if !foundMain[command] || captures[command] == 0 {
			return nil, fmt.Errorf("no command input capture for cmd/%s", command)
		}
	}
	return result, nil
}

func extractCommandInputs(pkg *packages.Package, root, command string, inputs map[string]commandInput) error {
	sets := map[types.Object]string{}
	var extractionErr error
	directCalls := map[*ast.Ident]bool{}
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					directCalls[fn] = true
				case *ast.SelectorExpr:
					directCalls[fn.Sel] = true
				}
			}
			return true
		})
	}
	for ident, obj := range pkg.TypesInfo.Uses {
		if fn, ok := obj.(*types.Func); ok && !directCalls[ident] {
			if inputFlagFunction(fn) {
				return fmt.Errorf("%s: indirect flag registration is not supported", pkg.Fset.Position(ident.Pos()))
			}
			if fn.Pkg() != nil && fn.Pkg().Path() == "os" && (fn.Name() == "Getenv" || fn.Name() == "LookupEnv") {
				return fmt.Errorf("%s: indirect environment reads are not supported", pkg.Fset.Position(ident.Pos()))
			}
		}
	}
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			var names []ast.Expr
			var values []ast.Expr
			switch n := node.(type) {
			case *ast.AssignStmt:
				names, values = n.Lhs, n.Rhs
			case *ast.ValueSpec:
				for _, name := range n.Names {
					names = append(names, name)
				}
				values = n.Values
			}
			for i, value := range values {
				call, ok := value.(*ast.CallExpr)
				if !ok || i >= len(names) || !isInputFunction(pkg, call.Fun, "flag", "NewFlagSet") {
					continue
				}
				name, ok := names[i].(*ast.Ident)
				if !ok {
					extractionErr = errors.New("flag sets stored in fields are not supported")
					continue
				}
				setName, err := inputString(pkg, call.Args[0])
				if err != nil {
					extractionErr = err
					continue
				}
				obj := pkg.TypesInfo.ObjectOf(name)
				if _, exists := sets[obj]; exists {
					extractionErr = errors.New("reassigned flag sets are not supported")
				}
				sets[obj] = setName
			}
			return true
		})
	}
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || extractionErr != nil {
				return extractionErr == nil
			}
			input, capture, err := readCommandInput(pkg, call, command, sets)
			if err != nil {
				extractionErr = fmt.Errorf("%s: %w", pkg.Fset.Position(call.Pos()), err)
				return false
			}
			if capture {
				pos := pkg.Fset.Position(call.Pos())
				path, err := filepath.Rel(root, pos.Filename)
				if err != nil {
					extractionErr = err
					return false
				}
				input.location = fmt.Sprintf("%s:%d:%d", filepath.ToSlash(path), pos.Line, pos.Column)
				key := input.owner + "\x00" + input.command + "\x00" + input.name
				if previous, exists := inputs[key]; exists && (strings.HasPrefix(input.name, "flag ") || previous.kind != input.kind || previous.value != input.value) {
					extractionErr = fmt.Errorf("ambiguous declarations for %s %s", input.command, input.name)
				}
				inputs[key] = input
			}
			return true
		})
	}
	return extractionErr
}

func isInputFunction(pkg *packages.Package, expr ast.Expr, path, name string) bool {
	var obj types.Object
	switch expr := expr.(type) {
	case *ast.Ident:
		obj = pkg.TypesInfo.ObjectOf(expr)
	case *ast.SelectorExpr:
		obj = pkg.TypesInfo.ObjectOf(expr.Sel)
	}
	fn, ok := obj.(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == path && fn.Name() == name
}

func inputFlagFunction(fn *types.Func) bool {
	if fn.Pkg() == nil || fn.Pkg().Path() != "flag" {
		return false
	}
	if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
		ptr, ok := recv.Type().(*types.Pointer)
		if !ok {
			return false
		}
		named, ok := ptr.Elem().(*types.Named)
		if !ok || named.Obj().Name() != "FlagSet" {
			return false
		}
	}
	switch strings.TrimSuffix(fn.Name(), "Var") {
	case "Bool", "Duration", "Float64", "Int", "Int64", "String", "Uint", "Uint64", "Func", "BoolFunc", "Text", "", "NewFlagSet":
		return true
	}
	return false
}

func inputString(pkg *packages.Package, expr ast.Expr) (string, error) {
	value := pkg.TypesInfo.Types[expr].Value
	if value == nil || value.Kind() != constant.String {
		return "", errors.New("input names must be constant strings")
	}
	return constant.StringVal(value), nil
}

func readCommandInput(pkg *packages.Package, call *ast.CallExpr, command string, sets map[types.Object]string) (commandInput, bool, error) {
	input := commandInput{owner: command, command: command}
	if isInputFunction(pkg, call.Fun, "os", "Getenv") || isInputFunction(pkg, call.Fun, "os", "LookupEnv") {
		name, err := inputString(pkg, call.Args[0])
		input.name, input.kind = "env "+name, "environment variable"
		return input, strings.HasPrefix(name, "OTEL_"), err
	}
	var ident *ast.Ident
	var receiver ast.Expr
	switch expr := call.Fun.(type) {
	case *ast.Ident:
		ident = expr
	case *ast.SelectorExpr:
		ident, receiver = expr.Sel, expr.X
	default:
		return input, false, nil
	}
	fn, ok := pkg.TypesInfo.ObjectOf(ident).(*types.Func)
	if !ok || !inputFlagFunction(fn) {
		return input, false, nil
	}
	kind := strings.TrimSuffix(fn.Name(), "Var")
	switch kind {
	case "Bool", "Duration", "Float64", "Int", "Int64", "String", "Uint", "Uint64":
	case "Func", "BoolFunc", "Text", "":
		return input, false, fmt.Errorf("unsupported flag registration: %s", fn.Name())
	default:
		return input, false, nil
	}
	if fn.Type().(*types.Signature).Recv() != nil {
		receiver, ok := receiver.(*ast.Ident)
		if !ok || sets[pkg.TypesInfo.ObjectOf(receiver)] == "" {
			return input, false, errors.New("flag receiver must be a directly assigned flag.NewFlagSet")
		}
		input.command = sets[pkg.TypesInfo.ObjectOf(receiver)]
	}
	nameIndex := 0
	if strings.HasSuffix(fn.Name(), "Var") {
		nameIndex = 1
	}
	name, err := inputString(pkg, call.Args[nameIndex])
	if err != nil {
		return input, false, err
	}
	value := pkg.TypesInfo.Types[call.Args[nameIndex+1]].Value
	if value == nil {
		return input, false, fmt.Errorf("flag %s has a nonconstant default", name)
	}
	input.name, input.kind, input.value = "flag --"+name, kind, value.ExactString()
	return input, true, nil
}

func compareCommandInputs(old, candidate map[string]commandInput, version, platform string) []apiChange {
	var changes []apiChange
	for key, before := range old {
		after, exists := candidate[key]
		if exists && before.kind == after.kind && before.value == after.value {
			continue
		}
		change := apiChange{
			Module: coreModulePath(version), Baseline: version, Platform: platform, Command: before.owner, Identifier: before.name,
			Before: strings.TrimSpace(before.kind + " " + before.value), Message: before.name + ": removed",
		}
		if before.command != before.owner {
			change.FlagSet = before.command
		}
		if !exists && strings.HasPrefix(before.name, "flag ") {
			for _, input := range candidate {
				if input.owner == before.owner && input.name == before.name && input.command != before.command {
					change.Unsupported = true
					change.Reason = "A flag appears in another flag set; verify command dispatch and input compatibility."
					break
				}
			}
		}
		if exists {
			change.After = strings.TrimSpace(after.kind + " " + after.value)
			change.Location = after.location
			change.Message = fmt.Sprintf("%s: changed from %s to %s", before.name, change.Before, change.After)
			change.Unsupported = true
			change.Reason = "A changed flag type or default requires an invocation compatibility review."
		}
		changes = append(changes, change)
	}
	for key, after := range candidate {
		if _, exists := old[key]; !exists {
			change := apiChange{
				Module: coreModulePath(version), Baseline: version, Platform: platform, Command: after.owner, Identifier: after.name,
				After: strings.TrimSpace(after.kind + " " + after.value), Location: after.location, Message: after.name + ": added", Compatible: true,
			}
			if after.command != after.owner {
				change.FlagSet = after.command
			}
			changes = append(changes, change)
		}
	}
	return changes
}
