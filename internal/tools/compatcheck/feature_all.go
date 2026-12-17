// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"strings"
)

// FeatureAll preserves legacy feature selection when new features are opt-in.
// Its mask may exclude new flags while retaining every released flag's value
// and membership; other constant-value changes still require review.
func compatibleFeatureAllChange(beforeObj, afterObj types.Object, platform string) bool {
	before, beforeOK := beforeObj.(*types.Const)
	after, afterOK := afterObj.(*types.Const)
	if !beforeOK || !afterOK || before.Name() != "FeatureAll" || after.Name() != "FeatureAll" ||
		before.Pkg() == nil || after.Pkg() == nil ||
		before.Pkg().Path() != coreModule+"/pkg/export" || after.Pkg().Path() != before.Pkg().Path() {
		return false
	}
	oldScope, newScope := before.Pkg().Scope(), after.Pkg().Scope()
	oldFeatures, oldOK := oldScope.Lookup("Features").(*types.TypeName)
	newFeatures, newOK := newScope.Lookup("Features").(*types.TypeName)
	if !oldOK || !newOK || oldFeatures.IsAlias() || newFeatures.IsAlias() ||
		!types.Identical(before.Type(), oldFeatures.Type()) || !types.Identical(after.Type(), newFeatures.Type()) {
		return false
	}
	oldBasic, oldOK := oldFeatures.Type().Underlying().(*types.Basic)
	newBasic, newOK := newFeatures.Type().Underlying().(*types.Basic)
	if !oldOK || !newOK || oldBasic.Info()&types.IsUnsigned == 0 || oldBasic.Kind() != newBasic.Kind() {
		return false
	}
	_, arch, _ := strings.Cut(platform, "/")
	sizes := types.SizesFor("gc", arch)
	if sizes == nil {
		return false
	}
	width := sizes.Sizeof(oldBasic)
	if width <= 0 || width > 8 {
		return false
	}
	oldValue, oldOK := constant.Uint64Val(before.Val())
	newValue, newOK := constant.Uint64Val(after.Val())
	if !oldOK || !newOK || oldValue != ^uint64(0)>>(64-uint(width)*8) || newValue >= oldValue {
		return false
	}
	cleared := oldValue &^ newValue
	for _, name := range oldScope.Names() {
		flag, ok := oldScope.Lookup(name).(*types.Const)
		if !ok || !flag.Exported() || name == "FeatureAll" || !types.Identical(flag.Type(), oldFeatures.Type()) {
			continue
		}
		replacement, ok := newScope.Lookup(name).(*types.Const)
		if !ok || !types.Identical(replacement.Type(), newFeatures.Type()) ||
			!constant.Compare(flag.Val(), token.EQL, replacement.Val()) {
			return false
		}
		value, ok := constant.Uint64Val(flag.Val())
		if !ok || cleared&value != 0 {
			return false
		}
	}
	var addedFlags uint64
	for _, name := range newScope.Names() {
		flag, ok := newScope.Lookup(name).(*types.Const)
		if !ok || !flag.Exported() || oldScope.Lookup(name) != nil || !types.Identical(flag.Type(), newFeatures.Type()) {
			continue
		}
		value, ok := constant.Uint64Val(flag.Val())
		if ok && value != 0 && value&(value-1) == 0 {
			addedFlags |= value
		}
	}
	return cleared&^addedFlags == 0
}
