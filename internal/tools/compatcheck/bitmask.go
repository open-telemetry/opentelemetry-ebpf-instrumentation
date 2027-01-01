// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"strings"
)

// A full unsigned mask may exclude new flags while retaining every released
// flag's value and membership. Other constant-value changes still need review.
func compatibleBitmaskChange(beforeObj, afterObj types.Object, platform string) bool {
	before, beforeOK := beforeObj.(*types.Const)
	after, afterOK := afterObj.(*types.Const)
	if !beforeOK || !afterOK || !before.Exported() || before.Name() != after.Name() ||
		before.Pkg() == nil || after.Pkg() == nil ||
		after.Pkg().Path() != before.Pkg().Path() {
		return false
	}
	oldScope, newScope := before.Pkg().Scope(), after.Pkg().Scope()
	oldType, oldOK := types.Unalias(before.Type()).(*types.Named)
	newType, newOK := types.Unalias(after.Type()).(*types.Named)
	if !oldOK || !newOK || oldType.Obj().Pkg() == nil || newType.Obj().Pkg() == nil ||
		oldType.Obj().Pkg().Path() != before.Pkg().Path() || newType.Obj().Pkg().Path() != after.Pkg().Path() ||
		oldType.Obj().Name() != newType.Obj().Name() {
		return false
	}
	oldBasic, oldOK := oldType.Underlying().(*types.Basic)
	newBasic, newOK := newType.Underlying().(*types.Basic)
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
	hasReleasedFlag := false
	for _, name := range oldScope.Names() {
		flag, ok := oldScope.Lookup(name).(*types.Const)
		if !ok || !flag.Exported() || name == before.Name() || !types.Identical(flag.Type(), oldType) {
			continue
		}
		replacement, ok := newScope.Lookup(name).(*types.Const)
		if !ok || !types.Identical(replacement.Type(), newType) ||
			!constant.Compare(flag.Val(), token.EQL, replacement.Val()) {
			return false
		}
		value, ok := constant.Uint64Val(flag.Val())
		if !ok || cleared&value != 0 {
			return false
		}
		if value != 0 && value&(value-1) == 0 {
			hasReleasedFlag = true
		}
	}
	if !hasReleasedFlag {
		return false
	}
	var addedFlags uint64
	for _, name := range newScope.Names() {
		flag, ok := newScope.Lookup(name).(*types.Const)
		if !ok || !flag.Exported() || oldScope.Lookup(name) != nil || !types.Identical(flag.Type(), newType) {
			continue
		}
		value, ok := constant.Uint64Val(flag.Val())
		if ok && value != 0 && value&(value-1) == 0 {
			addedFlags |= value
		}
	}
	return cleared&^addedFlags == 0
}
