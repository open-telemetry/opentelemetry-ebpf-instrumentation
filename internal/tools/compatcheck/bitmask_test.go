// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"strings"
	"testing"
)

func TestBitmaskChanges(t *testing.T) {
	const original = "type Channels uint; const Red Channels=1; const Green Channels=2; const Default=Channels(^uint(0));"
	const added = "const Blue Channels=4; const Alpha Channels=8;"
	const masked = "Channels(^uint(0)) &^ (Blue | Alpha)"
	for _, tc := range []struct {
		name, before, after, path, pkg, aggregate string
		compatible                                bool
	}{
		{name: "new opt-in flags", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + added, compatible: true},
		{name: "one opt-in flag", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue") + added, compatible: true},
		{name: "flag type alias", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + "type Ink = Channels; const Blue Ink=4; const Alpha Ink=8;", compatible: true},
		{name: "aggregate type alias", before: original + "type Ink = Channels;", after: strings.ReplaceAll(original, "Channels(^uint(0))", "Ink(^uint(0)) &^ Blue") + "type Ink = Channels; const Blue Channels=4;", compatible: true},
		{name: "released single bit alias", before: original + "const Crimson=Red;", after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + "const Crimson=Red;" + added, compatible: true},
		{name: "other module and package", path: "code.example/widgets/input", pkg: "keys", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + added, compatible: true},
		{name: "other aggregate", aggregate: "Visible", before: strings.ReplaceAll(original, "Default", "Visible"), after: strings.ReplaceAll(strings.ReplaceAll(original, "Channels(^uint(0))", masked), "Default", "Visible") + added, compatible: true},
		{name: "unexported named type", before: strings.ReplaceAll(original, "Channels", "channels"), after: strings.ReplaceAll(strings.ReplaceAll(original, "Channels(^uint(0))", masked)+added, "Channels", "channels"), compatible: true},
		{name: "uint8 highest bit", before: "type Channels uint8; const Red Channels=1; const Green Channels=2; const Default=Channels(255);", after: "type Channels uint8; const Red Channels=1; const Green Channels=2; const Default=Channels(255)&^Blue; const Blue Channels=128;", compatible: true},
		{name: "partial released mask", before: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(15)"), after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(15) &^ (Blue | Alpha)") + added},
		{name: "released bit cleared", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ (Blue | Red)") + added},
		{name: "released composite bit cleared", before: original + "const Pair Channels=6;", after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + "const Pair Channels=6;" + added},
		{name: "released alias of aggregate", before: original + "const Legacy=Default;", after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + "const Legacy=Channels(^uint(0));" + added},
		{name: "released alias changes with aggregate", before: original + "const Legacy=Default;", after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + "const Legacy=Default;" + added},
		{name: "released flag changed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "Red Channels=1", "Red Channels=16"), "Channels(^uint(0))", masked) + added},
		{name: "released flag removed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "const Red Channels=1;", ""), "Channels(^uint(0))", masked) + added},
		{name: "released flag changes type", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "Red Channels=1", "Red uint=1"), "Channels(^uint(0))", masked) + added},
		{name: "released zero constant removed", before: original + "const Empty Channels=0;", after: strings.ReplaceAll(original, "Channels(^uint(0))", masked) + added},
		{name: "unknown bits cleared", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ 16") + added},
		{name: "untyped new flag", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue") + "const Blue=4;"},
		{name: "unexported new flag", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ blue") + "const blue Channels=4;"},
		{name: "different flag type", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Channels(Blue)") + "type Encoding uint; const Blue Encoding=4;"},
		{name: "composite new flag", before: original, after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue") + "const Blue Channels=12;"},
		{name: "renamed released flag", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "Red", "Blue"), "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue")},
		{name: "existing variable becomes flag", before: original + "var Blue Channels=4;", after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue") + "const Blue Channels=4;"},
		{name: "existing constant reused", before: original + "const Blue Channels=4;", after: strings.ReplaceAll(original, "Channels(^uint(0))", "Channels(^uint(0)) &^ Blue") + "const Blue Channels=4;"},
		{name: "underlying type changed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "type Channels uint;", "type Channels uint64;"), "Channels(^uint(0))", masked) + added},
		{name: "named type becomes alias", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "type Channels uint;", "type Encoding uint; type Channels = Encoding;"), "Channels(^uint(0))", masked) + added},
		{name: "builtin type", before: "const Red uint=1; const Default uint=^uint(0);", after: "const Red uint=1; const Blue uint=2; const Default uint=^uint(0)&^Blue;"},
		{name: "alias of builtin type", before: "type Channels=uint; const Red Channels=1; const Default=Channels(^uint(0));", after: "type Channels=uint; const Red Channels=1; const Blue Channels=2; const Default=Channels(^uint(0))&^Blue;"},
		{name: "untyped aggregate", before: "const Red=1; const Default=255;", after: "const Red=1; const Blue=2; const Default=255&^Blue;"},
		{name: "signed named type", before: "type Channels int8; const Red Channels=1; const Default=Channels(127);", after: "type Channels int8; const Red Channels=1; const Blue Channels=2; const Default=Channels(127)&^Blue;"},
		{name: "no released flags", before: "type Channels uint8; const Default=Channels(255);", after: "type Channels uint8; const Blue Channels=4; const Default=Channels(255)&^Blue;"},
		{name: "only private released flags", before: "type Channels uint8; const red Channels=1; const Default=Channels(255);", after: "type Channels uint8; const red Channels=1; const Blue Channels=4; const Default=Channels(255)&^Blue;"},
		{name: "only released composite", before: "type Channels uint8; const Pair Channels=3; const Default=Channels(255);", after: "type Channels uint8; const Pair Channels=3; const Blue Channels=4; const Default=Channels(255)&^Blue;"},
		{name: "only released zero", before: "type Channels uint8; const Empty Channels=0; const Default=Channels(255);", after: "type Channels uint8; const Empty Channels=0; const Blue Channels=4; const Default=Channels(255)&^Blue;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, pkg, aggregate := tc.path, tc.pkg, tc.aggregate
			if path == "" {
				path = "example.net/graphics/palette"
			}
			if pkg == "" {
				pkg = "palette"
			}
			if aggregate == "" {
				aggregate = "Default"
			}
			oldPackage := typedPackageAt(t, path, "package "+pkg+";"+tc.before)
			newPackage := typedPackageAt(t, path, "package "+pkg+";"+tc.after)
			before := apiTestSnapshot(oldPackage)
			after := apiTestSnapshot(newPackage)
			for _, platform := range []string{"linux/amd64", "linux/arm64"} {
				if got := compatibleBitmaskChange(oldPackage.Scope().Lookup(aggregate), newPackage.Scope().Lookup(aggregate), platform); got != tc.compatible {
					t.Fatalf("%s: compatible=%t, want %t", platform, got, tc.compatible)
				}
				changes, err := compareAPI(before, after, "v1.0.0", platform)
				if err != nil {
					t.Fatal(err)
				}
				incompatible, unresolved := actionableChanges(changes)
				if tc.compatible {
					if len(incompatible)+len(unresolved) != 0 || minimumRelease(changes, "v1.0.0") != releaseMinor {
						t.Fatalf("%s: expected compatible minor change, got %+v", platform, changes)
					}
					count := 0
					for _, change := range changes {
						if change.Identifier == aggregate {
							count++
							if !change.Compatible || change.Unsupported || !strings.Contains(change.Message, "value changed") {
								t.Fatalf("%s: aggregate diff was not retained as compatible: %+v", platform, change)
							}
						}
					}
					if count != 1 {
						t.Fatalf("%s: expected one aggregate diff, got %d", platform, count)
					}
				} else if len(incompatible)+len(unresolved) == 0 {
					t.Fatalf("%s: unsafe change was accepted: %+v", platform, changes)
				}
			}
		})
	}
}

func TestBitmaskIdentity(t *testing.T) {
	const path = "example.net/graphics/palette"
	const before = "package palette; type Channels uint; const Red Channels=1; const Default=Channels(^uint(0));"
	const after = "package palette; type Channels uint; const Red Channels=1; const Blue Channels=2; const Default=Channels(^uint(0))&^Blue;"
	for _, tc := range []struct {
		name, path, source, aggregate string
	}{
		{name: "constant name", path: path, source: strings.ReplaceAll(after, "Default", "Visible"), aggregate: "Visible"},
		{name: "package path", path: "example.org/other/palette", source: after, aggregate: "Default"},
		{name: "named type identity", path: path, source: strings.ReplaceAll(after, "Channels", "Encoding"), aggregate: "Default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := typedPackageAt(t, path, before).Scope().Lookup("Default")
			current := typedPackageAt(t, tc.path, tc.source).Scope().Lookup(tc.aggregate)
			if compatibleBitmaskChange(old, current, "linux/amd64") {
				t.Fatal("accepted a different constant or named type identity")
			}
		})
	}
	t.Run("type declared in other package", func(t *testing.T) {
		foreign := types.NewPackage("example.org/shared", "shared")
		name := types.NewTypeName(token.NoPos, foreign, "Channels", nil)
		typ := types.NewNamed(name, types.Typ[types.Uint], nil)
		old, current := types.NewPackage(path, "palette"), types.NewPackage(path, "palette")
		for _, pkg := range []*types.Package{old, current} {
			pkg.Scope().Insert(types.NewConst(token.NoPos, pkg, "Red", typ, constant.MakeUint64(1)))
		}
		current.Scope().Insert(types.NewConst(token.NoPos, current, "Blue", typ, constant.MakeUint64(2)))
		oldAggregate := types.NewConst(token.NoPos, old, "Default", typ, constant.MakeUint64(^uint64(0)))
		newAggregate := types.NewConst(token.NoPos, current, "Default", typ, constant.MakeUint64(^uint64(0)&^2))
		if compatibleBitmaskChange(oldAggregate, newAggregate, "linux/amd64") {
			t.Fatal("accepted a type declared outside the constant's package")
		}
	})
}

func TestBitmaskWidths(t *testing.T) {
	for _, tc := range []struct {
		name, typ, maximum, platform string
		compatible                   bool
	}{
		{name: "uint8", typ: "uint8", maximum: "1<<8-1", platform: "linux/amd64", compatible: true},
		{name: "uint16", typ: "uint16", maximum: "1<<16-1", platform: "linux/amd64", compatible: true},
		{name: "uint32", typ: "uint32", maximum: "1<<32-1", platform: "linux/amd64", compatible: true},
		{name: "uint64", typ: "uint64", maximum: "1<<64-1", platform: "linux/386", compatible: true},
		{name: "uint on 32 bit", typ: "uint", maximum: "1<<32-1", platform: "linux/386", compatible: true},
		{name: "uintptr on 32 bit", typ: "uintptr", maximum: "1<<32-1", platform: "linux/386", compatible: true},
		{name: "uint on 64 bit", typ: "uint", maximum: "1<<64-1", platform: "linux/arm64", compatible: true},
		{name: "uintptr on 64 bit", typ: "uintptr", maximum: "1<<64-1", platform: "linux/arm64", compatible: true},
		{name: "32 bit mask on 64 bit", typ: "uint", maximum: "1<<32-1", platform: "linux/amd64"},
		{name: "64 bit mask on 32 bit", typ: "uint", maximum: "1<<64-1", platform: "linux/386"},
		{name: "unknown architecture", typ: "uint8", maximum: "1<<8-1", platform: "linux/unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const path = "example.net/graphics/palette"
			source := "package palette; type Channels " + tc.typ + "; const Red Channels=1; const Default=Channels(" + tc.maximum + ");"
			old := typedPackageAt(t, path, source).Scope().Lookup("Default")
			current := typedPackageAt(t, path, strings.ReplaceAll(source, "Channels("+tc.maximum+")", "Channels("+tc.maximum+")&^Blue")+"const Blue Channels=2;").Scope().Lookup("Default")
			if got := compatibleBitmaskChange(old, current, tc.platform); got != tc.compatible {
				t.Fatalf("compatible=%t, want %t", got, tc.compatible)
			}
		})
	}
}

func TestBitmaskDoesNotExemptOtherConstants(t *testing.T) {
	const before = "package palette;type Channels uint;const Red Channels=1;const Default=Channels(^uint(0));const Count=1;"
	const after = "package palette;type Channels uint;const Red Channels=1;const Blue Channels=2;const Default=Channels(^uint(0))&^Blue;const Count=2;"
	changes, err := compareAPI(
		apiTestSnapshot(typedPackageAt(t, "example.net/graphics/palette", before)),
		apiTestSnapshot(typedPackageAt(t, "example.net/graphics/palette", after)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	_, unresolved := actionableChanges(changes)
	if len(unresolved) != 1 || unresolved[0].Identifier != "Count" {
		t.Fatalf("unrelated constant was not left unresolved: %+v", changes)
	}
}

func TestBitmaskAttribution(t *testing.T) {
	const released = "package palette;type Channels uint;const Red Channels=1;const Default=Channels(^uint(0));"
	const target = "package palette;type Channels uint;const Red Channels=1;const Blue Channels=2;const Default=Channels(^uint(0))&^Blue;"
	const unsupported = "package palette;type Channels uint;const Red Channels=1;const Default=Channels(^uint(0))&^2;"
	baseline := apiTestSnapshot(typedPackageAt(t, "example.net/graphics/palette", released))
	baseChanges, err := compareAPI(baseline, apiTestSnapshot(typedPackageAt(t, "example.net/graphics/palette", target)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	introduced, _ := attributeChanges(baseChanges, baseChanges)
	if len(introduced) != 0 {
		t.Fatalf("unchanged compatible mask was attributed to PR: %+v", introduced)
	}
	headChanges, err := compareAPI(baseline, apiTestSnapshot(typedPackageAt(t, "example.net/graphics/palette", unsupported)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	introduced, _ = attributeChanges(headChanges, baseChanges)
	_, unresolved := actionableChanges(introduced)
	if len(unresolved) != 1 || unresolved[0].Identifier != "Default" {
		t.Fatalf("lost evidence for the same mask was hidden as inherited: %+v", introduced)
	}
}
