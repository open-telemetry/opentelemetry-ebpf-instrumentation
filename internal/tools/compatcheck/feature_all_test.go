// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestFeatureAllChanges(t *testing.T) {
	const original = "type Features uint; const FeatureA Features=1; const FeatureB Features=2; const FeatureAll=Features(^uint(0));"
	const added = "const FeatureOpt Features=4; const FeatureOther Features=8;"
	const masked = "Features(^uint(0)) &^ (FeatureOpt | FeatureOther)"
	for _, tc := range []struct {
		name, before, after, path string
		compatible                bool
	}{
		{name: "new opt-in flags", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", masked) + added, compatible: true},
		{name: "one opt-in flag", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt") + added, compatible: true},
		{name: "flag type alias", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", masked) + "type Flag = Features; const FeatureOpt Flag=4; const FeatureOther Flag=8;", compatible: true},
		{name: "typed flag without naming convention", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ Optional") + "const Optional Features=4;", compatible: true},
		{name: "other package", path: coreModule + "/pkg/example", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", masked) + added},
		{name: "other aggregate", before: strings.ReplaceAll(original, "FeatureAll", "FeatureEverything"), after: strings.ReplaceAll(strings.ReplaceAll(original, "Features(^uint(0))", masked), "FeatureAll", "FeatureEverything") + added},
		{name: "partial released mask", before: strings.ReplaceAll(original, "Features(^uint(0))", "Features(15)"), after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(15) &^ (FeatureOpt | FeatureOther)") + added},
		{name: "released bit cleared", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ (FeatureOpt | FeatureA)") + added},
		{name: "released composite bit cleared", before: original + "const FeatureGroup Features=6;", after: strings.ReplaceAll(original, "Features(^uint(0))", masked) + "const FeatureGroup Features=6;" + added},
		{name: "released alias of all", before: original + "const Legacy=FeatureAll;", after: strings.ReplaceAll(original, "Features(^uint(0))", masked) + "const Legacy=Features(^uint(0));" + added},
		{name: "released flag changed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "FeatureA Features=1", "FeatureA Features=16"), "Features(^uint(0))", masked) + added},
		{name: "released flag removed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "const FeatureA Features=1;", ""), "Features(^uint(0))", masked) + added},
		{name: "unknown bits cleared", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ 16") + added},
		{name: "untyped new flag", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt") + "const FeatureOpt=4;"},
		{name: "different flag type", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ Features(FeatureOpt)") + "type Other uint; const FeatureOpt Other=4;"},
		{name: "composite new flag", before: original, after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt") + "const FeatureOpt Features=12;"},
		{name: "renamed released flag", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "FeatureA", "FeatureOpt"), "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt")},
		{name: "existing variable becomes flag", before: original + "var FeatureOpt Features=4;", after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt") + "const FeatureOpt Features=4;"},
		{name: "existing constant reused", before: original + "const FeatureOpt Features=4;", after: strings.ReplaceAll(original, "Features(^uint(0))", "Features(^uint(0)) &^ FeatureOpt") + "const FeatureOpt Features=4;"},
		{name: "underlying type changed", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "type Features uint;", "type Features uint64;"), "Features(^uint(0))", masked) + added},
		{name: "Features becomes alias", before: original, after: strings.ReplaceAll(strings.ReplaceAll(original, "type Features uint;", "type Other uint; type Features = Other;"), "Features(^uint(0))", masked) + added},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = coreModule + "/pkg/export"
			}
			before := apiTestSnapshot(typedPackageAt(t, path, "package export;"+tc.before))
			after := apiTestSnapshot(typedPackageAt(t, path, "package export;"+tc.after))
			for _, platform := range []string{"linux/amd64", "linux/arm64"} {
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
						if change.Identifier == "FeatureAll" {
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

func TestFeatureAllDoesNotExemptOtherConstants(t *testing.T) {
	const before = "package export;type Features uint;const FeatureA Features=1;const FeatureAll=Features(^uint(0));const Count=1;"
	const after = "package export;type Features uint;const FeatureA Features=1;const FeatureOpt Features=2;const FeatureAll=Features(^uint(0))&^FeatureOpt;const Count=2;"
	changes, err := compareAPI(
		apiTestSnapshot(typedPackageAt(t, coreModule+"/pkg/export", before)),
		apiTestSnapshot(typedPackageAt(t, coreModule+"/pkg/export", after)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	_, unresolved := actionableChanges(changes)
	if len(unresolved) != 1 || unresolved[0].Identifier != "Count" {
		t.Fatalf("unrelated constant was not left unresolved: %+v", changes)
	}
}

func TestFeatureAllAttribution(t *testing.T) {
	const released = "package export;type Features uint;const FeatureA Features=1;const FeatureAll=Features(^uint(0));"
	const target = "package export;type Features uint;const FeatureA Features=1;const FeatureOpt Features=2;const FeatureAll=Features(^uint(0))&^FeatureOpt;"
	const unsupported = "package export;type Features uint;const FeatureA Features=1;const FeatureAll=Features(^uint(0))&^2;"
	baseline := apiTestSnapshot(typedPackageAt(t, coreModule+"/pkg/export", released))
	baseChanges, err := compareAPI(baseline, apiTestSnapshot(typedPackageAt(t, coreModule+"/pkg/export", target)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	introduced, _ := attributeChanges(baseChanges, baseChanges)
	if len(introduced) != 0 {
		t.Fatalf("unchanged compatible mask was attributed to PR: %+v", introduced)
	}
	headChanges, err := compareAPI(baseline, apiTestSnapshot(typedPackageAt(t, coreModule+"/pkg/export", unsupported)), "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	introduced, _ = attributeChanges(headChanges, baseChanges)
	_, unresolved := actionableChanges(introduced)
	if len(unresolved) != 1 || unresolved[0].Identifier != "FeatureAll" {
		t.Fatalf("lost evidence for the same mask was hidden as inherited: %+v", introduced)
	}
}
