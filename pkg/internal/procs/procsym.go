// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import "debug/elf"

// ClickHouse exits at startup when its loaded machine code no longer matches this hash
const (
	clickHouseHashSection = ".clickhouse.hash"
	// used up to ClickHouse 22.5
	legacyClickHouseHashSection = ".note.ClickHouse.hash"
)

// VerifiesOwnCode reports whether a uprobe in the executable would make it refuse to start.
func VerifiesOwnCode(f *elf.File) bool {
	return f.Section(clickHouseHashSection) != nil || f.Section(legacyClickHouseHashSection) != nil
}

type Sym struct {
	Name string
	Off  uint64
	// Value is the raw ELF virtual address; Off may be a translated file offset.
	Value uint64
	Len   uint64
	Prog  *elf.Prog
}
