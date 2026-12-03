// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"debug/elf"
	_ "embed"
	"encoding/json"
	"errors"
	"sync"

	"go.opentelemetry.io/obi/internal/rustabi"
)

//go:embed rust_offsets.json
var rustOffsetData []byte

// All attachments share one decoded copy of the read-only ABI database.
var rustOffsetDatabase = sync.OnceValues(func() (rustabi.Database, error) {
	var database rustabi.Database
	err := json.Unmarshal(rustOffsetData, &database)
	return database, err
})

func (e *rustExecutable) resolveABI(f *elf.File) error {
	build, err := rustabi.ReadCompiler(f)
	if err != nil {
		return err
	}
	database, err := rustOffsetDatabase()
	if err != nil {
		return err
	}
	if err := database.CheckCompiler(build); err != nil {
		return err
	}
	crates, crateErr := rustabi.ReadCrates(f)
	build.Crates = crates
	layouts, layoutErr := rustabi.SelectLayouts(build, database)
	e.tlsErr = errors.Join(crateErr, layoutErr)
	if layouts != nil && e.tlsErr == nil {
		e.tls = BpfRustTlsConfigT{
			ReaderBuffer: layouts.ReaderBuffer, TlsCommon: layouts.TLSCommon,
			TlsDeframerPointer: layouts.TLSDeframerPointer, TlsDeframerUsed: layouts.TLSDeframerUsed,
			TlsPlaintext: layouts.TLSPlaintext, TlsDecrypter: layouts.TLSDecrypter, TlsEncrypter: layouts.TLSEncrypter,
			TlsSendable: layouts.TLSSendable, Rustls: layouts.Rustls, TlsExternalDeframer: layouts.TLSExternalDeframer,
		}
	}
	return nil
}
