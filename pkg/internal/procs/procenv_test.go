// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

func TestEnvStrParsing(t *testing.T) {
	strs := []string{
		"ok=\"=  =\"",
		"nothing",
		"=wrong",
		"something=somethingelse",
		"something_empty=",
		"something= else",
		"weird==  =",
		"resources=a=b,c=d,e=  fg",
		"",
	}

	res := envStrsToMap(strs, keepAll)
	assert.Equal(t, map[string]string{"something": "else", "ok": "\"=  =\"", "weird": "=  =", "resources": "a=b,c=d,e=  fg"}, res)
}

func TestValidEnvCountIgnoresNULPadding(t *testing.T) {
	strs := make([]string, 640_000)
	strs[0] = "OTEL_SERVICE_NAME=checkout"
	strs[1] = "EMPTY="
	strs[2] = "=missing-key"

	assert.Equal(t, 1, validEnvCount(strs, keepAll))
	assert.Equal(t, map[string]string{"OTEL_SERVICE_NAME": "checkout"}, envStrsToMap(strs, keepAll))
}

func TestEnvStrsToMapKeepsAndClones(t *testing.T) {
	environ := strings.Join([]string{
		"OTEL_SERVICE_NAME=checkout",
		"ORDERS_PORT_8080_TCP_ADDR=10.0.0.1",
		"TMPDIR=/tmp/app",
		"TMPDIR_EMPTY=",
	}, "\x00")
	strs := strings.Split(environ, "\x00")
	keep := func(name string) bool { return name != "ORDERS_PORT_8080_TCP_ADDR" }

	res := envStrsToMap(strs, keep)

	assert.Equal(t, map[string]string{"OTEL_SERVICE_NAME": "checkout", "TMPDIR": "/tmp/app"}, res)
	for key, val := range res {
		assert.False(t, sharesMemory(environ, key), key)
		assert.False(t, sharesMemory(environ, val), val)
	}
}

func sharesMemory(buffer, s string) bool {
	start := uintptr(unsafe.Pointer(unsafe.StringData(buffer)))
	ptr := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return ptr >= start && ptr < start+uintptr(len(buffer))
}
