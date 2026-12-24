// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"strings"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

// envStrsToMap clones the kept keys and values, so the map does not pin the
// whole environment buffer they are sliced from.
func envStrsToMap(varsStr []string, keep func(name string) bool) map[string]string {
	vars := make(map[string]string, validEnvCount(varsStr, keep))

	for _, s := range varsStr {
		if key, val, ok := parseEnvVar(s); ok && keep(key) {
			vars[strings.Clone(key)] = strings.Clone(val)
		}
	}

	return vars
}

func keepAll(string) bool {
	return true
}

func validEnvCount(varsStr []string, keep func(name string) bool) int {
	count := 0
	for _, s := range varsStr {
		if key, _, ok := parseEnvVar(s); ok && keep(key) {
			count++
		}
	}
	return count
}

func parseEnvVar(s string) (string, string, bool) {
	key, val, found := strings.Cut(s, "=")
	if !found {
		return "", "", false
	}

	key = strings.TrimSpace(key)
	val = strings.TrimSpace(val)
	return key, val, key != "" && val != ""
}

func EnvVars(pid app.PID) (map[string]string, error) {
	varsStr, err := environ(pid)
	if err != nil {
		return nil, err
	}

	return envStrsToMap(varsStr, keepAll), nil
}

// KeptEnvVars returns only the environment variables of pid for which keep
// returns true, so the rest of a large environment is not retained.
func KeptEnvVars(pid app.PID, keep func(name string) bool) (map[string]string, error) {
	varsStr, err := environ(pid)
	if err != nil {
		return nil, err
	}

	return envStrsToMap(varsStr, keep), nil
}

func environ(pid app.PID) ([]string, error) {
	proc, err := procfs.NewProc(int(pid))
	if err != nil {
		return nil, err
	}

	return proc.Environ()
}
