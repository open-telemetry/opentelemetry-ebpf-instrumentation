// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"

	"go.opentelemetry.io/obi/internal/rustabi"
)

type measurementCache struct {
	DatabaseDigest string            `json:"database_digest"`
	Measurements   map[string]string `json:"measurements"`
}

// Bind the cache to the output file: a missing or independently replaced database
// must be rebuilt even when the fixture inputs have not changed.
func loadMeasurementCache(output, path string) (measurementCache, error) {
	empty := measurementCache{Measurements: map[string]string{}}
	data, err := os.ReadFile(output)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	var cache measurementCache
	if err := readJSON(path, &cache); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return empty, nil
		}
		return empty, err
	}
	if cache.DatabaseDigest != fmt.Sprintf("%x", sha256.Sum256(data)) || cache.Measurements == nil {
		return empty, nil
	}
	return cache, nil
}

func writeMeasurementCache(output, path string, cache measurementCache) error {
	data, err := os.ReadFile(output)
	if err != nil {
		return err
	}
	cache.DatabaseDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	return rustabi.WriteJSON(path, cache)
}
