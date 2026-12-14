// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func copyFile(source, destination string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	return rustabi.WriteFile(destination, data, info.Mode().Perm())
}

const lockRetryInterval = 100 * time.Millisecond

func withBuildLock(ctx context.Context, work string, action func() error) error {
	// Cargo build cleanup must not replace the inode used for this lock.
	path := filepath.Join(work, ".obi-rust-build.lock")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := waitForLock(ctx, lock); err != nil {
		return err
	}
	return action()
}

// Another updater may hold the lock for a whole run; a blocking flock would
// ignore the deadline and interrupts carried by ctx.
func waitForLock(ctx context.Context, file *os.File) error {
	retry := time.NewTicker(lockRetryInterval)
	defer retry.Stop()

	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
}

// Lock the directory: replacing a JSON file by rename changes its inode.
func withDirectoryLock(ctx context.Context, path string, action func() error) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := waitForLock(ctx, directory); err != nil {
		return err
	}
	return action()
}
