// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// The NVML helper reads the state of the NVIDIA GPUs of the host through the
// NVIDIA Management Library and prints it as JSON, one sample per line.
//
// OBI is a statically linked binary and cannot load a shared library, so it
// embeds this program and runs it as a child process against the host's
// filesystem, where the NVIDIA driver installs the library.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

// Time between two reads of the samples that the driver keeps, when samples
// are further apart. It must stay well below the few seconds that the driver
// keeps them.
const utilizationPollInterval = time.Second

func main() {
	interval := flag.Duration("interval", 30*time.Second, "time between two samples")
	driverRoot := flag.String("driver-root", "", "root directory of the NVIDIA driver files, when they are outside the known locations")
	flag.Parse()

	if err := run(*interval, *driverRoot); err != nil {
		fmt.Fprintln(os.Stderr, err)

		if errors.Is(err, errNoLibrary) {
			os.Exit(sample.ExitNoLibrary)
		}
		os.Exit(1)
	}
}

func run(interval time.Duration, driverRoot string) error {
	if interval <= 0 {
		return fmt.Errorf("the interval must be positive, and it is %s", interval)
	}

	lib, err := openLibrary(driverRoot)
	if err != nil {
		return err
	}

	if err := lib.check("initializing NVML", lib.Init()); err != nil {
		return err
	}
	defer lib.Shutdown()

	c, err := newCollector(lib)
	if err != nil {
		return err
	}

	encoder := json.NewEncoder(os.Stdout)
	ticker := time.NewTicker(min(interval, utilizationPollInterval))
	for nextSample := time.Now(); ; <-ticker.C {
		now := time.Now()
		if now.Before(nextSample) {
			c.pollUtilization()
			continue
		}

		nextSample = nextSampleTime(nextSample, now, interval)
		if err := encoder.Encode(c.sample()); err != nil {
			return fmt.Errorf("writing sample: %w", err)
		}
	}
}

// nextSampleTime returns when to take the sample after the one that was due.
// A helper that was stalled skips the samples that it missed, rather than
// taking them one right after the other.
func nextSampleTime(due, now time.Time, interval time.Duration) time.Time {
	return due.Add(now.Sub(due).Truncate(interval) + interval)
}
