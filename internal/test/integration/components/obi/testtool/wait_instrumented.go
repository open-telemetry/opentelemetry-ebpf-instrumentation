// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	instrumentedProcessesMetric = "obi_instrumented_processes"
	instrumentedPollInterval    = 250 * time.Millisecond
	instrumentedScrapeTimeout   = 2 * time.Second
	instrumentedWaitTimeout     = 2 * time.Minute
)

// OBI counts a process only once its tracer is loaded and attached, so traffic
// sent after this returns is observed.
func waitInstrumented(url string) error {
	deadline := time.Now().Add(instrumentedWaitTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		processes, err := instrumentedProcesses(url)
		if err == nil && processes > 0 {
			return nil
		}
		lastErr = err
		time.Sleep(instrumentedPollInterval)
	}
	if lastErr != nil {
		return fmt.Errorf("%s reported no instrumented process within %s: %w", url, instrumentedWaitTimeout, lastErr)
	}
	return fmt.Errorf("%s reported no instrumented process within %s", url, instrumentedWaitTimeout)
}

func instrumentedProcesses(url string) (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), instrumentedScrapeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(resp.Body)
	if err != nil {
		return 0, err
	}
	var processes float64
	for _, metric := range families[instrumentedProcessesMetric].GetMetric() {
		processes += metric.GetGauge().GetValue()
	}
	return processes, nil
}
