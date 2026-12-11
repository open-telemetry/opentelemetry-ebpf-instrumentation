// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "time"

const (
	gpmVersion           = 1
	gpmMinInterval       = 100 * time.Millisecond
	gpmSMUtil            = 2
	gpmSMOccupancy       = 3
	gpmTensorUtil        = 5
	gpmDRAMBandwidth     = 10
	gpmFP64Util          = 11
	gpmFP32Util          = 12
	gpmFP16Util          = 13
	gpmGR0CtxswActivePct = 174

	// PCIe traffic in MiB/s, averaged over the window between two samples.
	gpmPCIeTX = 20
	gpmPCIeRX = 21
)

var gpmMetrics = [...]struct {
	id           uint32
	metric, kind string
}{
	{gpmSMUtil, "hw.gpu.sm.utilization", ""},
	{gpmSMOccupancy, "hw.gpu.sm.occupancy", ""},
	{gpmTensorUtil, "hw.gpu.pipe.utilization", "tensor"},
	{gpmFP64Util, "hw.gpu.pipe.utilization", "fp64"},
	{gpmFP32Util, "hw.gpu.pipe.utilization", "fp32"},
	{gpmFP16Util, "hw.gpu.pipe.utilization", "fp16"},
	{gpmDRAMBandwidth, "hw.gpu.memory.bandwidth.utilization", ""},
}

func (c *collector) initGPM(d *device) {
	lib := c.lib
	support := nvmlGpmSupport{version: gpmVersion}
	if lib.GpmQueryDeviceSupport(d.handle, &support) != nvmlSuccess || support.isSupportedDevice == 0 {
		return
	}
	var previous, current uintptr
	if lib.GpmSampleAlloc(&previous) != nvmlSuccess {
		return
	}
	if lib.GpmSampleAlloc(&current) != nvmlSuccess {
		lib.GpmSampleFree(previous)
		return
	}
	if lib.GpmSampleGet(d.handle, previous) != nvmlSuccess {
		lib.GpmSampleFree(previous)
		lib.GpmSampleFree(current)
		return
	}
	d.previous, d.current = previous, current
	d.sampled = c.now()
}

func (c *collector) freeGPM() {
	for _, d := range c.devices {
		if d.previous != 0 {
			c.lib.GpmSampleFree(d.previous)
			c.lib.GpmSampleFree(d.current)
		}
	}
}

func (c *collector) sampleGPM(d *device) {
	if d.previous == 0 || c.now().Sub(d.sampled) <= gpmMinInterval {
		return
	}

	// A scheduled read replaces the gauges, including when NVML reports none.
	d.gpmGauges = d.gpmGauges[:0]
	add := appender(&d.gpmGauges)
	if c.lib.GpmSampleGet(d.handle, d.current) != nvmlSuccess {
		return
	}
	now := c.now()
	window := now.Sub(d.sampled)
	d.sampled = now
	rates := [...]struct {
		id       uint32
		transfer *transfer
	}{{gpmPCIeTX, &d.pcieTX}, {gpmPCIeRX, &d.pcieRX}}
	request := nvmlGpmMetricsGet{version: gpmVersion, numMetrics: uint32(len(gpmMetrics) + len(rates)), sample1: d.previous, sample2: d.current}
	d.previous, d.current = d.current, d.previous
	for i, m := range gpmMetrics {
		request.metrics[i].metricID = m.id
	}
	for i, r := range rates {
		request.metrics[len(gpmMetrics)+i].metricID = r.id
	}
	if c.lib.GpmMetricsGet(&request) != nvmlSuccess {
		return
	}
	for i, m := range gpmMetrics {
		result := &request.metrics[i]
		add(m.metric, m.kind, scaled(result.nvmlReturn, &result.value, fromPercent))
	}
	for i, r := range rates {
		addRate(r.transfer, &request.metrics[len(gpmMetrics)+i], window)
	}

	// Older drivers may reject a whole request containing the newer GR0 metric.
	request.numMetrics = 1
	request.metrics[0] = nvmlGpmMetric{metricID: gpmGR0CtxswActivePct}
	if c.lib.GpmMetricsGet(&request) == nvmlSuccess {
		result := &request.metrics[0]
		add("hw.gpu.context_switch.utilization", "", scaled(result.nvmlReturn, &result.value, fromPercent))
	}
}

// addRate adds the bytes that GPM measured at an average rate in MiB/s over the window.
func addRate(t *transfer, rate *nvmlGpmMetric, window time.Duration) {
	if bytes := scaled(rate.nvmlReturn, &rate.value, bytesPerMiB*window.Seconds()); bytes != nil {
		t.add(*bytes)
	}
}
