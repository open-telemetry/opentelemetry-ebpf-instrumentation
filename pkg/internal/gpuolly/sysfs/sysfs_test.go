// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sysfs

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

// fakeSys is a sysfs tree in a temporary directory.
type fakeSys struct {
	t    *testing.T
	root string
}

func newFakeSys(t *testing.T) *fakeSys {
	return &fakeSys{t: t, root: t.TempDir()}
}

func (f *fakeSys) write(files map[string]string) {
	for path, content := range files {
		full := filepath.Join(f.root, path)
		require.NoError(f.t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(f.t, os.WriteFile(full, []byte(content+"\n"), 0o644))
	}
}

// card adds a DRM card and its PCI device, and returns the device directory relative to the root.
func (f *fakeSys) card(card, pciAddress, pciID, driver string) string {
	dev := filepath.Join("devices", "pci0000:00", pciAddress)
	f.write(map[string]string{
		filepath.Join(dev, "uevent"): "DRIVER=" + driver + "\nPCI_ID=" + pciID + "\nPCI_SLOT_NAME=" + pciAddress,
	})

	cardDir := filepath.Join(f.root, "class", "drm", card)
	require.NoError(f.t, os.MkdirAll(cardDir, 0o755))
	require.NoError(f.t, os.Symlink(filepath.Join(f.root, dev), filepath.Join(cardDir, "device")))

	return dev
}

// valuesOf also checks that the exporters, which report the metrics of
// gpuolly.Metrics, know every metric that the backends report.
func valuesOf(readings []gpuolly.Reading) map[string]float64 {
	reported := map[string]bool{}
	for _, m := range gpuolly.Metrics {
		reported[m.Name.OTEL] = true
	}

	values := map[string]float64{}
	for _, r := range readings {
		if !reported[r.Metric.OTEL] {
			panic("the exporters do not report " + r.Metric.OTEL)
		}
		values[r.Metric.OTEL+"/"+r.Kind] = r.Value
	}

	return values
}

func TestDiscover(t *testing.T) {
	sys := newFakeSys(t)
	amd := sys.card("card0", "0000:03:00.0", "1002:744C", "amdgpu")
	sys.write(map[string]string{
		filepath.Join(amd, "product_name"): "Radeon RX 7900 XTX",
		filepath.Join(amd, "unique_id"):    "a1b2c3d4",
	})
	sys.card("card1", "0000:00:02.0", "8086:A7A0", "i915")
	sys.card("card2", "0000:01:00.0", "10DE:2330", "nvidia")
	sys.card("card3", "0000:05:00.0", "1234:0001", "simpledrm")
	// A connector is not a card.
	require.NoError(t, os.MkdirAll(filepath.Join(sys.root, "class", "drm", "card0-DP-1"), 0o755))

	var infos []gpuolly.Device
	for _, dev := range discover(sys.root) {
		infos = append(infos, *dev.Info())
	}

	// NVIDIA GPUs are read through NVML.
	assert.ElementsMatch(t, []gpuolly.Device{
		{ID: "a1b2c3d4", Name: "Radeon RX 7900 XTX", Vendor: gpuolly.VendorAMD, PCIAddress: "0000:03:00.0", Card: "card0"},
		{ID: "0000:00:02.0", Name: "Intel GPU 8086:A7A0", Vendor: gpuolly.VendorIntel, PCIAddress: "0000:00:02.0", Card: "card1"},
	}, infos)
}

func TestDiscoverWithoutDRM(t *testing.T) {
	assert.Empty(t, discover(t.TempDir()))
}

func TestAMDSample(t *testing.T) {
	sys := newFakeSys(t)
	dev := sys.card("card0", "0000:03:00.0", "1002:744C", "amdgpu")
	hw := filepath.Join(dev, "hwmon", "hwmon4")
	sys.write(map[string]string{
		filepath.Join(dev, "gpu_busy_percent"):     "42",
		filepath.Join(dev, "mem_busy_percent"):     "7",
		filepath.Join(dev, "mem_info_vram_total"):  "25753026560",
		filepath.Join(dev, "mem_info_vram_used"):   "1073741824",
		filepath.Join(dev, "ras", "umc_err_count"): "ue: 1\nce: 3",
		filepath.Join(dev, "ras", "gfx_err_count"): "ue: 0\nce: 2",
		filepath.Join(dev, "ras", "features"):      "feature mask: 0x3",
		filepath.Join(hw, "temp1_input"):           "45000",
		filepath.Join(hw, "temp1_label"):           "edge",
		filepath.Join(hw, "temp2_input"):           "52000",
		filepath.Join(hw, "temp2_label"):           "junction",
		filepath.Join(hw, "temp3_input"):           "60000",
		filepath.Join(hw, "temp3_label"):           "mem",
		filepath.Join(hw, "power1_input"):          "95000000",
		filepath.Join(hw, "power1_cap"):            "300000000",
		filepath.Join(hw, "energy1_input"):         "1500000000",
		filepath.Join(hw, "freq1_input"):           "2100000000",
		filepath.Join(hw, "freq1_label"):           "sclk",
		filepath.Join(hw, "freq2_input"):           "1250000000",
		filepath.Join(hw, "freq2_label"):           "mclk",
		filepath.Join(hw, "fan1_input"):            "1200",
	})

	devices := discover(sys.root)
	require.Len(t, devices, 1)

	readings := devices[0].Sample()
	for _, r := range readings {
		assert.Same(t, devices[0].Info(), r.Device)
	}

	assert.InDeltaMapValues(t, map[string]float64{
		"hw.gpu.utilization/general":            0.42,
		"hw.gpu.memory.controller.utilization/": 0.07,
		"hw.gpu.memory.limit/":                  25753026560,
		"hw.gpu.memory.usage/":                  1073741824,
		"hw.gpu.memory.utilization/":            1073741824.0 / 25753026560.0,
		"hw.errors/corrected":                   5,
		"hw.errors/uncorrected":                 1,
		"hw.temperature/edge":                   45,
		"hw.temperature/junction":               52,
		"hw.temperature/mem":                    60,
		"hw.power/":                             95,
		"hw.power.limit/max":                    300,
		"hw.energy/":                            1500,
		"hw.fan.speed/":                         1200,
		"hw.gpu.speed/graphics":                 2.1e9,
		"hw.gpu.speed/memory":                   1.25e9,
	}, valuesOf(readings), 1e-9)
}

// A value that the GPU does not report is omitted.
func TestAMDSamplePrefersAveragePower(t *testing.T) {
	sys := newFakeSys(t)
	dev := sys.card("card0", "0000:03:00.0", "1002:744C", "amdgpu")
	hw := filepath.Join(dev, "hwmon", "hwmon4")
	sys.write(map[string]string{
		filepath.Join(hw, "power1_average"): "80000000",
		filepath.Join(hw, "power1_input"):   "95000000",
	})

	devices := discover(sys.root)
	require.Len(t, devices, 1)
	assert.Equal(t, map[string]float64{"hw.power/": 80}, valuesOf(devices[0].Sample()))
}

func TestIntelSample(t *testing.T) {
	sys := newFakeSys(t)
	dev := sys.card("card0", "0000:03:00.0", "8086:56A0", "i915")
	hw := filepath.Join(dev, "hwmon", "hwmon2")
	sys.write(map[string]string{
		filepath.Join("class", "drm", "card0", "gt_act_freq_mhz"): "1800",
		filepath.Join(hw, "power1_max"):                           "190000000",
		filepath.Join(hw, "energy1_input"):                        "1000000000",
		filepath.Join(hw, "temp1_input"):                          "40000",
	})

	devices := discover(sys.root)
	require.Len(t, devices, 1)

	intel, ok := devices[0].(*intelDevice)
	require.True(t, ok)
	now := time.Unix(1000, 0)
	intel.now = func() time.Time { return now }

	assert.InDeltaMapValues(t, map[string]float64{
		"hw.gpu.speed/graphics": 1.8e9,
		"hw.power.limit/max":    190,
		"hw.energy/":            1000,
		"hw.temperature/temp1":  40,
	}, valuesOf(intel.Sample()), 1e-9)

	// The power is the energy consumed since the previous sample.
	now = now.Add(2 * time.Second)
	sys.write(map[string]string{filepath.Join(hw, "energy1_input"): "1100000000"})
	assert.InDelta(t, 50.0, valuesOf(intel.Sample())["hw.power/"], 1e-9)
}

func TestSamplerLooksForDevicesUntilItFindsOne(t *testing.T) {
	sys := newFakeSys(t)
	sampler := NewSampler(sys.root)
	assert.Empty(t, sampler.Sample())

	dev := sys.card("card0", "0000:03:00.0", "1002:744C", "amdgpu")
	sys.write(map[string]string{filepath.Join(dev, "gpu_busy_percent"): "42"})
	assert.Len(t, sampler.Sample(), 1)
}

// The xe driver exposes neither clocks nor sensors for a virtual function.
func TestSamplerReportsDevicesWithoutValues(t *testing.T) {
	sys := newFakeSys(t)
	sys.card("card1", "0000:03:00.1", "8086:E20B", "xe")
	sampler := NewSampler(sys.root)

	assert.Empty(t, sampler.Sample())

	devices := sampler.Devices()
	require.Len(t, devices, 1)
	assert.Equal(t, "card1", devices[0].Card)
}
