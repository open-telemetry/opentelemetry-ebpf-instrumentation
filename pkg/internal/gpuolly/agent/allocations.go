// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/internal/gpuolly/agent"

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"time"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/dra"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/kubelet"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/transform"
)

type allocationSampler struct {
	log         *slog.Logger
	read        func(ctx context.Context) (*kubelet.Allocations, error)
	snapshot    *gpuolly.Snapshot
	gpus        *gpuFinder
	kubeEnabled bool
	// loadPods can start the Kubernetes informers, so it waits for a container that holds a GPU.
	loadPods func(ctx context.Context) (podAttributes, error)
	pods     podAttributes
	// claimableGPUs makes requests to other services, so it waits for a GPU.
	claimableGPUs func(ctx context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error)
	// held remembers the GPUs of the claims in use, because a driver can stop offering an unhealthy one.
	held map[kubelet.ClaimedDevice]dra.GPU

	readFailure      repeatedFailure
	podsFailure      repeatedFailure
	claimableFailure repeatedFailure
}

// podAttributes adds the Kubernetes attributes of a container, if its pod is known.
type podAttributes func(attrs map[attr.Name]string, c kubelet.Container)

// deviceCounts is the number of devices of each GPU, above 1 for a shared one.
type deviceCounts map[gpuolly.Device]int

func (c deviceCounts) add(gpu *gpuolly.Device) {
	if gpu != nil {
		c[*gpu]++
	}
}

// repeatedFailure keeps a failure that can repeat at every interval from flooding the log.
type repeatedFailure struct {
	logged bool
}

func (f *repeatedFailure) level() slog.Level {
	if f.logged {
		return slog.LevelDebug
	}
	f.logged = true

	return slog.LevelWarn
}

func newAllocationSampler(ctxInfo *global.ContextInfo, cfg *obi.Config, snapshot *gpuolly.Snapshot) *allocationSampler {
	kubeEnabled := ctxInfo.K8sInformer.IsKubeEnabled()

	return &allocationSampler{
		log:         alog(),
		read:        kubelet.NewReader(hostRoot + kubelet.Socket).Read,
		snapshot:    snapshot,
		gpus:        newGPUFinder(alog()),
		kubeEnabled: kubeEnabled,
		loadPods:    func(ctx context.Context) (podAttributes, error) { return informedPods(ctx, ctxInfo, cfg) },
		claimableGPUs: func(ctx context.Context) (map[kubelet.ClaimedDevice]dra.GPU, error) {
			if !kubeEnabled {
				return nil, errors.New("the Kubernetes metadata is disabled")
			}
			return claimableGPUs(ctx, ctxInfo)
		},
	}
}

func (s *allocationSampler) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		// The other sources report the GPUs during the first interval.
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		s.sample(ctx)
	}
}

func (s *allocationSampler) sample(ctx context.Context) {
	s.gpus.learn(s.snapshot.LoadDevices())

	allocations, err := s.read(ctx)
	if err != nil {
		if s.kubeEnabled || !errors.Is(err, fs.ErrNotExist) {
			s.log.Log(ctx, s.readFailure.level(), "can't read the GPU allocations from the kubelet, OBI will not report them until it can",
				"error", err)
		}
		s.snapshot.Store(gpuolly.SourceKubelet, nil)
		return
	}
	s.readFailure = repeatedFailure{}

	claimable := s.loadClaimable(ctx, allocations)
	allocated := s.allocated(allocations, claimable)
	if s.pods == nil && len(allocated) > 0 {
		if s.pods, err = s.loadPods(ctx); err != nil {
			s.log.Log(ctx, s.podsFailure.level(), "can't get the Kubernetes metadata, the GPU allocations will only name the container and its pod until OBI can",
				"error", err)
		}
	}

	s.snapshot.Store(gpuolly.SourceKubelet, s.readings(s.allocatable(allocations, claimable), allocated))
}

// loadClaimable returns nil when it can't tell which GPUs the containers can claim.
func (s *allocationSampler) loadClaimable(ctx context.Context, allocations *kubelet.Allocations) map[kubelet.ClaimedDevice]dra.GPU {
	claimed := holdsClaimedGPU(allocations)
	if !claimed && (!s.kubeEnabled || len(s.gpus.known) == 0) {
		return nil
	}

	claimable, err := s.claimableGPUs(ctx)
	if err != nil {
		// Without a claim, the cluster may not use dynamic resource allocation at all.
		level := slog.LevelDebug
		if claimed {
			level = s.claimableFailure.level()
		}
		s.log.Log(ctx, level, "can't find the GPUs of the resource claims, OBI will not report their allocations until it can",
			"error", err)
		return nil
	}
	s.claimableFailure = repeatedFailure{}

	return claimable
}

func holdsClaimedGPU(allocations *kubelet.Allocations) bool {
	for _, devices := range allocations.Containers {
		for _, d := range devices.Claimed {
			if dra.IsGPUDriver(d.Driver) {
				return true
			}
		}
	}

	return false
}

func (s *allocationSampler) allocatable(
	allocations *kubelet.Allocations, claimable map[kubelet.ClaimedDevice]dra.GPU,
) deviceCounts {
	counts := deviceCounts{}
	for _, d := range allocations.Allocatable {
		counts.add(s.gpus.plugin(d))
	}
	for _, gpu := range claimable {
		if gpu.Allocatable {
			counts.add(s.gpus.find(gpu.Vendor, gpu.ID))
		}
	}

	return counts
}

func (s *allocationSampler) allocated(
	allocations *kubelet.Allocations, claimable map[kubelet.ClaimedDevice]dra.GPU,
) map[kubelet.Container]deviceCounts {
	allocated := map[kubelet.Container]deviceCounts{}
	held := map[kubelet.ClaimedDevice]dra.GPU{}
	for c, devices := range allocations.Containers {
		counts := deviceCounts{}
		for _, d := range devices.Plugin {
			counts.add(s.gpus.plugin(d))
		}
		for _, d := range devices.Claimed {
			gpu, ok := s.claimedGPU(d, claimable)
			if !ok {
				continue
			}

			held[d] = gpu
			if gpu.ID != "" {
				counts.add(s.gpus.find(gpu.Vendor, gpu.ID))
			}
		}
		if len(counts) > 0 {
			allocated[c] = counts
		}
	}
	s.held = held

	return allocated
}

func (s *allocationSampler) claimedGPU(
	d kubelet.ClaimedDevice, claimable map[kubelet.ClaimedDevice]dra.GPU,
) (dra.GPU, bool) {
	if !dra.IsGPUDriver(d.Driver) {
		return dra.GPU{}, false
	}

	gpu, ok := claimable[d]
	if !ok {
		gpu, ok = s.held[d]
	}
	if !ok && claimable != nil {
		s.gpus.logNotFound(d.Driver, d.Name)
	}

	return gpu, ok
}

func (s *allocationSampler) readings(allocatable deviceCounts, allocated map[kubelet.Container]deviceCounts) []gpuolly.Reading {
	var readings []gpuolly.Reading
	for gpu, count := range allocatable {
		readings = append(readings, gpuolly.Reading{
			Metric: attributes.K8sNodeGPUAllocatable, Value: float64(count), Device: &gpu,
		})
	}

	for c, gpus := range allocated {
		attrs := s.containerAttributes(c)
		for gpu, count := range gpus {
			readings = append(readings, gpuolly.Reading{
				Metric: attributes.K8sContainerGPUAllocated, Value: float64(count), Device: &gpu, Container: attrs,
			})
		}
	}

	return readings
}

func (s *allocationSampler) containerAttributes(c kubelet.Container) map[attr.Name]string {
	attrs := map[attr.Name]string{}
	if s.pods != nil {
		s.pods(attrs, c)
	}

	// The resource attributes that a pod sets can hold other names, such as those of a sidecar.
	attrs[attr.K8sNamespaceName] = c.Namespace
	attrs[attr.K8sPodName] = c.Pod
	attrs[attr.K8sContainerName] = c.Name

	return attrs
}

func informedPods(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) (podAttributes, error) {
	if !ctxInfo.K8sInformer.IsKubeEnabled() {
		return func(map[attr.Name]string, kubelet.Container) {}, nil
	}

	store, err := ctxInfo.K8sInformer.Get(ctx)
	if err != nil {
		return nil, err
	}

	lookupCtx, cancel := context.WithTimeout(ctx, kubeLookupTimeout)
	defer cancel()
	clusterName := transform.KubeClusterNameWithDetectors(lookupCtx, &cfg.Attributes.Kubernetes, ctxInfo, cfg.ResourceDetectors)

	return func(attrs map[attr.Name]string, c kubelet.Container) {
		if pod := store.PodByName(c.Namespace, c.Pod); pod != nil {
			pod.SetContainerAttributes(attrs, clusterName, c.Name)
		}
	}, nil
}

func claimableGPUs(ctx context.Context, ctxInfo *global.ContextInfo) (map[kubelet.ClaimedDevice]dra.GPU, error) {
	devices, err := ctxInfo.K8sInformer.NodeDevices(ctx)
	if err != nil {
		return nil, err
	}

	return dra.GPUs(devices), nil
}
