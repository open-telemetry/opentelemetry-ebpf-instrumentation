// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package internal // import "go.opentelemetry.io/obi/collector/internal"

import (
	"context"
	"log/slog"
	"sync"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pipeline"

	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/instrumenter"
	"go.opentelemetry.io/obi/pkg/obi"
)

// sharedController manages an OBI instance that can be shared between
// traces, metrics, and logs receivers with the same component ID.
type sharedController struct {
	mu      sync.Mutex
	config  *obi.Config
	v2      bool
	cancel  context.CancelFunc
	refCnt  int // Number of active receivers using this controller
	runErr  error
	runDone chan struct{}
}

// Controller represents an individual receiver (traces, metrics, or logs) that
// shares the underlying OBI instance with other receivers of the same component ID.
type Controller struct {
	id     component.ID
	shared *sharedController
	// started reports whether this receiver holds a reference on shared.refCnt.
	// Guarded by shared.mu.
	started bool
}

// runOBI is a variable so tests can replace the OBI run loop.
var runOBI = instrumenter.RunWithProtocolMetricSelection

var (
	// sharedControllers holds shared controller instances keyed by component ID.
	// This allows multiple OBI receivers (e.g., obi/instance1, obi/instance2) to run
	// independently, while traces, metrics, and logs receivers with the same ID share one instance.
	sharedControllers   = make(map[component.ID]*sharedController)
	sharedControllersMu sync.Mutex
)

// NewController creates a new Controller for the given component ID and config.
// Receivers with the same component ID share the same underlying OBI instance.
// Receivers with different component IDs get separate OBI instances.
func NewController(id component.ID, cfg *obi.Config, v2 bool, signal pipeline.Signal) (*Controller, error) {
	sharedControllersMu.Lock()
	defer sharedControllersMu.Unlock()

	// Create or reuse the shared controller for this component ID
	shared, exists := sharedControllers[id]
	if !exists {
		if cfg.ProcessEvents.Enabled {
			cfg = receiverSignalConfig(cfg, signal)
		}
		shared = &sharedController{
			config: cfg,
			v2:     v2,
		}
		sharedControllers[id] = shared
	} else {
		// Merge only the registering signal. Other callbacks may be validation
		// placeholders and must not overwrite an existing consumer.
		switch signal {
		case pipeline.SignalTraces:
			shared.config.Traces.TracesExport = cfg.Traces.TracesExport
		case pipeline.SignalMetrics:
			shared.config.OTELMetrics.MetricsExport = cfg.OTELMetrics.MetricsExport
		case pipeline.SignalLogs:
			shared.config.Logs.LogsExport = cfg.Logs.LogsExport
		}
	}

	if err := obi.CheckOSSupport(); err != nil {
		slog.Error("can't start OBI Receiver", "error", err, "id", id)
		return nil, err
	}

	if err := obi.CheckOSCapabilities(cfg); err != nil {
		if cfg.EnforceSysCaps {
			slog.Error("can't start OBI Receiver", "error", err, "id", id)
			return nil, err
		}

		slog.Warn("Required system capabilities not present, OBI Receiver may malfunction", "error", err, "id", id)
	}

	cfg.Log()

	return &Controller{
		id:     id,
		shared: shared,
	}, nil
}

func receiverSignalConfig(cfg *obi.Config, signal pipeline.Signal) *obi.Config {
	runtime := *cfg
	if signal != pipeline.SignalTraces {
		runtime.Traces.TracesExport = nil
	}
	if signal != pipeline.SignalMetrics {
		runtime.OTELMetrics.MetricsExport = nil
	}
	if signal != pipeline.SignalLogs {
		runtime.Logs.LogsExport = nil
	}
	return &runtime
}

// Start starts the receiver. Only the first call actually starts OBI;
// subsequent calls just increase the reference count.
func (c *Controller) Start(ctx context.Context, _ component.Host) error {
	c.shared.mu.Lock()
	defer c.shared.mu.Unlock()

	// Checked under the lock: the context can be canceled while waiting for it.
	if err := ctx.Err(); err != nil {
		return err
	}

	c.shared.refCnt++
	c.started = true

	if c.shared.refCnt > 1 {
		// Already running, just increased ref count
		return nil
	}

	// First caller - start OBI. The Start context only covers startup, so OBI
	// runs on its own context, which Shutdown cancels.
	runCtx, cancel := context.WithCancel(context.Background())
	ctxInfo, err := instrumenter.BuildCommonContextInfo(runCtx, c.shared.config)
	if err != nil {
		cancel()
		c.shared.refCnt-- // rollback on failure
		c.started = false
		slog.Error("building common context info for OBI", "error", err, "id", c.id)
		return err
	}

	c.shared.cancel = cancel
	c.shared.runDone = make(chan struct{})

	// Run OBI in a goroutine
	go func() {
		defer close(c.shared.runDone)
		var policy *instrumentations.InstrumentationSelection
		if c.shared.v2 {
			selection := instrumentations.NewMetricInstrumentationSelection(c.shared.config.OTELMetrics.Instrumentations)
			policy = &selection
		}
		c.shared.runErr = runOBI(runCtx, c.shared.config, ctxInfo, policy)
	}()

	return nil
}

// Shutdown stops the receiver. Only the last shutdown call actually stops OBI.
// A receiver that never acquired a reference leaves the shared instance alone.
func (c *Controller) Shutdown(ctx context.Context) error {
	c.shared.mu.Lock()
	if !c.started {
		active := c.shared.refCnt > 0
		c.shared.mu.Unlock()
		if !active {
			c.cleanupSharedController()
		}
		return nil
	}

	c.started = false
	c.shared.refCnt--

	if c.shared.refCnt > 0 {
		c.shared.mu.Unlock()
		// Other receivers still using the shared controller
		return nil
	}

	// Last receiver shutting down, stop OBI
	cancel := c.shared.cancel
	runDone := c.shared.runDone
	c.shared.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if runDone == nil {
		c.cleanupSharedController()
		return nil
	}

	select {
	case <-runDone:
	case <-ctx.Done():
		c.cleanupSharedController()
		return ctx.Err()
	}

	// Clean up the shared controller for this component ID
	c.cleanupSharedController()

	c.shared.mu.Lock()
	runErr := c.shared.runErr
	c.shared.mu.Unlock()

	return runErr
}

func (c *Controller) cleanupSharedController() {
	sharedControllersMu.Lock()
	delete(sharedControllers, c.id)
	sharedControllersMu.Unlock()
}
