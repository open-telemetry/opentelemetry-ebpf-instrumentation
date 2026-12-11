// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metric

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	api "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/metric/global"
)

type testReader struct {
	producer sdkProducer
	shutdown func(context.Context) error
}

type readerError struct{ name string }

func (e *readerError) Error() string { return e.name }

func (r *testReader) register(p sdkProducer) {
	r.producer = p
}

func (*testReader) temporality(InstrumentKind) metricdata.Temporality {
	return metricdata.CumulativeTemporality
}

func (*testReader) aggregation(kind InstrumentKind) sdkmetric.Aggregation {
	return DefaultAggregationSelector(kind)
}

func (r *testReader) Collect(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	return r.producer.produce(ctx, rm)
}

func (r *testReader) Shutdown(ctx context.Context) error {
	if r.shutdown == nil {
		return nil
	}
	return r.shutdown(ctx)
}

func TestMeterProviderAfterShutdownReturnsNoopMeter(t *testing.T) {
	reader := &testReader{}
	provider := NewMeterProvider(WithReader(reader))
	if err := provider.Shutdown(t.Context()); err != nil {
		t.Fatalf("shutdown MeterProvider: %v", err)
	}

	meter := provider.Meter("after-shutdown")
	if meter == nil {
		t.Fatal("Meter returned nil after shutdown")
	}

	counter, err := meter.Int64Counter("requests")
	if err != nil {
		t.Fatalf("create counter: %v", err)
	}
	counter.Add(t.Context(), 1)

	var callbackCalls atomic.Int32
	gauge, err := meter.Float64ObservableGauge("load")
	if err != nil {
		t.Fatalf("create observable gauge: %v", err)
	}
	registration, err := meter.RegisterCallback(
		func(_ context.Context, observer api.Observer) error {
			callbackCalls.Add(1)
			observer.ObserveFloat64(gauge, 1)
			return nil
		},
		gauge,
	)
	if err != nil {
		t.Fatalf("register callback: %v", err)
	}

	var data metricdata.ResourceMetrics
	if err := reader.producer.produce(t.Context(), &data); err != nil {
		t.Fatalf("produce metrics: %v", err)
	}
	if got := len(data.ScopeMetrics); got != 0 {
		t.Fatalf("post-shutdown meter produced %d scope metrics", got)
	}
	if got := callbackCalls.Load(); got != 0 {
		t.Fatalf("post-shutdown callback called %d times", got)
	}
	if err := registration.Unregister(); err != nil {
		t.Fatalf("unregister callback: %v", err)
	}
}

func TestMeterProviderShutdownIsConcurrentAndIdempotent(t *testing.T) {
	shutdownErr := errors.New("reader shutdown failed")
	var calls atomic.Int32
	reader := &testReader{shutdown: func(context.Context) error {
		calls.Add(1)
		return shutdownErr
	}}
	provider := NewMeterProvider(WithReader(reader))

	const goroutines = 16
	start := make(chan struct{})
	results := make(chan error, goroutines)
	var workers sync.WaitGroup
	workers.Add(goroutines)
	for range goroutines {
		go func() {
			defer workers.Done()
			<-start
			results <- provider.Shutdown(t.Context())
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	var shutdownResults, repeatedResults int
	for err := range results {
		switch {
		case errors.Is(err, shutdownErr):
			shutdownResults++
		case errors.Is(err, ErrReaderShutdown):
			repeatedResults++
		default:
			t.Errorf("unexpected shutdown error: %v", err)
		}
	}
	if shutdownResults != 1 || repeatedResults != goroutines-1 {
		t.Errorf("shutdown results = (%d initial, %d repeated), want (1, %d)", shutdownResults, repeatedResults, goroutines-1)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("reader Shutdown called %d times, want 1", got)
	}
}

func TestMeterAndShutdownConcurrent(t *testing.T) {
	shutdownStarted := make(chan struct{})
	releaseShutdown := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseShutdown) }) }
	defer release()

	reader := &testReader{shutdown: func(ctx context.Context) error {
		close(shutdownStarted)
		select {
		case <-releaseShutdown:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	provider := NewMeterProvider(WithReader(reader))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	start := make(chan struct{})
	shutdownDone := make(chan error, 1)
	go func() {
		<-start
		shutdownDone <- provider.Shutdown(ctx)
	}()

	const goroutines = 16
	const callsPerWorker = 2
	meters := make(chan api.Meter, goroutines*callsPerWorker)
	var workers sync.WaitGroup
	workers.Add(goroutines)
	for range goroutines {
		go func() {
			defer workers.Done()
			<-start
			meters <- provider.Meter("concurrent")
			select {
			case <-shutdownStarted:
				meters <- provider.Meter("concurrent")
			case <-ctx.Done():
			}
		}()
	}
	workersDone := make(chan struct{})
	go func() {
		workers.Wait()
		close(workersDone)
	}()

	close(start)
	select {
	case <-shutdownStarted:
	case <-ctx.Done():
		t.Fatalf("wait for shutdown: %v", ctx.Err())
	}
	select {
	case <-workersDone:
	case <-ctx.Done():
		t.Fatalf("wait for Meter workers: %v", ctx.Err())
	}
	close(meters)

	var meterCalls int
	for meter := range meters {
		meterCalls++
		if meter == nil {
			t.Error("Meter returned nil during concurrent shutdown")
			continue
		}
		counter, err := meter.Int64Counter("requests")
		if err != nil {
			t.Errorf("create counter: %v", err)
			continue
		}
		counter.Add(ctx, 1)
	}
	if meterCalls != goroutines*callsPerWorker {
		t.Errorf("Meter called %d times, want %d", meterCalls, goroutines*callsPerWorker)
	}

	release()
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("shutdown MeterProvider: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("wait for shutdown completion: %v", ctx.Err())
	}
}

func TestObservableDuplicateDetectionSeparatesNumberKinds(t *testing.T) {
	const repeatedWarning = "Repeated observable instrument creation with callbacks."
	var logs strings.Builder
	logger := funcr.New(func(_, args string) { logs.WriteString(args) }, funcr.Options{Verbosity: 1})
	previousLogger := global.GetLogger()
	global.SetLogger(logger)
	t.Cleanup(func() { global.SetLogger(previousLogger) })

	t.Run("int does not mark float duplicate", func(t *testing.T) {
		meter := NewMeterProvider(WithReader(&testReader{})).Meter("cache-separation")
		_, err := meter.Int64ObservableGauge("usage", api.WithInt64Callback(func(context.Context, api.Int64Observer) error { return nil }))
		if err != nil {
			t.Fatalf("create int observable: %v", err)
		}
		logs.Reset()
		_, err = meter.Float64ObservableGauge("usage", api.WithFloat64Callback(func(context.Context, api.Float64Observer) error { return nil }))
		if err != nil {
			t.Fatalf("create float observable: %v", err)
		}
		if strings.Contains(logs.String(), repeatedWarning) {
			t.Error("first float observable was reported as a duplicate")
		}
	})

	t.Run("float duplicate is detected", func(t *testing.T) {
		meter := NewMeterProvider(WithReader(&testReader{})).Meter("float-duplicate")
		callback := api.WithFloat64Callback(func(context.Context, api.Float64Observer) error { return nil })
		if _, err := meter.Float64ObservableGauge("usage", callback); err != nil {
			t.Fatalf("create float observable: %v", err)
		}
		logs.Reset()
		if _, err := meter.Float64ObservableGauge("usage", callback); err != nil {
			t.Fatalf("create duplicate float observable: %v", err)
		}
		if !strings.Contains(logs.String(), repeatedWarning) {
			t.Error("duplicate float observable was not reported")
		}
	})

	t.Run("int duplicate remains detected", func(t *testing.T) {
		meter := NewMeterProvider(WithReader(&testReader{})).Meter("int-duplicate")
		callback := api.WithInt64Callback(func(context.Context, api.Int64Observer) error { return nil })
		if _, err := meter.Int64ObservableGauge("usage", callback); err != nil {
			t.Fatalf("create int observable: %v", err)
		}
		logs.Reset()
		if _, err := meter.Int64ObservableGauge("usage", callback); err != nil {
			t.Fatalf("create duplicate int observable: %v", err)
		}
		if !strings.Contains(logs.String(), repeatedWarning) {
			t.Error("duplicate int observable was not reported")
		}
	})
}

func TestCallbackRegistrationLifecycle(t *testing.T) {
	reader := NewManualReader()
	meter := NewMeterProvider(WithReader(reader)).Meter("callbacks")
	floatGauge, err := meter.Float64ObservableGauge("float.usage")
	if err != nil {
		t.Fatalf("create float gauge: %v", err)
	}
	intGauge, err := meter.Int64ObservableGauge("int.usage")
	if err != nil {
		t.Fatalf("create int gauge: %v", err)
	}

	var calls atomic.Int32
	registration, err := meter.RegisterCallback(func(_ context.Context, observer api.Observer) error {
		calls.Add(1)
		observer.ObserveFloat64(floatGauge, 1.5)
		observer.ObserveInt64(intGauge, 2)
		return nil
	}, floatGauge, intGauge)
	if err != nil {
		t.Fatalf("register callback: %v", err)
	}

	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatalf("collect registered callback: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("callback called %d times, want 1", got)
	}
	names := metricNames(data)
	for _, name := range []string{"float.usage", "int.usage"} {
		if !names[name] {
			t.Errorf("collection missing metric %q", name)
		}
	}

	if err := registration.Unregister(); err != nil {
		t.Fatalf("unregister callback: %v", err)
	}
	if err := registration.Unregister(); err != nil {
		t.Fatalf("unregister callback again: %v", err)
	}
	data = metricdata.ResourceMetrics{}
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatalf("collect after unregister: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("callback called %d times after unregister, want 1", got)
	}
	if got := len(data.ScopeMetrics); got != 0 {
		t.Errorf("collection after unregister has %d scope metrics, want 0", got)
	}
}

func TestMeterProviderShutdownPreservesReaderErrors(t *testing.T) {
	first := &readerError{name: "first reader"}
	second := errors.New("second reader")
	provider := NewMeterProvider(
		WithReader(&testReader{shutdown: func(context.Context) error { return first }}),
		WithReader(&testReader{shutdown: func(context.Context) error { return second }}),
	)

	err := provider.Shutdown(t.Context())
	if !errors.Is(err, first) {
		t.Errorf("Shutdown error %v does not contain first reader error", err)
	}
	if !errors.Is(err, second) {
		t.Errorf("Shutdown error %v does not contain second reader error", err)
	}
	var typed *readerError
	if !errors.As(err, &typed) || typed != first {
		t.Errorf("Shutdown error %v does not preserve reader error type", err)
	}
}

func TestCumulativeMetricsResetStartTimeOnRemove(t *testing.T) {
	reader := NewManualReader()
	meter := NewMeterProvider(WithReader(reader)).Meter("remove-start-time")
	counter, err := meter.Int64Counter("requests")
	if err != nil {
		t.Fatalf("create counter: %v", err)
	}
	hist, err := meter.Float64Histogram("duration")
	if err != nil {
		t.Fatalf("create histogram: %v", err)
	}

	attrs := attribute.NewSet(attribute.String("route", "/get"))
	counter.Add(t.Context(), 2, api.WithAttributeSet(attrs))
	hist.Record(t.Context(), 0.01, api.WithAttributeSet(attrs))

	var first metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &first); err != nil {
		t.Fatalf("first collect: %v", err)
	}
	firstSum := findMetricByName(t, first, "requests").Data.(metricdata.Sum[int64]).DataPoints[0]
	firstHist := findMetricByName(t, first, "duration").Data.(metricdata.Histogram[float64]).DataPoints[0]

	counter.Remove(t.Context(), api.WithAttributeSet(attrs))
	hist.Remove(t.Context(), api.WithAttributeSet(attrs))
	time.Sleep(2 * time.Millisecond)

	counter.Add(t.Context(), 3, api.WithAttributeSet(attrs))
	hist.Record(t.Context(), 0.02, api.WithAttributeSet(attrs))

	var second metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &second); err != nil {
		t.Fatalf("second collect: %v", err)
	}
	secondSum := findMetricByName(t, second, "requests").Data.(metricdata.Sum[int64]).DataPoints[0]
	secondHist := findMetricByName(t, second, "duration").Data.(metricdata.Histogram[float64]).DataPoints[0]

	if !secondSum.StartTime.After(firstSum.StartTime) {
		t.Errorf("counter StartTime did not advance after Remove: first=%v second=%v", firstSum.StartTime, secondSum.StartTime)
	}
	if secondSum.Value != 3 {
		t.Errorf("counter Value after Remove = %d, want 3", secondSum.Value)
	}
	if !secondHist.StartTime.After(firstHist.StartTime) {
		t.Errorf("histogram StartTime did not advance after Remove: first=%v second=%v", firstHist.StartTime, secondHist.StartTime)
	}
	if secondHist.Count != 1 {
		t.Errorf("histogram Count after Remove = %d, want 1", secondHist.Count)
	}
}

func TestObservableCounterOmittedSeriesResetsStartTime(t *testing.T) {
	reader := NewManualReader()
	meter := NewMeterProvider(WithReader(reader)).Meter("observable-churn")
	beforeCreate := time.Now()
	obsCounter, err := meter.Int64ObservableCounter("async_requests")
	if err != nil {
		t.Fatalf("create observable counter: %v", err)
	}

	steadyAttrs := attribute.NewSet(attribute.String("route", "/steady"))
	transientAttrs := attribute.NewSet(attribute.String("route", "/transient"))
	lateAttrs := attribute.NewSet(attribute.String("route", "/late"))
	var includeTransient atomic.Bool
	includeTransient.Store(true)
	var includeLate atomic.Bool
	var lastCallbackTime atomic.Int64

	_, err = meter.RegisterCallback(func(_ context.Context, o api.Observer) error {
		lastCallbackTime.Store(time.Now().UnixNano())
		o.ObserveInt64(obsCounter, 10, api.WithAttributeSet(steadyAttrs))
		if includeTransient.Load() {
			o.ObserveInt64(obsCounter, 5, api.WithAttributeSet(transientAttrs))
		}
		if includeLate.Load() {
			o.ObserveInt64(obsCounter, 2, api.WithAttributeSet(lateAttrs))
		}
		return nil
	}, obsCounter)
	if err != nil {
		t.Fatalf("register callback: %v", err)
	}

	findPoint := func(data metricdata.ResourceMetrics, route string) metricdata.DataPoint[int64] {
		t.Helper()
		for _, dp := range findMetricByName(t, data, "async_requests").Data.(metricdata.Sum[int64]).DataPoints {
			if val, ok := dp.Attributes.Value("route"); ok && val.AsString() == route {
				return dp
			}
		}
		t.Fatalf("route %q not found", route)
		return metricdata.DataPoint[int64]{}
	}

	time.Sleep(5 * time.Millisecond)
	var first metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &first); err != nil {
		t.Fatalf("first collect: %v", err)
	}
	firstCallback := time.Unix(0, lastCallbackTime.Load())
	firstSteady := findPoint(first, "/steady")
	firstTransient := findPoint(first, "/transient")
	if firstSteady.StartTime.Before(beforeCreate) || !firstSteady.StartTime.Before(firstCallback) {
		t.Errorf("first /steady StartTime = %v, want in [%v, %v)", firstSteady.StartTime, beforeCreate, firstCallback)
	}

	// Cycle 2 omits /transient so its cumulative start tracking is pruned.
	includeTransient.Store(false)
	var omitted metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &omitted); err != nil {
		t.Fatalf("second collect: %v", err)
	}
	omittedSteady := findPoint(omitted, "/steady")

	time.Sleep(5 * time.Millisecond)

	// Cycle 3 re-observes /transient and introduces /late; both use cycle 2's collection timestamp.
	includeTransient.Store(true)
	includeLate.Store(true)
	var third metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &third); err != nil {
		t.Fatalf("third collect: %v", err)
	}
	thirdCallback := time.Unix(0, lastCallbackTime.Load())
	thirdSteady := findPoint(third, "/steady")
	thirdTransient := findPoint(third, "/transient")
	thirdLate := findPoint(third, "/late")

	if !thirdSteady.StartTime.Equal(firstSteady.StartTime) {
		t.Errorf("steady StartTime changed after sibling omission: first=%v third=%v", firstSteady.StartTime, thirdSteady.StartTime)
	}
	if !thirdTransient.StartTime.Equal(omittedSteady.Time) {
		t.Errorf("re-observed transient StartTime = %v, want previous collection %v (first=%v, callback=%v)", thirdTransient.StartTime, omittedSteady.Time, firstTransient.StartTime, thirdCallback)
	}
	if !thirdLate.StartTime.Equal(omittedSteady.Time) {
		t.Errorf("late-arriving series StartTime = %v, want previous collection %v (callback=%v)", thirdLate.StartTime, omittedSteady.Time, thirdCallback)
	}
}

func TestObservableGaugeLifecycleStartTime(t *testing.T) {
	setupGauge := func(t *testing.T, reader Reader) (func() metricdata.ResourceMetrics, *atomic.Bool, *atomic.Bool, time.Time, *atomic.Int64) {
		t.Helper()
		meter := NewMeterProvider(WithReader(reader)).Meter("observable-gauge-lifecycle")
		beforeCreate := time.Now()
		obsGauge, err := meter.Int64ObservableGauge("async_gauge")
		if err != nil {
			t.Fatalf("create observable gauge: %v", err)
		}

		steadyAttrs := attribute.NewSet(attribute.String("route", "/steady"))
		transientAttrs := attribute.NewSet(attribute.String("route", "/transient"))
		lateAttrs := attribute.NewSet(attribute.String("route", "/late"))
		includeTransient := &atomic.Bool{}
		includeTransient.Store(true)
		includeLate := &atomic.Bool{}
		lastCallbackTime := &atomic.Int64{}

		_, err = meter.RegisterCallback(func(_ context.Context, o api.Observer) error {
			lastCallbackTime.Store(time.Now().UnixNano())
			o.ObserveInt64(obsGauge, 10, api.WithAttributeSet(steadyAttrs))
			if includeTransient.Load() {
				o.ObserveInt64(obsGauge, 5, api.WithAttributeSet(transientAttrs))
			}
			if includeLate.Load() {
				o.ObserveInt64(obsGauge, 2, api.WithAttributeSet(lateAttrs))
			}
			return nil
		}, obsGauge)
		if err != nil {
			t.Fatalf("register callback: %v", err)
		}

		collect := func() metricdata.ResourceMetrics {
			t.Helper()
			var rm metricdata.ResourceMetrics
			if err := reader.(*ManualReader).Collect(t.Context(), &rm); err != nil {
				t.Fatalf("collect: %v", err)
			}
			return rm
		}
		return collect, includeTransient, includeLate, beforeCreate, lastCallbackTime
	}

	findPoint := func(t *testing.T, data metricdata.ResourceMetrics, route string) metricdata.DataPoint[int64] {
		t.Helper()
		for _, dp := range findMetricByName(t, data, "async_gauge").Data.(metricdata.Gauge[int64]).DataPoints {
			if val, ok := dp.Attributes.Value("route"); ok && val.AsString() == route {
				return dp
			}
		}
		t.Fatalf("route %q not found", route)
		return metricdata.DataPoint[int64]{}
	}

	t.Run("Cumulative", func(t *testing.T) {
		collect, includeTransient, includeLate, beforeCreate, lastCallbackTime := setupGauge(t, NewManualReader())

		time.Sleep(5 * time.Millisecond)
		first := collect()
		firstCallback := time.Unix(0, lastCallbackTime.Load())
		firstSteady := findPoint(t, first, "/steady")
		firstTransient := findPoint(t, first, "/transient")
		if firstSteady.StartTime.Before(beforeCreate) || !firstSteady.StartTime.Before(firstCallback) {
			t.Errorf("first /steady StartTime = %v, want in [%v, %v)", firstSteady.StartTime, beforeCreate, firstCallback)
		}
		if !firstTransient.StartTime.Equal(firstSteady.StartTime) {
			t.Errorf("first /transient StartTime = %v, want %v", firstTransient.StartTime, firstSteady.StartTime)
		}

		// Cycle 2 omits /transient so its start time is discarded.
		includeTransient.Store(false)
		time.Sleep(2 * time.Millisecond)
		omitted := collect()
		omittedSteady := findPoint(t, omitted, "/steady")
		if !omittedSteady.StartTime.Equal(firstSteady.StartTime) {
			t.Errorf("cycle 2 /steady StartTime = %v, want %v", omittedSteady.StartTime, firstSteady.StartTime)
		}

		// Cycle 3 re-observes /transient and introduces /late; both use cycle 2's collection timestamp.
		time.Sleep(5 * time.Millisecond)
		includeTransient.Store(true)
		includeLate.Store(true)
		third := collect()
		thirdSteady := findPoint(t, third, "/steady")
		thirdTransient := findPoint(t, third, "/transient")
		thirdLate := findPoint(t, third, "/late")

		if !thirdSteady.StartTime.Equal(firstSteady.StartTime) {
			t.Errorf("retained /steady StartTime changed: first=%v third=%v", firstSteady.StartTime, thirdSteady.StartTime)
		}
		if !thirdTransient.StartTime.Equal(omittedSteady.Time) {
			t.Errorf("re-observed /transient StartTime = %v, want previous collection %v", thirdTransient.StartTime, omittedSteady.Time)
		}
		if !thirdLate.StartTime.Equal(omittedSteady.Time) {
			t.Errorf("late /late StartTime = %v, want previous collection %v", thirdLate.StartTime, omittedSteady.Time)
		}
	})

	t.Run("Delta", func(t *testing.T) {
		reader := NewManualReader(WithTemporalitySelector(func(InstrumentKind) metricdata.Temporality {
			return metricdata.DeltaTemporality
		}))
		collect, includeTransient, includeLate, beforeCreate, lastCallbackTime := setupGauge(t, reader)

		time.Sleep(5 * time.Millisecond)
		first := collect()
		firstCallback := time.Unix(0, lastCallbackTime.Load())
		firstSteady := findPoint(t, first, "/steady")
		firstTransient := findPoint(t, first, "/transient")
		if firstSteady.StartTime.Before(beforeCreate) || !firstSteady.StartTime.Before(firstCallback) {
			t.Errorf("cycle 1 /steady StartTime = %v, want in [%v, %v)", firstSteady.StartTime, beforeCreate, firstCallback)
		}
		if !firstTransient.StartTime.Equal(firstSteady.StartTime) {
			t.Errorf("cycle 1 /transient StartTime = %v, want %v", firstTransient.StartTime, firstSteady.StartTime)
		}

		// Cycle 2 omits /transient; retained /steady advances start to cycle 1 collection time.
		includeTransient.Store(false)
		time.Sleep(2 * time.Millisecond)
		second := collect()
		secondSteady := findPoint(t, second, "/steady")
		if !secondSteady.StartTime.Equal(firstSteady.Time) {
			t.Errorf("cycle 2 /steady StartTime = %v, want cycle 1 collection %v", secondSteady.StartTime, firstSteady.Time)
		}

		// Cycle 3 re-observes /transient and introduces /late; all points start at cycle 2 collection time.
		time.Sleep(5 * time.Millisecond)
		includeTransient.Store(true)
		includeLate.Store(true)
		third := collect()
		thirdSteady := findPoint(t, third, "/steady")
		thirdTransient := findPoint(t, third, "/transient")
		thirdLate := findPoint(t, third, "/late")

		for name, dp := range map[string]metricdata.DataPoint[int64]{
			"/steady":    thirdSteady,
			"/transient": thirdTransient,
			"/late":      thirdLate,
		} {
			if !dp.StartTime.Equal(secondSteady.Time) {
				t.Errorf("cycle 3 %s StartTime = %v, want cycle 2 collection %v", name, dp.StartTime, secondSteady.Time)
			}
		}
	})
}

func findMetricByName(t *testing.T, data metricdata.ResourceMetrics, name string) metricdata.Metrics {
	t.Helper()
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == name {
				return m
			}
		}
	}
	t.Fatalf("metric %q not found", name)
	return metricdata.Metrics{}
}

func metricNames(data metricdata.ResourceMetrics) map[string]bool {
	names := make(map[string]bool)
	for _, scope := range data.ScopeMetrics {
		for _, metric := range scope.Metrics {
			names[metric.Name] = true
		}
	}
	return names
}
