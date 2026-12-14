// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/connector"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

type NativeHistogramConfig struct {
	BucketFactor     float64
	MaxBucketNumber  uint32
	MinResetDuration time.Duration
}

type PrometheusConfig struct {
	Port            int
	Path            string
	TTL             time.Duration
	Buckets         export.Buckets
	NativeHistogram NativeHistogramConfig
}

func (p *PrometheusConfig) EndpointEnabled() bool { return p.Port != 0 }

// StatsPrometheusConfig configures the stats exporter and its metric attributes.
type StatsPrometheusConfig struct {
	Config      *PrometheusConfig
	SelectorCfg *attributes.SelectorConfig
	CommonCfg   *perapp.GlobalMetricsConfig
	// DstNamesPerSource bounds the dst.name values of each source. Zero means no limit.
	DstNamesPerSource int
}

// Enabled returns whether the node needs to be activated
func (p StatsPrometheusConfig) Enabled() bool {
	return p.Config != nil && p.Config.EndpointEnabled() && p.CommonCfg.Features.StatMetrics()
}

type StatsReporter struct {
	cfg *PrometheusConfig

	tcpRtt                   *Expirer[prometheus.Histogram]
	tcpFailedConnections     *Expirer[prometheus.Counter]
	tcpRetransmits           *Expirer[prometheus.Counter]
	tcpIo                    *Expirer[prometheus.Counter]
	tcpSuccessfulConnections *Expirer[prometheus.Counter]
	tcpResets                *Expirer[prometheus.Counter]

	promConnect *connector.PrometheusManager

	tcpRttAttrs                   []attributes.Field[*ebpf.Record, string]
	tcpFailedConnectionsAttrs     []attributes.Field[*ebpf.Record, string]
	tcpRetransmitsAttrs           []attributes.Field[*ebpf.Record, string]
	tcpIoAttrs                    []attributes.Field[*ebpf.Record, string]
	tcpSuccessfulConnectionsAttrs []attributes.Field[*ebpf.Record, string]
	tcpResetsAttrs                []attributes.Field[*ebpf.Record, string]

	dstNames *dstlimit.Limiter[ebpf.Record]

	input iter.Seq[[]*ebpf.Record]
}

// StatsPrometheusEndpoint consumes full-width pipeline records.
func StatsPrometheusEndpoint(
	ctxInfo *global.ContextInfo,
	cfg *StatsPrometheusConfig,
	input *msg.Queue[[]*ebpf.Record],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled() {
			// This node is not going to be instantiated. Let the swarm library just ignore it.
			return swarm.EmptyRunFunc()
		}
		reporter, err := NewStatsReporter(ctxInfo, cfg, ebpf.RecordBatches(input.Subscribe(msg.SubscriberName("prom.StatsReporterInput"))))
		if err != nil {
			return nil, err
		}
		return reporter.ReportMetrics, nil
	}
}

func NewStatsReporter(
	ctxInfo *global.ContextInfo,
	cfg *StatsPrometheusConfig,
	input iter.Seq[[]*ebpf.Record],
) (*StatsReporter, error) {
	group := ctxInfo.MetricAttributeGroups
	// this property can't be set inside the ConfiguredGroups function, otherwise the
	// OTEL exporter would report also some prometheus-exclusive attributes
	group.Add(attributes.GroupPrometheus)

	provider, err := attributes.NewAttrSelector(group, cfg.SelectorCfg)
	if err != nil {
		return nil, fmt.Errorf("stats Prometheus exporter attributes enable: %w", err)
	}

	// If service name is not explicitly set, we take the service name as set by the
	// executable inspector
	mr := &StatsReporter{
		cfg:         cfg.Config,
		promConnect: ctxInfo.Prometheus,
		dstNames: dstlimit.New(cfg.DstNamesPerSource, cfg.Config.TTL,
			func(s *ebpf.Record) *pipe.CommonAttrs { return &s.CommonAttrs }, timeNow),
	}

	var register []prometheus.Collector
	log := slog.With("component", "prom.StatsEndpoint")
	if cfg.CommonCfg.Features.StatsTCPRtt() {
		log.Debug("registering stat tcp rtt metric")

		mr.tcpRttAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPRtt))

		mr.tcpRtt = NewExpirer[prometheus.Histogram](prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:                            attributes.StatTCPRtt.Prom,
			Help:                            "measures the smoothed TCP RTT as calculated by the kernel in seconds",
			Buckets:                         cfg.Config.Buckets.StatTCPRttHistogram,
			NativeHistogramBucketFactor:     cfg.Config.NativeHistogram.BucketFactor,
			NativeHistogramMaxBucketNumber:  cfg.Config.NativeHistogram.MaxBucketNumber,
			NativeHistogramMinResetDuration: cfg.Config.NativeHistogram.MinResetDuration,
		}, LabelNames(mr.tcpRttAttrs)).MetricVec, timeNow, cfg.Config.TTL)
		register = append(register, mr.tcpRtt)
	}

	if cfg.CommonCfg.Features.StatsTCPRetransmits() {
		log.Debug("registering stat tcp retransmits metric")

		mr.tcpRetransmitsAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPRetransmits))

		mr.tcpRetransmits = NewExpirer[prometheus.Counter](prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: attributes.StatTCPRetransmits.Prom,
			Help: "counts the TCP retransmits between 2 endpoints",
		}, LabelNames(mr.tcpRetransmitsAttrs)).MetricVec, timeNow, cfg.Config.TTL)

		register = append(register, mr.tcpRetransmits)
	}

	if cfg.CommonCfg.Features.StatsTCPIo() {
		log.Debug("registering stat tcp io metric")

		mr.tcpIoAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPIo))

		mr.tcpIo = NewExpirer[prometheus.Counter](prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: attributes.StatTCPIo.Prom,
			Help: "count bytes transferred at the socket layer",
		}, LabelNames(mr.tcpIoAttrs)).MetricVec, timeNow, cfg.Config.TTL)

		register = append(register, mr.tcpIo)
	}

	if cfg.CommonCfg.Features.StatsTCPFailedConnections() {
		log.Debug("registering stat tcp failed connections metric")

		mr.tcpFailedConnectionsAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPFailedConnections))

		mr.tcpFailedConnections = NewExpirer[prometheus.Counter](prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: attributes.StatTCPFailedConnections.Prom,
			Help: "counts the TCP failed connections between 2 endpoints",
		}, LabelNames(mr.tcpFailedConnectionsAttrs)).MetricVec, timeNow, cfg.Config.TTL)

		register = append(register, mr.tcpFailedConnections)
	}

	if cfg.CommonCfg.Features.StatsTCPSuccessfulConnections() {
		log.Debug("registering stat tcp successful connections metric")

		mr.tcpSuccessfulConnectionsAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPSuccessfulConnections))

		mr.tcpSuccessfulConnections = NewExpirer[prometheus.Counter](prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: attributes.StatTCPSuccessfulConnections.Prom,
			Help: "counts the TCP successful connections between 2 endpoints",
		}, LabelNames(mr.tcpSuccessfulConnectionsAttrs)).MetricVec, timeNow, cfg.Config.TTL)

		register = append(register, mr.tcpSuccessfulConnections)
	}

	if cfg.CommonCfg.Features.StatsTCPResets() {
		log.Debug("registering stat tcp resets metric")

		mr.tcpResetsAttrs = attributes.PrometheusGetters(
			ebpf.RecordStringGetters,
			provider.For(attributes.StatTCPResets))

		mr.tcpResets = NewExpirer[prometheus.Counter](prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: attributes.StatTCPResets.Prom,
			Help: "counts the TCP RST segments sent or received outside connection establishment",
		}, LabelNames(mr.tcpResetsAttrs)).MetricVec, timeNow, cfg.Config.TTL)

		register = append(register, mr.tcpResets)
	}

	mr.promConnect.Register(cfg.Config.Port, cfg.Config.Path, register...)

	mr.input = input
	return mr, nil
}

func (r *StatsReporter) ReportMetrics(ctx context.Context) {
	go r.promConnect.StartHTTP(ctx)
	r.collectMetrics(ctx)
}

func (r *StatsReporter) collectMetrics(_ context.Context) {
	for stats := range r.input {
		r.dstNames.Export(stats, func(stat *ebpf.Record) bool {
			reported := r.observeTCPRtt(stat)
			reported = r.observeTCPFailedConnections(stat) || reported
			reported = r.observeTCPSuccessfulConnections(stat) || reported
			reported = r.observeTCPRetransmits(stat) || reported
			reported = r.observeTCPIo(stat) || reported
			return r.observeTCPResets(stat) || reported
		})
	}
}

func (r *StatsReporter) observeTCPRtt(stat *ebpf.Record) bool {
	if r.tcpRtt == nil || stat.TCPRtt == nil {
		return false
	}
	r.tcpRtt.WithLabelValues(LabelValues(stat, r.tcpRttAttrs)...).
		Metric.Observe(float64(stat.TCPRtt.SrttUs) / 1_000_000.0)
	return ReportsDstName(r.tcpRttAttrs)
}

func (r *StatsReporter) observeTCPFailedConnections(stat *ebpf.Record) bool {
	if r.tcpFailedConnections == nil || stat.TCPFailedConnection == nil {
		return false
	}
	r.tcpFailedConnections.WithLabelValues(LabelValues(stat, r.tcpFailedConnectionsAttrs)...).
		Metric.Add(1)
	return ReportsDstName(r.tcpFailedConnectionsAttrs)
}

func (r *StatsReporter) observeTCPSuccessfulConnections(stat *ebpf.Record) bool {
	if r.tcpSuccessfulConnections == nil || stat.TCPSuccessfulConnection == nil {
		return false
	}
	r.tcpSuccessfulConnections.WithLabelValues(LabelValues(stat, r.tcpSuccessfulConnectionsAttrs)...).
		Metric.Add(1)
	return ReportsDstName(r.tcpSuccessfulConnectionsAttrs)
}

func (r *StatsReporter) observeTCPRetransmits(stat *ebpf.Record) bool {
	if r.tcpRetransmits == nil || !stat.TCPRetransmit {
		return false
	}
	r.tcpRetransmits.WithLabelValues(LabelValues(stat, r.tcpRetransmitsAttrs)...).
		Metric.Add(1)
	return ReportsDstName(r.tcpRetransmitsAttrs)
}

func (r *StatsReporter) observeTCPIo(stat *ebpf.Record) bool {
	if r.tcpIo == nil || stat.TCPIo == nil {
		return false
	}
	r.tcpIo.WithLabelValues(LabelValues(stat, r.tcpIoAttrs)...).
		Metric.Add(float64(stat.TCPIo.Bytes))
	return ReportsDstName(r.tcpIoAttrs)
}

func (r *StatsReporter) observeTCPResets(stat *ebpf.Record) bool {
	if r.tcpResets == nil || stat.TCPReset == nil {
		return false
	}
	r.tcpResets.WithLabelValues(LabelValues(stat, r.tcpResetsAttrs)...).
		Metric.Add(1)
	return ReportsDstName(r.tcpResetsAttrs)
}
