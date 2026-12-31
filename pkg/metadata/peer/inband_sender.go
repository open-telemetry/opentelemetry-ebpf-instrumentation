// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package peer // import "go.opentelemetry.io/obi/pkg/metadata/peer"

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/obi/pkg/buildinfo"
)

// inBandTarget is a caller service and a destination it called.
type inBandTarget struct {
	Caller      Service
	Destination Endpoint
}

type inBandSchedule struct {
	// path is empty when the caller identity can't be sent.
	path     string
	expires  time.Time
	nextSend time.Time
}

type inBandMessage struct {
	Destination Endpoint
	Path        string
}

// inBandSender periodically sends the identity of local callers to the HTTP destinations they call.
type inBandSender struct {
	mu          sync.Mutex
	interval    time.Duration
	ttl         time.Duration
	maxEntries  int
	concurrency int
	targets     map[inBandTarget]inBandSchedule
	client      *http.Client
	userAgent   string
}

func newInBandSender(cfg *MetadataConfig) *inBandSender {
	return &inBandSender{
		interval:    cfg.InBand.Interval,
		ttl:         cfg.CallerTTL,
		maxEntries:  cfg.MaxCallerEntries,
		concurrency: cfg.MaxConcurrent,
		targets:     map[inBandTarget]inBandSchedule{},
		client: &http.Client{
			// A zero transport uses no proxy: messages must follow the network path of the caller.
			Transport: &http.Transport{DisableKeepAlives: true},
			Timeout:   cfg.RequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		userAgent: "obi-peer-metadata/" + buildinfo.Version,
	}
}

// observe registers a call, so its caller identity is sent to the destination while calls continue.
func (s *inBandSender) observe(caller Service, destination Endpoint, now time.Time) {
	if caller.Name == "" {
		return
	}

	target := inBandTarget{Caller: Service{Name: caller.Name, Namespace: caller.Namespace}, Destination: destination}

	s.mu.Lock()
	defer s.mu.Unlock()

	schedule, exists := s.targets[target]
	if !exists {
		if len(s.targets) >= s.maxEntries {
			return
		}

		path, ok := inBandPath(target.Caller)
		if !ok {
			slog.Debug("caller identity can't be sent in-band", "service", caller.Name, "namespace", caller.Namespace)
		}

		schedule = inBandSchedule{path: path, nextSend: now}
	}

	schedule.expires = now.Add(s.ttl)
	s.targets[target] = schedule
}

// due returns the messages to send now, scheduling their next sending, and drops inactive targets.
func (s *inBandSender) due(now time.Time) []inBandMessage {
	s.mu.Lock()
	defer s.mu.Unlock()

	var messages []inBandMessage
	for target, schedule := range s.targets {
		if !schedule.expires.After(now) {
			delete(s.targets, target)
			continue
		}

		if schedule.path == "" || schedule.nextSend.After(now) {
			continue
		}

		messages = append(messages, inBandMessage{Destination: target.Destination, Path: schedule.path})
		schedule.nextSend = now.Add(s.interval)
		s.targets[target] = schedule
	}

	return messages
}

func (s *inBandSender) run(ctx context.Context) {
	ticker := time.NewTicker(max(time.Millisecond, min(time.Second, s.interval/4)))
	defer ticker.Stop()

	var sending sync.WaitGroup
	defer sending.Wait()

	slots := make(chan struct{}, s.concurrency)
	for {
		for _, message := range s.due(time.Now()) {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}

			sending.Go(func() {
				defer func() { <-slots }()
				s.send(ctx, message)
			})
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// send ignores the response: the receiving agent reads the message from the captured request.
func (s *inBandSender) send(ctx context.Context, message inBandMessage) {
	target := url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(message.Destination.IP, strconv.Itoa(message.Destination.Port)),
		Path:   message.Path,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		slog.Debug("can't create in-band peer metadata request", "url", target.String(), "error", err)
		return
	}
	req.Header.Set("User-Agent", s.userAgent)

	resp, err := s.client.Do(req)
	if err != nil {
		slog.Debug("in-band peer metadata request failed", "url", target.String(), "error", err)
		return
	}
	resp.Body.Close()
}
