// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package peer // import "go.opentelemetry.io/obi/pkg/metadata/peer"

import (
	"strings"
	"sync"
	"time"
)

const (
	inBandPathPrefix = "/obi-exchange/v1/"
	// Go servers capture at most k_path_max_len path bytes (bpf/common/common.h).
	inBandMaxPathLen = 100
)

// inBandPath encodes a caller identity as a request path, or reports that it can't be sent
// because it doesn't fit the server-side capture limits.
func inBandPath(service Service) (string, bool) {
	if !inBandSegment(service.Name) || service.Namespace != "" && !inBandSegment(service.Namespace) {
		return "", false
	}

	path := inBandPathPrefix + service.Name
	if service.Namespace != "" {
		path += "/" + service.Namespace
	}

	return path, len(path) <= inBandMaxPathLen
}

func isInBandPath(path string) bool {
	return strings.HasPrefix(path, inBandPathPrefix)
}

func parseInBandPath(path string) (Service, bool) {
	segments, ok := strings.CutPrefix(path, inBandPathPrefix)
	if !ok {
		return Service{}, false
	}

	name, namespace, hasNamespace := strings.Cut(segments, "/")
	if !inBandSegment(name) || hasNamespace && !inBandSegment(namespace) {
		return Service{}, false
	}

	return Service{Name: name, Namespace: namespace}, true
}

// inBandSegment accepts only URL unreserved characters. Go servers report the decoded path
// and other servers the raw one, so percent-encoded identities would be read differently.
func inBandSegment(segment string) bool {
	if segment == "" {
		return false
	}

	for _, c := range []byte(segment) {
		unreserved := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !unreserved {
			return false
		}
	}

	return true
}

// inBandCaller identifies the connections a caller identity applies to, as observed by the receiver.
type inBandCaller struct {
	Peer        string
	Destination Endpoint
}

// inBandCallers keeps the caller identities received through in-band messages.
type inBandCallers struct {
	mu             sync.Mutex
	ttl            time.Duration
	maxEntries     int
	count          int
	ambiguousUntil time.Time
	callers        map[inBandCaller]map[Service]time.Time
}

func newInBandCallers(cfg *MetadataConfig) *inBandCallers {
	return &inBandCallers{
		ttl:        cfg.CallerTTL,
		maxEntries: cfg.MaxCallerEntries,
		callers:    map[inBandCaller]map[Service]time.Time{},
	}
}

func (c *inBandCallers) observe(caller inBandCaller, service Service, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	services := c.callers[caller]
	if _, exists := services[service]; !exists {
		if c.count >= c.maxEntries {
			// A dropped caller must not make a partially observed set look unique.
			c.ambiguousUntil = now.Add(c.ttl)
			return
		}

		if services == nil {
			services = map[Service]time.Time{}
			c.callers[caller] = services
		}

		c.count++
	}

	services[service] = now.Add(c.ttl)
}

// service returns the unique unexpired identity of a caller, or none when it's unknown or ambiguous.
func (c *inBandCallers) service(caller inBandCaller, now time.Time) Service {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.ambiguousUntil.After(now) {
		return Service{}
	}

	var selected Service
	for service, expires := range c.callers[caller] {
		if !expires.After(now) {
			continue
		}

		var matches bool
		selected, matches = selected.merge(service)
		if !matches {
			return Service{}
		}
	}

	return selected
}

func (c *inBandCallers) expire(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for caller, services := range c.callers {
		for service, expires := range services {
			if !expires.After(now) {
				delete(services, service)
				c.count--
			}
		}

		if len(services) == 0 {
			delete(c.callers, caller)
		}
	}
}
