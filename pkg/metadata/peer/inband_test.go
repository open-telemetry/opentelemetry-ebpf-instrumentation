// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

func TestInBandPath(t *testing.T) {
	for _, test := range []struct {
		name    string
		service Service
		path    string
		ok      bool
	}{
		{name: "name and namespace", service: Service{Name: "client-a", Namespace: "shop"}, path: "/obi-exchange/v1/client-a/shop", ok: true},
		{name: "empty namespace", service: Service{Name: "client-a"}, path: "/obi-exchange/v1/client-a", ok: true},
		{name: "unreserved characters", service: Service{Name: "A.b_c~1", Namespace: "x-Y"}, path: "/obi-exchange/v1/A.b_c~1/x-Y", ok: true},
		{name: "empty name", service: Service{Namespace: "shop"}},
		{name: "slash in name", service: Service{Name: "client/a"}},
		{name: "space in namespace", service: Service{Name: "client", Namespace: "my shop"}},
		{name: "percent in name", service: Service{Name: "client%41"}},
		{name: "longest path", service: Service{Name: strings.Repeat("a", inBandMaxPathLen-len(inBandPathPrefix))}, path: inBandPathPrefix + strings.Repeat("a", inBandMaxPathLen-len(inBandPathPrefix)), ok: true},
		{name: "too long", service: Service{Name: strings.Repeat("a", inBandMaxPathLen-len(inBandPathPrefix)+1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, ok := inBandPath(test.service)
			require.Equal(t, test.ok, ok)
			if !ok {
				return
			}

			require.Equal(t, test.path, path)
			require.True(t, isInBandPath(path))
			parsed, ok := parseInBandPath(path)
			require.True(t, ok)
			require.Equal(t, test.service, parsed)
		})
	}
}

func TestParseInBandPath(t *testing.T) {
	for _, path := range []string{
		"/obi-exchange/v1/",
		"/obi-exchange/v1//shop",
		"/obi-exchange/v1/client/shop/extra",
		"/obi-exchange/v1/client/",
		"/obi-exchange/v1/client%20a",
		"/obi-exchange/v1/client?namespace=shop",
		"/obi-exchange/v2/client",
		"/client",
	} {
		t.Run(path, func(t *testing.T) {
			_, ok := parseInBandPath(path)
			require.False(t, ok)
		})
	}

	require.True(t, isInBandPath("/obi-exchange/v1/client/shop/extra"), "malformed messages are still messages")
	require.False(t, isInBandPath("/obi-exchange/v2/client"))
}

func TestInBandCallers(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxCallerEntries = 3
	callers := newInBandCallers(&cfg)
	now := time.Now()
	caller := inBandCaller{Peer: "10.1.0.2", Destination: Endpoint{IP: "10.1.0.1", Port: 8080}}
	clientA := Service{Name: "client-a", Namespace: "shop"}

	require.Empty(t, callers.service(caller, now))
	callers.observe(caller, clientA, now)
	require.Equal(t, clientA, callers.service(caller, now))
	require.Empty(t, callers.service(inBandCaller{Peer: "10.1.0.3", Destination: caller.Destination}, now), "other remote addresses are unknown")
	require.Empty(t, callers.service(inBandCaller{Peer: caller.Peer, Destination: Endpoint{IP: "10.1.0.1", Port: 9090}}, now), "other destinations are unknown")

	callers.observe(caller, Service{Name: "batch-job", Namespace: "shop"}, now)
	require.Empty(t, callers.service(caller, now), "several services from one address are ambiguous")

	later := now.Add(cfg.CallerTTL / 2)
	callers.observe(caller, clientA, later)
	require.Equal(t, clientA, callers.service(caller, now.Add(cfg.CallerTTL)), "the other service expired")
	callers.expire(now.Add(cfg.CallerTTL))
	require.Equal(t, 1, callers.count)
	callers.expire(later.Add(cfg.CallerTTL))
	require.Zero(t, callers.count)
	require.Empty(t, callers.callers)

	t.Run("overflow", func(t *testing.T) {
		for port := range cfg.MaxCallerEntries {
			callers.observe(inBandCaller{Peer: "10.1.0.2", Destination: Endpoint{IP: "10.1.0.1", Port: port + 1}}, clientA, now)
		}
		first := inBandCaller{Peer: "10.1.0.2", Destination: Endpoint{IP: "10.1.0.1", Port: 1}}
		require.Equal(t, clientA, callers.service(first, now))

		callers.observe(caller, clientA, now)
		require.Empty(t, callers.service(first, now), "a dropped caller makes every caller ambiguous")
		require.Equal(t, cfg.MaxCallerEntries, callers.count)
	})
}

func TestInBandSenderSchedule(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxCallerEntries = 2
	sender := newInBandSender(&cfg)
	now := time.Now()
	destination := Endpoint{IP: "10.1.0.2", Port: 8080}
	clientA := Service{Name: "client-a", Namespace: "shop", ServiceGraph: true}

	sender.observe(clientA, destination, now)
	sender.observe(clientA, destination, now)
	require.Equal(t, []inBandMessage{{Destination: destination, Path: "/obi-exchange/v1/client-a/shop"}}, sender.due(now),
		"new targets are sent immediately, once")
	require.Empty(t, sender.due(now.Add(cfg.InBand.Interval-time.Millisecond)))
	require.Len(t, sender.due(now.Add(cfg.InBand.Interval)), 1)

	require.Empty(t, sender.due(now.Add(cfg.CallerTTL)), "targets expire when calls stop")
	require.Empty(t, sender.targets)

	sender.observe(Service{}, destination, now)
	require.Empty(t, sender.targets, "unnamed callers are not tracked")

	sender.observe(Service{Name: "client a"}, destination, now)
	require.Empty(t, sender.due(now), "identities that can't be encoded are not sent")
	sender.observe(clientA, destination, now)
	sender.observe(clientA, Endpoint{IP: "10.1.0.3", Port: 8080}, now)
	require.Len(t, sender.targets, cfg.MaxCallerEntries, "targets are bounded")
}

func TestInBandSenderSends(t *testing.T) {
	type received struct{ path, userAgent, connection string }
	requests := make(chan received, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- received{path: r.URL.Path, userAgent: r.UserAgent(), connection: r.Header.Get("Connection")}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(address.Port())
	require.NoError(t, err)

	cfg := DefaultConfig()
	cfg.InBand.Interval = time.Hour
	sender := newInBandSender(&cfg)
	sender.observe(Service{Name: "client-a", Namespace: "shop"}, Endpoint{IP: address.Hostname(), Port: port}, time.Now())

	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	workers.Go(func() { sender.run(ctx) })
	t.Cleanup(func() { cancel(); workers.Wait() })

	select {
	case message := <-requests:
		require.Equal(t, "/obi-exchange/v1/client-a/shop", message.path)
		require.True(t, strings.HasPrefix(message.userAgent, "obi-peer-metadata/"), message.userAgent)
		require.Equal(t, "close", message.connection)
	case <-time.After(5 * time.Second):
		t.Fatal("in-band message was not sent")
	}
}

func newInBandTestAgent(t *testing.T, cfg MetadataConfig) *Agent {
	cfg.InBand.Enabled = true
	network, err := makeNetwork([]netip.Addr{netip.MustParseAddr("10.1.0.1")}, []string{"10.1.0.0/16"})
	require.NoError(t, err)
	agent, _ := newTestAgent(cfg, "local-host", network)
	agent.inBandCallers = newInBandCallers(&agent.cfg)
	agent.inBandSender = newInBandSender(&agent.cfg)
	return agent
}

func TestDecorateReceivesInBandMessages(t *testing.T) {
	agent := newInBandTestAgent(t, DefaultConfig())
	now := time.Now()
	message := request.Span{
		Type: request.EventTypeHTTP, Method: http.MethodGet, Path: "/obi-exchange/v1/client-a/shop",
		Peer: "10.1.0.2", Host: "10.1.0.1", HostPort: 8080,
	}
	agent.Decorate(&message, now)
	require.True(t, request.IgnoreMetrics(&message), "messages are not exported")
	require.True(t, request.IgnoreTraces(&message), "messages are not exported")

	served := request.Span{Type: request.EventTypeHTTP, Path: "/orders", Peer: "10.1.0.2", Host: "10.1.0.1", HostPort: 8080, PeerName: "10.1.0.2"}
	agent.Decorate(&served, now)
	require.Equal(t, "client-a", served.PeerName)
	require.Equal(t, "shop", served.OtherNamespace)
	require.False(t, request.IgnoreMetrics(&served))

	otherPort := request.Span{Type: request.EventTypeHTTP, Path: "/orders", Peer: "10.1.0.2", Host: "10.1.0.1", HostPort: 9090, PeerName: "10.1.0.2"}
	agent.Decorate(&otherPort, now)
	require.Equal(t, "10.1.0.2", otherPort.PeerName, "identities apply to the destination of the message only")

	mapped := request.Span{Type: request.EventTypeHTTP, Path: "/orders", Peer: "::ffff:10.1.0.2", Host: "10.1.0.1", HostPort: 8080}
	agent.Decorate(&mapped, now)
	require.Equal(t, "client-a", mapped.PeerName, "IPv4-mapped addresses match their IPv4 address")

	expired := request.Span{Type: request.EventTypeHTTP, Path: "/orders", Peer: "10.1.0.2", Host: "10.1.0.1", HostPort: 8080, PeerName: "10.1.0.2"}
	agent.Decorate(&expired, now.Add(agent.cfg.CallerTTL))
	require.Equal(t, "10.1.0.2", expired.PeerName)

	for _, test := range []struct {
		name string
		peer string
		path string
	}{
		{name: "malformed", peer: "10.1.0.3", path: "/obi-exchange/v1/client a"},
		{name: "outside peer_cidrs", peer: "192.168.0.2", path: "/obi-exchange/v1/client-a/shop"},
		{name: "local address", peer: "10.1.0.1", path: "/obi-exchange/v1/client-a/shop"},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := request.Span{Type: request.EventTypeHTTP, Path: test.path, Peer: test.peer, Host: "10.1.0.1", HostPort: 8081}
			agent.Decorate(&message, now)
			require.True(t, request.IgnoreMetrics(&message))
			require.True(t, request.IgnoreTraces(&message))
			require.Empty(t, agent.inBandCallers.service(inBandCaller{Peer: test.peer, Destination: Endpoint{IP: "10.1.0.1", Port: 8081}}, now))
		})
	}
}

func TestDecorateIgnoresInBandMessagesWhenDisabled(t *testing.T) {
	network, err := makeNetwork([]netip.Addr{netip.MustParseAddr("10.1.0.1")}, []string{"10.1.0.0/16"})
	require.NoError(t, err)
	agent, _ := newTestAgent(DefaultConfig(), "local-host", network)
	message := request.Span{Type: request.EventTypeHTTP, Path: "/obi-exchange/v1/client-a/shop", Peer: "10.1.0.2", Host: "10.1.0.1", HostPort: 8080}
	agent.Decorate(&message, time.Now())
	require.False(t, request.IgnoreMetrics(&message), "without in-band messages, the request is an ordinary request")
	require.False(t, request.IgnoreTraces(&message))
	require.Empty(t, message.PeerName)

	client := request.Span{Type: request.EventTypeHTTPClient, Host: "10.1.0.2", HostPort: 8080, Service: svc.Attrs{UID: svc.UID{Name: "client-a"}}}
	agent.Decorate(&client, time.Now())
	require.Nil(t, agent.inBandSender)
}

func TestDecorateSchedulesInBandMessages(t *testing.T) {
	agent := newInBandTestAgent(t, DefaultConfig())
	now := time.Now()
	clientA := svc.Attrs{UID: svc.UID{Name: "client-a", Namespace: "shop"}}

	for _, span := range []request.Span{
		{Type: request.EventTypeHTTPClient, Host: "10.1.0.2", HostPort: 8080, Service: clientA},
		{Type: request.EventTypeHTTPClient, Host: "10.1.0.1", HostPort: 8081, Service: clientA},
		{Type: request.EventTypeHTTPClient, Host: "192.168.0.2", HostPort: 8080, Service: clientA},
		{Type: request.EventTypeGRPCClient, Host: "10.1.0.3", HostPort: 8080, Service: clientA},
		{Type: request.EventTypeHTTP, Peer: "10.1.0.4", Host: "10.1.0.1", HostPort: 8080, Service: clientA},
	} {
		agent.Decorate(&span, now)
	}

	require.Equal(t, []inBandMessage{{Destination: Endpoint{IP: "10.1.0.2", Port: 8080}, Path: "/obi-exchange/v1/client-a/shop"}},
		agent.inBandSender.due(now), "only HTTP client calls to remote peers are sent")
}
