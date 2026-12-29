// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package store // import "go.opentelemetry.io/obi/pkg/internal/rdns/store"

import (
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// IP is an IPv6 address, or an IPv4 address mapped to IPv6.
type IP = [16]byte

// answersSize bounds the entries: each address of an answer takes one for the receiving
// address and one for the receiving cgroup.
const answersSize = 1 << 14

// answerKey has either a cgroup ID or a client address, never both.
type answerKey struct {
	cgroupID uint64
	client   IP
	addr     IP
}

// Answers keeps the name each DNS answer gave to its addresses, as known by the socket
// that received it, so two clients that resolved different names to one address keep their own.
type Answers struct {
	access  sync.Mutex
	entries *simplelru.LRU[answerKey, string]
}

func NewAnswers() *Answers {
	return newAnswers(answersSize)
}

func newAnswers(size int) *Answers {
	// fails only for a size below 1
	entries, _ := simplelru.NewLRU[answerKey, string](size, nil)
	return &Answers{entries: entries}
}

// Store records the answer for the client address and for the cgroup, each unless it is zero.
func (a *Answers) Store(cgroupID uint64, client IP, name string, addrs []IP) {
	a.access.Lock()
	defer a.access.Unlock()
	for _, addr := range addrs {
		if client != (IP{}) {
			a.entries.Add(answerKey{client: client, addr: addr}, name)
		}
		if cgroupID != 0 {
			a.entries.Add(answerKey{cgroupID: cgroupID, addr: addr}, name)
		}
	}
}

// Name prefers the answers received in the cgroup, as addresses can be shared by many cgroups.
func (a *Answers) Name(cgroupID uint64, client, addr IP) string {
	a.access.Lock()
	defer a.access.Unlock()
	if cgroupID != 0 {
		if name, ok := a.entries.Get(answerKey{cgroupID: cgroupID, addr: addr}); ok {
			return name
		}
	}
	name, _ := a.entries.Get(answerKey{client: client, addr: addr})
	return name
}
