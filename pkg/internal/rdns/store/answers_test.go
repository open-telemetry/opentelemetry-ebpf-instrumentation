// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	clientA = IP{10: 0xff, 11: 0xff, 12: 10, 15: 1}
	clientB = IP{10: 0xff, 11: 0xff, 12: 10, 15: 2}
	addr1   = IP{10: 0xff, 11: 0xff, 12: 192, 14: 2, 15: 1}
	addr2   = IP{0: 0x20, 1: 0x01, 2: 0x0d, 3: 0xb8, 15: 2}
)

func TestAnswersPerClient(t *testing.T) {
	answers := newAnswers(16)

	answers.Store(0, clientA, "a.example.com", []IP{addr1, addr2})
	answers.Store(0, clientB, "b.example.com", []IP{addr1})

	assert.Equal(t, "a.example.com", answers.Name(0, clientA, addr1))
	assert.Equal(t, "a.example.com", answers.Name(0, clientA, addr2))
	assert.Equal(t, "b.example.com", answers.Name(0, clientB, addr1))
	assert.Empty(t, answers.Name(0, clientB, addr2), "B never resolved addr2")
}

func TestAnswersCgroupFirst(t *testing.T) {
	answers := newAnswers(16)

	answers.Store(42, clientA, "cgroup.example.com", []IP{addr1})
	answers.Store(0, clientA, "host.example.com", []IP{addr1})

	assert.Equal(t, "cgroup.example.com", answers.Name(42, clientA, addr1))
	assert.Equal(t, "host.example.com", answers.Name(7, clientA, addr1))
	assert.Equal(t, "host.example.com", answers.Name(0, clientA, addr1))
	assert.Empty(t, answers.Name(42, clientB, addr2))
}

func TestAnswersLatestWins(t *testing.T) {
	answers := newAnswers(16)

	answers.Store(42, clientA, "old.example.com", []IP{addr1})
	answers.Store(42, clientA, "new.example.com", []IP{addr1})

	assert.Equal(t, "new.example.com", answers.Name(42, clientA, addr1))
	assert.Equal(t, "new.example.com", answers.Name(0, clientA, addr1))
}

func TestAnswersEvictsLeastRecentlyUsed(t *testing.T) {
	answers := newAnswers(2)

	answers.Store(0, clientA, "a.example.com", []IP{addr1})
	answers.Store(0, clientB, "b.example.com", []IP{addr1})
	require.Equal(t, "a.example.com", answers.Name(0, clientA, addr1))
	answers.Store(0, clientA, "c.example.com", []IP{addr2})

	assert.Equal(t, "a.example.com", answers.Name(0, clientA, addr1))
	assert.Empty(t, answers.Name(0, clientB, addr1))
	assert.Equal(t, "c.example.com", answers.Name(0, clientA, addr2))
}

func TestAnswersWithoutClientAddress(t *testing.T) {
	answers := newAnswers(16)

	answers.Store(42, IP{}, "cgroup.example.com", []IP{addr1})

	assert.Equal(t, "cgroup.example.com", answers.Name(42, clientA, addr1))
	assert.Empty(t, answers.Name(0, IP{}, addr1), "an unknown client address is not a key")
}
