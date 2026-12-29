// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package cgroupskb

import (
	"encoding/binary"
	"log/slog"
	"net"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"

	"go.opentelemetry.io/obi/pkg/internal/rdns/store"
)

var (
	testIPv4 = net.ParseIP("192.0.2.1")
	testIPv6 = net.ParseIP("2001:db8::1")
)

type testAnswer struct {
	name string
	body dnsmessage.ResourceBody
}

func buildAnswer(t *testing.T, answers ...testAnswer) []byte {
	t.Helper()

	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RecursionAvailable: true})
	builder.EnableCompression()
	require.NoError(t, builder.StartQuestions())
	require.NoError(t, builder.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}))

	require.NoError(t, builder.StartAnswers())
	for _, answer := range answers {
		header := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(answer.name), Class: dnsmessage.ClassINET, TTL: 60}
		switch body := answer.body.(type) {
		case *dnsmessage.AResource:
			require.NoError(t, builder.AResource(header, *body))
		case *dnsmessage.AAAAResource:
			require.NoError(t, builder.AAAAResource(header, *body))
		case *dnsmessage.CNAMEResource:
			require.NoError(t, builder.CNAMEResource(header, *body))
		}
	}

	message, err := builder.Finish()
	require.NoError(t, err)
	return message
}

// rawAnswer has one answer whose body length does not have to match its type.
func rawAnswer(recordType dnsmessage.Type, body []byte) []byte {
	message := []byte{
		0x12, 0x34, 0x81, 0x80,
		0, 1, 0, 1, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm', 0,
	}
	message = binary.BigEndian.AppendUint16(message, uint16(recordType))
	message = binary.BigEndian.AppendUint16(message, uint16(dnsmessage.ClassINET))
	message = append(message, 0xc0, 0x0c)
	message = binary.BigEndian.AppendUint16(message, uint16(recordType))
	message = binary.BigEndian.AppendUint16(message, uint16(dnsmessage.ClassINET))
	message = binary.BigEndian.AppendUint32(message, 60)
	message = binary.BigEndian.AppendUint16(message, uint16(len(body)))
	return append(message, body...)
}

func TestParseDNSAnswer(t *testing.T) {
	a := &dnsmessage.AResource{A: [4]byte(testIPv4.To4())}
	aaaa := &dnsmessage.AAAAResource{AAAA: [16]byte(testIPv6)}
	cname := &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("lb.example.com.")}

	tests := []struct {
		name    string
		message []byte
		addrs   []store.IP
	}{
		{
			name:    "A record mapped to IPv6",
			message: buildAnswer(t, testAnswer{"example.com.", a}),
			addrs:   []store.IP{store.IP(testIPv4.To16())},
		},
		{
			name:    "AAAA record",
			message: buildAnswer(t, testAnswer{"example.com.", aaaa}),
			addrs:   []store.IP{store.IP(testIPv6)},
		},
		{
			name: "CNAME chain names the addresses with the question",
			message: buildAnswer(t,
				testAnswer{"example.com.", cname}, testAnswer{"lb.example.com.", a}, testAnswer{"lb.example.com.", aaaa}),
			addrs: []store.IP{store.IP(testIPv4.To16()), store.IP(testIPv6)},
		},
		{
			name:    "CNAME only",
			message: buildAnswer(t, testAnswer{"example.com.", cname}),
		},
		{
			name:    "A record with IPv6 length",
			message: rawAnswer(dnsmessage.TypeA, testIPv6),
		},
		{
			name:    "AAAA record with IPv4 length",
			message: rawAnswer(dnsmessage.TypeAAAA, testIPv4.To4()),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, addrs := parseDNSAnswer(tt.message)
			assert.Equal(t, "example.com", name)
			assert.Equal(t, tt.addrs, addrs)
		})
	}
}

func TestParseDNSAnswerRejectsMalformedMessage(t *testing.T) {
	message := buildAnswer(t, testAnswer{"example.com.", &dnsmessage.AResource{A: [4]byte(testIPv4.To4())}})

	for size := range len(message) {
		name, addrs := parseDNSAnswer(message[:size])
		assert.Empty(t, name, "size %d", size)
		assert.Empty(t, addrs, "size %d", size)
	}
}

func dnsAnswerSample(t *testing.T, cgroupID uint64, client store.IP, message []byte, length uint16) []byte {
	t.Helper()

	event := BpfDnsAnswerT{CgroupId: cgroupID, Client: client, Len: length}
	require.LessOrEqual(t, len(message), len(event.Msg))
	copy(event.Msg[:], message)

	return unsafe.Slice((*byte)(unsafe.Pointer(&event)), int(unsafe.Sizeof(event)))
}

func TestStoreDNSAnswer(t *testing.T) {
	const cgroupID = 42
	client := store.IP(net.ParseIP("10.0.0.1").To16())
	addr := store.IP(testIPv4.To16())
	message := buildAnswer(t, testAnswer{"example.com.", &dnsmessage.AResource{A: [4]byte(testIPv4.To4())}})

	answers := store.NewAnswers()

	storeDNSAnswer(slog.Default(), answers, dnsAnswerSample(t, cgroupID, client, message, uint16(len(message))))

	assert.Equal(t, "example.com", answers.Name(cgroupID, store.IP{}, addr))
	assert.Equal(t, "example.com", answers.Name(0, client, addr))
}

func TestStoreDNSAnswerRejectsLengthPastMessage(t *testing.T) {
	client := store.IP(net.ParseIP("10.0.0.1").To16())
	addr := store.IP(testIPv4.To16())
	message := buildAnswer(t, testAnswer{"example.com.", &dnsmessage.AResource{A: [4]byte(testIPv4.To4())}})

	answers := store.NewAnswers()

	sample := dnsAnswerSample(t, 42, client, message, uint16(len(BpfDnsAnswerT{}.Msg)+1))
	storeDNSAnswer(slog.Default(), answers, sample)

	assert.Empty(t, answers.Name(0, client, addr))
}
