// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"bytes"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
)

// from include/uapi/linux/netfilter/nfnetlink_conntrack.h, missing in the nl package
const (
	ctaTupleZone     = 3
	ctaProtoICMPID   = 4
	ctaProtoICMPType = 5
	ctaProtoICMPCode = 6
)

func nested(typ int, children ...*nl.RtAttr) *nl.RtAttr {
	a := nl.NewRtAttr(unix.NLA_F_NESTED|typ, nil)
	for _, c := range children {
		a.AddChild(c)
	}
	return a
}

// tupleIP encodes the addresses as the kernel does, in 4 bytes for IPv4.
func tupleIP(t natTuple) *nl.RtAttr {
	src, dst := netip.AddrFrom16(t.src), netip.AddrFrom16(t.dst)
	if src.Is4In6() {
		src4, dst4 := src.Unmap().As4(), dst.Unmap().As4()
		return nested(nl.CTA_TUPLE_IP, nl.NewRtAttr(nl.CTA_IP_V4_SRC, src4[:]), nl.NewRtAttr(nl.CTA_IP_V4_DST, dst4[:]))
	}
	return nested(nl.CTA_TUPLE_IP, nl.NewRtAttr(nl.CTA_IP_V6_SRC, t.src[:]), nl.NewRtAttr(nl.CTA_IP_V6_DST, t.dst[:]))
}

func tupleProto(t natTuple) *nl.RtAttr {
	return nested(nl.CTA_TUPLE_PROTO,
		nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{t.proto}),
		nl.NewRtAttr(nl.CTA_PROTO_SRC_PORT, nl.BEUint16Attr(t.srcPort)),
		nl.NewRtAttr(nl.CTA_PROTO_DST_PORT, nl.BEUint16Attr(t.dstPort)))
}

func conntrackMessage(attrs ...*nl.RtAttr) []byte {
	msg := (&nl.Nfgenmsg{NfgenFamily: unix.AF_INET, Version: nl.NFNETLINK_V0}).Serialize()
	for _, a := range attrs {
		msg = append(msg, a.Serialize()...)
	}
	return msg
}

// entryMessage carries, around the tuples, the attributes that the kernel dumps with them.
func entryMessage(e conntrackEntry) []byte {
	return conntrackMessage(
		nested(nl.CTA_TUPLE_ORIG, tupleIP(e.orig), tupleProto(e.orig)),
		nested(nl.CTA_TUPLE_REPLY, tupleIP(e.reply), tupleProto(e.reply)),
		nl.NewRtAttr(nl.CTA_STATUS, nl.BEUint32Attr(1)),
		nl.NewRtAttr(nl.CTA_TIMEOUT, nl.BEUint32Attr(1)),
		nested(nl.CTA_PROTOINFO, nested(nl.CTA_PROTOINFO_TCP,
			nl.NewRtAttr(nl.CTA_PROTOINFO_TCP_STATE, nl.Uint8Attr(nl.TCP_CONNTRACK_ESTABLISHED)))),
		nl.NewRtAttr(nl.CTA_MARK, nl.BEUint32Attr(1)),
		nl.NewRtAttr(nl.CTA_USE, nl.BEUint32Attr(1)),
		nl.NewRtAttr(nl.CTA_ID, nl.BEUint32Attr(1)),
	)
}

func TestParseConntrackEntry(t *testing.T) {
	ipv6 := conntrackEntry{
		orig:  natTuple{proto: uint8(transport.UDP), src: addr("fd00:1::5"), dst: addr("fd00:20::a"), srcPort: 40001, dstPort: 53},
		reply: natTuple{proto: uint8(transport.UDP), src: addr("fd00:2::7"), dst: addr("fd00:1::5"), srcPort: 5353, dstPort: 40001},
	}
	icmp := natTuple{proto: unix.IPPROTO_ICMP, src: addr("10.0.1.5"), dst: addr("10.0.2.7")}
	zone := nl.NewRtAttr(ctaTupleZone, nl.BEUint16Attr(7))

	for _, tc := range []struct {
		name  string
		msg   []byte
		want  conntrackEntry
		valid bool
	}{
		{name: "IPv4", msg: entryMessage(snat), want: snat, valid: true},
		{name: "IPv6", msg: entryMessage(ipv6), want: ipv6, valid: true},
		{
			name: "zone in the tuples",
			msg: conntrackMessage(
				nl.NewRtAttr(nl.CTA_ZONE, nl.BEUint16Attr(7)),
				nested(nl.CTA_TUPLE_ORIG, tupleIP(dnat.orig), tupleProto(dnat.orig), zone),
				nested(nl.CTA_TUPLE_REPLY, tupleIP(dnat.reply), tupleProto(dnat.reply), zone),
			),
			want:  dnat,
			valid: true,
		},
		{
			name: "without the nested flag",
			msg: conntrackMessage(
				nl.NewRtAttr(nl.CTA_TUPLE_ORIG, append(tupleIP(snat.orig).Serialize(), tupleProto(snat.orig).Serialize()...)),
				nl.NewRtAttr(nl.CTA_TUPLE_REPLY, append(tupleIP(snat.reply).Serialize(), tupleProto(snat.reply).Serialize()...)),
			),
			want:  snat,
			valid: true,
		},
		{
			name: "ICMP has no ports",
			msg: conntrackMessage(
				nested(nl.CTA_TUPLE_ORIG, tupleIP(icmp), nested(nl.CTA_TUPLE_PROTO,
					nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{unix.IPPROTO_ICMP}),
					nl.NewRtAttr(ctaProtoICMPID, nl.BEUint16Attr(9)),
					nl.NewRtAttr(ctaProtoICMPType, []byte{8}),
					nl.NewRtAttr(ctaProtoICMPCode, []byte{0}))),
				nested(nl.CTA_TUPLE_REPLY, tupleIP(icmp.reversed()), nested(nl.CTA_TUPLE_PROTO,
					nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{unix.IPPROTO_ICMP}),
					nl.NewRtAttr(ctaProtoICMPID, nl.BEUint16Attr(9)),
					nl.NewRtAttr(ctaProtoICMPType, []byte{0}),
					nl.NewRtAttr(ctaProtoICMPCode, []byte{0}))),
			),
			want:  conntrackEntry{orig: icmp, reply: icmp.reversed()},
			valid: true,
		},
		{
			name: "missing reply tuple",
			msg:  conntrackMessage(nested(nl.CTA_TUPLE_ORIG, tupleIP(snat.orig), tupleProto(snat.orig))),
		},
		{
			name: "address of a wrong length",
			msg: conntrackMessage(
				nested(nl.CTA_TUPLE_ORIG, nested(nl.CTA_TUPLE_IP,
					nl.NewRtAttr(nl.CTA_IP_V4_SRC, []byte{10, 0, 1, 5, 0}),
					nl.NewRtAttr(nl.CTA_IP_V4_DST, []byte{140, 82, 112, 3})), tupleProto(snat.orig)),
				nested(nl.CTA_TUPLE_REPLY, tupleIP(snat.reply), tupleProto(snat.reply)),
			),
		},
		{name: "shorter than the netfilter header", msg: []byte{unix.AF_INET, nl.NFNETLINK_V0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, valid := parseConntrackEntry(tc.msg)
			assert.Equal(t, tc.valid, valid)
			if tc.valid {
				assert.Equal(t, tc.want, e)
			}
		})
	}
}

func TestParseConntrackEntryTruncated(t *testing.T) {
	// the reply tuple comes last, so any cut leaves it incomplete
	msg := conntrackMessage(
		nested(nl.CTA_TUPLE_ORIG, tupleIP(snat.orig), tupleProto(snat.orig)),
		nested(nl.CTA_TUPLE_REPLY, tupleIP(snat.reply), tupleProto(snat.reply)),
	)
	_, valid := parseConntrackEntry(msg)
	assert.True(t, valid)

	for size := range len(msg) {
		_, valid := parseConntrackEntry(msg[:size])
		assert.False(t, valid, "cut at %d of %d bytes", size, len(msg))
	}
}

func FuzzParseConntrackEntry(f *testing.F) {
	f.Add(entryMessage(snat))
	f.Add(entryMessage(dnat))
	f.Fuzz(func(_ *testing.T, msg []byte) {
		parseConntrackEntry(msg)
	})
}

const (
	dumpSeq = 7
	dumpPid = 1234
)

func netlinkMessage(typ, flags uint16, seq, pid uint32, payload []byte) []byte {
	req := nl.NetlinkRequest{NlMsghdr: unix.NlMsghdr{Type: typ, Flags: flags, Seq: seq, Pid: pid}}
	req.AddRawData(payload)
	return req.Serialize()
}

func entryDatagram(flags uint16, entries ...conntrackEntry) []byte {
	var datagram []byte
	for _, e := range entries {
		datagram = append(datagram, netlinkMessage(uint16(netlink.ConntrackTable)<<8, flags, dumpSeq, dumpPid, entryMessage(e))...)
	}
	return datagram
}

func errnoPayload(errno syscall.Errno) []byte {
	return nl.Uint32Attr(uint32(-int32(errno)))
}

// readDump hands the datagrams to a dump as dumpConntrack does, and reports whether the dump ended.
func readDump(datagrams ...[]byte) ([]conntrackEntry, bool, error) {
	var entries []conntrackEntry
	dump := conntrackDump{seq: dumpSeq, pid: dumpPid, add: func(e conntrackEntry) { entries = append(entries, e) }}
	for _, datagram := range datagrams {
		if done, err := dump.read(datagram); done || err != nil {
			return entries, true, dump.result(err)
		}
	}
	return entries, false, nil
}

func TestConntrackDumpRead(t *testing.T) {
	done := netlinkMessage(unix.NLMSG_DONE, unix.NLM_F_MULTI, dumpSeq, dumpPid, errnoPayload(0))

	for _, tc := range []struct {
		name      string
		datagrams [][]byte
		want      []conntrackEntry
		ended     bool
		err       error
	}{
		{
			name:      "entries over several datagrams",
			datagrams: [][]byte{entryDatagram(unix.NLM_F_MULTI, snat, dnat), append(entryDatagram(unix.NLM_F_MULTI, hairpin), done...)},
			want:      []conntrackEntry{snat, dnat, hairpin},
			ended:     true,
		},
		{
			name:      "datagrams without the end",
			datagrams: [][]byte{entryDatagram(unix.NLM_F_MULTI, snat), entryDatagram(unix.NLM_F_MULTI, dnat)},
			want:      []conntrackEntry{snat, dnat},
		},
		{
			name:      "done without an error code",
			datagrams: [][]byte{append(entryDatagram(unix.NLM_F_MULTI, snat), netlinkMessage(unix.NLMSG_DONE, unix.NLM_F_MULTI, dumpSeq, dumpPid, nil)...)},
			want:      []conntrackEntry{snat},
			ended:     true,
		},
		{
			name:      "done with an error code",
			datagrams: [][]byte{append(entryDatagram(unix.NLM_F_MULTI, snat), netlinkMessage(unix.NLMSG_DONE, unix.NLM_F_MULTI, dumpSeq, dumpPid, errnoPayload(unix.ENOBUFS))...)},
			want:      []conntrackEntry{snat},
			ended:     true,
			err:       unix.ENOBUFS,
		},
		{
			name: "error message",
			// the error code comes with the header of the request
			datagrams: [][]byte{netlinkMessage(unix.NLMSG_ERROR, 0, dumpSeq, dumpPid, append(errnoPayload(unix.EPERM), make([]byte, unix.SizeofNlMsghdr)...))},
			ended:     true,
			err:       unix.EPERM,
		},
		{
			name:      "message outside a multipart answer",
			datagrams: [][]byte{entryDatagram(0, snat), entryDatagram(unix.NLM_F_MULTI, dnat)},
			want:      []conntrackEntry{snat},
			ended:     true,
		},
		{
			name:      "interrupted dump",
			datagrams: [][]byte{append(entryDatagram(unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, snat), done...)},
			want:      []conntrackEntry{snat},
			ended:     true,
			err:       nl.ErrDumpInterrupted,
		},
		{
			name: "message for another socket",
			datagrams: [][]byte{append(netlinkMessage(uint16(netlink.ConntrackTable)<<8, unix.NLM_F_MULTI, dumpSeq, dumpPid+1, entryMessage(snat)),
				append(entryDatagram(unix.NLM_F_MULTI, dnat), done...)...)},
			want:  []conntrackEntry{dnat},
			ended: true,
		},
		{
			name:      "message cut by the datagram",
			datagrams: [][]byte{entryDatagram(unix.NLM_F_MULTI, snat)[:unix.NLMSG_HDRLEN+1]},
			ended:     true,
			err:       errMalformedNetlink,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, ended, err := readDump(tc.datagrams...)
			assert.Equal(t, tc.want, entries)
			assert.Equal(t, tc.ended, ended)
			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

func TestConntrackDumpReadWrongSequence(t *testing.T) {
	_, ended, err := readDump(netlinkMessage(uint16(netlink.ConntrackTable)<<8, unix.NLM_F_MULTI, dumpSeq+1, dumpPid, entryMessage(snat)))
	assert.True(t, ended)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sequence number")
}

func TestNextMessageIgnoresPadding(t *testing.T) {
	// a message whose length isn't aligned, followed by the padding that aligns the next one
	msg := netlinkMessage(unix.NLMSG_DONE, 0, dumpSeq, dumpPid, []byte{1})
	datagram := bytes.Join([][]byte{msg, make([]byte, alignTo(len(msg), unix.NLMSG_ALIGNTO)-len(msg)), msg}, nil)

	header, payload, rest, err := nextMessage(datagram)
	require.NoError(t, err)
	assert.Equal(t, uint32(len(msg)), header.Len)
	assert.Equal(t, []byte{1}, payload)
	assert.Equal(t, msg, rest)

	_, payload, rest, err = nextMessage(rest)
	require.NoError(t, err)
	assert.Equal(t, []byte{1}, payload)
	assert.Empty(t, rest)
}

func FuzzConntrackDumpRead(f *testing.F) {
	f.Add(entryDatagram(unix.NLM_F_MULTI, snat, dnat))
	f.Add(netlinkMessage(unix.NLMSG_DONE, unix.NLM_F_MULTI, dumpSeq, dumpPid, errnoPayload(unix.ENOBUFS)))
	f.Fuzz(func(_ *testing.T, datagram []byte) {
		_, _, _ = readDump(datagram)
	})
}
