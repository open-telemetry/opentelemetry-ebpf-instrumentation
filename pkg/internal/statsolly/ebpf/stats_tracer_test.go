// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

func TestFixupSpec(t *testing.T) {
	const origKpName = "real_kp"
	const origTpName = "real_tp"
	const origConnRoleName = "real_conn_role"
	const origSuccessTpName = "real_success_tp"

	const origSendmsgName = "real_sendmsg"
	const origRetprobeSendmsgName = "real_retprobe_sendmsg"
	const origRetprobeSendpagesName = "real_retprobe_sendpages"
	const origCleanupRbufName = "real_cleanup_rbuf"
	const origDestroySockIoFlushName = "real_destroy_sock_io_flush"
	const origDisconnectName = "real_disconnect"
	const origDestroySockName = "real_destroy_sock"
	const origRetransmitName = "real_retransmit"
	const origSendResetName = "real_send_reset"
	const origReceiveResetName = "real_receive_reset"
	const origRcvStateProcessName = "real_rcv_state_process"
	const origDestroySockSegRstName = "real_destroy_sock_seg_rst"

	makeSpec := func() *ebpf.CollectionSpec {
		return &ebpf.CollectionSpec{
			Programs: map[string]*ebpf.ProgramSpec{
				progObiStatsKprobeTCPCloseSrtt:                        {Name: origKpName, Type: ebpf.Kprobe},
				progObiStatsTpInetSockSetStateTCPFailedConnection:     {Name: origTpName, Type: ebpf.TracePoint},
				progObiStatsTpInetSockSetStateConnRole:                {Name: origConnRoleName, Type: ebpf.TracePoint},
				progObiStatsTpInetSockSetStateTCPSuccessfulConnection: {Name: origSuccessTpName, Type: ebpf.TracePoint},
				progObiStatsKprobeTCPSend:                             {Name: origSendmsgName, Type: ebpf.Kprobe},
				progObiStatsKretprobeTCPSendmsgLocked:                 {Name: origRetprobeSendmsgName, Type: ebpf.Kprobe},
				progObiStatsKretprobeDoTCPSendpages:                   {Name: origRetprobeSendpagesName, Type: ebpf.Kprobe},
				progObiStatsKprobeTCPCleanupRbuf:                      {Name: origCleanupRbufName, Type: ebpf.Kprobe},
				progObiStatsRawTpTCPDestroySockIoFlush:                {Name: origDestroySockIoFlushName, Type: ebpf.RawTracepoint},
				progObiStatsKprobeTCPDisconnect:                       {Name: origDisconnectName, Type: ebpf.Kprobe},
				progObiStatsTpTCPDestroySock:                          {Name: origDestroySockName, Type: ebpf.TracePoint},
				progObiStatsRawTpTCPRetransmitSkb:                     {Name: origRetransmitName, Type: ebpf.RawTracepoint},
				progObiStatsRawTpTCPSendReset:                         {Name: origSendResetName, Type: ebpf.RawTracepoint},
				progObiStatsRawTpTCPReceiveReset:                      {Name: origReceiveResetName, Type: ebpf.RawTracepoint},
				progObiStatsKprobeTCPRcvStateProcess:                  {Name: origRcvStateProcessName, Type: ebpf.Kprobe},
				progObiStatsRawTpTCPDestroySockSegRst:                 {Name: origDestroySockSegRstName, Type: ebpf.RawTracepoint},
			},
		}
	}

	tests := []struct {
		name      string
		toDisable []string
		want      map[string]string
	}{
		{
			name:      "disable nothing",
			toDisable: nil,
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                        origKpName,
				progObiStatsTpInetSockSetStateTCPFailedConnection:     origTpName,
				progObiStatsTpInetSockSetStateConnRole:                origConnRoleName,
				progObiStatsTpInetSockSetStateTCPSuccessfulConnection: origSuccessTpName,
				progObiStatsKprobeTCPSend:                             origSendmsgName,
				progObiStatsKretprobeTCPSendmsgLocked:                 origRetprobeSendmsgName,
				progObiStatsKretprobeDoTCPSendpages:                   origRetprobeSendpagesName,
				progObiStatsKprobeTCPCleanupRbuf:                      origCleanupRbufName,
				progObiStatsRawTpTCPDestroySockIoFlush:                origDestroySockIoFlushName,
				progObiStatsKprobeTCPDisconnect:                       origDisconnectName,
				progObiStatsTpTCPDestroySock:                          origDestroySockName,
				progObiStatsRawTpTCPRetransmitSkb:                     origRetransmitName,
				progObiStatsRawTpTCPSendReset:                         origSendResetName,
				progObiStatsRawTpTCPReceiveReset:                      origReceiveResetName,
				progObiStatsKprobeTCPRcvStateProcess:                  origRcvStateProcessName,
				progObiStatsRawTpTCPDestroySockSegRst:                 origDestroySockSegRstName,
			},
		},
		{
			// Regression: stats_tcp_io standalone (no stats_tcp_rtt) must still attach
			// the io_flush probe on tcp_destroy_sock to export the final totals.
			name:      "disable srtt only",
			toDisable: []string{progObiStatsKprobeTCPCloseSrtt},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                    "stats_dummy",
				progObiStatsTpInetSockSetStateTCPFailedConnection: origTpName,
				progObiStatsTpInetSockSetStateConnRole:            origConnRoleName,
				progObiStatsRawTpTCPDestroySockIoFlush:            origDestroySockIoFlushName,
				progObiStatsKprobeTCPSend:                         origSendmsgName,
				progObiStatsKretprobeTCPSendmsgLocked:             origRetprobeSendmsgName,
				progObiStatsKprobeTCPCleanupRbuf:                  origCleanupRbufName,
				progObiStatsRawTpTCPRetransmitSkb:                 origRetransmitName,
			},
		},
		{
			name:      "disable retransmits only",
			toDisable: []string{progObiStatsRawTpTCPRetransmitSkb},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                    origKpName,
				progObiStatsTpInetSockSetStateTCPFailedConnection: origTpName,
				progObiStatsTpInetSockSetStateConnRole:            origConnRoleName,
				progObiStatsRawTpTCPRetransmitSkb:                 "stats_dummy",
			},
		},
		{
			name:      "disable failed conn only",
			toDisable: []string{progObiStatsTpInetSockSetStateTCPFailedConnection},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                    origKpName,
				progObiStatsTpInetSockSetStateTCPFailedConnection: "stats_dummy",
				progObiStatsTpInetSockSetStateConnRole:            origConnRoleName,
			},
		},
		{
			name:      "disable successful conn only",
			toDisable: []string{progObiStatsTpInetSockSetStateTCPSuccessfulConnection},
			want: map[string]string{
				progObiStatsTpInetSockSetStateTCPSuccessfulConnection: "stats_dummy",
				progObiStatsTpInetSockSetStateTCPFailedConnection:     origTpName,
				progObiStatsTpInetSockSetStateConnRole:                origConnRoleName,
			},
		},
		{
			name:      "disable resets only",
			toDisable: []string{progObiStatsRawTpTCPSendReset, progObiStatsRawTpTCPReceiveReset, progObiStatsKprobeTCPRcvStateProcess, progObiStatsRawTpTCPDestroySockSegRst},
			want: map[string]string{
				progObiStatsRawTpTCPSendReset:         "stats_dummy",
				progObiStatsRawTpTCPReceiveReset:      "stats_dummy",
				progObiStatsKprobeTCPRcvStateProcess:  "stats_dummy",
				progObiStatsRawTpTCPDestroySockSegRst: "stats_dummy",
				progObiStatsRawTpTCPRetransmitSkb:     origRetransmitName,
			},
		},
		{
			name:      "disable conn role only",
			toDisable: []string{progObiStatsTpInetSockSetStateConnRole},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                    origKpName,
				progObiStatsTpInetSockSetStateTCPFailedConnection: origTpName,
				progObiStatsTpInetSockSetStateConnRole:            "stats_dummy",
			},
		},
		{
			name:      "disable io programs",
			toDisable: []string{progObiStatsKprobeTCPSend, progObiStatsKretprobeTCPSendmsgLocked, progObiStatsKretprobeDoTCPSendpages, progObiStatsKprobeTCPCleanupRbuf, progObiStatsRawTpTCPDestroySockIoFlush, progObiStatsKprobeTCPDisconnect},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:         origKpName,
				progObiStatsKprobeTCPSend:              "stats_dummy",
				progObiStatsKretprobeTCPSendmsgLocked:  "stats_dummy",
				progObiStatsKretprobeDoTCPSendpages:    "stats_dummy",
				progObiStatsKprobeTCPCleanupRbuf:       "stats_dummy",
				progObiStatsRawTpTCPDestroySockIoFlush: "stats_dummy",
				progObiStatsKprobeTCPDisconnect:        "stats_dummy",
			},
		},
		{
			name: "disable all",
			toDisable: []string{
				progObiStatsKprobeTCPCloseSrtt,
				progObiStatsTpInetSockSetStateTCPFailedConnection,
				progObiStatsTpInetSockSetStateTCPSuccessfulConnection,
				progObiStatsTpInetSockSetStateConnRole,
				progObiStatsKprobeTCPSend,
				progObiStatsKretprobeTCPSendmsgLocked,
				progObiStatsKretprobeDoTCPSendpages,
				progObiStatsKprobeTCPCleanupRbuf,
				progObiStatsRawTpTCPDestroySockIoFlush,
				progObiStatsKprobeTCPDisconnect,
				progObiStatsTpTCPDestroySock,
				progObiStatsRawTpTCPRetransmitSkb,
				progObiStatsRawTpTCPSendReset,
				progObiStatsRawTpTCPReceiveReset,
				progObiStatsKprobeTCPRcvStateProcess,
				progObiStatsRawTpTCPDestroySockSegRst,
			},
			want: map[string]string{
				progObiStatsKprobeTCPCloseSrtt:                        "stats_dummy",
				progObiStatsTpInetSockSetStateTCPFailedConnection:     "stats_dummy",
				progObiStatsTpInetSockSetStateTCPSuccessfulConnection: "stats_dummy",
				progObiStatsTpInetSockSetStateConnRole:                "stats_dummy",
				progObiStatsKprobeTCPSend:                             "stats_dummy",
				progObiStatsKretprobeTCPSendmsgLocked:                 "stats_dummy",
				progObiStatsKretprobeDoTCPSendpages:                   "stats_dummy",
				progObiStatsKprobeTCPCleanupRbuf:                      "stats_dummy",
				progObiStatsRawTpTCPDestroySockIoFlush:                "stats_dummy",
				progObiStatsKprobeTCPDisconnect:                       "stats_dummy",
				progObiStatsTpTCPDestroySock:                          "stats_dummy",
				progObiStatsRawTpTCPRetransmitSkb:                     "stats_dummy",
				progObiStatsRawTpTCPSendReset:                         "stats_dummy",
				progObiStatsRawTpTCPReceiveReset:                      "stats_dummy",
				progObiStatsKprobeTCPRcvStateProcess:                  "stats_dummy",
				progObiStatsRawTpTCPDestroySockSegRst:                 "stats_dummy",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := makeSpec()
			if err := fixupSpec(spec, tc.toDisable); err != nil {
				t.Fatalf("fixupSpec: %v", err)
			}
			for prog, wantName := range tc.want {
				if got := spec.Programs[prog].Name; got != wantName {
					t.Errorf("program %s: got %q, want %q", prog, got, wantName)
				}
			}
		})
	}
}

func TestFixupSpecUnknownProgram(t *testing.T) {
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			progObiStatsKprobeTCPCloseSrtt: {Name: "real_kp", Type: ebpf.Kprobe},
		},
	}
	if err := fixupSpec(spec, []string{"nonexistent_prog"}); err == nil {
		t.Error("expected error for unknown program name, got nil")
	}
}

// TestTracepointConstantFormat validates that all tracepoint constants are in group/name format.
// When adding a new tracepoint constant, add it to the hooks slice below.
func TestTracepointConstantFormat(t *testing.T) {
	hooks := []string{
		TracepointInetSockSetState,
		TracepointTCPDestroySock,
	}
	for _, hook := range hooks {
		if _, _, ok := strings.Cut(hook, "/"); !ok {
			t.Errorf("tracepoint constant %q is not in group/name format", hook)
		}
	}
}

type closeCounter struct{ closes int }

func (c *closeCounter) Close() error {
	c.closes++
	return nil
}

func TestAttachDoTCPSendPages(t *testing.T) {
	origKernelHasSymbol, origAttachKprobe := kernelHasSymbol, attachKprobe
	t.Cleanup(func() {
		kernelHasSymbol, attachKprobe = origKernelHasSymbol, origAttachKprobe
	})

	type attachCall struct {
		program *ebpf.Program
		ret     bool
	}

	entry, ret := &ebpf.Program{}, &ebpf.Program{}
	objects := &StatsObjects{StatsPrograms: StatsPrograms{
		ObiStatsKprobeTcpSend:           entry,
		ObiStatsKretprobeDoTcpSendpages: ret,
	}}
	bothCalls := []attachCall{{program: ret, ret: true}, {program: entry}}

	tests := []struct {
		name       string
		found      bool
		symbolErr  error
		failOn     *ebpf.Program
		wantCalls  []attachCall
		wantLinks  int
		wantCloses int
	}{
		{name: "skipped without the symbol"},
		{name: "skipped when the symbol check fails", symbolErr: errors.New("no kernel BTF")},
		{name: "both attached with the symbol", found: true, wantCalls: bothCalls, wantLinks: 2},
		{name: "return probe closed when the entry probe fails", found: true, failOn: entry, wantCalls: bothCalls, wantCloses: 1},
		{name: "entry probe not attached when the return probe fails", found: true, failOn: ret, wantCalls: bothCalls[:1]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kernelHasSymbol = func(sym ebpfcommon.KSym) (bool, error) {
				if sym != ebpfcommon.KSymDoTCPSendPages {
					t.Errorf("checked %q, want %q", sym, ebpfcommon.KSymDoTCPSendPages)
				}
				return tc.found, tc.symbolErr
			}

			var calls []attachCall
			link := &closeCounter{}
			attachKprobe = func(symbol string, program *ebpf.Program, ret bool) (io.Closer, error) {
				if symbol != KprobeDoTCPSendPages {
					t.Errorf("attached to %q, want %q", symbol, KprobeDoTCPSendPages)
				}
				calls = append(calls, attachCall{program: program, ret: ret})
				if program == tc.failOn {
					return nil, errors.New("attach failed")
				}
				return link, nil
			}

			links := attachDoTCPSendPages(slog.New(slog.DiscardHandler), objects)

			if !slices.Equal(calls, tc.wantCalls) {
				t.Errorf("attach calls: got %v, want %v", calls, tc.wantCalls)
			}
			if len(links) != tc.wantLinks {
				t.Errorf("links: got %d, want %d", len(links), tc.wantLinks)
			}
			if link.closes != tc.wantCloses {
				t.Errorf("closes: got %d, want %d", link.closes, tc.wantCloses)
			}
		})
	}
}

func selectRole(metrics ...attributes.Name) attributes.Selection {
	sel := attributes.Selection{}
	for _, m := range metrics {
		sel[m.Section] = attributes.InclusionLists{Include: []string{string(attr.NetworkTCPHandshakeRole)}}
	}
	return sel
}

func TestConnRoleUsed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		features export.Features
		sel      attributes.Selection
		want     bool
	}{
		{name: "role not selected", features: export.FeatureStats, sel: selectRole(), want: false},
		{name: "rtt", features: export.FeatureStatsTCPRtt, sel: selectRole(attributes.StatTCPRtt), want: true},
		{name: "failed connections", features: export.FeatureStatsTCPFailedConnections, sel: selectRole(attributes.StatTCPFailedConnections), want: true},
		{name: "io", features: export.FeatureStatsTCPIo, sel: selectRole(attributes.StatTCPIo), want: true},
		{name: "retransmits", features: export.FeatureStatsTCPRetransmits, sel: selectRole(attributes.StatTCPRetransmits), want: true},
		{name: "retransmits selected, retransmits disabled", features: export.FeatureStatsTCPRtt, sel: selectRole(attributes.StatTCPRetransmits), want: false},
		{name: "io selected, io disabled", features: export.FeatureStatsTCPRtt, sel: selectRole(attributes.StatTCPIo), want: false},
		{name: "rtt selected, rtt disabled", features: export.FeatureStatsTCPIo, sel: selectRole(attributes.StatTCPRtt), want: false},
		{name: "successful connections only", features: export.FeatureStatsTCPSuccessfulConnections, sel: selectRole(attributes.StatTCPSuccessfulConnections), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrSel, err := attributes.NewAttrSelector(attributes.UndefinedGroup, &attributes.SelectorConfig{SelectionCfg: tc.sel})
			if err != nil {
				t.Fatalf("creating attr selector: %v", err)
			}
			if got := connRoleUsed(&tc.features, attrSel, false); got != tc.want {
				t.Errorf("connRoleUsed: got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRoleFlags(t *testing.T) {
	const (
		rtt               = StatTypeTCPRtt
		failedConnections = StatTypeTCPFailedConnection
		io                = StatTypeTCPIo
		retransmits       = StatTypeTCPRetransmit
	)
	// stats_role_flags is a u8: a stat type of 8 or more would silently lose its bit
	const maskBits = 8
	onlyEnabled := func(types ...StatType) uint8 {
		var want uint8
		for _, st := range types {
			if st >= maskBits {
				t.Fatalf("stat type %d does not fit in stats_role_flags", st)
			}
			want |= 1 << st
		}
		return want
	}

	for _, tc := range []struct {
		name     string
		features export.Features
		sel      attributes.Selection
		filtered bool
		want     uint8
	}{
		{name: "default selection", features: export.FeatureStats, sel: attributes.Selection{}, want: onlyEnabled()},
		{name: "filtered, default selection", features: export.FeatureStats, sel: attributes.Selection{}, filtered: true, want: onlyEnabled(rtt, failedConnections, io, retransmits)},
		{name: "filtered, only rtt enabled", features: export.FeatureStatsTCPRtt, sel: attributes.Selection{}, filtered: true, want: onlyEnabled(rtt)},
		{name: "rtt", features: export.FeatureStats, sel: selectRole(attributes.StatTCPRtt), want: onlyEnabled(rtt)},
		{name: "failed connections", features: export.FeatureStats, sel: selectRole(attributes.StatTCPFailedConnections), want: onlyEnabled(failedConnections)},
		{name: "io", features: export.FeatureStats, sel: selectRole(attributes.StatTCPIo), want: onlyEnabled(io)},
		{name: "retransmits", features: export.FeatureStats, sel: selectRole(attributes.StatTCPRetransmits), want: onlyEnabled(retransmits)},
		{name: "rtt and io", features: export.FeatureStats, sel: selectRole(attributes.StatTCPRtt, attributes.StatTCPIo), want: onlyEnabled(rtt, io)},
		{name: "retransmits selected, retransmits disabled", features: export.FeatureStatsTCPRtt, sel: selectRole(attributes.StatTCPRetransmits), want: onlyEnabled()},
		{name: "successful connections only", features: export.FeatureStats, sel: selectRole(attributes.StatTCPSuccessfulConnections), want: onlyEnabled()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrSel, err := attributes.NewAttrSelector(attributes.UndefinedGroup, &attributes.SelectorConfig{SelectionCfg: tc.sel})
			if err != nil {
				t.Fatalf("creating attr selector: %v", err)
			}
			if got := roleFlags(&tc.features, attrSel, tc.filtered); got != tc.want {
				t.Errorf("roleFlags: got %#b, want %#b", got, tc.want)
			}
		})
	}
}

// Programs that may keep running while a map is shrunk: they look it up and find nothing.
// conn_role also sets the role of an existing tcp_io_accum entry, but never creates one.
var shrunkMapReaders = map[string][]string{
	StatsMapSockRole: {
		progObiStatsTpInetSockSetStateTCPFailedConnection,
		progObiStatsRawTpTCPRetransmitSkb,
		progObiStatsKprobeTCPCloseSrtt,
		progObiStatsKretprobeTCPSendmsgLocked,
		progObiStatsKretprobeDoTCPSendpages,
		progObiStatsKprobeTCPCleanupRbuf,
	},
	StatsMapTcpIoAccum: {progObiStatsTpInetSockSetStateConnRole},
}

func TestShrunkMapsHaveNoRunningWriter(t *testing.T) {
	allStats := export.FeatureStats | export.FeatureStatsTCPResets

	tests := []struct {
		name       string
		features   export.Features
		roleUsed   bool
		wantShrunk []string
	}{
		{name: "everything on", features: allStats, roleUsed: true},
		{name: "default stats", features: export.FeatureStats, wantShrunk: []string{StatsMapSockRole, StatsMapClosingSegRst}},
		{name: "tcp io off", features: allStats &^ export.FeatureStatsTCPIo, roleUsed: true, wantShrunk: []string{StatsMapTcpIoAccum, StatsMapTcpSendmsgSock}},
		{name: "rtt with role", features: export.FeatureStatsTCPRtt, roleUsed: true, wantShrunk: []string{StatsMapClosingSegRst, StatsMapTcpIoAccum, StatsMapTcpSendmsgSock}},
		{name: "everything off", wantShrunk: []string{StatsMapSockRole, StatsMapClosingSegRst, StatsMapTcpIoAccum, StatsMapTcpSendmsgSock}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := LoadStats()
			if err != nil {
				t.Fatal(err)
			}
			origSizes := map[string]uint32{}
			for name, m := range spec.Maps {
				origSizes[name] = m.MaxEntries
			}

			toDisable, toShrink := disabledByConfig(&tc.features, tc.roleUsed)
			if err := fixupSpec(spec, toDisable); err != nil {
				t.Fatal(err)
			}
			ebpfconvenience.ShrinkMaps(spec, toShrink...)

			if !slices.Equal(slices.Sorted(slices.Values(toShrink)), slices.Sorted(slices.Values(tc.wantShrunk))) {
				t.Errorf("shrunk %v, want %v", toShrink, tc.wantShrunk)
			}
			for name, m := range spec.Maps {
				want := origSizes[name]
				if slices.Contains(toShrink, name) {
					want = 1
				}
				if m.MaxEntries != want {
					t.Errorf("%s: MaxEntries %d, want %d", name, m.MaxEntries, want)
				}
			}

			// a program left out of toDisable could write a shrunk map, where entries evict each other
			for progName, prog := range spec.Programs {
				refs := map[string]bool{}
				for _, ins := range prog.Instructions {
					refs[ins.Reference()] = true
				}
				for _, mapName := range toShrink {
					if refs[mapName] && !slices.Contains(shrunkMapReaders[mapName], progName) {
						t.Errorf("%s still runs and uses the shrunk map %s", progName, mapName)
					}
				}
			}
		})
	}
}
