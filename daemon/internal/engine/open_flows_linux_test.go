// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// The connections open on this computer are read around the first table: the
// received ones must cross it, and no UDP flow may count as received before
// the reading made once tracking runs. The later applies keep the UDP ones and
// read the TCP ones again.
func TestOpenFlowsAreReadWhenTheTableIsNew(t *testing.T) {
	e := apiTestEngine(t)
	savedApply, savedRemove, savedPresent, savedRead, savedTCP := applyTable, removeTable, tablePresent, readOpenFlows, readTCPFlows
	t.Cleanup(func() {
		applyTable, removeTable, tablePresent, readOpenFlows, readTCPFlows = savedApply, savedRemove, savedPresent, savedRead, savedTCP
	})
	removeTable = func(context.Context) error { return nil }
	present, presentErr := true, error(nil)
	tablePresent = func(context.Context) (bool, error) { return present, presentErr }
	flow := func(remote string) []firewall.Flow {
		return []firewall.Flow{{Local: netip.MustParseAddrPort("192.168.1.2:22"), Remote: netip.MustParseAddrPort(remote)}}
	}
	received, sent := flow("198.51.100.20:50000"), flow("203.0.113.50:443")
	later, opened := flow("198.51.100.20:50001"), flow("203.0.113.50:22")
	var readErr, applyErr error
	failSecond := false
	var known [][]firewall.Flow
	readOpenFlows = func(k []firewall.Flow) (firewall.OpenFlows, error) {
		known = append(known, k)
		if readErr != nil {
			return firewall.OpenFlows{InboundTCP: k}, readErr
		}
		if failSecond && len(known) == 2 {
			return failedOpenFlows(k)
		}
		return firewall.OpenFlows{InboundTCP: received, OutboundUDP: sent, UDPKnown: true}, nil
	}
	var tcpErr error
	readTCPFlows = func(k []firewall.Flow) (firewall.OpenFlows, error) {
		known = append(known, k)
		return firewall.OpenFlows{InboundTCP: later, OutboundTCP: opened}, tcpErr
	}
	var applied []firewall.OpenFlows
	applyTable = func(_ context.Context, policy firewall.Policy) error {
		applied = append(applied, policy.OpenFlows)
		return applyErr
	}
	first := firewall.OpenFlows{InboundTCP: received, OutboundUDP: sent}
	whole := firewall.OpenFlows{InboundTCP: received, OutboundUDP: sent, UDPKnown: true}
	again := firewall.OpenFlows{InboundTCP: later, OutboundTCP: opened, OutboundUDP: sent, UDPKnown: true}
	step := func(what string, reads [][]firewall.Flow, tables ...firewall.OpenFlows) {
		t.Helper()
		known, applied = nil, nil
		if err := e.applyFirewall(context.Background()); !errors.Is(err, applyErr) {
			t.Fatalf("%s: %v", what, err)
		}
		if !reflect.DeepEqual(known, reads) {
			t.Errorf("%s: read with %v, want %v", what, known, reads)
		}
		if !reflect.DeepEqual(applied, tables) {
			t.Errorf("%s: tables with %+v, want %+v", what, applied, tables)
		}
	}

	e.prot = &protection{Owner: 1000, Phase: firewall.PhasePrepared, Protocol: WireGuard, Options: Options{KillSwitch: true}}
	step("armed", [][]firewall.Flow{nil, received}, first, whole)
	step("applied again", [][]firewall.Flow{received}, again)
	tcpErr = errors.New("refused")
	step("TCP sockets not readable", [][]firewall.Flow{later}, again)
	tcpErr = nil

	present = false
	step("table removed by another program", [][]firewall.Flow{later, received}, first, whole)
	present, presentErr = false, errors.New("nft")
	step("nft does not answer", [][]firewall.Flow{received}, again)
	present, presentErr = true, nil

	e.flowsDue.Store(true)
	readErr = errors.New("refused")
	// The marks already set are no longer trusted.
	unread := firewall.OpenFlows{InboundTCP: later, UDPUnread: true}
	step("sockets not readable", [][]firewall.Flow{later, later}, unread)
	step("still not readable", [][]firewall.Flow{later, later}, unread)
	readErr = nil
	step("readable again", [][]firewall.Flow{later, received}, first, whole)
	e.flowsDue.Store(true)
	failSecond = true
	step("not readable the second time", [][]firewall.Flow{received, received}, first, firewall.OpenFlows{InboundTCP: received, UDPUnread: true})
	failSecond = false
	step("readable then", [][]firewall.Flow{received, received}, first, whole)

	e.flowsDue.Store(true)
	applyErr = errors.New("nft")
	step("table refused", [][]firewall.Flow{received}, first)
	applyErr = nil
	step("table accepted", [][]firewall.Flow{received, received}, first, whole)

	// Without protection nothing is kept: the next one reads again.
	saved := e.prot
	e.prot = nil
	step("released", nil)
	e.prot = saved
	step("armed again", [][]firewall.Flow{nil, received}, first, whole)
}
