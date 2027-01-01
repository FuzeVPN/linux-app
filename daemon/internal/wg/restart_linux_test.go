// SPDX-License-Identifier: MPL-2.0

package wg

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// Two in-memory wireguard-go devices. Replacing the peer must clear the
// previous session and negotiate another one, without rebuilding the TUN.
func TestRestartPeerRequiresNewUserspaceHandshake(t *testing.T) {
	cfg, key := amneziaPairConfig(t)
	cfg.Amnezia = nil
	cfg.Endpoint = netip.MustParseAddrPort("127.0.0.1:1")
	cfg.PersistentKeepalive = 0
	binds := bindtest.NewChannelBinds()
	clientTUN, serverTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	server := device.NewDevice(serverTUN.TUN(), binds[1], device.NewLogger(device.LogLevelError, "server: "))
	defer server.Close()
	if err := server.IpcSet(wireGuardUAPI(Config{
		PrivateKey:    key,
		PeerPublicKey: cfg.PrivateKey.PublicKey(),
		AllowedIPs:    cfg.Addresses,
		Endpoint:      netip.MustParseAddrPort("127.0.0.1:2"),
	})); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(clientTUN.TUN(), binds[0], device.NewLogger(device.LogLevelError, "client: "))
	defer dev.Close()
	if err := dev.IpcSet(wireGuardUAPI(cfg)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	tunnel := &Tunnel{dev: dev}
	exchange := func(to string) time.Time {
		t.Helper()
		packet := tuntest.Ping(netip.MustParseAddr(to), cfg.Addresses[0].Addr())
		deadline := time.After(15 * time.Second)
		for {
			select {
			case clientTUN.Outbound <- packet:
			case <-deadline:
				t.Fatal("wireguard-go did not accept the packet")
			}
			select {
			case got := <-serverTUN.Inbound:
				if !bytes.Equal(got, packet) {
					// Sent again by the previous exchange.
					continue
				}
				stats, err := tunnel.Stats()
				if err != nil || !stats.HasHandshake {
					t.Fatalf("no handshake after packet delivery: %v", err)
				}
				return stats.LastHandshake
			case <-time.After(100 * time.Millisecond):
			case <-deadline:
				t.Fatal("peer did not receive any packet")
			}
		}
	}
	first := exchange("10.240.0.1")
	if err := tunnel.RestartPeer(cfg); err != nil {
		t.Fatal(err)
	}
	if s, err := tunnel.Stats(); err != nil || s.HasHandshake || !s.LastHandshake.IsZero() {
		t.Fatalf("previous handshake survived the change: %+v, %v", s, err)
	}
	if exchange("10.240.0.2").Equal(first) {
		t.Fatal("next transport reused the previous session")
	}
}
