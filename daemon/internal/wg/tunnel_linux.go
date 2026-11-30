// SPDX-License-Identifier: MPL-2.0

// Package wg runs the WireGuard interface. The kernel implementation (Linux
// 5.6 and later, or the backported module) is used when available; otherwise
// the embedded userspace implementation (wireguard-go) creates a TUN device.
package wg

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// InterfaceName is the WireGuard interface owned by FuzeVPN.
const InterfaceName = "fuzevpn-wg"

// DefaultMTU leaves room for WireGuard over IPv6 on a 1500 byte link.
const DefaultMTU = 1420

// Config is a validated tunnel configuration.
type Config struct {
	PrivateKey          wgtypes.Key
	PeerPublicKey       wgtypes.Key
	Endpoint            netip.AddrPort
	Addresses           []netip.Prefix
	AllowedIPs          []netip.Prefix
	Mark                uint32
	PersistentKeepalive time.Duration
}

// Stats are the peer counters.
type Stats struct {
	Received      uint64
	Sent          uint64
	LastHandshake time.Time
}

// Tunnel is a running WireGuard interface.
type Tunnel struct {
	Kernel bool

	mu     sync.Mutex
	dev    *device.Device
	closed bool
}

func ipNets(prefixes []netip.Prefix) []net.IPNet {
	result := make([]net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		a := p.Addr().Unmap()
		result = append(result, net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(p.Bits(), a.BitLen())})
	}
	return result
}

func createKernelLink() error {
	attrs := netlink.NewLinkAttrs()
	attrs.Name = InterfaceName
	attrs.MTU = DefaultMTU
	err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
	if err == nil {
		return nil
	}
	// The module may simply not be loaded yet.
	_ = exec.Command("modprobe", "wireguard").Run()
	return netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
}

// Up creates and configures the interface. The caller adds routes and DNS.
func Up(cfg Config) (*Tunnel, error) {
	if err := netconf.DeleteLink(InterfaceName); err != nil {
		return nil, fmt.Errorf("stale interface: %w", err)
	}
	t := &Tunnel{}
	if err := createKernelLink(); err == nil {
		t.Kernel = true
		if err := configureKernel(cfg); err != nil {
			_ = netconf.DeleteLink(InterfaceName)
			return nil, err
		}
	} else {
		dev, err := startUserspace(cfg)
		if err != nil {
			return nil, fmt.Errorf("WireGuard unavailable (kernel and userspace): %w", err)
		}
		t.dev = dev
	}
	if err := netconf.AddAddresses(InterfaceName, cfg.Addresses); err != nil {
		t.Close()
		return nil, err
	}
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func configureKernel(cfg Config) error {
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	mark := int(cfg.Mark)
	keepalive := cfg.PersistentKeepalive
	endpoint := net.UDPAddrFromAddrPort(cfg.Endpoint)
	return client.ConfigureDevice(InterfaceName, wgtypes.Config{
		PrivateKey:   &cfg.PrivateKey,
		FirewallMark: &mark,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   cfg.PeerPublicKey,
			Endpoint:                    endpoint,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  ipNets(cfg.AllowedIPs),
			PersistentKeepaliveInterval: &keepalive,
		}},
	})
}

func hexKey(k wgtypes.Key) string { return fmt.Sprintf("%x", k[:]) }

func startUserspace(cfg Config) (*device.Device, error) {
	tunDev, err := tun.CreateTUN(InterfaceName, DefaultMTU)
	if err != nil {
		return nil, err
	}
	logger := device.NewLogger(device.LogLevelError, "fuzevpn-wg: ")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hexKey(cfg.PrivateKey))
	fmt.Fprintf(&b, "fwmark=%d\n", cfg.Mark)
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", hexKey(cfg.PeerPublicKey))
	fmt.Fprintf(&b, "endpoint=%s\n", cfg.Endpoint)
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(cfg.PersistentKeepalive/time.Second))
	b.WriteString("replace_allowed_ips=true\n")
	for _, p := range cfg.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.Masked())
	}
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

// Stats reads the peer counters.
func (t *Tunnel) Stats() (Stats, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return Stats{}, errors.New("tunnel closed")
	}
	if t.dev != nil {
		return userspaceStats(t.dev)
	}
	client, err := wgctrl.New()
	if err != nil {
		return Stats{}, err
	}
	defer client.Close()
	d, err := client.Device(InterfaceName)
	if err != nil {
		return Stats{}, err
	}
	if len(d.Peers) != 1 {
		return Stats{}, errors.New("unexpected peers")
	}
	p := d.Peers[0]
	return Stats{Received: uint64(p.ReceiveBytes), Sent: uint64(p.TransmitBytes), LastHandshake: p.LastHandshakeTime}, nil
}

func userspaceStats(dev *device.Device) (Stats, error) {
	text, err := dev.IpcGet()
	if err != nil {
		return Stats{}, err
	}
	var s Stats
	var sec, nsec int64
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(value, 10, 64)
		switch key {
		case "rx_bytes":
			s.Received = uint64(n)
		case "tx_bytes":
			s.Sent = uint64(n)
		case "last_handshake_time_sec":
			sec = n
		case "last_handshake_time_nsec":
			nsec = n
		}
	}
	if sec > 0 {
		s.LastHandshake = time.Unix(sec, nsec)
	}
	return s, nil
}

// Close removes the interface.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if t.dev != nil {
		t.dev.Close()
		t.dev = nil
	}
	return netconf.DeleteLink(InterfaceName)
}

// RemoveStale deletes a WireGuard interface left by a previous run.
func RemoveStale() error { return netconf.DeleteLink(InterfaceName) }
