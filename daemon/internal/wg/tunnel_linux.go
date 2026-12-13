// SPDX-License-Identifier: MPL-2.0

// Package wg runs the WireGuard interface. The kernel implementation (Linux
// 5.6 and later, or the backported module) is used when available; otherwise
// the embedded userspace implementation (wireguard-go) creates a TUN device.
// An AmneziaWG tunnel (Config.Amnezia) always runs on the embedded
// amneziawg-go engine, on the same interface name.
package wg

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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
	// MTU of the interface; 0 means DefaultMTU.
	MTU int
	// Amnezia, when set, runs the tunnel on the embedded AmneziaWG engine
	// with these parameters instead of WireGuard.
	Amnezia *AmneziaParams
}

func (cfg Config) mtu() int {
	if cfg.MTU > 0 {
		return cfg.MTU
	}
	return DefaultMTU
}

// Stats are the peer counters.
type Stats struct {
	Received uint64
	Sent     uint64
	// LastHandshake is the wall clock time of the last handshake, as the
	// kernel or wireguard-go report it. It moves with every change of the
	// system clock and must not be compared with time.Now().
	LastHandshake time.Time
	// HasHandshake tells whether a handshake was made, and HandshakeAge is
	// then its age, counted on the boot clock (bootNow) from when this
	// process saw LastHandshake take its current value: neither a change of
	// the system clock nor a suspend falsifies it.
	HasHandshake bool
	HandshakeAge time.Duration
}

// bootNow returns the time since boot on CLOCK_BOOTTIME. It is monotonic
// and, unlike the monotonic clock of Go (CLOCK_MONOTONIC on Linux), keeps
// counting while the computer is suspended: a handshake made before a long
// suspend must read as old as it is. clock_gettime fails only for a clock
// the kernel does not know (CLOCK_BOOTTIME dates from Linux 2.6.39), which
// is decided once: the monotonic clock of the process then stands in for
// every reading, so the readings always share one scale.
var bootNow = func() func() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		start := time.Now()
		return func() time.Duration { return time.Since(start) }
	}
	return func() time.Duration {
		var ts unix.Timespec
		_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
		return time.Duration(ts.Nano())
	}
}()

// handshakeObservation follows the handshake time reported for one tunnel.
// Instants are readings of the boot clock (bootNow).
type handshakeObservation struct {
	last      time.Time     // last reported handshake (wall clock); zero without one
	seen      time.Duration // instant it was taken as having happened
	sampled   time.Duration // instant of the previous sample
	hasSample bool          // sampled is set
}

// observe records the handshake time last reported at now (boot clock) and
// returns the instant, on the boot clock, the handshake happened; ok is
// false without a handshake.
//
// A new value is dated from its wall clock age, but never older than the
// previous sample, since it changed after it, and never in the future: a
// handshake reported in the future (the system clock went back) counts as
// just made. An unchanged value keeps its date, so a later jump of the
// system clock in either direction changes nothing, while the time spent
// suspended counts. wallNow is the wall clock reading of now; the watchdog
// samples every few seconds, so a new value is never dated from the wall
// clock across a long gap.
func (o *handshakeObservation) observe(last time.Time, now time.Duration, wallNow time.Time) (seen time.Duration, ok bool) {
	previous, hadSample := o.sampled, o.hasSample
	o.sampled, o.hasSample = now, true
	if last.IsZero() {
		o.last, o.seen = time.Time{}, 0
		return 0, false
	}
	if !o.last.IsZero() && last.Equal(o.last) {
		return o.seen, true
	}
	age := wallNow.Round(0).Sub(last)
	if age < 0 {
		age = 0
	}
	if hadSample {
		if since := now - previous; since >= 0 && age > since {
			age = since
		}
	}
	o.last = last
	o.seen = now - age
	return o.seen, true
}

// Tunnel is a running WireGuard interface.
type Tunnel struct {
	Kernel bool
	// Amnezia tells that the tunnel runs on the AmneziaWG engine.
	Amnezia bool

	mu        sync.Mutex
	dev       *device.Device
	awg       *awgdevice.Device
	closed    bool
	handshake handshakeObservation
}

// validate refuses the prefixes the kernel and wireguard-go would read
// differently: an IPv4-mapped IPv6 prefix is IPv6 for wireguard-go but has
// no IPv4 mask, and an invalid prefix has no length at all.
func (cfg Config) validate() error {
	for _, list := range [][]netip.Prefix{cfg.Addresses, cfg.AllowedIPs} {
		for _, p := range list {
			if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
				return fmt.Errorf("invalid tunnel prefix %q", p)
			}
		}
	}
	if !cfg.Endpoint.IsValid() {
		return errors.New("invalid endpoint")
	}
	if cfg.MTU != 0 && (cfg.MTU < 1280 || cfg.MTU > 1500) {
		return errors.New("invalid MTU")
	}
	return cfg.Amnezia.validate()
}

// ipNets converts prefixes for wgctrl, the mask taken from the family of the
// address itself so that it always matches the length of the IP.
func ipNets(prefixes []netip.Prefix) []net.IPNet {
	result := make([]net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		a := p.Addr()
		result = append(result, net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(p.Bits(), a.BitLen())})
	}
	return result
}

func createKernelLink(mtu int) error {
	attrs := netlink.NewLinkAttrs()
	attrs.Name = InterfaceName
	attrs.MTU = mtu
	err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
	if err == nil {
		return nil
	}
	// The module may simply not be loaded yet. Bounded in time: this runs
	// under the engine lock.
	_ = netconf.LoadModule(context.Background(), "wireguard")
	return netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
}

// Up creates and configures the interface. The caller adds routes and DNS.
func Up(cfg Config) (*Tunnel, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := netconf.DeleteLink(InterfaceName); err != nil {
		return nil, fmt.Errorf("stale interface: %w", err)
	}
	t := &Tunnel{}
	if cfg.Amnezia != nil {
		dev, err := startAmnezia(cfg)
		if err != nil {
			return nil, fmt.Errorf("AmneziaWG unavailable: %w", err)
		}
		t.awg, t.Amnezia = dev, true
	} else if err := createKernelLink(cfg.mtu()); err == nil {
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
	tunDev, err := tun.CreateTUN(InterfaceName, cfg.mtu())
	if err != nil {
		return nil, err
	}
	logger := device.NewLogger(device.LogLevelError, "fuzevpn-wg: ")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(wireGuardUAPI(cfg)); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

func wireGuardUAPI(cfg Config) string {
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
	return b.String()
}

// RestartPeer discards a negotiated but stalled session when the Stealth
// transport changes. Keeping a fresh session would send encrypted payloads
// on the next transport without trying a new handshake for several minutes.
// Both implementations replace the peer on the existing interface, keeping
// the same keys, local endpoint, routes and DNS.
func (t *Tunnel) RestartPeer(cfg Config) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.Amnezia || cfg.Amnezia != nil {
		return errors.New("no WireGuard peer to restart")
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	var err error
	if t.Kernel {
		err = configureKernel(cfg)
	} else if t.dev != nil {
		err = t.dev.IpcSet(wireGuardUAPI(cfg))
	} else {
		return errors.New("WireGuard peer unavailable")
	}
	if err == nil {
		t.handshake = handshakeObservation{}
	}
	return err
}

// Stats reads the peer counters and dates the last handshake on the boot
// clock.
func (t *Tunnel) Stats() (Stats, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return Stats{}, errors.New("tunnel closed")
	}
	s, err := t.readStats()
	if err != nil {
		return Stats{}, err
	}
	now := bootNow()
	if seen, ok := t.handshake.observe(s.LastHandshake, now, time.Now()); ok {
		s.HasHandshake, s.HandshakeAge = true, now-seen
	}
	return s, nil
}

func (t *Tunnel) readStats() (Stats, error) {
	if t.dev != nil {
		return userspaceStats(t.dev)
	}
	if t.awg != nil {
		return userspaceStats(t.awg)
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

// uapiGetter is a userspace engine, wireguard-go or amneziawg-go: both report
// their counters in the same UAPI format.
type uapiGetter interface{ IpcGet() (string, error) }

func userspaceStats(dev uapiGetter) (Stats, error) {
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
	if t.awg != nil {
		t.awg.Close()
		t.awg = nil
	}
	return netconf.DeleteLink(InterfaceName)
}

// RemoveStale deletes a WireGuard interface left by a previous run.
func RemoveStale() error { return netconf.DeleteLink(InterfaceName) }
