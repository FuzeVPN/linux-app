// SPDX-License-Identifier: MPL-2.0

package wg

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// AmneziaEngine and AmneziaVersion name the embedded AmneziaWG engine: the
// amneziawg-go module the Windows and Android clients pin (contract
// docs/amneziawg-api.md of the control plane). The clients ask the API for
// profiles of the protocol versions it speaks (AmneziaProtocolVersions).
const (
	AmneziaEngine  = "amneziawg-go"
	AmneziaVersion = "3.1.20260814"
)

// AmneziaProtocolVersions are the AmneziaWG versions on the wire that the
// engine speaks.
var AmneziaProtocolVersions = []string{"3.1"}

// AmneziaParams are the obfuscation parameters of an AmneziaWG profile,
// already validated by the caller (engine.amneziaArgs): four paddings, four
// pairwise distinct message types (a value or a range "a-b"), the header
// protection key shared by the profiles of the node, and the two switches
// of the protocol. Junk packets, signature packets (I1 to I5), content
// padding and the optional timings stay at the defaults of the engine, as
// the server leaves them.
type AmneziaParams struct {
	S                   [4]uint16
	H                   [4]string
	HeaderProtectionKey [32]byte
	RandomTrailers      bool
	DisableCookies      bool
}

func (p *AmneziaParams) validate() error {
	if p == nil {
		return nil
	}
	for i, h := range p.H {
		if h == "" || strings.ContainsAny(h, "\n=") {
			return fmt.Errorf("invalid AmneziaWG H%d", i+1)
		}
	}
	zero := true
	for _, b := range p.HeaderProtectionKey {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return errors.New("missing AmneziaWG header protection key")
	}
	return nil
}

// amneziaUAPI is the configuration of the AmneziaWG device, in the UAPI
// format of the engine. It holds the private key and the header protection
// key: it is never logged.
func amneziaUAPI(cfg Config) string {
	p := cfg.Amnezia
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hexKey(cfg.PrivateKey))
	fmt.Fprintf(&b, "fwmark=%d\n", cfg.Mark)
	for i, s := range p.S {
		fmt.Fprintf(&b, "s%d=%d\n", i+1, s)
	}
	for i, h := range p.H {
		fmt.Fprintf(&b, "h%d=%s\n", i+1, h)
	}
	fmt.Fprintf(&b, "header_protection_key=%s\n", hex.EncodeToString(p.HeaderProtectionKey[:]))
	fmt.Fprintf(&b, "random_trailers=%t\n", p.RandomTrailers)
	fmt.Fprintf(&b, "disable_cookies=%t\n", p.DisableCookies)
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

// startAmnezia creates the TUN interface and runs the AmneziaWG engine on
// it. Like wireguard-go, the engine marks every packet of its transport with
// cfg.Mark (SO_MARK), which the routing (rule 5260) and the firewall send
// outside the tunnel.
func startAmnezia(cfg Config) (*awgdevice.Device, error) {
	tunDev, err := awgtun.CreateTUN(InterfaceName, cfg.mtu())
	if err != nil {
		return nil, err
	}
	return runAmnezia(tunDev, awgconn.NewDefaultBind(), cfg)
}

// runAmnezia runs the AmneziaWG engine on tunDev, its transport on bind. It
// closes tunDev when it fails.
func runAmnezia(tunDev awgtun.Device, bind awgconn.Bind, cfg Config) (*awgdevice.Device, error) {
	logger := awgdevice.NewLogger(awgdevice.LogLevelError, "fuzevpn-awg: ")
	dev := awgdevice.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(amneziaUAPI(cfg)); err != nil {
		dev.Close()
		// The message of the engine may quote a value of the profile.
		return nil, errors.New("the AmneziaWG engine refused the configuration")
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}
