// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"

	"github.com/xtls/xray-core/app/dispatcher"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	// Handlers registered in init: inbound and outbound managers, and the
	// raw TCP dialer (XHTTP registers its own through the import above).
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

// Tags of the two handlers.
const (
	inboundTag  = "wireguard-local"
	outboundTag = "entry"
)

// connectionBuffer is the buffer of each connection on every architecture:
// Xray's default is 4 KiB on arm64 and 512 KiB on amd64.
const connectionBuffer = 512 << 10

// tcpUserTimeout is how long, in milliseconds, data sent to the entry may stay
// without an acknowledgement before the connection is given up.
const tcpUserTimeout = 20_000

// DefaultMaxConnections is the XHTTP connection limit when the API gives
// none (policy.max_parallel_connections), and its maximum.
const DefaultMaxConnections = 3

// plan is one validated attempt with its local settings.
type plan struct {
	listen         netip.AddrPort // the UDP inbound, on the loopback
	destination    netip.AddrPort // WireGuard endpoint of the node
	entry          netip.AddrPort
	transport      Transport // Normalized
	mark           uint32
	congestion     string // "" or "bbr"
	maxConnections int32
}

func rangeOf(from, to int32) *splithttp.RangeConfig {
	return &splithttp.RangeConfig{From: from, To: to}
}

func ipOf(addr netip.Addr) *xnet.IPOrDomain {
	return xnet.NewIPOrDomain(xnet.IPAddress(addr.Unmap().AsSlice()))
}

// config builds the engine configuration of the plan: what infra/conf
// builds from the JSON configuration of the lab client (config_test.go).
func (p plan) config() (*core.Config, error) {
	t := p.transport
	id, err := uuid.ParseString(t.UUID)
	if err != nil {
		return nil, invalidError("uuid")
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(t.PublicKey)
	if err != nil || len(publicKey) != 32 {
		return nil, invalidError("public key")
	}
	// conf.REALITYConfig.Build: 8 bytes, the short id at the start.
	shortID := make([]byte, 8)
	if _, err := hex.Decode(shortID, []byte(t.ShortID)); err != nil {
		return nil, invalidError("short id")
	}
	// conf.REALITYConfig.Build for a client without spider settings.
	realityConfig := &reality.Config{
		Fingerprint: t.Fingerprint, ServerName: t.ServerName, PublicKey: publicKey, ShortId: shortID,
		SpiderX: "/", SpiderY: make([]int64, 10),
	}
	stream := &internet.StreamConfig{
		ProtocolName:     "tcp",
		SecurityType:     serial.GetMessageType(realityConfig),
		SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(realityConfig)},
		// Every dial carries the mark (raw and XHTTP alike), so that the
		// firewall and the routing rule of the mark send the connection to
		// the entry outside the tunnel. TCP_CONGESTION only when the kernel
		// offers it.
		SocketSettings: &internet.SocketConfig{
			Mark: int32(p.mark), TcpCongestion: p.congestion,
			// A network that takes everything and answers nothing would
			// otherwise hold the single connection of the raw transport for a
			// quarter of an hour, the retransmissions of TCP.
			TcpUserTimeout: tcpUserTimeout,
			// conf.SocketConfig.Build default (used for domain targets only).
			HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, MaxConcurrentTry: 4},
		},
	}
	switch t.Type {
	case TransportRaw:
	case TransportXHTTP:
		// The defaults conf.SplitHTTPConfig.Build fills in for settings of
		// only a path, a mode and xmux.maxConnections. An xmux replaces all
		// of its defaults: the request and reuse limits are repeated.
		stream.ProtocolName = "splithttp"
		stream.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: "splithttp",
			Settings: serial.ToTypedMessage(&splithttp.Config{
				Path: t.Path, Mode: t.Mode,
				XPaddingBytes:        rangeOf(0, 0),
				XPaddingKey:          "x_padding",
				XPaddingHeader:       "X-Padding",
				XPaddingPlacement:    "queryInHeader",
				XPaddingMethod:       "repeat-x",
				UplinkHTTPMethod:     "POST",
				SessionIDPlacement:   "path",
				SeqPlacement:         "path",
				UplinkDataPlacement:  splithttp.PlacementAuto,
				UplinkDataKey:        "X-Data",
				UplinkChunkSize:      rangeOf(0, 0),
				ScMaxEachPostBytes:   rangeOf(0, 0),
				ScMinPostsIntervalMs: rangeOf(0, 0),
				ScStreamUpServerSecs: rangeOf(0, 0),
				SessionIDLength:      rangeOf(0, 0),
				Xmux: &splithttp.XmuxConfig{
					MaxConcurrency:   rangeOf(0, 0),
					MaxConnections:   rangeOf(p.maxConnections, p.maxConnections),
					CMaxReuseTimes:   rangeOf(0, 0),
					HMaxRequestTimes: rangeOf(600, 900),
					HMaxReusableSecs: rangeOf(1800, 3000),
				},
			}),
		}}
	default:
		return nil, invalidError("transport type")
	}
	return &core.Config{
		App: []*serial.TypedMessage{
			// The console error log goes to slog (log.go). No access log:
			// it would name destinations.
			serial.ToTypedMessage(&applog.Config{
				ErrorLogType: applog.LogType_Console, ErrorLogLevel: clog.Severity_Warning,
				AccessLogType: applog.LogType_None,
			}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&policy.Config{Level: map[uint32]*policy.Policy{0: {
				Timeout: &policy.Policy_Timeout{},
				Stats:   &policy.Policy_Stats{},
				Buffer:  &policy.Policy_Buffer{Connection: connectionBuffer},
			}}}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: inboundTag,
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(p.listen.Port()))}},
				Listen:   ipOf(p.listen.Addr()),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				AllowedNetworks: []xnet.Network{xnet.Network_UDP},
				RewriteAddress:  ipOf(p.destination.Addr()),
				RewritePort:     uint32(p.destination.Port()),
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag:            outboundTag,
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
			ProxySettings: serial.ToTypedMessage(&vlessout.Config{Vnext: &protocol.ServerEndpoint{
				Address: ipOf(p.entry.Addr()),
				Port:    uint32(p.entry.Port()),
				// No flow (no Vision): the payload is WireGuard, not TLS.
				User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
					Id: id.String(), Encryption: "none",
				})},
			}}),
		}},
	}, nil
}
