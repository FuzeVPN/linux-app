// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	// Test only: the daemon itself never links infra/conf (every protocol
	// of Xray, about 14 MB).
	"github.com/xtls/xray-core/infra/conf"
)

// Values in the shapes the API sends; none of them is a real credential.
var (
	testRaw = Transport{Type: TransportRaw, UUID: "6f1c4a0e-7b0a-4c9e-9a5e-2d5c1b7f3a10",
		ServerName: "www.exemple-voisin.test", PublicKey: "Wt7Hk0BqY5V1xEr-7Kj3cQx9oZQb2l8mN4pFvUa6sTg",
		ShortID: "0123abcd", Fingerprint: "chrome"}
	testXHTTP = Transport{Type: TransportXHTTP, UUID: "6f1c4a0e-7b0a-4c9e-9a5e-2d5c1b7f3a10",
		ServerName: "www.exemple-voisin.test", PublicKey: "Wt7Hk0BqY5V1xEr-7Kj3cQx9oZQb2l8mN4pFvUa6sTg",
		ShortID: "0123abcd", Fingerprint: "chrome", Path: "/lab", Mode: "auto"}
	testDestination = netip.MustParseAddrPort("198.51.100.7:51820")
)

// labConfig is the JSON configuration of the lab client (fzxray.py,
// client_dokodemo and vless_out of the Stealth measures), with the settings
// the service adds: mark, congestion control, connection limit, buffer and
// log.
func labConfig(t *testing.T, p plan) []byte {
	t.Helper()
	tr := p.transport
	stream := map[string]any{
		"network":  "raw",
		"security": "reality",
		"realitySettings": map[string]any{
			"serverName":  tr.ServerName,
			"fingerprint": tr.Fingerprint,
			"password":    tr.PublicKey,
			"shortId":     tr.ShortID,
		},
		"sockopt": map[string]any{"mark": p.mark, "tcpCongestion": p.congestion, "tcpUserTimeout": 20000},
	}
	if tr.Type == TransportXHTTP {
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{
			"path": tr.Path, "mode": tr.Mode,
			// An xmux replaces every default of conf.SplitHTTPConfig.Build:
			// the lab keeps its request and reuse limits.
			"xmux": map[string]any{
				"maxConnections":   p.maxConnections,
				"hMaxRequestTimes": "600-900",
				"hMaxReusableSecs": "1800-3000",
			},
		}
	}
	config := map[string]any{
		"log":    map[string]any{"access": "none", "loglevel": "warning"},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"bufferSize": 512}}},
		"inbounds": []any{map[string]any{
			"tag": "wireguard-local", "listen": p.listen.Addr().String(), "port": p.listen.Port(), "protocol": "tunnel",
			"settings": map[string]any{"allowedNetwork": "udp",
				"rewriteAddress": p.destination.Addr().String(), "rewritePort": p.destination.Port()},
		}},
		"outbounds": []any{map[string]any{
			"tag": "entry", "protocol": "vless",
			"settings": map[string]any{
				"address": p.entry.Addr().String(), "port": p.entry.Port(),
				"id": tr.UUID, "encryption": "none",
			},
			"streamSettings": stream,
		}},
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func messageText(t *testing.T, m *serial.TypedMessage) string {
	t.Helper()
	if m == nil {
		return "<nil>"
	}
	i, err := m.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return prototext.Format(i)
}

// The protobuf configuration is the one infra/conf builds from the JSON
// configuration measured in the lab: the defaults copied by hand stay in
// step with the engine.
func TestConfigMatchesInfraConf(t *testing.T) {
	for _, tr := range []Transport{testRaw, testXHTTP} {
		for _, congestion := range []string{"", "bbr"} {
			for _, maxConnections := range []int32{1, 3} {
				p := plan{
					listen: netip.MustParseAddrPort("127.0.0.1:51821"), destination: testDestination,
					entry: netip.MustParseAddrPort("203.0.113.24:443"), transport: tr,
					mark: 0x6675, congestion: congestion, maxConnections: maxConnections,
				}
				got, err := p.config()
				if err != nil {
					t.Fatal(err)
				}
				var c conf.Config
				if err := json.Unmarshal(labConfig(t, p), &c); err != nil {
					t.Fatal(err)
				}
				want, err := c.Build()
				if err != nil {
					t.Fatal(err)
				}
				compareConfigs(t, tr.Type+" "+congestion, got, want)
			}
		}
	}
}

func compareConfigs(t *testing.T, name string, got, want *core.Config) {
	t.Helper()
	// The order of the apps does not matter: each one is a distinct type.
	apps := map[string]*serial.TypedMessage{}
	for _, app := range got.App {
		apps[app.Type] = app
	}
	if len(apps) != len(want.App) {
		t.Errorf("%s: %d apps, want %d", name, len(got.App), len(want.App))
	}
	for _, app := range want.App {
		if !proto.Equal(apps[app.Type], app) {
			t.Errorf("%s app %s:\n got %s\nwant %s", name, app.Type, messageText(t, apps[app.Type]), messageText(t, app))
		}
	}
	if len(got.Inbound) != len(want.Inbound) || len(got.Outbound) != len(want.Outbound) {
		t.Fatalf("%s: handlers %d/%d, want %d/%d", name, len(got.Inbound), len(got.Outbound), len(want.Inbound), len(want.Outbound))
	}
	for i := range want.Inbound {
		if !proto.Equal(got.Inbound[i], want.Inbound[i]) {
			t.Errorf("%s inbound:\n got %s%s\nwant %s%s", name,
				messageText(t, got.Inbound[i].ReceiverSettings), messageText(t, got.Inbound[i].ProxySettings),
				messageText(t, want.Inbound[i].ReceiverSettings), messageText(t, want.Inbound[i].ProxySettings))
		}
	}
	for i := range want.Outbound {
		if !proto.Equal(got.Outbound[i], want.Outbound[i]) {
			t.Errorf("%s outbound:\n got %s%s\nwant %s%s", name,
				messageText(t, got.Outbound[i].SenderSettings), messageText(t, got.Outbound[i].ProxySettings),
				messageText(t, want.Outbound[i].SenderSettings), messageText(t, want.Outbound[i].ProxySettings))
		}
	}
}
