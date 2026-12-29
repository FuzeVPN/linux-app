// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// fakeDaemon answers the local protocol on a socket in a temporary
// directory: a key-value store and the handlers a test installs.
type fakeDaemon struct {
	mu       sync.Mutex
	store    map[string]string
	handlers map[string]func(args json.RawMessage) (any, *ipc.Error)
	calls    []string
}

func startFakeDaemon(t *testing.T) (*fakeDaemon, *App) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fzcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	d := &fakeDaemon{store: map[string]string{}, handlers: map[string]func(json.RawMessage) (any, *ipc.Error){}}
	d.handle("store.compareAndSet", d.compareAndSet)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go d.serve(conn)
		}
	}()
	app := &App{Version: "test", Out: &strings.Builder{}, Err: &strings.Builder{}, daemon: ipc.Client{Path: path}}
	return d, app
}

func (d *fakeDaemon) handle(name string, h func(args json.RawMessage) (any, *ipc.Error)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[name] = h
}

func (d *fakeDaemon) get(key string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.store[key]
}

func (d *fakeDaemon) set(key, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.store[key] = value
}

func (d *fakeDaemon) compareAndSet(raw json.RawMessage) (any, *ipc.Error) {
	var arg struct {
		Key             string
		Expected, Value *string
	}
	if json.Unmarshal(raw, &arg) != nil {
		return nil, ipc.Errorf("invalid_argument", "invalid conditional write")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	current, ok := d.store[arg.Key]
	if ok != (arg.Expected != nil) || ok && *arg.Expected != current {
		return false, nil
	}
	if arg.Value == nil {
		delete(d.store, arg.Key)
	} else {
		d.store[arg.Key] = *arg.Value
	}
	return true, nil
}

func (d *fakeDaemon) called(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.calls {
		if c == name {
			return true
		}
	}
	return false
}

func (d *fakeDaemon) serve(conn net.Conn) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	var req ipc.Request
	if json.Unmarshal(line, &req) != nil {
		return
	}
	name := req.Channel + "." + req.Method
	var key struct{ Key, Value string }
	_ = json.Unmarshal(req.Args, &key)
	d.mu.Lock()
	d.calls = append(d.calls, name)
	h := d.handlers[name]
	var result any
	var ipcErr *ipc.Error
	switch {
	case h != nil:
		d.mu.Unlock()
		result, ipcErr = h(req.Args)
		d.mu.Lock()
	case name == "store.read":
		if v, ok := d.store[key.Key]; ok {
			result = v
		}
	case name == "store.write":
		d.store[key.Key] = key.Value
	default:
		ipcErr = &ipc.Error{Code: "not_implemented"}
	}
	d.mu.Unlock()
	resp := ipc.Response{Error: ipcErr}
	if ipcErr == nil && result != nil {
		resp.Result, _ = json.Marshal(result)
	}
	encoded, _ := json.Marshal(resp)
	_, _ = conn.Write(append(encoded, '\n'))
}

func out(a *App) string { return a.Out.(*strings.Builder).String() }
func errOut(a *App) string {
	return a.Err.(*strings.Builder).String()
}

// Older API versions returned the device without profile metadata.
func legacyDeviceList(w http.ResponseWriter, id string) {
	_ = json.NewEncoder(w).Encode(api.DeviceList{Limit: 5, Devices: []api.Device{{DeviceID: id, Kind: "vpn"}}})
}

// familyAPI records the ip_families of each request and refuses dual stack
// with 503 ipv6_unavailable, as an exhausted IPv6 pool does.
type familyAPI struct {
	mu       sync.Mutex
	families [][]string
}

func (f *familyAPI) requests() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.families...)
}

func (f *familyAPI) start(t *testing.T, path string, ok any) *api.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/devices" {
			legacyDeviceList(w, "dev-1")
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		var body struct {
			IPFamilies []string `json:"ip_families"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.families = append(f.families, body.IPFamilies)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if len(body.IPFamilies) > 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"ipv6_unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ok)
	}))
	t.Cleanup(srv.Close)
	client := api.New("token", "test", nil)
	client.BaseURL = srv.URL
	return client
}

func wireGuardIdentity(d *fakeDaemon) {
	d.handle("wireguard.prepareIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	d.handle("wireguard.getOrCreatePublicKey", func(json.RawMessage) (any, *ipc.Error) { return "public-key", nil })
}

var dualStackLocation = api.Location{ID: "fr-par-01", DisplayName: "Paris", CountryCode: "FR", SupportedProtocols: []string{"wireguard", "openvpn"}, SupportedIPFamilies: []string{"ipv4", "ipv6"}}

func TestEnrollFallsBackToIPv4WhenIPv6IsUnavailable(t *testing.T) {
	d, app := startFakeDaemon(t)
	wireGuardIdentity(d)
	var fake familyAPI
	client := fake.start(t, "/v1/devices", api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.8.0.2/32"})
	cfg, families, err := app.enroll(context.Background(), client, api.Profile{UserID: "u1"}, dualStackLocation, "wireguard")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if cfg.DeviceID != "dev-1" || families != nil {
		t.Fatalf("got %+v %v", cfg, families)
	}
	want := [][]string{{"ipv4", "ipv6"}, nil}
	if !reflect.DeepEqual(fake.requests(), want) {
		t.Fatalf("requests: %v", fake.requests())
	}
	if d.get("current_device_id") != "dev-1" {
		t.Fatal("device not recorded")
	}
}

// A lock on a legacy registration may be released through OpenVPN once.
// Even a stale or empty device list never authorizes removing AmneziaWG.
func TestLegacyLocationLockNeverRemovesAmneziaWG(t *testing.T) {
	const list = "GET /v1/devices"
	const post = "POST /v1/devices"
	const ovpn = "DELETE /v1/devices/dev-1/profiles/openvpn"
	for _, tc := range []struct {
		name, metadata      string
		cached, staysLocked bool
		want                []string
	}{
		{"legacy OpenVPN", "unspecified", false, false, []string{list, post, ovpn, post}},
		{"stale metadata", "unspecified", false, true, []string{list, post, ovpn, post}},
		{"legacy AmneziaWG cache", "unspecified", true, true, []string{list}},
		{"empty list", "missing", false, true, []string{list, post}},
		{"unknown protocol", "future", false, true, []string{list, post}},
		{"WireGuard only", "wireguard", false, true, []string{list, post}},
		{"OpenVPN only", "openvpn", false, true, []string{list, post}},
		{"OpenVPN with WireGuard", "both", false, false, []string{list, post, ovpn, post}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			if tc.cached {
				d.set("amneziawg_profile", "cached")
			}
			d.handle("openvpn.deleteProfile", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case list:
					switch tc.metadata {
					case "unspecified":
						legacyDeviceList(w, "dev-1")
					case "missing":
						_ = json.NewEncoder(w).Encode(api.DeviceList{Limit: 5, Devices: []api.Device{}})
					default:
						profiles := []api.DeviceProfile{{Protocol: tc.metadata, Status: "active"}}
						if tc.metadata == "both" {
							profiles = []api.DeviceProfile{{Protocol: "openvpn", Status: "active"}, {Protocol: "wireguard", Status: "active"}}
						}
						_ = json.NewEncoder(w).Encode(api.DeviceList{Limit: 5, Devices: []api.Device{{
							DeviceID: "dev-1", Kind: "vpn", Profiles: profiles,
						}}})
					}
				case post:
					if !tc.staysLocked && d.called("openvpn.deleteProfile") {
						_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
						return
					}
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
				case ovpn:
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if (err != nil) != tc.staysLocked || tc.staysLocked && !tc.cached && !api.IsCode(err, "device_location_locked") {
				t.Fatalf("got %v", err)
			}
			var requests []string
			for _, request := range fake.seen()[2:] {
				requests = append(requests, strings.TrimSuffix(request, " Bearer classic-session"))
			}
			if !reflect.DeepEqual(requests, tc.want) || d.called("wireguard.resetAmneziaWGIdentity") ||
				// Only the local records of a device the account no longer has.
				d.called("store.delete") != (tc.metadata == "missing") ||
				d.called("openvpn.deleteProfile") != (len(tc.want) == 4) || d.called("openvpn.prepareConnection") {
				t.Fatalf("requests %v, want %v", requests, tc.want)
			}
			if tc.cached {
				assertSharedDeviceIntact(t, d)
			}
		})
	}
}

func TestEnrollAsksDualStackOnlyAtFirstRegistration(t *testing.T) {
	d, app := startFakeDaemon(t)
	wireGuardIdentity(d)
	d.set("current_device_id", "dev-1")
	var fake familyAPI
	client := fake.start(t, "/v1/devices", api.DeviceConfiguration{DeviceID: "dev-1"})
	if _, _, err := app.enroll(context.Background(), client, api.Profile{UserID: "u1"}, dualStackLocation, "wireguard"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if !reflect.DeepEqual(fake.requests(), [][]string{nil}) {
		t.Fatalf("requests: %v", fake.requests())
	}
}

func TestOpenVPNActivationFallsBackToIPv4WhenIPv6IsUnavailable(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
	var fake familyAPI
	client := fake.start(t, "/v1/devices/dev-1/profiles/openvpn", issued("cert", longValidity).body)
	activation, err := app.openVPNActivation(context.Background(), client, map[string]string{"accountId": "u1", "deviceId": "dev-1"}, dualStack, false)
	if err != nil || activation.DeviceID != "dev-1" {
		t.Fatalf("got %+v %v", activation, err)
	}
	if !reflect.DeepEqual(fake.requests(), [][]string{{"ipv4", "ipv6"}, nil}) {
		t.Fatalf("requests: %v", fake.requests())
	}
}

func TestOpenVPNConnectArgsDefaultAllowedIPs(t *testing.T) {
	// A nil slice stored in an interface is not nil: the default must test
	// the length of the activation's list.
	args := openVPNConnectArgs(api.OpenVPNActivation{Address: "10.9.0.2/32"}, false, nil)
	if got, ok := args["allowedIps"].([]string); !ok || !reflect.DeepEqual(got, []string{"0.0.0.0/0"}) {
		t.Fatalf("IPv4: %#v", args["allowedIps"])
	}
	args = openVPNConnectArgs(api.OpenVPNActivation{Address: "10.9.0.2/32"}, true, nil)
	if got := args["allowedIps"].([]string); !reflect.DeepEqual(got, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("dual stack: %v", got)
	}
	args = openVPNConnectArgs(api.OpenVPNActivation{AllowedIPs: []string{"0.0.0.0/0"}}, false, map[string]any{"killSwitch": true})
	if args["killSwitch"] != true || !reflect.DeepEqual(args["addresses"], []string{""}) {
		t.Fatalf("got %v", args)
	}
	encoded, _ := json.Marshal(openVPNConnectArgs(api.OpenVPNActivation{}, false, nil))
	if strings.Contains(string(encoded), `"allowedIps":null`) {
		t.Fatalf("null allowedIps sent: %s", encoded)
	}
}

func TestChooseProtocolRequiresExplicitOpenVPN(t *testing.T) {
	both := api.Location{ID: "a", SupportedProtocols: []string{"wireguard", "openvpn"}}
	wgOnly := api.Location{ID: "b"}
	ovpnOnly := api.Location{ID: "c", SupportedProtocols: []string{"openvpn"}}
	cases := []struct {
		preference string
		location   api.Location
		ready      bool
		want       string
	}{
		{"auto", both, true, "wireguard"},
		{"auto", wgOnly, false, "wireguard"},
		{"auto", ovpnOnly, true, ""},
		{"openvpn", ovpnOnly, true, "openvpn"},
		{"auto", api.Location{ID: "e", SupportedProtocols: []string{"amneziawg"}}, true, ""},
		{"unknown", both, true, ""},
		{"auto", ovpnOnly, false, ""},
		{"wireguard", ovpnOnly, true, ""},
		{"wireguard", both, false, "wireguard"},
		{"openvpn", wgOnly, true, ""},
		{"openvpn", both, false, ""},
		{"openvpn", both, true, "openvpn"},
		{"auto", api.Location{ID: "d", SupportedProtocols: []string{"ikev2"}}, true, ""},
	}
	for _, c := range cases {
		got, err := chooseProtocol(c.preference, c.location, c.ready)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%s at %s (ready %v): got %q %v, want %q", c.preference, c.location.ID, c.ready, got, err, c.want)
		}
	}
	if _, err := chooseProtocol("openvpn", both, false); !errors.Is(err, errOpenVPNMissing) {
		t.Errorf("missing runtime: %v", err)
	}
}

func TestMatchLocationPrefersALocationOfferingTheProtocol(t *testing.T) {
	locations := []api.Location{
		{ID: "us-nyc-01", City: "New York", CountryCode: "US"},
		{ID: "us-mia-01", City: "Miami", CountryCode: "US", SupportedProtocols: []string{"wireguard", "openvpn"}},
		{ID: "paris-01", City: "Paris", CountryCode: "FR"},
	}
	openvpn := func(l api.Location) bool { _, err := chooseProtocol("openvpn", l, true); return err == nil }
	if got, _ := matchLocation(locations, "us", openvpn); got.ID != "us-mia-01" {
		t.Errorf("country: got %s", got.ID)
	}
	// A more precise tier still wins; the protocol check then explains.
	if got, _ := matchLocation(locations, "us-nyc-01", openvpn); got.ID != "us-nyc-01" {
		t.Errorf("identifier: got %s", got.ID)
	}
	if got, ok := matchLocation(locations, "fr", openvpn); !ok || got.ID != "paris-01" {
		t.Errorf("unusable only match: got %s %v", got.ID, ok)
	}
}

func TestAutomaticNeverStartsOpenVPNAfterWireGuardFailure(t *testing.T) {
	for _, code := range []string{"tunnel_handshake_timeout", "runtime_owned_by_another_user",
		"permission_denied", "not_logged_in", "captive_portal_suspected", "clock_unsynchronized",
		"network_unavailable", "broker_busy", "operation_cancelled", "unknown_failure"} {
		t.Run(code, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: code}
			})
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
			})
			err := app.connect(t.Context(), []string{"paris"})
			if !hasServiceCode(err, code) || len(fake.seen()) != 3 || d.called("openvpn.isAvailable") ||
				d.called("openvpn.prepareConnection") || d.called("openvpn.importAndConnect") {
				t.Fatalf("first run: %v, requests %v", err, fake.seen())
			}
			if code == "tunnel_handshake_timeout" && !strings.Contains(errOut(app), "AmneziaWG and Stealth") {
				t.Errorf("missing desktop advice: %q", errOut(app))
			}
		})
	}
}

func TestResolverUsesTheSystemResolverForUnauthorizedAccounts(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("wireguard.resolveApiAddresses", func(json.RawMessage) (any, *ipc.Error) {
		return nil, &ipc.Error{Code: "permission_denied"}
	})
	client, err := app.apiClient(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := client.Resolve(context.Background())
	if err != nil || addrs != nil {
		t.Fatalf("permission_denied: got %v %v", addrs, err)
	}
	d.handle("wireguard.resolveApiAddresses", func(json.RawMessage) (any, *ipc.Error) {
		return nil, &ipc.Error{Code: "api_bootstrap_unavailable"}
	})
	if _, err := client.Resolve(context.Background()); !hasServiceCode(err, "api_bootstrap_unavailable") {
		t.Fatalf("other failures must stop the request: %v", err)
	}
	d.handle("wireguard.resolveApiAddresses", func(json.RawMessage) (any, *ipc.Error) {
		return []string{"192.0.2.10"}, nil
	})
	if addrs, err := client.Resolve(context.Background()); err != nil || !reflect.DeepEqual(addrs, []string{"192.0.2.10"}) {
		t.Fatalf("addresses: %v %v", addrs, err)
	}
}

func statusWith(protection map[string]any, tunnel map[string]any) func(json.RawMessage) (any, *ipc.Error) {
	return func(json.RawMessage) (any, *ipc.Error) {
		result := map[string]any{"protection": nil, "tunnel": nil, "autoConnect": false}
		if protection != nil {
			result["protection"] = protection
		}
		if tunnel != nil {
			result["tunnel"] = tunnel
		}
		return result, nil
	}
}

func TestStatusNamesTheRemainingProtectionAndItsRemedy(t *testing.T) {
	cases := []struct {
		protection map[string]any
		want       string
		absent     string
	}{
		{map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": true, "webRtcProtection": true, "splitTunnel": "off"},
			"Disconnected, partial protection active (DNS, IPv6 and UDP blocked; fuzevpn disconnect releases it)", ""},
		{map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": false, "webRtcProtection": false, "splitTunnel": "include"},
			"Disconnected, protection armed (fuzevpn disconnect releases it)", ""},
		{map[string]any{"phase": "prepared", "killSwitch": true, "dnsProtection": true},
			"traffic blocked by the kill switch (fuzevpn disconnect releases it)", ""},
		// In inclusion mode, only the list and DNS are blocked.
		{map[string]any{"phase": "prepared", "killSwitch": true, "dnsProtection": false, "splitTunnel": "include"},
			"Disconnected, DNS and the addresses of the split-tunnel list blocked by the kill switch, the rest uses the normal connection (fuzevpn disconnect releases it)", "traffic blocked"},
		{map[string]any{"phase": "prepared", "killSwitch": true, "splitTunnel": "exclude"},
			"traffic blocked by the kill switch (fuzevpn disconnect releases it)", "split-tunnel list"},
		{map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": false, "splitTunnel": "include", "enforced": false},
			"network protection not applied right now", "split-tunnel list"},
		{map[string]any{"phase": "prepared", "killSwitch": true, "ownedByAnotherUser": true},
			"sudo fuzevpn disconnect", "(fuzevpn disconnect releases it)"},
		{nil, "Disconnected\n", "releases"},
	}
	for i, c := range cases {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(c.protection, nil))
		if err := app.status(context.Background()); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if !strings.Contains(out(app), c.want) || (c.absent != "" && strings.Contains(out(app), c.absent)) {
			t.Errorf("%d: got\n%s", i, out(app))
		}
	}
}

// A protection restored from an unreadable record belongs to nobody: any
// authorized account releases it with a plain disconnect, which the
// protocol's networkProtectionStatus says even when system.status reports it
// as another account's.
func TestStatusTrustsTheProtocolForAnOwnerlessProtection(t *testing.T) {
	restored := map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true, "dnsProtection": true, "webRtcProtection": true, "ownedByAnotherUser": true}
	cases := []struct {
		name   string
		detail map[string]any
		want   string
		absent string
	}{
		{"ownerless", map[string]any{"active": true, "killSwitch": true, "phase": "prepared", "ownedByAnotherUser": false},
			"traffic blocked by the kill switch (fuzevpn disconnect releases it)", "sudo"},
		{"really another account", map[string]any{"active": true, "killSwitch": true, "phase": "prepared", "ownedByAnotherUser": true},
			"sudo fuzevpn disconnect", "(fuzevpn disconnect releases it)"},
		{"inactive answer", map[string]any{"active": false, "ownedByAnotherUser": false},
			"sudo fuzevpn disconnect", "(fuzevpn disconnect releases it)"},
		{"no answer", nil, "sudo fuzevpn disconnect", "(fuzevpn disconnect releases it)"},
	}
	for _, c := range cases {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(restored, nil))
		if c.detail != nil {
			detail := c.detail
			d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) { return detail, nil })
		}
		if err := app.status(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !strings.Contains(out(app), c.want) || strings.Contains(out(app), c.absent) {
			t.Errorf("%s: got\n%s", c.name, out(app))
		}
	}
	// After a failed connection, the account is told how to lift it.
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(restored, nil))
	d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"active": true, "killSwitch": true, "phase": "prepared", "ownedByAnotherUser": false}, nil
	})
	app.explainRemainingProtection(context.Background(), &ipc.Error{Code: "tunnel_handshake_timeout"})
	if !strings.Contains(errOut(app), "The kill switch keeps blocking") {
		t.Errorf("after failure: got %q", errOut(app))
	}
}

func TestFailedConnectionExplainsTheRemainingProtection(t *testing.T) {
	partial := map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": true, "webRtcProtection": false, "splitTunnel": "exclude"}
	cases := []struct {
		name       string
		protection map[string]any
		cause      error
		want       string
	}{
		{"partial", partial, &ipc.Error{Code: "tunnel_handshake_timeout"}, "DNS and IPv6 outside the VPN stay blocked. `fuzevpn disconnect`"},
		{"partial, one", map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": false, "webRtcProtection": false, "splitTunnel": "exclude"}, &ipc.Error{Code: "tunnel_handshake_timeout"}, ": IPv6 outside the VPN stays blocked. `fuzevpn disconnect`"},
		{"kill switch", map[string]any{"phase": "prepared", "killSwitch": true}, &ipc.Error{Code: "tunnel_handshake_timeout"}, "The kill switch keeps blocking traffic outside the VPN."},
		{"kill switch, inclusion", map[string]any{"phase": "prepared", "killSwitch": true, "splitTunnel": "include"}, &ipc.Error{Code: "tunnel_handshake_timeout"},
			"The kill switch keeps blocking DNS and the addresses of the split-tunnel list outside the VPN. The rest uses the normal connection. `fuzevpn disconnect` lifts the blocking.\n"},
		{"no protection", nil, &api.Error{Status: 503, Code: "node_unavailable"}, ""},
		{"owned by another", map[string]any{"phase": "prepared", "killSwitch": true, "ownedByAnotherUser": true}, &ipc.Error{Code: "tunnel_handshake_timeout"}, ""},
		{"refused for ownership", partial, &ipc.Error{Code: "runtime_owned_by_another_user"}, ""},
		{"refused for permission", partial, &ipc.Error{Code: "permission_denied"}, ""},
		{"captive portal", partial, &ipc.Error{Code: "captive_portal_suspected"}, ""},
		{"clock", partial, &ipc.Error{Code: "clock_unsynchronized"}, ""},
		// nftables does not hold the table: the service reports no block,
		// and nothing is claimed blocked.
		{"not enforced", map[string]any{"phase": "prepared", "killSwitch": false, "dnsProtection": false, "webRtcProtection": false, "splitTunnel": "off", "enforced": false},
			&ipc.Error{Code: "tunnel_handshake_timeout"}, "The network protection is not applied right now; the service keeps retrying. `fuzevpn disconnect` releases it."},
	}
	for _, c := range cases {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(c.protection, nil))
		app.explainRemainingProtection(context.Background(), c.cause)
		got := errOut(app)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
	// Even after Ctrl+C cancelled the connection, the state is reported.
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(partial, nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	app.explainRemainingProtection(ctx, context.Canceled)
	if !d.called("system.status") || !strings.Contains(errOut(app), "fuzevpn disconnect") {
		t.Errorf("cancelled: got %q", errOut(app))
	}
}

func TestOwnershipAndCaptivePortalMessagesGiveTheWorkingRemedy(t *testing.T) {
	owned := describe(&ipc.Error{Code: "runtime_owned_by_another_user"})
	if !strings.Contains(owned, "sudo fuzevpn disconnect") {
		t.Errorf("ownership: %s", owned)
	}
	portal := describe(&ipc.Error{Code: "captive_portal_suspected", Message: "probe redirected"})
	if !strings.Contains(portal, "sign-in page") || !strings.Contains(portal, "fuzevpn disconnect") || strings.Contains(portal, "another location") {
		t.Errorf("captive portal: %s", portal)
	}
	clock := describe(&ipc.Error{Code: "clock_unsynchronized", Message: "from the service"})
	if !strings.Contains(clock, "clock") || !strings.Contains(clock, "fuzevpn disconnect") || !strings.Contains(clock, "date and time") || strings.Contains(clock, "another location") {
		t.Errorf("clock: %s", clock)
	}
}

// The service found no table for the kill switch it had to restore: status
// says the traffic was not blocked until the service started, and where to
// look. Nothing is said otherwise, nor by a service that sends no such field.
func TestStatusReportsAKillSwitchGapAtStart(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"protection": nil, "tunnel": nil, "autoConnect": false, "killSwitchGapAtStart": true}, nil
	})
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Boot:", "the kill switch was not in place when the service started", "systemctl status fuzevpnd-early-boot"} {
		if !strings.Contains(out(app), want) {
			t.Errorf("missing %q in\n%s", want, out(app))
		}
	}
	for _, reply := range []map[string]any{
		{"protection": nil, "tunnel": nil, "autoConnect": false, "killSwitchGapAtStart": false},
		{"protection": nil, "tunnel": nil, "autoConnect": false},
	} {
		d, app = startFakeDaemon(t)
		d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) { return reply, nil })
		if err := app.status(context.Background()); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out(app), "Boot:") {
			t.Errorf("gap reported for %v:\n%s", reply, out(app))
		}
	}
}

// Contract C9: no protection is armed, but the service could not remove its
// table yet. status says the network stays blocked, and how to release it.
func TestStatusReportsAPendingRelease(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"protection": nil, "tunnel": nil, "autoConnect": false, "releasePending": true}, nil
	})
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The recovery refuses to run while the service holds the instance
	// lock, so the service is stopped first.
	for _, want := range []string{"Disconnected, network still blocked", "could not be removed yet", "the network stays blocked", "retrying", "sudo systemctl stop fuzevpnd, then sudo fuzevpnd --recover-network"} {
		if !strings.Contains(out(app), want) {
			t.Errorf("missing %q in\n%s", want, out(app))
		}
	}

	// Older services send no releasePending; nothing is pending then.
	d, app = startFakeDaemon(t)
	d.handle("system.status", statusWith(nil, nil))
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out(app), "recover-network") || strings.Contains(out(app), "blocked") {
		t.Errorf("no pending release:\n%s", out(app))
	}
}

// A refused DNS configuration names the file to check, whatever the protocol.
func TestRefusedDNSConfigurationNamesTheFile(t *testing.T) {
	for _, code := range []string{"wireguard_dns_configuration_failed", "openvpn_dns_configuration_failed"} {
		if text := describe(&ipc.Error{Code: code, Message: "synthetic"}); !strings.Contains(text, "/etc/resolv.conf") {
			t.Errorf("%s: %q", code, text)
		}
	}
}

// The computer may resolve no name although the tunnel is gone: status says
// so, a disconnection does not claim a normal connection, and a sign-out does
// not doubt that the VPN is stopped.
func TestPendingResolverRestoreIsReported(t *testing.T) {
	d, app := startFakeDaemon(t)
	var pending atomic.Bool
	pending.Store(true)
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"protection": nil, "tunnel": nil, "autoConnect": false, "resolverPending": pending.Load()}, nil
	})
	for _, protocol := range []string{"wireguard", "openvpn"} {
		d.handle(protocol+".disconnect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	}
	d.handle("store.delete", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	if rc := app.Run([]string{"status"}); rc != 0 || !strings.Contains(out(app), "DNS settings:") || !strings.Contains(out(app), "names may not resolve") {
		t.Fatalf("status: exit %d, %q", rc, out(app))
	}
	if rc := app.Run([]string{"disconnect"}); rc != 1 || strings.Contains(out(app), "is restored") || !strings.Contains(errOut(app), "names may not resolve") {
		t.Fatalf("disconnect: exit %d, %q, %q", rc, out(app), errOut(app))
	}
	app.Err.(*strings.Builder).Reset()
	if rc := app.Run([]string{"logout"}); rc != 1 || !strings.Contains(errOut(app), "names may not resolve") || strings.Contains(errOut(app), "could not be confirmed") {
		t.Fatalf("logout: exit %d, %q, %q", rc, out(app), errOut(app))
	}
	pending.Store(false)
	if rc := app.Run([]string{"disconnect"}); rc != 0 || !strings.Contains(out(app), "is restored") {
		t.Fatalf("disconnect: exit %d, %q, %q", rc, out(app), errOut(app))
	}
}

// A protection that nftables does not hold (enforced false, so every
// blocking flag comes as false) is reported as not applied, never as a
// partial protection blocking IPv6. A service that omits enforced enforces.
func TestStatusReportsAProtectionNotApplied(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": false, "dnsProtection": false,
		"webRtcProtection": false, "splitTunnel": "off", "enforced": false}, nil))
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := out(app)
	for _, want := range []string{"Disconnected, network protection not applied right now (the service keeps retrying; fuzevpn disconnect releases it)",
		"Kill switch:", "DNS protection:", "WebRTC protection:"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Count(got, "not applied") != 4 || strings.Contains(got, "IPv6") || strings.Contains(got, "partial") {
		t.Errorf("got\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		for _, protection := range []string{"Kill switch:", "DNS protection:", "WebRTC protection:"} {
			if strings.HasPrefix(line, protection) && !strings.HasSuffix(line, "not applied") {
				t.Errorf("%q is not reported as not applied", line)
			}
		}
	}
	notEnforced := false
	if blocked := (&protectionState{SplitTunnel: "off", WebRTCProtection: true, Enforced: &notEnforced}).blocked(); blocked != nil {
		t.Errorf("not enforced, blocked: %v", blocked)
	}

	d, app = startFakeDaemon(t)
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": false, "dnsProtection": true,
		"webRtcProtection": false, "splitTunnel": "off", "enforced": true}, nil))
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out(app), "partial protection active (DNS and IPv6 blocked") || strings.Contains(out(app), "not applied") {
		t.Errorf("enforced: got\n%s", out(app))
	}
}

// The inclusion list leaves UDP to every other address on the ordinary
// connection: the WebRTC protection is then not reported as on.
func TestStatusReportsNoWebRTCProtectionInIncludeMode(t *testing.T) {
	for mode, want := range map[string]string{"include": "not applied in include mode", "exclude": "on", "off": "on"} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": false, "dnsProtection": true,
			"webRtcProtection": true, "splitTunnel": mode, "enforced": true}, nil))
		if err := app.status(context.Background()); err != nil {
			t.Fatal(err)
		}
		var got string
		for _, line := range strings.Split(out(app), "\n") {
			if value, found := strings.CutPrefix(line, "WebRTC protection:"); found {
				got = strings.TrimSpace(value)
			}
		}
		if got != want {
			t.Errorf("%s: WebRTC protection %q, want %q in\n%s", mode, got, want, out(app))
		}
	}
}

// F104: a protection whose owner has no active session left (ownerAway) is
// released by any authorized account with a plain disconnect, which is the
// remedy shown instead of the administrator's.
func TestStatusNamesThePlainDisconnectWhenTheOwnerIsAway(t *testing.T) {
	away := map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true, "dnsProtection": true, "webRtcProtection": true,
		"ownedByAnotherUser": true, "ownerAway": true, "enforced": true}
	cases := []struct {
		name   string
		detail map[string]any
		want   []string
		absent string
	}{
		{"owner away", map[string]any{"active": true, "phase": "prepared", "ownedByAnotherUser": true, "ownerAway": true},
			[]string{"left by another account that has no active session (fuzevpn disconnect releases it)", "another account of this computer (no active session)"}, "sudo"},
		// The protocol's answer is the confirmation: an owner back in the
		// meantime keeps the administrator's remedy.
		{"owner back", map[string]any{"active": true, "phase": "prepared", "ownedByAnotherUser": true, "ownerAway": false},
			[]string{"an administrator can release it: sudo fuzevpn disconnect"}, "no active session"},
		// Without a usable answer, system.status stands, ownerAway included.
		{"no answer", nil, []string{"fuzevpn disconnect releases it", "(no active session)"}, "sudo"},
	}
	for _, c := range cases {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(away, nil))
		if c.detail != nil {
			detail := c.detail
			d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) { return detail, nil })
		}
		if err := app.status(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(out(app), want) {
				t.Errorf("%s: missing %q in\n%s", c.name, want, out(app))
			}
		}
		if strings.Contains(out(app), c.absent) {
			t.Errorf("%s: %q in\n%s", c.name, c.absent, out(app))
		}
	}
}

var errOwnedByAnotherUserForTest = &ipc.Error{Code: "runtime_owned_by_another_user", Message: "Another account of this computer controls the VPN."}

// A command refused because another account holds the protection gets the
// remedy that works: a plain disconnect when that account has no active
// session left, the administrator otherwise.
func TestOwnershipRefusalNamesThePlainDisconnectWhenTheOwnerIsAway(t *testing.T) {
	for _, ownerAway := range []bool{true, false} {
		d, app := startFakeDaemon(t)
		d.set("access_token", "classic-session")
		// The resolver refuses an account the API exception does not admit.
		d.handle("wireguard.resolveApiAddresses", func(json.RawMessage) (any, *ipc.Error) { return nil, errOwnedByAnotherUserForTest })
		d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true,
			"ownedByAnotherUser": true, "ownerAway": ownerAway, "enforced": true}, nil))
		d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) {
			return map[string]any{"active": true, "phase": "prepared", "ownedByAnotherUser": true, "ownerAway": ownerAway}, nil
		})
		if status := app.Run([]string{"connect", "paris"}); status != 1 {
			t.Fatalf("owner away %v: exit %d", ownerAway, status)
		}
		got := errOut(app)
		if ownerAway && (!strings.Contains(got, "no active session left. Release it with: fuzevpn disconnect") || strings.Contains(got, "sudo")) {
			t.Errorf("owner away: got %q", got)
		}
		if !ownerAway && (!strings.Contains(got, "sudo fuzevpn disconnect") || strings.Contains(got, "no active session")) {
			t.Errorf("owner present: got %q", got)
		}
		if d.called("wireguard.prepareConnection") {
			t.Error("prepared after the refusal")
		}
	}
}

// F103: the location this account saved says nothing of the tunnel another
// account holds, so status leaves it out then.
func TestStatusHidesTheOwnLocationWhileAnotherAccountOwnsTheTunnel(t *testing.T) {
	tunnel := map[string]any{"protocol": "wireguard", "interface": "fuzevpn0", "connected": true}
	for _, owned := range []bool{true, false} {
		d, app := startFakeDaemon(t)
		d.set("selected_location", "paris-01")
		d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": true,
			"ownedByAnotherUser": owned, "enforced": true}, tunnel))
		d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) {
			return map[string]any{"active": true, "phase": "connected", "ownedByAnotherUser": owned}, nil
		})
		if err := app.status(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := out(app)
		if owned && (!strings.Contains(got, "Owner:") || strings.Contains(got, "Location:") || strings.Contains(got, "paris-01")) {
			t.Errorf("another account's tunnel:\n%s", got)
		}
		if !owned && (!strings.Contains(got, "Location:") || !strings.Contains(got, "paris-01") || strings.Contains(got, "Owner:")) {
			t.Errorf("own tunnel:\n%s", got)
		}
	}
	// A protection restored without owner is this account's to release:
	// networkProtectionStatus clears the ownership, and the location shows.
	d, app := startFakeDaemon(t)
	d.set("selected_location", "paris-01")
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true, "ownedByAnotherUser": true}, nil))
	d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"active": true, "phase": "prepared", "ownedByAnotherUser": false}, nil
	})
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out(app), "paris-01") {
		t.Errorf("ownerless protection:\n%s", out(app))
	}
}

func TestAPITransportFailureClassification(t *testing.T) {
	for _, err := range []error{
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
		&url.Error{Op: "Post", URL: "https://api.fuzevpn.com/v1/devices", Err: io.EOF},
		&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
		io.ErrUnexpectedEOF,
		// Offline or blocked: system.connectivity tells them apart.
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: &net.DNSError{Err: "no such host", Name: "api.fuzevpn.com"}},
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}},
	} {
		if !apiTransportFailure(err) {
			t.Errorf("%v: not a transport failure", err)
		}
	}
	for _, err := range []error{
		nil,
		&api.Error{Status: 503, Code: "node_unavailable"},
		&ipc.Error{Code: "api_bootstrap_unavailable"},
		// The resolver's refusal reaches the request through the dialer.
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: &ipc.Error{Code: "runtime_owned_by_another_user"}},
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: context.Canceled},
		&apiUnreachable{err: io.EOF},
		&apiUnreachable{err: io.EOF, connectivity: "online"},
		// Diagnosed as offline (system.connectivity), or by the service.
		errNetworkUnavailable,
		&url.Error{Op: "Get", URL: "https://api.fuzevpn.com/v1/me", Err: &ipc.Error{Code: "network_unavailable"}},
		errors.New("unexpected API response"),
		// The sign-in receiver of this computer could not listen: not the API.
		&net.OpError{Op: "listen", Net: "tcp4", Err: syscall.EADDRNOTAVAIL},
	} {
		if apiTransportFailure(err) {
			t.Errorf("%v: taken for a transport failure", err)
		}
	}
}

// portalProbe answers resolveApiAddresses: the system resolver without the
// flag, and its answer (addresses when nil) with apiUnreachable.
type portalProbe struct {
	mu      sync.Mutex
	flagged int
	answer  *ipc.Error
}

func (p *portalProbe) install(d *fakeDaemon) {
	d.handle("wireguard.resolveApiAddresses", func(raw json.RawMessage) (any, *ipc.Error) {
		var args struct {
			APIUnreachable bool `json:"apiUnreachable"`
		}
		_ = json.Unmarshal(raw, &args)
		if !args.APIUnreachable {
			return []string{}, nil
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.flagged++
		if p.answer != nil {
			return nil, p.answer
		}
		return []string{}, nil
	})
}

func (p *portalProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.flagged
}

var errPortalForTest = &ipc.Error{Code: "captive_portal_suspected", Message: "This network seems to require signing in on a web page."}

// Contract C10: an API request that fails at the transport level makes the
// command ask the service, once, whether a captive portal explains it.
func TestAPIUnreachableAsksTheServiceAboutACaptivePortal(t *testing.T) {
	// A port where nothing listens: the connection is refused.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String()
	listener.Close()
	previous := apiBaseURL
	apiBaseURL = closed
	t.Cleanup(func() { apiBaseURL = previous })

	for _, portal := range []bool{true, false} {
		d, app := startFakeDaemon(t)
		probe := &portalProbe{}
		if portal {
			probe.answer = errPortalForTest
		}
		probe.install(d)
		if status := app.Run([]string{"locations"}); status != 1 {
			t.Fatalf("portal %v: exit %d", portal, status)
		}
		got := errOut(app)
		if probe.count() != 1 {
			t.Errorf("portal %v: %d probes", portal, probe.count())
		}
		if portal && (!strings.Contains(got, "captive portal") || !strings.Contains(got, "fuzevpn disconnect") || strings.Contains(got, "cannot be reached")) {
			t.Errorf("portal: got %q", got)
		}
		if !portal && !strings.Contains(got, "The FuzeVPN API cannot be reached: ") {
			t.Errorf("no portal: got %q", got)
		}
	}

	// A refusal of the service is not a transport failure: no probe.
	d, app := startFakeDaemon(t)
	d.handle("wireguard.resolveApiAddresses", func(raw json.RawMessage) (any, *ipc.Error) {
		if strings.Contains(string(raw), "apiUnreachable") {
			t.Error("probe after a refusal of the service")
		}
		return nil, &ipc.Error{Code: "api_bootstrap_unavailable"}
	})
	if status := app.Run([]string{"locations"}); status != 1 || !strings.Contains(errOut(app), "The FuzeVPN API cannot be reached.") {
		t.Errorf("bootstrap failure: exit %d, %q", status, errOut(app))
	}
}

// interceptingAPI answers the account and the catalogue, and cuts the
// connection of the device registration, as a portal intercepting the API
// does once the protection is armed.
func interceptingAPI(t *testing.T) {
	t.Helper()
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		switch r.URL.Path {
		case "/v1/me":
			io.WriteString(w, `{"user_id":"u1","email":"me@example.com"}`)
		case "/v1/locations":
			io.WriteString(w, `{"locations":[{"id":"fr-par-01","city":"Paris","country_code":"FR","display_name":"Paris","supported_protocols":["wireguard","openvpn"]}]}`)
		default:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		}
	})
}

func connectingDaemon(t *testing.T, probe *portalProbe) (*fakeDaemon, *App) {
	t.Helper()
	d, app := startFakeDaemon(t)
	d.set("access_token", "classic-session")
	probe.install(d)
	wireGuardIdentity(d)
	d.handle("openvpn.isAvailable", func(json.RawMessage) (any, *ipc.Error) { return true, nil })
	d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	d.handle("openvpn.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true, "enforced": true}, nil))
	return d, app
}

// Behind a portal that intercepts the API once the protection is armed, the
// failed registration gets the portal message, and OpenVPN, which needs the
// same API, is not tried.
func TestConnectReportsACaptivePortalAfterTheAPIConnectionFails(t *testing.T) {
	interceptingAPI(t)
	probe := &portalProbe{answer: errPortalForTest}
	d, app := connectingDaemon(t, probe)
	if status := app.Run([]string{"connect", "paris", "--protocol", "auto"}); status != 1 {
		t.Fatalf("exit %d", status)
	}
	got := errOut(app)
	if !strings.Contains(got, "captive portal") || strings.Contains(got, "trying OpenVPN") || strings.Contains(got, "kill switch keeps blocking") {
		t.Errorf("got %q", got)
	}
	if probe.count() != 1 || d.called("openvpn.prepareConnection") {
		t.Errorf("%d probes, OpenVPN tried: %v", probe.count(), d.called("openvpn.prepareConnection"))
	}

	// Without a portal, the single failed attempt names the unreachable
	// API and the protection that remains in place.
	probe = &portalProbe{}
	d, app = connectingDaemon(t, probe)
	if status := app.Run([]string{"connect", "paris", "--protocol", "auto"}); status != 1 {
		t.Fatalf("exit %d", status)
	}
	got = errOut(app)
	if probe.count() != 1 || d.called("openvpn.prepareConnection") {
		t.Errorf("%d probes, OpenVPN tried: %v", probe.count(), d.called("openvpn.prepareConnection"))
	}
	for _, want := range []string{"The kill switch keeps blocking", "The FuzeVPN API cannot be reached: "} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}
