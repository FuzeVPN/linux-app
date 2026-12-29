// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// accountBench is one computer, its service, and an API with several
// accounts. The API answers from where each device really is: the endpoint of
// a configuration tells the city a tunnel would reach.
type accountBench struct {
	t      *testing.T
	d      *fakeDaemon
	daemon ipc.Client

	mu      sync.Mutex
	devices map[string][]*benchDevice // by account
	created int
	dual    bool // the last registration asked for IPv4 and IPv6

	// The accounts the local identities belong to.
	wireGuard, openVPN string
	keys               int

	// What the service heard of a location and the requests that name one,
	// in the order they came.
	moves []string
	// Every request about the devices, but the reading of the list.
	requests []string
	// The options of the last connection.
	sent struct{ ExpectedDeviceID, LocationID, Endpoint string }

	unreadable bool              // the API refuses the device list
	before     map[string]func() // run before a request is answered
	refusals   map[string]openVPNAnswer
}

type benchDevice struct {
	id, key, city string
	// Its profiles besides WireGuard, and whether it lacks that one.
	amnezia, openVPN, bare bool
}

func (d *benchDevice) profiles() []api.DeviceProfile {
	profiles := []api.DeviceProfile{}
	for protocol, active := range map[string]bool{"wireguard": !d.bare, "openvpn": d.openVPN, "amneziawg": d.amnezia} {
		if active {
			profiles = append(profiles, api.DeviceProfile{Protocol: protocol, Status: "active"})
		}
	}
	return profiles
}

var benchLocations = []api.Location{
	{ID: "paris-01", City: "Paris", DisplayName: "Paris", CountryCode: "FR", SupportedProtocols: []string{"wireguard", "openvpn"}, SupportedIPFamilies: dualStack},
	{ID: "frankfurt-01", City: "Frankfurt", DisplayName: "Frankfurt", CountryCode: "DE", SupportedProtocols: []string{"wireguard", "openvpn"}, SupportedIPFamilies: dualStack},
}

func newAccountBench(t *testing.T) *accountBench {
	t.Helper()
	d, app := connectingDaemon(t, &portalProbe{})
	b := &accountBench{t: t, d: d, daemon: app.daemon, devices: map[string][]*benchDevice{}, before: map[string]func(){}, refusals: map[string]openVPNAnswer{}}
	d.set("access_token", "session-u1")
	d.handle("store.delete", func(raw json.RawMessage) (any, *ipc.Error) {
		var arg struct{ Key string }
		_ = json.Unmarshal(raw, &arg)
		d.mu.Lock()
		delete(d.store, arg.Key)
		d.mu.Unlock()
		return nil, nil
	})
	account := func(raw json.RawMessage) string {
		var arg struct{ AccountID string }
		_ = json.Unmarshal(raw, &arg)
		return arg.AccountID
	}
	d.handle("wireguard.prepareIdentityForAccount", func(raw json.RawMessage) (any, *ipc.Error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.wireGuard != account(raw) {
			b.wireGuard, b.openVPN = account(raw), ""
			b.keys++
		}
		return nil, nil
	})
	d.handle("wireguard.getOrCreatePublicKey", func(raw json.RawMessage) (any, *ipc.Error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.wireGuard != account(raw) {
			return nil, &ipc.Error{Code: "key_unavailable"}
		}
		return fmt.Sprintf("key-%d", b.keys), nil
	})
	d.handle("openvpn.getOrCreateCsr", func(raw json.RawMessage) (any, *ipc.Error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.openVPN = account(raw)
		return "csr", nil
	})
	d.handle("wireguard.deviceMoved", func(raw json.RawMessage) (any, *ipc.Error) {
		var arg struct{ LocationID string }
		_ = json.Unmarshal(raw, &arg)
		b.moved("service " + arg.LocationID)
		return nil, nil
	})
	d.handle("wireguard.connect", func(raw json.RawMessage) (any, *ipc.Error) { return nil, b.connected(raw) })
	d.handle("openvpn.importAndConnect", func(raw json.RawMessage) (any, *ipc.Error) {
		b.mu.Lock()
		foreign := b.wireGuard != "" && b.wireGuard != b.openVPN
		b.mu.Unlock()
		if foreign {
			return nil, &ipc.Error{Code: "openvpn_local_identity_failed"}
		}
		return nil, b.connected(raw)
	})
	startAPI(t, b.answer)
	return b
}

func (b *accountBench) moved(what string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.moves = append(b.moves, what)
}

// heard returns the moves so far. A request that ends without an answer
// leaves its handler running beside the test: the moves are read under the
// lock.
func (b *accountBench) heard() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.moves
}

func (b *accountBench) connected(raw json.RawMessage) *ipc.Error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := json.Unmarshal(raw, &b.sent); err != nil {
		b.t.Error(err)
	}
	return nil
}

// add registers a device of the account and returns it.
func (b *accountBench) add(user, key, city string) *benchDevice {
	b.created++
	device := &benchDevice{id: fmt.Sprintf("dev-%d", b.created), key: key, city: city}
	b.devices[user] = append(b.devices[user], device)
	return device
}

func (b *accountBench) answer(w http.ResponseWriter, r *http.Request, body map[string]string) {
	request := r.Method + " " + r.URL.Path
	if before := b.before[request]; before != nil {
		before()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/devices") {
		b.requests = append(b.requests, request)
	}
	user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer session-")
	send := func(status int, value any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(value)
	}
	if body["location_id"] != "" {
		b.moves = append(b.moves, "API "+body["location_id"])
	}
	if refusal, refused := b.refusals[request]; refused {
		send(refusal.status, refusal.body)
		return
	}
	configuration := func(device *benchDevice) api.DeviceConfiguration {
		return api.DeviceConfiguration{DeviceID: device.id, Address: "10.8.0.2/32", Endpoint: device.city + ":51820"}
	}
	switch request {
	case "POST /v1/auth/login":
		user, _, _ := strings.Cut(body["email"], "@")
		send(http.StatusOK, map[string]string{"access_token": "session-" + user})
		return
	case "GET /v1/me":
		send(http.StatusOK, api.Profile{UserID: user, Email: user + "@example.com"})
		return
	case "GET /v1/locations":
		send(http.StatusOK, map[string]any{"locations": benchLocations})
		return
	case "GET /v1/devices":
		if b.unreadable {
			send(http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		list := []any{}
		for _, device := range b.devices[user] {
			list = append(list, map[string]any{"device_id": device.id, "kind": "vpn", "location": map[string]string{"id": device.city}, "profiles": device.profiles()})
		}
		send(http.StatusOK, map[string]any{"limit": 5, "devices": list})
		return
	case "POST /v1/devices":
		_, b.dual = body["ip_families"]
		for _, device := range b.devices[user] {
			if device.key == body["public_key"] && !device.bare {
				if device.amnezia && device.city != body["location_id"] {
					send(http.StatusConflict, map[string]string{"error": "device_location_locked"})
					return
				}
				device.city = body["location_id"]
				send(http.StatusOK, configuration(device))
				return
			}
		}
		send(http.StatusCreated, configuration(b.add(user, body["public_key"], body["location_id"])))
		return
	}
	for _, device := range b.devices[user] {
		switch request {
		case "POST /v1/devices/" + device.id + "/profiles/wireguard":
			device.key, device.bare = body["public_key"], false
			send(http.StatusCreated, configuration(device))
			return
		case "DELETE /v1/devices/" + device.id + "/profiles/amneziawg":
			device.amnezia = false
			if device.bare && !device.openVPN {
				b.devices[user] = slices.DeleteFunc(b.devices[user], func(d *benchDevice) bool { return d == device })
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case "POST /v1/devices/" + device.id + "/profiles/openvpn":
			activation := issued("cert", longValidity).body.(api.OpenVPNActivation)
			activation.DeviceID, activation.Endpoint = device.id, device.city+":51820"
			if _, dual := body["ip_families"]; dual {
				activation.IPFamilies, activation.Addresses = dualStack, append(activation.Addresses, "fd00::2/128")
			}
			send(http.StatusCreated, activation)
			return
		case "POST /v1/devices/" + device.id + "/location-migrations":
			switch {
			case device.bare:
				send(http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			case device.amnezia && device.city != body["location_id"]:
				send(http.StatusConflict, map[string]string{"error": "device_location_locked"})
				return
			}
			source := device.city
			device.city = body["location_id"]
			send(http.StatusOK, map[string]string{"migration_id": "move", "device_id": device.id,
				"source_location_id": source, "target_location_id": device.city, "status": "ready"})
			return
		}
	}
	b.t.Errorf("unexpected request %s of %s", request, user)
	http.NotFound(w, r)
}

// run executes one command, as a process of its own would.
func (b *accountBench) run(args ...string) (code int, output, errOutput string) {
	app, out, err := testApp(b.daemon)
	code = app.Run(args)
	return code, out.String(), err.String()
}

func (b *accountBench) signIn(user string) (output string) {
	b.t.Helper()
	useStdin(b.t, "password\n")
	code, output, errOutput := b.run("login", "--email", user+"@example.com")
	if code != 0 {
		b.t.Fatalf("login: %s", errOutput)
	}
	return output
}

// Whatever another client did to the device of this computer since the last
// connection, the next one reaches the chosen city at the first attempt.
func TestConnectionReachesTheChosenCity(t *testing.T) {
	changes := map[string]func(*accountBench, *benchDevice){
		"nothing": func(*accountBench, *benchDevice) {},
		"moved":   func(_ *accountBench, device *benchDevice) { device.city = "frankfurt-01" },
		"removed": func(b *accountBench, _ *benchDevice) { b.devices["u1"] = nil },
		"replaced": func(b *accountBench, _ *benchDevice) {
			b.devices["u1"] = nil
			b.d.set("current_device_id", b.add("u1", "key-1", "frankfurt-01").id)
		},
		"another account, then back": func(b *accountBench, _ *benchDevice) {
			b.signIn("u2")
			if code, _, said := b.run("connect", "frankfurt"); code != 0 {
				b.t.Fatalf("other account: %s", said)
			}
			b.signIn("u1")
		},
	}
	for _, protocol := range []string{"wireguard", "openvpn", "auto"} {
		for _, amnezia := range []bool{false, true} {
			for name, change := range changes {
				t.Run(fmt.Sprintf("%s/AmneziaWG=%v/%s", protocol, amnezia, name), func(t *testing.T) {
					b := newAccountBench(t)
					if code, _, said := b.run("connect", "paris", "--protocol", protocol); code != 0 {
						t.Fatalf("first connection: %s", said)
					}
					device := b.devices["u1"][0]
					if amnezia {
						// Set up by the window.
						device.amnezia = true
						b.d.set("amneziawg_profile", "cached")
						b.d.set("amneziawg_device_id", device.id)
					}
					change(b, device)
					b.sent.Endpoint = ""
					if code, _, said := b.run("connect", "paris", "--protocol", protocol); code != 0 {
						t.Fatalf("exit %d, %s", code, said)
					}
					if b.sent.Endpoint != "paris-01:51820" || b.sent.LocationID != "paris-01" || b.sent.ExpectedDeviceID != b.d.get("current_device_id") {
						t.Fatalf("sent %+v", b.sent)
					}
					if current := b.d.get("current_device_id"); !slices.ContainsFunc(b.devices["u1"], func(d *benchDevice) bool { return d.id == current && d.city == "paris-01" }) {
						t.Fatalf("bound to %q", current)
					}
				})
			}
		}
	}
}

// Signing in to another account is a first registration for this computer,
// whatever the previous account left in the store.
func TestSignInDropsTheDeviceOfAnotherAccount(t *testing.T) {
	const notice = "This computer is not registered in your account. fuzevpn connect adds it.\n"
	for _, trace := range []string{"", "amneziawg_profile", "amneziawg_device_id"} {
		for _, protocol := range []string{"wireguard", "openvpn", "auto"} {
			t.Run(trace+"/"+protocol, func(t *testing.T) {
				b := newAccountBench(t)
				device := b.add("u2", "key-0", "frankfurt-01")
				device.amnezia = trace != ""
				b.wireGuard = "u2"
				b.d.set("access_token", "session-u2")
				b.d.set("current_device_id", device.id)
				b.d.set("stealth_cache", "entries")
				if trace != "" {
					b.d.set(trace, device.id)
				}
				output := b.signIn("u1")
				if !strings.HasSuffix(output, "Signed in as u1@example.com.\n"+notice) {
					t.Errorf("said %q", output)
				}
				for key, want := range map[string]string{"current_device_id": "", "amneziawg_profile": "", "stealth_cache": "", "device_removed": "u1"} {
					if got := b.d.get(key); got != want {
						t.Errorf("%s = %q", key, got)
					}
				}
				code, _, said := b.run("connect", "paris", "--protocol", protocol)
				if code != 0 || !b.dual || b.sent.Endpoint != "paris-01:51820" {
					t.Fatalf("exit %d, dual stack %v, sent %+v, %s", code, b.dual, b.sent, said)
				}
				if b.d.get("device_removed") != "" || len(b.devices["u2"]) != 1 {
					t.Errorf("removal still recorded %q, devices %d", b.d.get("device_removed"), len(b.devices["u2"]))
				}
			})
		}
	}
}

func TestSignInKeepsWhatItCannotCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(b *accountBench, device *benchDevice)
		// The binding and the removal recorded at the end, for a device
		// bound to dev-1 at the start.
		device, removed string
		said            bool
	}{
		{"list unreadable", func(b *accountBench, _ *benchDevice) { b.unreadable = true; b.devices["u1"] = nil }, "dev-1", "", false},
		{"device present", func(*accountBench, *benchDevice) {}, "dev-1", "", false},
		{"no device", func(b *accountBench, _ *benchDevice) {
			b.d.mu.Lock()
			delete(b.d.store, "current_device_id")
			b.d.mu.Unlock()
			b.before["GET /v1/devices"] = func() { b.t.Error("list read for no device") }
		}, "", "", false},
		{"bound elsewhere during the reading", func(b *accountBench, _ *benchDevice) {
			b.devices["u1"] = nil
			b.before["GET /v1/devices"] = func() { b.d.set("current_device_id", "dev-9") }
		}, "dev-9", "", false},
		{"bound elsewhere during the removal", func(b *accountBench, _ *benchDevice) {
			b.devices["u1"] = nil
			b.d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
				b.d.set("current_device_id", "dev-9")
				return b.d.compareAndSet(raw)
			})
		}, "dev-9", "", false},
		{"removal not recorded", func(b *accountBench, _ *benchDevice) {
			b.devices["u1"] = nil
			b.refuseWrite("device_removed", "storage_failure")
		}, "dev-1", "", false},
		// Its clients never register the computer by themselves.
		{"older service", func(b *accountBench, _ *benchDevice) {
			b.devices["u1"] = nil
			b.refuseWrite("device_removed", "invalid_argument")
		}, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			device := b.add("u1", "key-0", "paris-01")
			b.d.set("current_device_id", device.id)
			b.d.set("amneziawg_profile", "cached")
			tc.setup(b, device)
			output := b.signIn("u1")
			if got := b.d.get("current_device_id"); got != tc.device {
				t.Errorf("bound to %q", got)
			}
			if got := b.d.get("device_removed"); got != tc.removed {
				t.Errorf("removal recorded for %q", got)
			}
			if (b.d.get("amneziawg_profile") == "") != tc.said || strings.Contains(output, "not registered") != tc.said {
				t.Errorf("cache %q, said %q", b.d.get("amneziawg_profile"), output)
			}
		})
	}
}

// refuseWrite makes the service refuse to write key.
func (b *accountBench) refuseWrite(key, code string) {
	b.d.handle("store.write", func(raw json.RawMessage) (any, *ipc.Error) {
		var arg struct{ Key, Value string }
		_ = json.Unmarshal(raw, &arg)
		if arg.Key == key {
			return nil, &ipc.Error{Code: code}
		}
		b.d.set(arg.Key, arg.Value)
		return nil, nil
	})
}

// A device removed from another client, that had AmneziaWG: the connection
// the user asks for registers the computer again. A list that cannot be read
// proves nothing.
func TestConnectRegistersARemovedDeviceAgain(t *testing.T) {
	for _, protocol := range []string{"wireguard", "openvpn", "auto"} {
		for _, unreadable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unreadable=%v", protocol, unreadable), func(t *testing.T) {
				b := newAccountBench(t)
				b.d.set("current_device_id", "dev-gone")
				b.d.set("amneziawg_profile", "cached")
				b.d.set("amneziawg_device_id", "dev-gone")
				b.d.set("device_removed", "u1")
				b.unreadable = unreadable
				code, _, said := b.run("connect", "paris", "--protocol", protocol)
				if unreadable {
					if code != 1 || b.d.get("current_device_id") != "dev-gone" || b.d.get("amneziawg_profile") != "cached" || b.d.get("device_removed") != "u1" || len(b.devices["u1"]) != 0 {
						t.Fatalf("exit %d, %s", code, said)
					}
					return
				}
				if code != 0 || !b.dual || b.d.get("current_device_id") != "dev-1" || b.d.get("amneziawg_profile") != "" || b.d.get("device_removed") != "" {
					t.Fatalf("exit %d, dual stack %v, bound to %q, %s", code, b.dual, b.d.get("current_device_id"), said)
				}
			})
		}
	}
}

// A command that ends between the discovery and the new registration leaves
// the trace of the removal: no client registers the computer by itself.
func TestInterruptedConnectionLeavesTheRemovalKnown(t *testing.T) {
	for _, protocol := range []string{"wireguard", "openvpn"} {
		t.Run(protocol, func(t *testing.T) {
			b := newAccountBench(t)
			b.d.set("current_device_id", "dev-gone")
			b.refusals["POST /v1/devices"] = refusal(http.StatusForbidden, "forbidden")
			if code, _, _ := b.run("connect", "paris", "--protocol", protocol); code != 1 {
				t.Fatalf("exit %d", code)
			}
			if bound, removed := b.d.get("current_device_id"), b.d.get("device_removed"); bound != "" || removed != "u1" {
				t.Fatalf("bound to %q, removal recorded for %q", bound, removed)
			}
			delete(b.refusals, "POST /v1/devices")
			code, _, said := b.run("connect", "paris", "--protocol", protocol)
			if bound, removed := b.d.get("current_device_id"), b.d.get("device_removed"); code != 0 || bound != "dev-1" || removed != "" {
				t.Fatalf("exit %d, bound to %q, removal recorded for %q, %s", code, bound, removed, said)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		setup func(b *accountBench)
		// The binding and the removal recorded at the end.
		device, removed string
	}{
		{"bound by another client", func(b *accountBench) {
			b.d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
				b.d.set("current_device_id", "dev-9")
				return b.d.compareAndSet(raw)
			})
		}, "dev-9", ""},
		{"removal not recorded", func(b *accountBench) { b.refuseWrite("device_removed", "storage_failure") }, "dev-gone", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			b.d.set("current_device_id", "dev-gone")
			tc.setup(b)
			code, _, said := b.run("connect", "paris")
			if bound, removed := b.d.get("current_device_id"), b.d.get("device_removed"); code != 1 || bound != tc.device || removed != tc.removed || len(b.devices["u1"]) != 0 {
				t.Fatalf("exit %d, bound to %q, removal recorded for %q, %s", code, bound, removed, said)
			}
		})
	}
	// An older service refuses the key, and the connection goes on.
	b := newAccountBench(t)
	b.d.set("current_device_id", "dev-gone")
	b.refuseWrite("device_removed", "invalid_argument")
	if code, _, said := b.run("connect", "paris"); code != 0 || b.d.get("current_device_id") != "dev-1" {
		t.Fatalf("older service: exit %d, bound to %q, %s", code, b.d.get("current_device_id"), said)
	}
}

// The state of a removal belongs to one account, and lasts until the API has
// confirmed a device.
func TestRemovalEndsWithAConfirmedDeviceOfThatAccount(t *testing.T) {
	for _, tc := range []struct {
		name, removed, want string
		bound               bool
	}{
		{"registered", "u1", "", false},
		{"registration refused", "u1", "u1", false},
		{"listed, then refused", "u1", "", true},
		{"other account", "u2", "u2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			b.d.set("device_removed", tc.removed)
			if tc.bound {
				b.d.set("current_device_id", b.add("u1", "key-1", "paris-01").id)
			}
			if strings.HasSuffix(tc.name, "refused") {
				b.refusals["POST /v1/devices"] = refusal(http.StatusConflict, "device_limit")
			}
			b.run("connect", "paris")
			if got := b.d.get("device_removed"); got != tc.want {
				t.Fatalf("removal recorded for %q", got)
			}
		})
	}
}

// OpenVPN on a device of the window needs the identities of this account as
// well: the service refuses its tunnel while the WireGuard one belongs to
// another account.
func TestOpenVPNOnASharedDevicePreparesTheIdentities(t *testing.T) {
	b := newAccountBench(t)
	device := b.add("u1", "", "paris-01")
	device.amnezia = true
	b.d.set("amneziawg_device_id", device.id)
	b.wireGuard, b.openVPN = "u2", "u2"
	if code, _, said := b.run("connect", "paris", "--protocol", "openvpn"); code != 0 {
		t.Fatalf("exit %d, %s", code, said)
	}
	if b.d.called("wireguard.getOrCreatePublicKey") || b.sent.Endpoint != "paris-01:51820" {
		t.Fatalf("sent %+v", b.sent)
	}
}

// The service hears of a location before the API does, and hears of the
// former one again only after a refusal that leaves no doubt.
func TestServiceKnowsWhereTheDeviceGoes(t *testing.T) {
	const register, migrate = "POST /v1/devices", "POST /v1/devices/dev-1/location-migrations"
	move := []string{"service paris-01", "API paris-01"}
	back := append(slices.Clone(move), "service frankfurt-01")
	draining := openVPNAnswer{http.StatusAccepted, map[string]string{"migration_id": "move", "device_id": "dev-1",
		"source_location_id": "frankfurt-01", "target_location_id": "paris-01", "status": "draining"}}
	lost := openVPNAnswer{}
	failed := refusal(503, "internal_error")
	asked := func(times int) []string {
		return append(slices.Clone(move), slices.Repeat([]string{"API paris-01"}, times-1)...)
	}
	for _, tc := range []struct {
		name    string
		device  string // "", "wireguard" or "amneziawg"
		refusal *openVPNAnswer
		want    []string
		// Answers to the first requests, before refusal. The API carries out
		// the ones whose answer is lost.
		first []openVPNAnswer
	}{
		{"first registration", "", nil, move, nil},
		{"first registration refused", "", answer(refusal(409, "device_limit")), move, nil},
		{"moved", "wireguard", nil, move, nil},
		{"refused", "wireguard", answer(refusal(409, "server_full")), back, nil},
		{"unavailable", "wireguard", answer(refusal(503, "node_unavailable")), back, nil},
		{"dual stack refused", "", answer(refusal(409, "ipv6_unavailable")), append(slices.Clone(move), move...), nil},
		{"server failure", "wireguard", answer(refusal(501, "internal_error")), move, nil},
		{"unavailable, without a cause", "wireguard", &failed, asked(3), nil},
		{"server failure, then lost", "wireguard", &lost, asked(3), []openVPNAnswer{failed}},
		{"lost, then limited", "wireguard", answer(refusal(429, "rate_limited")), asked(2), []openVPNAnswer{lost}},
		{"lost, then refused for the key and the room", "wireguard", answer(refusal(409, "server_full")), append(asked(2), move...),
			[]openVPNAnswer{lost, refusal(409, "device_identity_revoked")}},
		{"another move in progress", "wireguard", answer(refusal(409, "location_migration_pending")), move, nil},
		{"shared device moved", "amneziawg", nil, move, nil},
		{"shared device refused", "amneziawg", answer(refusal(409, "device_location_locked")), back, nil},
		{"shared device, server failure", "amneziawg", &failed, move, nil},
		{"shared device, accepted then lost", "amneziawg", &draining, move, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			if tc.device != "" {
				device := b.add("u1", "key-1", "frankfurt-01")
				device.amnezia = tc.device == "amneziawg"
				b.d.set("current_device_id", device.id)
			}
			b.d.handle("wireguard.recreateIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			if tc.refusal != nil {
				b.refusals["GET /v1/devices/dev-1/location-migrations/move"] = refusal(http.StatusNotFound, "not_found")
				answers := tc.first
				next := func() {
					answer := *tc.refusal
					b.mu.Lock()
					if len(answers) > 0 {
						answer, answers = answers[0], answers[1:]
					}
					b.mu.Unlock()
					if answer.status == lost.status {
						b.moved("API paris-01")
						panic(http.ErrAbortHandler)
					}
					b.refusals[register], b.refusals[migrate] = answer, answer
				}
				b.before[register], b.before[migrate] = next, next
			}
			code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
			if (code == 0) != (tc.refusal == nil) {
				t.Errorf("exit %d, %s", code, said)
			}
			if heard := b.heard(); !reflect.DeepEqual(heard, tc.want) {
				t.Errorf("heard %q, want %q", heard, tc.want)
			}
		})
	}
}

func answer(a openVPNAnswer) *openVPNAnswer { return &a }

// A stop the service has already seen when it hears of the location ends the
// command before the API moves anything. Any other failure does not.
func TestAMoveIsNotRequestedAfterAStop(t *testing.T) {
	for _, code := range []string{"operation_cancelled", "not_implemented", "storage_failure"} {
		t.Run(code, func(t *testing.T) {
			b := newAccountBench(t)
			b.d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				return map[string]any{"tunnel": nil, "protection": nil, "stopGeneration": "g"}, nil
			})
			b.d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return map[string]any{"stopGeneration": "g"}, nil })
			b.d.handle("wireguard.deviceMoved", func(raw json.RawMessage) (any, *ipc.Error) {
				if string(raw) != `{"locationId":"paris-01","stopGeneration":"g"}` {
					t.Errorf("arguments %s", raw)
				}
				return nil, &ipc.Error{Code: code}
			})
			exit, _, said := b.run("connect", "paris")
			stopped := code == "operation_cancelled"
			if (exit != 0) != stopped || (len(b.moves) == 0) != stopped || strings.Contains(said, "The VPN operation was cancelled.") != stopped {
				t.Fatalf("exit %d, heard %q, %s", exit, b.moves, said)
			}
		})
	}
}

// A device changed by another client is said as such. A stop comes first.
func TestChangedDeviceIsNotACancellation(t *testing.T) {
	const text = "The device of this computer changed during the connection. Run the command again.\n"
	for _, tc := range []struct {
		name             string
		stopped, service bool
		want             string
	}{
		{"seen by the command", false, false, text},
		{"seen by the service", false, true, text},
		{"stopped as well", true, false, "The VPN operation was cancelled.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			var mu sync.Mutex
			generation := "g"
			b.d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				mu.Lock()
				defer mu.Unlock()
				return map[string]any{"tunnel": nil, "protection": nil, "stopGeneration": generation}, nil
			})
			b.d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return map[string]any{"stopGeneration": "g"}, nil })
			if tc.service {
				b.d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
					return nil, &ipc.Error{Code: "device_changed", Message: "other"}
				})
			} else {
				b.before["POST /v1/devices"] = func() {
					b.d.set("current_device_id", "dev-9")
					if tc.stopped {
						mu.Lock()
						generation = "stopped"
						mu.Unlock()
					}
				}
			}
			code, _, said := b.run("connect", "paris")
			if code != 1 || said != tc.want {
				t.Fatalf("exit %d, %q", code, said)
			}
		})
	}
}

// A country FuzeVPN does not serve, or a name that several cities share, is
// refused before anything changes.
func TestUnknownLocationKeepsTheSelection(t *testing.T) {
	for _, query := range []string{"gr", "ro", "is", "es"} {
		b := newAccountBench(t)
		b.d.set("selected_location", "frankfurt-01")
		code, _, said := b.run("connect", query)
		if code != 1 || !strings.HasSuffix(said, "\nUnknown location. List them with: fuzevpn locations\n") ||
			b.d.get("selected_location") != "frankfurt-01" || b.d.called("wireguard.prepareConnection") {
			t.Errorf("%s: exit %d, %q, selection %q", query, code, said, b.d.get("selected_location"))
		}
	}
	b := newAccountBench(t)
	if code, _, said := b.run("connect", "frank"); code != 0 || b.sent.Endpoint != "frankfurt-01:51820" {
		t.Errorf("frank: exit %d, %s", code, said)
	}
}
