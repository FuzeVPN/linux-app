// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

// Shared with test/location_catalog_api_test.dart. CI also runs the test
// binary outside this source directory.
//
//go:embed testdata/location_protocols.json
var locationProtocols []byte

// Shared with test/openvpn_contract_test.dart.
//
//go:embed testdata/openvpn_activation.json
var openVPNActivations []byte

func TestOpenVPNActivationContract(t *testing.T) {
	var cases []struct {
		Name, Protocol                  string
		Status                          int
		DualRequested, DualReturned, OK bool
	}
	if err := json.Unmarshal(openVPNActivations, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("read activation cases: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			activation := OpenVPNActivation{
				DeviceID: "device", Protocol: tc.Protocol, Address: "10.8.0.2/32",
				Addresses: []string{"10.8.0.2/32"}, IPFamilies: []string{"ipv4"},
			}
			if tc.DualReturned {
				activation.Addresses = append(activation.Addresses, "fd00::2/128")
				activation.IPFamilies = append(activation.IPFamilies, "ipv6")
			}
			var requested []string
			if tc.DualRequested {
				requested = []string{"ipv4", "ipv6"}
			}
			c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.Status)
				_ = json.NewEncoder(w).Encode(activation)
			})
			for _, renew := range []bool{false, true} {
				got, err := c.OpenVPNProfile(t.Context(), "device", "csr", requested, renew)
				if tc.OK {
					if err != nil || got.DeviceID != "device" {
						t.Errorf("renew=%t: valid activation lost: %v", renew, err)
					}
				} else if !IsCode(err, "invalid_api_response") || got.DeviceID != "" {
					t.Errorf("renew=%t: unexpected device=%q, err=%v", renew, got.DeviceID, err)
				}
			}
		})
	}
}

func TestOpenVPNActivationFamilies(t *testing.T) {
	const v4, v6 = "10.8.0.2/32", "fd00::2/128"
	both := []string{"ipv4", "ipv6"}
	for _, tc := range []struct {
		addresses, families, requested []string
		ok                             bool
	}{
		{nil, nil, nil, true},
		{nil, nil, both, false},
		{[]string{v4, v6}, both, both, true},
		{[]string{v4}, both, both, false},
		{[]string{v4, v4}, both, both, false},
		{[]string{v4, v6}, []string{"ipv6", "ipv4"}, nil, false},
		{[]string{v4, v6}, []string{"ipv4"}, nil, false},
		{[]string{v6}, []string{"ipv4"}, nil, false},
	} {
		a := OpenVPNActivation{Address: v4, Addresses: tc.addresses, IPFamilies: tc.families}
		if a.matchesFamilies(tc.requested) != tc.ok {
			t.Errorf("addresses=%v families=%v request=%v, want %t", tc.addresses, tc.families, tc.requested, tc.ok)
		}
	}
}

func TestLocationProtocolContract(t *testing.T) {
	var cases []struct {
		Location
		WireGuard bool `json:"wireguard"`
		OpenVPN   bool `json:"openvpn"`
	}
	if err := json.Unmarshal(locationProtocols, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("read location cases: %v", err)
	}
	for _, tc := range cases {
		if tc.Supports("wireguard") != tc.WireGuard || tc.Supports("openvpn") != tc.OpenVPN {
			t.Errorf("%s: wrong protocols for %v", tc.ID, tc.SupportedProtocols)
		}
	}
}

func TestRetryAfterPresence(t *testing.T) {
	for _, tc := range []struct {
		header, body string
		present      bool
		delay        time.Duration
	}{
		{"", `{}`, false, 0},
		{"", `{"retry_after_seconds":null}`, false, 0},
		{"invalid", `{"retry_after_seconds":-1}`, false, 0},
		{"", `{"retry_after_seconds":0}`, true, 0},
		{"invalid", `{"retry_after_seconds":"1"}`, true, time.Second},
		{"0", `{"retry_after_seconds":90}`, true, 0},
		{"Sun, 06 Nov 1994 08:49:37 GMT", `{}`, true, 0},
		{"1", `{}`, true, time.Second},
		{"90", `{}`, true, 90 * time.Second},
	} {
		header := http.Header{}
		if tc.header != "" {
			header.Set("Retry-After", tc.header)
		}
		got := errorFromResponse(http.StatusConflict, header, []byte(tc.body))
		if got.HasRetryAfter != tc.present || got.RetryAfter != tc.delay {
			t.Errorf("header %q body %q: presence %t, delay %v", tc.header, tc.body, got.HasRetryAfter, got.RetryAfter)
		}
	}
}

func TestReadRoutesRequireUsefulData(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		body   string
		status int
	}{
		{"", http.StatusNoContent},
		{"", http.StatusOK},
		{"  null\n", http.StatusOK},
		{"{}", http.StatusOK},
	} {
		c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		})
		_, profileErr := c.Me(ctx)
		_, locationsErr := c.Locations(ctx)
		_, devicesErr := c.Devices(ctx)
		_, subscriptionErr := c.Subscription(ctx)
		for i, err := range []error{profileErr, locationsErr, devicesErr, subscriptionErr} {
			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Code != "invalid_api_response" || apiErr.Status != tc.status {
				t.Errorf("route %d, status %d, body %q: got %v", i, tc.status, tc.body, err)
			}
		}
	}
}

func TestDeviceListNeedsQuotaAndArray(t *testing.T) {
	for _, body := range []string{
		`{"limit":3}`, `{"limit":3,"devices":null}`, `{"devices":[]}`,
		`{"limit":0,"devices":[]}`, `{"limit":3,"devices":[{}]}`,
	} {
		c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		if _, err := c.Devices(context.Background()); !IsCode(err, "invalid_api_response") {
			t.Errorf("%s: got %v", body, err)
		}
	}
}

func TestSubscriptionNeedsStatusAndExplicitAccess(t *testing.T) {
	for _, body := range []string{
		`{"status":"active"}`, `{"status":"active","has_access":null}`,
		`{"has_access":true}`, `{"status":" ","has_access":false}`,
	} {
		c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		if _, err := c.Subscription(context.Background()); !IsCode(err, "invalid_api_response") {
			t.Errorf("%s: got %v", body, err)
		}
	}
	for _, access := range []bool{false, true} {
		c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "canceled", "has_access": access})
		})
		got, err := c.Subscription(context.Background())
		if err != nil || got.HasAccess != access || got.Status != "canceled" {
			t.Errorf("access %t: got %+v, %v", access, got, err)
		}
	}
}

func TestReadRoutesAcceptEmptyCollections(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/devices":
			_, _ = io.WriteString(w, `{"limit":2,"devices":[]}`)
		case "/v1/locations":
			_, _ = io.WriteString(w, `{"locations":[]}`)
		}
	})
	if got, err := c.Devices(context.Background()); err != nil || len(got.Devices) != 0 || got.Limit != 2 {
		t.Errorf("devices: %+v, %v", got, err)
	}
	if got, err := c.Locations(context.Background()); err != nil || len(got) != 0 {
		t.Errorf("locations: %+v, %v", got, err)
	}
}

func TestReleaseOfAProfileNeedsConfirmation(t *testing.T) {
	for protocol, release := range map[string]func(*Client, context.Context, string) error{
		"openvpn": (*Client).RevokeOpenVPNProfile, "amneziawg": (*Client).RevokeAmneziaWGProfile,
	} {
		t.Run(protocol, func(t *testing.T) { releaseNeedsConfirmation(t, protocol, release) })
	}
}

func releaseNeedsConfirmation(t *testing.T, protocol string, release func(*Client, context.Context, string) error) {
	for _, status := range []int{200, 202, 204, 404, 429, 503} {
		c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete || r.URL.Path != "/v1/devices/dev-1/profiles/"+protocol {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
			}
			w.WriteHeader(status)
			if status >= 400 {
				_, _ = io.WriteString(w, `{"error":"reported"}`)
			}
		})
		err := release(c, context.Background(), "dev-1")
		if status == http.StatusNoContent {
			if err != nil {
				t.Errorf("204: %v", err)
			}
			continue
		}
		code := "invalid_api_response"
		if status >= 400 {
			code = "reported"
		}
		var apiErr *Error
		if !errors.As(err, &apiErr) || apiErr.Status != status || apiErr.Code != code {
			t.Errorf("%d: got %v", status, err)
		}
	}
}
