// SPDX-License-Identifier: MPL-2.0

// Package api is the FuzeVPN API client of the command line tool. It runs
// unprivileged, with the account session of the user who runs it; the
// privileged service never receives that session.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// BaseURL is the production API.
const BaseURL = "https://api.fuzevpn.com"

// Error is a stable API error.
type Error struct {
	Status     int
	Code       string
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("%s (HTTP %d)", e.Code, e.Status)
}

// IsCode reports whether err is an API error with code.
func IsCode(err error, code string) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// Client calls the API.
type Client struct {
	BaseURL   string
	Token     string
	UserAgent string
	// Resolve returns the API addresses to dial while the FuzeVPN protection
	// blocks the system resolver, or nothing when normal DNS is safe.
	Resolve func(ctx context.Context) ([]string, error)

	http *http.Client
}

// New returns a client.
func New(token, userAgent string, resolve func(ctx context.Context) ([]string, error)) *Client {
	c := &Client{BaseURL: BaseURL, Token: token, UserAgent: userAgent, Resolve: resolve}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if c.Resolve == nil {
				return dialer.DialContext(ctx, network, address)
			}
			addrs, err := c.Resolve(ctx)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return dialer.DialContext(ctx, network, address)
			}
			_, port, _ := net.SplitHostPort(address)
			var lastErr error
			for _, addr := range addrs {
				// TLS still verifies the original host name (SNI and
				// certificate); only the address comes from the service.
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	c.http = &http.Client{Transport: transport, Timeout: 60 * time.Second}
	return c
}

// DropConnections closes the idle connections, so the next request dials
// again with the addresses the FuzeVPN service allows.
func (c *Client) DropConnections() {
	c.http.CloseIdleConnections()
}

// Do sends a JSON request and decodes a JSON response into out.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) (http.Header, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		apiErr := &Error{Status: resp.StatusCode}
		var envelope struct {
			Error             string `json:"error"`
			RetryAfterSeconds int    `json:"retry_after_seconds"`
		}
		if json.Unmarshal(data, &envelope) == nil {
			apiErr.Code = envelope.Error
			if envelope.RetryAfterSeconds > 0 {
				apiErr.RetryAfter = time.Duration(envelope.RetryAfterSeconds) * time.Second
			}
		}
		if seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && seconds > 0 {
			apiErr.RetryAfter = time.Duration(seconds) * time.Second
		}
		return resp.Header, apiErr
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, fmt.Errorf("unexpected API response: %w", err)
		}
	}
	return resp.Header, nil
}

// Session is a login response.
type Session struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   string `json:"expires_at"`
}

// Profile is the account returned by GET /v1/me.
type Profile struct {
	UserID        string `json:"user_id"`
	Email         string `json:"email"`
	FirstName     string `json:"first_name"`
	EmailVerified bool   `json:"email_verified"`
}

// Location is a VPN location.
type Location struct {
	ID                  string   `json:"id"`
	City                string   `json:"city"`
	CountryCode         string   `json:"country_code"`
	DisplayName         string   `json:"display_name"`
	SupportedProtocols  []string `json:"supported_protocols"`
	SupportedIPFamilies []string `json:"supported_ip_families"`
	P2PAllowed          bool     `json:"p2p_allowed"`
}

// Supports reports whether the location offers protocol ("wireguard" when
// the list is absent, as in older API versions).
func (l Location) Supports(protocol string) bool {
	if len(l.SupportedProtocols) == 0 {
		return protocol == "wireguard"
	}
	for _, p := range l.SupportedProtocols {
		if p == protocol {
			return true
		}
	}
	return false
}

// SupportsIPv6 reports whether the location offers dual stack.
func (l Location) SupportsIPv6() bool {
	for _, f := range l.SupportedIPFamilies {
		if f == "ipv6" {
			return true
		}
	}
	return false
}

// DeviceConfiguration is the WireGuard activation of POST /v1/devices.
type DeviceConfiguration struct {
	DeviceID        string   `json:"device_id"`
	Address         string   `json:"address"`
	Addresses       []string `json:"addresses"`
	IPFamilies      []string `json:"ip_families"`
	DNS             []string `json:"dns"`
	ServerPublicKey string   `json:"server_public_key"`
	Endpoint        string   `json:"endpoint"`
	AllowedIPs      []string `json:"allowed_ips"`
}

// OpenVPNActivation is the response of the OpenVPN profile routes.
type OpenVPNActivation struct {
	DeviceID            string   `json:"device_id"`
	Protocol            string   `json:"protocol"`
	Address             string   `json:"address"`
	Addresses           []string `json:"addresses"`
	IPFamilies          []string `json:"ip_families"`
	AllowedIPs          []string `json:"allowed_ips"`
	DNS                 []string `json:"dns"`
	Endpoint            string   `json:"endpoint"`
	ServerName          string   `json:"server_name"`
	RemoteCertTLSServer bool     `json:"remote_cert_tls_server"`
	Ciphers             []string `json:"ciphers"`
	CACertificatePEM    string   `json:"ca_certificate_pem"`
	CertificatePEM      string   `json:"certificate_pem"`
	NotAfter            string   `json:"not_after"`
	TLSCryptV2ClientKey string   `json:"tls_crypt_v2_client_key"`
}

// Device is one entry of GET /v1/devices.
type Device struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Location *struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
		City        string `json:"city"`
		CountryCode string `json:"country_code"`
	} `json:"location"`
	CreatedAt string `json:"created_at"`
}

// DeviceList is GET /v1/devices.
type DeviceList struct {
	Limit   int      `json:"limit"`
	Devices []Device `json:"devices"`
}

// Subscription is GET /v1/billing/subscription.
type Subscription struct {
	Status              string `json:"status"`
	HasAccess           bool   `json:"has_access"`
	OfferID             string `json:"offer_id"`
	ExpiresAt           string `json:"expires_at"`
	NextChargeAt        string `json:"next_charge_at"`
	RenewsAutomatically bool   `json:"renews_automatically"`
	CancelAtPeriodEnd   bool   `json:"cancel_at_period_end"`
}

// Login signs in with an e-mail address and a password.
func (c *Client) Login(ctx context.Context, email, password string) (Session, error) {
	var s Session
	_, err := c.Do(ctx, http.MethodPost, "/v1/auth/login", map[string]string{"email": email, "password": password}, &s)
	return s, err
}

// ExchangeDesktopCode exchanges a browser authorization code (PKCE).
func (c *Client) ExchangeDesktopCode(ctx context.Context, clientID, code, redirectURI, verifier string) (Session, error) {
	var s Session
	_, err := c.Do(ctx, http.MethodPost, "/v1/auth/desktop/token", map[string]string{
		"client_id": clientID, "code": code, "redirect_uri": redirectURI, "code_verifier": verifier,
	}, &s)
	return s, err
}

// Logout ends the session server-side.
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.Do(ctx, http.MethodPost, "/v1/auth/logout", nil, nil)
	return err
}

// Me returns the account profile.
func (c *Client) Me(ctx context.Context) (Profile, error) {
	var p Profile
	_, err := c.Do(ctx, http.MethodGet, "/v1/me", nil, &p)
	return p, err
}

// Subscription returns the account subscription.
func (c *Client) Subscription(ctx context.Context) (Subscription, error) {
	var s Subscription
	_, err := c.Do(ctx, http.MethodGet, "/v1/billing/subscription", nil, &s)
	return s, err
}

// Locations returns the location catalogue.
func (c *Client) Locations(ctx context.Context) ([]Location, error) {
	var body struct {
		Locations []Location `json:"locations"`
	}
	_, err := c.Do(ctx, http.MethodGet, "/v1/locations", nil, &body)
	return body.Locations, err
}

// Devices lists the account devices.
func (c *Client) Devices(ctx context.Context) (DeviceList, error) {
	var list DeviceList
	_, err := c.Do(ctx, http.MethodGet, "/v1/devices", nil, &list)
	return list, err
}

// RegisterDevice creates or updates the WireGuard device.
func (c *Client) RegisterDevice(ctx context.Context, name, publicKey, locationID string, ipFamilies []string) (DeviceConfiguration, error) {
	body := map[string]any{"name": name, "public_key": publicKey, "location_id": locationID}
	if len(ipFamilies) > 0 {
		body["ip_families"] = ipFamilies
	}
	var cfg DeviceConfiguration
	_, err := c.Do(ctx, http.MethodPost, "/v1/devices", body, &cfg)
	return cfg, err
}

// RevokeDevice removes a device of the account.
func (c *Client) RevokeDevice(ctx context.Context, deviceID string) error {
	_, err := c.Do(ctx, http.MethodDelete, "/v1/devices/"+escape(deviceID), nil, nil)
	return err
}

// RevokeOpenVPNProfile releases the OpenVPN profile of a device.
func (c *Client) RevokeOpenVPNProfile(ctx context.Context, deviceID string) error {
	_, err := c.Do(ctx, http.MethodDelete, "/v1/devices/"+escape(deviceID)+"/profiles/openvpn", nil, nil)
	return err
}

// OpenVPNProfile creates (renew=false) or renews the OpenVPN profile.
func (c *Client) OpenVPNProfile(ctx context.Context, deviceID, csrPEM string, ipFamilies []string, renew bool) (OpenVPNActivation, error) {
	path := "/v1/devices/" + escape(deviceID) + "/profiles/openvpn"
	if renew {
		path += "/renew"
	}
	body := map[string]any{"csr_pem": csrPEM}
	if len(ipFamilies) > 0 {
		body["ip_families"] = ipFamilies
	}
	var activation OpenVPNActivation
	_, err := c.Do(ctx, http.MethodPost, path, body, &activation)
	return activation, err
}

func escape(segment string) string {
	var b strings.Builder
	for _, r := range segment {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "%%%02X", r)
		}
	}
	return b.String()
}
