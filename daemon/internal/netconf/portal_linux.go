// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// The connectivity checks are the fixed requests a desktop already sends on
// every network change: plain HTTP, no account data, no cookie, no proxy. A
// sign-in page answers them with a redirection or with its own content.
const (
	portalHost     = "nmcheck.gnome.org"
	portalPath     = "/check_network_status.txt"
	portalExpected = "NetworkManager is online"
	// portalTimeout bounds the whole connectivity probe, resolution
	// included (connectivity_linux.go).
	portalTimeout = 8 * time.Second
)

// connectivityCheck is a plain HTTP URL whose answer on an open Internet
// connection is known: a connectivity check of the desktops.
type connectivityCheck struct {
	host, path string
	// expected starts the body of the expected answer. Empty, the expected
	// answer is 204 No Content or no content at all, as NetworkManager reads
	// a check without "response".
	expected string
}

// networkManagerCheck is the check of NetworkManager upstream (GNOME), the
// one the portal probe fetches.
var networkManagerCheck = connectivityCheck{host: portalHost, path: portalPath, expected: portalExpected}

func (c connectivityCheck) url() string { return "http://" + c.host + c.path }

// CaptivePortalSuspected reports whether the network seems to hold this
// computer behind a sign-in page: the verdict of the connectivity probe
// (CheckConnectivity), which it shares with its result. No check got its
// expected answer, at least one got the answer of a sign-in page, and the
// API could not be reached over TLS. The answers of the checks are not
// authenticated: a network that also blocks the API can still make this
// true. Any other outcome reports false, and so does a caller whose context
// ends before the probe.
func CaptivePortalSuspected(ctx context.Context, mark uint32) bool {
	return CheckConnectivity(ctx, mark) == ConnectivityCaptivePortal
}

// probeCheck fetches check with marked sockets: it reports whether the
// answer is a sign-in page's, and an error when nothing answered.
func probeCheck(ctx context.Context, lookup markedLookup, mark uint32, check connectivityCheck) (bool, error) {
	// A portal often answers every name with an address of its own network:
	// private addresses are kept, they are what the probe must reach.
	addrs, err := lookup.lookup(ctx, check.host, mark, portalCandidate)
	if err != nil {
		return false, err
	}
	addr := addrs[0]
	for _, a := range addrs {
		if a.Is4() {
			addr = a
			break
		}
	}
	target := netip.AddrPortFrom(addr, 80).String()
	client := portalClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return lookup.dial(ctx, mark, "tcp", target)
	})
	return probePortal(ctx, client, check)
}

func portalCandidate(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsLinkLocalUnicast()
}

// portalClient never follows a redirection, never uses a proxy from the
// environment and never keeps the connection.
func portalClient(dial func(ctx context.Context, network, address string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       dial,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probePortal fetches check and classifies the answer. An error means the
// probe could not conclude.
func probePortal(ctx context.Context, client *http.Client, check connectivityCheck) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.url(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "fuzevpnd")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return false, err
	}
	return check.portal(resp.StatusCode, body), nil
}

// portal tells a sign-in page from the expected answer of the check.
func (c connectivityCheck) portal(status int, body []byte) bool {
	switch {
	case status >= 300 && status < 400:
		// Redirected to the sign-in page.
		return true
	case status == http.StatusNetworkAuthenticationRequired:
		return true
	case status == http.StatusNoContent:
		return false
	case status >= 200 && status < 300:
		// Any other content is the portal's.
		content := bytes.TrimSpace(body)
		if c.expected == "" {
			return len(content) != 0
		}
		return !strings.HasPrefix(string(content), c.expected)
	}
	// An error of the check server itself says nothing about a portal.
	return false
}
