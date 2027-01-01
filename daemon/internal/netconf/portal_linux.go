// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The connectivity checks are the fixed requests a desktop already sends on
// every network change: plain HTTP, no account data, no cookie, no proxy, and
// nothing that names FuzeVPN (probePortal). A sign-in page answers them with
// a redirection or with its own content.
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

// probeCheck fetches check with marked sockets and classifies the answer; an
// error means that nothing answered.
func probeCheck(ctx context.Context, lookup markedLookup, mark uint32, check connectivityCheck) (checkAnswer, error) {
	// A portal often answers every name with an address of its own network:
	// private addresses are kept, they are what the probe must reach.
	addrs, err := lookup.lookup(ctx, check.host, mark, portalCandidate)
	if err != nil {
		return checkRefused, err
	}
	client := portalClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialEitherFamily(ctx, lookup.dial, mark, addrs, 80)
	})
	return probePortal(ctx, client, check)
}

// familyHeadStart is how long the IPv4 connection of a check is waited for
// before IPv6 is tried beside it. IPv4 goes first: a sign-in page often holds
// that family alone, and the VPN servers are reached over it. A variable for
// the tests.
var familyHeadStart = 300 * time.Millisecond

// onePerFamily returns the first IPv4 and the first IPv6 address of addrs,
// those there are.
func onePerFamily(addrs []netip.Addr) []netip.Addr {
	var targets []netip.Addr
	for _, family := range []func(netip.Addr) bool{netip.Addr.Is4, netip.Addr.Is6} {
		if i := slices.IndexFunc(addrs, family); i >= 0 {
			targets = append(targets, addrs[i])
		}
	}
	return targets
}

// dialEitherFamily connects to the first address of each family of addrs, and
// returns the first connection established. IPv6 is tried as soon as IPv4 has
// failed (no route on an IPv6-only network), after familyHeadStart otherwise.
func dialEitherFamily(ctx context.Context, dial markedDial, mark uint32, addrs []netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	targets := onePerFamily(addrs)
	type attempt struct {
		conn net.Conn
		err  error
	}
	attempts := make(chan attempt, len(targets))
	next, pending := 0, 0
	var following <-chan time.Time
	start := func() {
		target := netip.AddrPortFrom(targets[next], port).String()
		next++
		pending++
		go func() {
			conn, err := dial(ctx, mark, "tcp", target)
			attempts <- attempt{conn, err}
		}()
		following = nil
		if next < len(targets) {
			following = time.After(familyHeadStart)
		}
	}
	err := errors.New("no usable address")
	if len(targets) > 0 {
		start()
	}
	for pending > 0 {
		select {
		case a := <-attempts:
			pending--
			if a.err == nil {
				// Cancelled on return, the other attempt ends; a connection
				// it established meanwhile is closed.
				go func(late int) {
					for range late {
						if other := <-attempts; other.err == nil {
							other.conn.Close()
						}
					}
				}(pending)
				return a.conn, nil
			}
			err = a.err
			if next < len(targets) {
				start()
			}
		case <-following:
			start()
		}
	}
	return nil, err
}

func portalCandidate(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsLinkLocalUnicast()
}

// portalClient never follows a redirection, never uses a proxy from the
// environment and never keeps the connection.
func portalClient(dial func(ctx context.Context, network, address string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:              nil,
			DialContext:        dial,
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// checkAnswer is what the answer to one check says.
type checkAnswer int

const (
	// checkRefused: an HTTP error (4xx, 5xx). Something answered, and it says
	// nothing about a sign-in page.
	checkRefused checkAnswer = iota
	// checkExpected: the answer known in advance.
	checkExpected
	// checkPortal: the answer of a sign-in page.
	checkPortal
)

// probePortal fetches check and classifies the answer. An error means the
// probe could not conclude.
//
// The request leaves by the physical interface, with a tunnel up too: it has
// no User-Agent, so that neither the local network nor the check server reads
// the name of the service in it.
func probePortal(ctx context.Context, client *http.Client, check connectivityCheck) (checkAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.url(), nil)
	if err != nil {
		return checkRefused, err
	}
	// An empty value keeps net/http from sending its own.
	req.Header.Set("User-Agent", "")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return checkRefused, err
	}
	defer resp.Body.Close()
	if !contentDecides(resp.StatusCode) {
		// A sign-in page may cut the body of its redirection short.
		return check.classify(resp.StatusCode, nil), nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return checkRefused, err
	}
	return check.classify(resp.StatusCode, body), nil
}

// contentDecides reports whether the body of an answer with status counts:
// only that of a success tells the expected answer from a sign-in page.
func contentDecides(status int) bool {
	return status >= 200 && status < 300 && status != http.StatusNoContent
}

// classify tells a sign-in page from the expected answer of the check.
func (c connectivityCheck) classify(status int, body []byte) checkAnswer {
	switch {
	case status >= 300 && status < 400, status == http.StatusNetworkAuthenticationRequired:
		// Redirected to the sign-in page, or asked to go there.
		return checkPortal
	case status == http.StatusNoContent:
		return checkExpected
	case contentDecides(status):
		// Any other content is the portal's.
		content := bytes.TrimSpace(body)
		if c.expected == "" && len(content) == 0 ||
			c.expected != "" && strings.HasPrefix(string(content), c.expected) {
			return checkExpected
		}
		return checkPortal
	}
	// An error of the check server, or of a filter on the way (403, 451):
	// not a sign-in page by itself.
	return checkRefused
}
