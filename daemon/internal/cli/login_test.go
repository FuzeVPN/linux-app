// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// F039: only a socket of the account running the command may deliver the
// browser's return. Another account's callback is refused before its state
// is read, whatever it carries, and never ends the attempt.
func TestBrowserCallbackComesOnlyFromASocketOfThisAccount(t *testing.T) {
	const state = "state-of-this-attempt"
	const serverPort = 41000
	owner := netip.MustParseAddrPort("127.0.0.1:50001")
	var asked []netip.AddrPort
	owned := func(peer netip.AddrPort, port int) bool {
		if port != serverPort {
			t.Errorf("checked against port %d", port)
		}
		asked = append(asked, peer)
		return peer == owner
	}
	results := make(chan callbackOutcome, 1)
	handler := callbackHandler(state, serverPort, owned, results)
	call := func(remote, query string) int {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:41000/auth/callback?"+query, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Code
	}
	pending := func() bool {
		select {
		case outcome := <-results:
			t.Errorf("delivered: %+v", outcome)
			return true
		default:
			return false
		}
	}

	for _, query := range []string{"state=" + state + "&code=code-of-another-account", "state=" + state + "&error=access_denied"} {
		if status := call("127.0.0.1:50002", query); status != http.StatusForbidden {
			t.Errorf("another account (%s): status %d", query, status)
		}
		if pending() {
			t.Fatalf("another account's callback ended the attempt (%s)", query)
		}
	}
	// A peer address that does not parse is refused without asking.
	before := len(asked)
	if status := call("not-an-address", "state="+state+"&code=x"); status != http.StatusForbidden || len(asked) != before {
		t.Errorf("unparsable peer: status %d, %d checks", status, len(asked)-before)
	}
	// This account's socket with a wrong state is refused too, without
	// ending the attempt.
	if status := call(owner.String(), "state=wrong&code=x"); status != http.StatusBadRequest || pending() {
		t.Errorf("wrong state: status %d", status)
	}
	if status := call(owner.String(), "state="+state+"&code=code-of-this-account"); status != http.StatusOK {
		t.Fatalf("this account: status %d", status)
	}
	select {
	case outcome := <-results:
		if outcome.err != nil || outcome.code != "code-of-this-account" {
			t.Errorf("delivered %+v", outcome)
		}
	default:
		t.Fatal("this account's callback was not delivered")
	}
	if len(asked) == 0 || asked[0] != netip.MustParseAddrPort("127.0.0.1:50002") {
		t.Errorf("peers checked: %v", asked)
	}
}
