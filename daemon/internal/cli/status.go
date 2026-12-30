// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

// protectionState is the protection reported by system.status.
type protectionState struct {
	Protocol           string `json:"protocol"`
	Phase              string `json:"phase"`
	KillSwitch         bool   `json:"killSwitch"`
	DNSProtection      bool   `json:"dnsProtection"`
	WebRTCProtection   bool   `json:"webRtcProtection"`
	SplitTunnel        string `json:"splitTunnel"`
	OwnedByAnotherUser bool   `json:"ownedByAnotherUser"`
	// OwnerAway: the account holding the protection has no active session
	// left, so any authorized account may release it (disconnect).
	OwnerAway bool `json:"ownerAway"`
	// Enforced is false while nftables does not hold the table of the
	// protection (the service keeps applying it); the service then reports
	// the blocking flags as false. A service that omits it enforces.
	Enforced *bool `json:"enforced"`
}

// applied reports whether nftables holds the protection now.
func (p *protectionState) applied() bool {
	return p.Enforced == nil || *p.Enforced
}

// inForce reports whether the protection holds what flag tells: the flags
// read false while nftables does not hold the table, whatever was asked.
func (p *protectionState) inForce(flag bool) bool { return flag || !p.applied() }

type daemonTunnel struct {
	Protocol  string `json:"protocol"`
	Interface string `json:"interface"`
	Connected bool   `json:"connected"`
	// Reason tells why the tunnel is not connected. An earlier service
	// omits it: such a tunnel may be connecting as well as broken.
	Reason string `json:"reason"`
	// Detoured comes with the reason interfaceLost: the tunnel is whole, but
	// a rule of another program takes the traffic, which nothing repairs.
	Detoured       bool   `json:"detoured"`
	DCO            bool   `json:"dco"`
	ConnectedSince string `json:"connectedSince"`
	Traffic        *struct {
		Received uint64 `json:"received"`
		Sent     uint64 `json:"sent"`
	} `json:"traffic"`
	// Transport of a WireGuard tunnel: "stealth", "amneziawg" or
	// "direct" (absent from a service that predates the Stealth engine).
	Transport string `json:"transport"`
}

// daemonState is the answer of system.status.
type daemonState struct {
	Protection       *protectionState `json:"protection"`
	Tunnel           *daemonTunnel    `json:"tunnel"`
	AutoConnect      bool             `json:"autoConnect"`
	connectionKnown  bool
	autoConnectKnown bool
	// ReleasePending: no protection is armed, but the service could not
	// remove its table yet, so the network stays blocked while it retries.
	ReleasePending bool `json:"releasePending"`
	// ResolverPending: the tunnel is gone, but the service could not put the
	// DNS settings of this computer back yet.
	ResolverPending bool `json:"resolverPending"`
	// KillSwitchGapAtStart: the kill switch restored at this start of the
	// service was not in place when it started, so the traffic was not
	// blocked between the start of the network and that of the service.
	KillSwitchGapAtStart bool `json:"killSwitchGapAtStart"`
	// Reconnecting: the service is bringing the connection of this account
	// back by itself. ConnectionLost: the tunnel went away without a
	// request and nothing replaced it yet. Absent from an earlier service.
	Reconnecting   bool `json:"reconnecting"`
	ConnectionLost bool `json:"connectionLost"`
	// AutoConnectReady is false when the next start of the computer would
	// connect nothing although AutoConnect is on.
	AutoConnectReady *bool `json:"autoConnectReady"`
	// Preparing is absent from a service that applies the options of a
	// connection as they are sent, even those that lower the protection in
	// force (keepInForce).
	Preparing *bool `json:"preparing"`
}

// Explicit nulls mean there is no tunnel or protection. Missing fields
// leave their status unknown. Likewise, only an explicit false means off.
func (s *daemonState) UnmarshalJSON(data []byte) error {
	type wire daemonState
	var fields struct {
		Tunnel      json.RawMessage `json:"tunnel"`
		Protection  json.RawMessage `json:"protection"`
		AutoConnect *bool           `json:"autoConnect"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var decoded wire
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*s = daemonState(decoded)
	s.connectionKnown = fields.Tunnel != nil && fields.Protection != nil
	s.autoConnectKnown = fields.AutoConnect != nil
	return nil
}

func (a *App) daemonStatus(ctx context.Context) (daemonState, error) {
	var status daemonState
	err := a.readDaemonStatus(ctx, &status)
	return status, err
}

func (a *App) readDaemonStatus(ctx context.Context, status *daemonState) error {
	err := a.daemon.Call(ctx, "system", "status", nil, status)
	if p := status.Protection; err == nil && p != nil {
		if p.OwnedByAnotherUser {
			p.OwnedByAnotherUser, p.OwnerAway = a.protectionOwnedByAnotherUser(ctx, p.Protocol, p.OwnerAway)
		} else {
			p.OwnerAway = false
		}
	}
	return err
}

// protectionOwnedByAnotherUser confirms an ownership reported by
// system.status with the networkProtectionStatus of the protocol holding the
// protection, and returns it with the ownerAway flag of that answer. That
// answer also leaves out a protection restored from an unreadable record,
// which any authorized account may release with a plain `fuzevpn
// disconnect`, so such an account is not sent to an administrator. Without a
// usable answer, the report of system.status (ownership, and away as it
// gave it) stands.
func (a *App) protectionOwnedByAnotherUser(ctx context.Context, protocol string, away bool) (owned, ownerAway bool) {
	if protocol != "wireguard" && protocol != "openvpn" {
		return true, away
	}
	var detail struct {
		Active             bool `json:"active"`
		OwnedByAnotherUser bool `json:"ownedByAnotherUser"`
		OwnerAway          bool `json:"ownerAway"`
	}
	if a.daemon.Call(ctx, protocol, "networkProtectionStatus", nil, &detail) != nil || !detail.Active {
		return true, away
	}
	return detail.OwnedByAnotherUser, detail.OwnedByAnotherUser && detail.OwnerAway
}

// blocked lists what a protection without tunnel still drops outside the VPN
// when the kill switch is off, following the rules of the firewall package:
// DNS with DNS protection; IPv6, which a tunnel being prepared never
// carries, and UDP with WebRTC protection, except in inclusion mode where
// only the listed ranges concern the VPN. A protection nftables does not
// hold right now drops nothing.
func (p *protectionState) blocked() []string {
	if !p.applied() {
		return nil
	}
	var blocked []string
	if p.DNSProtection {
		blocked = append(blocked, "DNS")
	}
	if p.SplitTunnel != "include" {
		blocked = append(blocked, "IPv6")
		if p.WebRTCProtection {
			blocked = append(blocked, "UDP")
		}
	}
	return blocked
}

// blocksListOnly reports a kill switch that only concerns the addresses of
// the split-tunnel list: in inclusion mode the rest of the traffic is not
// meant for the VPN. It blocks DNS too, whatever the DNS protection.
func (p *protectionState) blocksListOnly() bool {
	return p.KillSwitch && p.SplitTunnel == "include"
}

func joinAnd(items []string) string {
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// disconnectedStatus describes a protection without a tunnel, with the
// remedy that works for the account asking.
func (p *protectionState) disconnectedStatus() string {
	switch {
	case p.OwnedByAnotherUser && p.OwnerAway:
		return "Disconnected, network protection left by another account that has no active session (fuzevpn disconnect releases it)"
	case p.OwnedByAnotherUser:
		return "Disconnected, network protection kept by another account of this computer (an administrator can release it: sudo fuzevpn disconnect)"
	case !p.applied():
		return "Disconnected, network protection not applied right now (the service keeps retrying; fuzevpn disconnect releases it)"
	case p.blocksListOnly():
		return "Disconnected, DNS and the addresses of the split-tunnel list blocked by the kill switch, the rest uses the normal connection (fuzevpn disconnect releases it)"
	case p.KillSwitch:
		return "Disconnected, traffic blocked by the kill switch (fuzevpn disconnect releases it)"
	}
	if blocked := p.blocked(); len(blocked) > 0 {
		return "Disconnected, partial protection active (" + joinAnd(blocked) + " blocked; fuzevpn disconnect releases it)"
	}
	return "Disconnected, protection armed (fuzevpn disconnect releases it)"
}

// afterFailure tells the owner of the protection what stays blocked after a
// failed connection.
func (p *protectionState) afterFailure() string {
	if !p.applied() {
		return "The network protection is not applied right now; the service keeps retrying. `fuzevpn disconnect` releases it."
	}
	if p.blocksListOnly() {
		return "The kill switch keeps blocking DNS and the addresses of the split-tunnel list outside the VPN. The rest uses the normal connection. `fuzevpn disconnect` lifts the blocking."
	}
	if p.KillSwitch {
		return "The kill switch keeps blocking traffic outside the VPN. `fuzevpn disconnect` restores the normal connection."
	}
	if blocked := p.blocked(); len(blocked) > 0 {
		verb := "stay"
		if len(blocked) == 1 {
			verb = "stays"
		}
		return "A partial protection stays active: " + joinAnd(blocked) + " outside the VPN " + verb + " blocked. `fuzevpn disconnect` restores the normal connection."
	}
	return "The protection stays armed. `fuzevpn disconnect` restores the normal connection."
}

// interruption tells, while no tunnel is connected, that the service is
// bringing the connection back by itself, or that the connection was lost
// and what to do: nothing else says so when no window is open. While another
// client brings a new connection up, a second one would only cancel it.
func (s *daemonState) interruption() string {
	if s.Tunnel != nil && s.Tunnel.Connected {
		return ""
	}
	switch {
	case s.Reconnecting && s.ConnectionLost:
		return "lost; the service is reconnecting by itself (fuzevpn connect starts a new connection now, fuzevpn disconnect gives up)"
	case s.Reconnecting:
		return "the service is reconnecting by itself (fuzevpn connect starts a new connection now, fuzevpn disconnect gives up)"
	case s.ConnectionLost && s.Tunnel == nil && !s.preparing():
		return "lost and not reconnected by the service: run fuzevpn connect to reconnect, or fuzevpn disconnect to restore the normal connection"
	}
	return ""
}

// Reasons of a tunnel that is not connected.
const (
	reasonReplaced      = "replaced"
	reasonConnecting    = "connecting"
	reasonInterfaceLost = "interfaceLost"
	reasonServerSilent  = "serverSilent"
)

// tunnelReason returns why the tunnel of the service is not connected: empty
// without a tunnel, with a connected one, and from an earlier service.
func (s *daemonState) tunnelReason() string {
	if s.Tunnel == nil || s.Tunnel.Connected {
		return ""
	}
	return s.Tunnel.Reason
}

// preparing reports that another client is preparing a connection.
func (s *daemonState) preparing() bool { return s.Preparing != nil && *s.Preparing }

// attempting reports that the service is making one of its own attempts, whose
// tunnel takes the traffic before its server has answered.
func (s *daemonState) attempting() bool {
	return s.Reconnecting && s.tunnelReason() == reasonConnecting && !s.preparing()
}

// tunnelStatus describes the tunnel, with the remedy that works for the
// account asking.
func (s *daemonState) tunnelStatus() string {
	if s.Tunnel.Connected {
		return "Connected"
	}
	var text, remedy string
	switch reason := s.tunnelReason(); {
	case reason == reasonServerSilent:
		text, remedy = "the VPN server no longer answers", "run fuzevpn connect to connect again"
	case reason == reasonInterfaceLost && s.Tunnel.Detoured:
		text, remedy = "another VPN or program takes the traffic of this computer", "stop it: the tunnel then resumes by itself"
	case reason == reasonInterfaceLost:
		text = "the service is repairing the VPN interface"
	case reason == reasonReplaced && !s.preparing():
		text, remedy = "another connection was prepared and the current tunnel is blocked", "run fuzevpn connect, or fuzevpn disconnect"
	default:
		return "Connecting"
	}
	if p := s.Protection; p != nil && p.OwnedByAnotherUser && remedy != "" {
		remedy = ""
		if p.OwnerAway {
			remedy = "fuzevpn disconnect releases it"
		}
	}
	if remedy != "" {
		text += " (" + remedy + ")"
	}
	return "Not connected, " + text
}

// recoveryCommands remove every rule of the protection. The recovery refuses
// to run beside the service, which holds the instance lock: the service is
// stopped first.
const recoveryCommands = "sudo systemctl stop fuzevpnd, then sudo fuzevpnd --recover-network"

// releasePendingAdvice completes "the protection": what a removal that
// failed leaves, and what to do.
const releasePendingAdvice = "could not be removed yet: the network stays blocked. The service keeps retrying; if this lasts, stop the service and run the recovery: " + recoveryCommands

// resolverPendingAdvice completes "the DNS settings of this computer".
const resolverPendingAdvice = "could not be restored yet: names may not resolve. The service keeps retrying; if this lasts, restart it: sudo systemctl restart fuzevpnd"

// errResolverPending ends a stop that removed the tunnel and the protection.
var errResolverPending = errors.New("the VPN is stopped, but the DNS settings of this computer " + resolverPendingAdvice)

func (a *App) status(ctx context.Context) error {
	status, err := a.daemonStatus(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	var statusErr error
	switch {
	case !status.connectionKnown:
		fmt.Fprintln(w, "Status:\tunknown")
		statusErr = errors.New("the service did not report the tunnel and protection state")
	case status.Tunnel != nil:
		fmt.Fprintf(w, "Status:\t%s\n", status.tunnelStatus())
	case status.preparing():
		fmt.Fprintln(w, "Status:\tConnecting")
	case status.Protection != nil:
		fmt.Fprintf(w, "Status:\t%s\n", status.Protection.disconnectedStatus())
	case status.ReleasePending:
		fmt.Fprintln(w, "Status:\tDisconnected, network still blocked")
	default:
		fmt.Fprintln(w, "Status:\tDisconnected")
	}
	if status.ReleasePending {
		fmt.Fprintln(w, "Protection:\t"+releasePendingAdvice)
	}
	if t, p := status.Tunnel, status.Protection; t != nil && !t.Connected && p != nil && p.KillSwitch && !p.OwnedByAnotherUser {
		fmt.Fprintf(w, "Protection:\t%s\n", p.afterFailure())
	}
	if status.ResolverPending {
		fmt.Fprintln(w, "DNS settings:\t"+resolverPendingAdvice)
	}
	if status.KillSwitchGapAtStart {
		fmt.Fprintln(w, "Boot:\tthe kill switch was not in place when the service started: the traffic was not blocked until then. Check: systemctl status fuzevpnd-early-boot")
	}
	if line := status.interruption(); line != "" {
		fmt.Fprintf(w, "Connection:\t%s\n", line)
	}
	// system.status does not identify the active location. Both clients
	// can change the preference before a switch succeeds.
	if p := status.Protection; p == nil || !p.OwnedByAnotherUser {
		if status.Tunnel != nil {
			fmt.Fprintln(w, "Location:\tunknown")
		}
		if location, ok, _ := a.readKey(ctx, "selected_location"); ok {
			if location = api.Printable(location); location != "" {
				fmt.Fprintf(w, "Next selection:\t%s\n", location)
			}
		}
	}
	status.Tunnel.writeStatus(w)
	status.Protection.writeStatus(w)
	if !status.autoConnectKnown {
		fmt.Fprintln(w, "Connect at startup:\tunknown")
		return errors.Join(statusErr, errors.New("the service did not report the connection at startup"))
	}
	startup := "on"
	switch {
	case !status.AutoConnect:
		// The service does not say when another account has it on.
		startup = "off for this account"
		if a.root {
			startup = "off for the root account"
		}
	case status.AutoConnectReady != nil && !*status.AutoConnectReady:
		startup = "on, after a new WireGuard connection (fuzevpn connect --protocol wireguard)"
	}
	fmt.Fprintf(w, "Connect at startup:\t%s\n", startup)
	return statusErr
}

func (t *daemonTunnel) writeStatus(w io.Writer) {
	if t == nil {
		return
	}
	protocol := t.Protocol
	if t.Protocol == "wireguard" && (t.Transport == "stealth" || t.Transport == "amneziawg") {
		protocol += " (" + t.Transport + ")"
	}
	if t.Protocol == "openvpn" {
		if t.DCO {
			protocol += " (DCO)"
		} else {
			protocol += " (TUN)"
		}
	}
	fmt.Fprintf(w, "Protocol:\t%s\n", protocol)
	fmt.Fprintf(w, "Interface:\t%s\n", t.Interface)
	if t.Traffic != nil {
		fmt.Fprintf(w, "Traffic:\t%s received, %s sent\n", bytes(t.Traffic.Received), bytes(t.Traffic.Sent))
	}
}

func (p *protectionState) writeStatus(w io.Writer) {
	if p == nil {
		return
	}
	// Without the table, the service reports every blocking flag as
	// false: they are not applied, whatever the settings say.
	state := yesNo
	if !p.applied() {
		state = func(bool) string { return "not applied" }
	}
	fmt.Fprintf(w, "Kill switch:\t%s\n", state(p.KillSwitch))
	fmt.Fprintf(w, "DNS protection:\t%s\n", state(p.DNSProtection))
	if !p.KillSwitch {
		webRTC := state(p.WebRTCProtection)
		if p.WebRTCProtection && p.applied() && p.SplitTunnel == "include" {
			// UDP to an address outside the list leaves with the rest.
			webRTC = "not applied in include mode"
		}
		fmt.Fprintf(w, "WebRTC protection:\t%s\n", webRTC)
	}
	if p.SplitTunnel != "" && p.SplitTunnel != "off" {
		fmt.Fprintf(w, "Split tunnel:\t%s\n", p.SplitTunnel)
	}
	switch {
	case p.OwnedByAnotherUser && p.OwnerAway:
		fmt.Fprintln(w, "Owner:\tanother account of this computer (no active session)")
	case p.OwnedByAnotherUser:
		fmt.Fprintln(w, "Owner:\tanother account of this computer")
	}
}

func bytes(n uint64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	value := float64(n)
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", n, units[0])
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}
