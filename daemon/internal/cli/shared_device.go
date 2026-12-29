// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

// Older services reject keys added for the graphical interface.
func (a *App) optionalDeviceKey(ctx context.Context, key string) (string, error) {
	value, _, err := a.readKey(ctx, key)
	if hasServiceCode(err, "invalid_argument", "not_implemented") {
		return "", nil
	}
	return value, err
}

// currentDevice returns the device this computer is bound to, as the account
// userID lists it. The binding of a device missing from a list read with
// success is removed: it names a device removed elsewhere, or one of another
// account. If the command ends there, the computer stays out of the account
// until the user asks for another connection.
//
// The AmneziaWG hint survives logout. Only the authenticated device list
// can confirm that it belongs to this account and is still in use.
func (a *App) currentDevice(ctx context.Context, client *api.Client, userID string) (api.Device, error) {
	id := a.enrollment.deviceID
	bound := id != ""
	if !bound {
		var err error
		id, err = a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil || id == "" {
			return api.Device{}, err
		}
	}
	if !api.ValidDeviceID(id) {
		return api.Device{}, api.ErrInvalidDeviceID
	}
	list, err := client.Devices(ctx)
	if err != nil {
		return api.Device{}, err
	}
	if err := a.checkAttempt(ctx); err != nil {
		return api.Device{}, err
	}
	d := list.Find(id)
	if bound && d.DeviceID == "" {
		if err := a.forgetDevice(ctx, userID); err != nil {
			return api.Device{}, err
		}
		bound = false
		if id, err = a.optionalDeviceKey(ctx, "amneziawg_device_id"); err != nil || id == "" {
			return api.Device{}, err
		}
		d = list.Find(id)
	}
	if !bound {
		if d.Kind != "vpn" || !d.HasActiveProfile("amneziawg") {
			return api.Device{}, nil
		}
		// The hint itself may have been replaced while loading the list.
		// Do not turn an obsolete hint into a new current-device binding.
		latest, err := a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil {
			return api.Device{}, err
		}
		if latest != id {
			return api.Device{}, errDeviceChanged
		}
		if err := a.replaceDevice(ctx, id); err != nil {
			return api.Device{}, err
		}
		return d, nil
	}
	if d.Profiles == nil {
		// An older API does not list the profiles. An unresolved local
		// AmneziaWG binding must not create another device.
		cached, err := a.optionalDeviceKey(ctx, "amneziawg_profile")
		if err != nil {
			return api.Device{}, err
		}
		hint, err := a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil {
			return api.Device{}, err
		}
		if cached != "" || hint == id {
			return api.Device{}, errors.New("the current AmneziaWG device could not be confirmed")
		}
	}
	return d, nil
}

func (a *App) confirmDevice(ctx context.Context, expected string) error {
	current, _, err := a.readKey(ctx, "current_device_id")
	if err != nil {
		return err
	}
	if current != expected {
		return errDeviceChanged
	}
	return nil
}

// releaseAmneziaWG gives back the AmneziaWG profile of device, for a location
// that the user asked for. The window attaches another one there when it next
// connects with AmneziaWG. A device that had nothing else leaves the account
// with it: the empty device returned then leads to a new registration. Until
// the API has answered, the tunnel and the keys are left alone.
func (a *App) releaseAmneziaWG(ctx context.Context, client *api.Client, me api.Profile, device api.Device) (api.Device, error) {
	id := device.DeviceID
	if device.HasActiveProfile("openvpn") && !device.HasActiveProfile("wireguard") {
		// The API only moves a device that has a WireGuard profile.
		if _, _, err := a.attachWireGuard(ctx, client, me, device, nil); err != nil {
			a.enrollment.refused = refusedLocation(err)
			return api.Device{}, err
		}
	}
	if err := a.checkAttempt(ctx); err != nil {
		return api.Device{}, err
	}
	err := client.RevokeAmneziaWGProfile(ctx, id)
	var answer *api.Error
	if errors.As(err, &answer) && answer.Status == http.StatusNotFound && answer.Code == "not_found" && !answer.Incomplete {
		// The account no longer has this device: the list below says so.
		err = nil
		device.Profiles = nil
	}
	if err != nil {
		a.enrollment.refused = refusedLocation(err)
		return api.Device{}, err
	}
	if err := a.forgetAmneziaWG(ctx); err != nil {
		fmt.Fprintln(a.Err, "The server removed the AmneziaWG profile. Local cleanup was not confirmed. Check your devices before reconnecting.")
		return api.Device{}, err
	}
	if err := a.checkAttempt(ctx); err != nil {
		return api.Device{}, err
	}
	if device.HasActiveProfile("wireguard") || device.HasActiveProfile("openvpn") {
		return device, nil
	}
	list, err := client.Devices(ctx)
	if err != nil {
		return api.Device{}, err
	}
	if err := a.checkAttempt(ctx); err != nil {
		return api.Device{}, err
	}
	if device = list.Find(id); device.DeviceID != "" {
		return device, nil
	}
	// Nobody removed this computer: no mark is left for the window.
	if err := a.replaceDevice(ctx, ""); err != nil {
		return api.Device{}, err
	}
	a.deleteCaches(ctx, "stealth_cache")
	return api.Device{}, nil
}

// forgetAmneziaWG removes what the profile just given back leaves on this
// computer, even after a cancellation: its tunnel, under the protection in
// force, its key pair, its activation and the hint of its device.
func (a *App) forgetAmneziaWG(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	// A service without AmneziaWG has neither key nor tunnel to remove.
	if err := a.tunnelCall(ctx, "wireguard", "resetAmneziaWGIdentity", nil, nil); err != nil && !hasServiceCode(err, "not_implemented") {
		return err
	}
	a.deleteCaches(ctx, "amneziawg_profile", "amneziawg_device_id")
	return nil
}

// enrollSharedDevice uses a device that has several profiles, or had an
// AmneziaWG one: only its identifier designates it for sure.
func (a *App) enrollSharedDevice(ctx context.Context, client *api.Client, me api.Profile, device api.Device, target api.Location, protocol string) (api.DeviceConfiguration, []string, error) {
	if device.Kind != "vpn" || device.Location == nil || strings.TrimSpace(device.Location.ID) == "" {
		return api.DeviceConfiguration{}, nil, errors.New("missing VPN device location")
	}
	id := device.DeviceID
	if device.Location.ID != target.ID {
		// Resolve the move first so a refusal leaves the remaining keys and
		// profiles untouched.
		if err := a.moving(ctx, device, target.ID, func() error {
			return client.MigrateDevice(ctx, id, device.Location.ID, target.ID)
		}); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		if err := a.checkAttempt(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
	}
	if protocol == "openvpn" {
		// Needed by OpenVPN too: the service refuses its tunnel while the
		// WireGuard identity still belongs to another account. Before any
		// CSR: changing the account of the identities drops the OpenVPN one.
		if err := a.prepareIdentity(ctx, me); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		// OpenVPN accepts the logical device directly and has its own CSR.
		return api.DeviceConfiguration{DeviceID: id}, nil, nil
	}
	var families []string
	if !device.HasActiveProfile("wireguard") && target.SupportsIPv6() {
		families = dualStack
	}
	return a.attachWireGuard(ctx, client, me, device, families)
}

func (a *App) prepareIdentity(ctx context.Context, me api.Profile) error {
	account := a.profileArgs()
	account["accountId"] = me.UserID
	return a.tunnelCall(ctx, "wireguard", "prepareIdentityForAccount", account, nil)
}

// attachWireGuard gives device the WireGuard key of this computer.
func (a *App) attachWireGuard(ctx context.Context, client *api.Client, me api.Profile, device api.Device, families []string) (api.DeviceConfiguration, []string, error) {
	if err := a.prepareIdentity(ctx, me); err != nil {
		return api.DeviceConfiguration{}, nil, err
	}
	account := a.profileArgs()
	account["accountId"] = me.UserID
	// Replaying the same key is idempotent. A revoked WireGuard key can
	// be replaced once, always against the original device and route.
	for {
		var publicKey string
		if err := a.tunnelCall(ctx, "wireguard", "getOrCreatePublicKey", account, &publicKey); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		if err := a.checkAttempt(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		cfg, err := client.AttachWireGuardProfile(ctx, device.DeviceID, publicKey, families)
		if guardErr := a.checkAttempt(ctx); guardErr != nil {
			return api.DeviceConfiguration{}, nil, guardErr
		}
		if err == nil {
			return cfg, families, nil
		}
		var refusal *api.Error
		if !errors.As(err, &refusal) || refusal.Incomplete || refusal.RetryAfter > 0 {
			return api.DeviceConfiguration{}, nil, err
		}
		switch {
		case len(families) > 0 && ipv6Unavailable(err):
			families = nil
		case refusal.Status == http.StatusConflict && refusal.Code == "device_identity_revoked" && !a.enrollment.recreated:
			a.enrollment.recreated = true
			if err := a.tunnelCall(ctx, "wireguard", "recreateIdentityForAccount", account, nil); err != nil {
				return api.DeviceConfiguration{}, nil, err
			}
		default:
			return api.DeviceConfiguration{}, nil, err
		}
	}
}
