// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"net/http"
	"strings"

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

// The AmneziaWG hint survives logout. Only the authenticated device list
// can confirm that it belongs to this account and is still in use.
func (a *App) currentDevice(ctx context.Context, client *api.Client, current string) (api.Device, error) {
	id := current
	if id == "" {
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
	if current == "" {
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
		// Revoked legacy WireGuard devices can still recover by key. An
		// unresolved local AmneziaWG binding must not create another device.
		cached, err := a.optionalDeviceKey(ctx, "amneziawg_profile")
		if err != nil {
			return api.Device{}, err
		}
		hint, err := a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil {
			return api.Device{}, err
		}
		if cached != "" || hint == current {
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

// An active AmneziaWG profile belongs to the interface. In particular a
// location lock never authorizes us to remove it, even after attaching WG.
func (a *App) enrollSharedDevice(ctx context.Context, client *api.Client, me api.Profile, device api.Device, target api.Location, protocol string) (api.DeviceConfiguration, []string, error) {
	if device.Kind != "vpn" || device.Location == nil || strings.TrimSpace(device.Location.ID) == "" {
		return api.DeviceConfiguration{}, nil, errors.New("missing VPN device location")
	}
	id := device.DeviceID
	if device.Location.ID != target.ID {
		// The API currently refuses a move with AmneziaWG. Resolve the
		// move first so a refusal leaves all keys and profiles untouched.
		if err := client.MigrateDevice(ctx, id, device.Location.ID, target.ID); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		if err := a.checkAttempt(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
	}
	if protocol == "openvpn" {
		// OpenVPN accepts the logical device directly and has its own CSR.
		return api.DeviceConfiguration{DeviceID: id}, nil, nil
	}
	account := a.profileArgs()
	account["accountId"] = me.UserID
	if err := a.daemon.Call(ctx, "wireguard", "prepareIdentityForAccount", account, nil); err != nil {
		return api.DeviceConfiguration{}, nil, err
	}
	var families []string
	if !device.HasActiveProfile("wireguard") && target.SupportsIPv6() {
		families = dualStack
	}
	// Replaying the same key is idempotent. A revoked WireGuard key can
	// be replaced once, always against the original device and route.
	for {
		var publicKey string
		if err := a.daemon.Call(ctx, "wireguard", "getOrCreatePublicKey", account, &publicKey); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		if err := a.checkAttempt(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		cfg, err := client.AttachWireGuardProfile(ctx, id, publicKey, families)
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
			if err := a.daemon.Call(ctx, "wireguard", "recreateIdentityForAccount", account, nil); err != nil {
				return api.DeviceConfiguration{}, nil, err
			}
		default:
			return api.DeviceConfiguration{}, nil, err
		}
	}
}
