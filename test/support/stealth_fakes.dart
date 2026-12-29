// SPDX-License-Identifier: MPL-2.0
// Stealth members of the controller doubles: none sends an HTTP request or
// reaches a channel (an unmocked channel would never answer in a widget
// test). By default the account is not offered the mode, as while it is off
// in production, the store holds no stealth cache and the service has no
// stealth engine. A test that needs the mode overrides these members.
import 'package:flutter/services.dart';

import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

mixin NoStealthApi on ApiClient {
  @override
  Future<StealthAvailability> stealthAvailability(String token) async =>
      StealthAvailability.unavailable;

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async => throw const ApiException(
    statusCode: 409,
    errorCode: 'stealth_unavailable',
    observedHttpStatus: 409,
  );
}

mixin NoStealthStore on SecureStore {
  @override
  Future<bool> compareAndSetSelectedLocation(
    String? expected,
    String? value,
  ) async {
    // An earlier service removes no choice.
    if (value == null) throw PlatformException(code: 'invalid_argument');
    if (await selectedLocation() != expected) return false;
    await saveSelectedLocation(value);
    return true;
  }

  @override
  Future<bool> compareAndSetCurrentDeviceId(
    String? expected,
    String? value,
  ) async {
    if (await currentDeviceId() != expected) return false;
    if (value == null) {
      await clearCurrentDeviceId();
    } else {
      await saveCurrentDeviceId(value);
    }
    return true;
  }

  @override
  Future<SecuritySettings> updateSecuritySettings(
    SecuritySettings Function(SecuritySettings saved) change,
  ) async {
    final next = change(await securitySettings());
    await saveSecuritySettings(next);
    return next;
  }

  @override
  Future<String?> readStealthCache() async => null;

  @override
  Future<void> saveStealthCache(String value) async {}

  @override
  Future<void> clearStealthCache() async {}

  @override
  Future<WireGuardProfileRecord?> wireGuardProfile({
    required String userId,
    required String deviceId,
    required String locationId,
    required String publicKey,
  }) async => null;
  @override
  Future<void> saveWireGuardProfile(String value) async {}
  @override
  Future<void> clearWireGuardProfile() async {}

  // Nor an AmneziaWG profile, kept in the same service vault.
  @override
  Future<AmneziaWgProfileRecord?> amneziaWgProfile({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async => null;

  @override
  Future<void> saveAmneziaWgProfile(String value) async {}

  @override
  Future<void> clearAmneziaWgProfile() async {}

  @override
  Future<String?> amneziaWgDeviceId() async => null;

  @override
  Future<void> saveAmneziaWgDeviceId(String value) async {}

  @override
  Future<void> clearAmneziaWgDeviceId() async {}

  // This computer was never removed from the account.
  @override
  Future<String?> deviceRemoved() async => null;

  @override
  Future<void> saveDeviceRemoved(String userId) async {}

  @override
  Future<void> clearDeviceRemoved() async {}
}

mixin NoStealthWireGuard on WireGuardBridge {
  @override
  Future<String> publicKeyForPreparation({
    required String accountId,
    required bool amneziaWg,
    required String? deviceId,
  }) async => throw PlatformException(code: 'not_implemented');

  // The announced cities are not a connection step of these doubles.
  @override
  Future<void> deviceMoved(String locationId) async {}

  @override
  Future<StealthEngineInfo?> stealthEngine() async => null;

  // Nor the AmneziaWG engine, announced by the same system.hello.
  @override
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async => null;

  @override
  Future<StealthTunnelState> tunnelTransport() async =>
      StealthTunnelState.direct;

  @override
  Future<StealthConnectResult> connectStealth(
    DeviceConfiguration configuration,
    StealthEntries stealth,
  ) async => throw PlatformException(code: 'not_implemented');
}
