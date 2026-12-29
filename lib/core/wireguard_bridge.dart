// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';

import 'amneziawg_models.dart';
import 'daemon_channel.dart';
import 'models.dart';
import 'platform_features.dart';
import 'split_tunnel.dart';
import 'traffic_statistics.dart';

/// The Linux service (fuzevpnd) implements this bridge. Private keys stay in
/// the service's per-account store and are never returned to Dart.
class WireGuardBridge {
  static const _channel = DaemonChannel('wireguard');
  static const _system = DaemonChannel('system');
  bool _killSwitch = true;
  bool _dnsProtection = true;
  bool _webRtcProtection = true;

  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
  }) {
    _killSwitch = killSwitch;
    _dnsProtection = dnsProtection;
    _webRtcProtection = webRtcProtection;
  }

  bool _automaticReconnect = true;

  /// The automatic reconnection setting, sent with each connection: the
  /// service brings a lost tunnel back by itself, also once this window is
  /// closed, unless the setting is off.
  void configureAutomaticReconnect(bool enabled) {
    _automaticReconnect = enabled;
  }

  /// Split-tunnel arguments sent with both prepare and connect calls.
  Map<String, Object> _splitTunnel = const {};

  void configureSplitTunnel(SplitTunnelSettings settings) {
    _splitTunnel = settings.channelArguments;
  }

  /// Ensures the device identity is permanently bound to [accountId]. The
  /// native runner deletes a previous account's identity before making a new
  /// one; no key material crosses this call.
  Future<void> prepareIdentityForAccount(String accountId) => _channel
      .invokeMethod('prepareIdentityForAccount', {'accountId': accountId});

  /// Stops the previous tunnel, erases its identity and creates the
  /// replacement as one privileged native operation. This avoids exposing a
  /// half-reset state to Flutter when a revoked device is enrolled again.
  Future<void> recreateIdentityForAccount(String accountId) => _channel
      .invokeMethod('recreateIdentityForAccount', {'accountId': accountId});

  /// Generates the device identity inside the native WireGuard runtime when
  /// needed. Only the public key crosses the Dart boundary.
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      await _channel.invokeMethod<String>('getOrCreatePublicKey', {
        'accountId': accountId,
      }) ??
      (throw StateError('Clé publique WireGuard indisponible.'));

  /// Linux background enrollment may create a missing key, but must never
  /// replace a key, switch accounts or stop an active tunnel. Older services
  /// lack this method. Leave preparation to the next foreground connection.
  Future<String> publicKeyForPreparation({
    required String accountId,
    required bool amneziaWg,
    required String? deviceId,
  }) async {
    final key = await _channel
        .invokeMethod<String>('getPublicKeyForPreparation', {
          'accountId': accountId,
          'amneziaWg': amneziaWg,
          'expectedDeviceId': deviceId ?? '',
          'stopGeneration': ?DaemonChannel.currentStopGeneration,
        });
    if (key == null || key.isEmpty) {
      throw PlatformException(code: 'key_unavailable');
    }
    return key;
  }

  Future<bool> isConnected() async =>
      await _channel.invokeMethod<bool>('isConnected') ?? false;

  Future<bool> isNetworkProtectionActive() async =>
      await _channel.invokeMethod<bool>('isNetworkProtectionActive') ?? false;

  /// Counters of the current tunnel, read passively: never starts a runtime.
  /// Null when no verified tunnel can be read.
  Future<TrafficStatistics?> trafficStatistics() async =>
      TrafficStatistics.fromChannel(
        await _channel.invokeMethod<Object?>('trafficStatistics'),
      );

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final value = await _channel.invokeMapMethod<Object?, Object?>(
      'networkProtectionStatus',
    );
    if (value == null) throw const FormatException('État réseau absent.');
    return NetworkProtectionStatus.fromMap(value);
  }

  /// The service resolves only the fixed API hostname with its own marked
  /// DNS transport; the shared system resolver is never granted a bypass.
  /// Empty means the runner confirmed no runtime exists, so normal DNS can
  /// be used before login without starting a service. Unknown state or DNS
  /// failure with a runtime present MUST be an exception, never an empty list.
  Future<List<String>> resolveApiAddresses() async {
    final List<String>? addresses;
    try {
      addresses = await _channel.invokeListMethod<String>(
        'resolveApiAddresses',
      );
    } on PlatformException catch (error) {
      // No service process: nothing can hold a FuzeVPN protection, so the
      // system resolver is safe (an orphaned kill switch would block it).
      if (error.code == 'broker_unavailable') return const [];
      rethrow;
    }
    if (addresses == null) {
      throw const FormatException('État du résolveur VPN inconnu.');
    }
    return addresses;
  }

  /// Linux, after an API request failed at the transport level (timeout,
  /// refused or reset connection, TLS failure) while a protection is
  /// retained: asks the service whether a captive portal explains it. A
  /// portal that lets DNS through but blocks or intercepts the API
  /// connection leaves the resolver itself working. True only when the
  /// service answers captive_portal_suspected; any other answer, including
  /// an older service that ignores the argument and returns addresses, is
  /// false.
  Future<bool> apiUnreachableSuggestsCaptivePortal() async {
    try {
      await _channel
          .invokeListMethod<String>('resolveApiAddresses', {
            'apiUnreachable': true,
          })
          .timeout(const Duration(seconds: 20));
      return false;
    } on PlatformException catch (error) {
      return error.code == 'captive_portal_suspected';
    } catch (_) {
      return false;
    }
  }

  /// Arms a fail-closed Windows network policy before the native tunnel
  /// service starts. The policy is promoted to the real WireGuard interface by
  /// [connect] once Windows exposes that interface.
  Future<void> prepareNetworkProtection() =>
      _channel.invokeMethod('prepareConnection', {
        'killSwitch': _killSwitch,
        'dnsProtection': _dnsProtection,
        'webRtcProtection': _webRtcProtection,
        ..._splitTunnel,
      });

  /// Reuses the last native configuration without a control-plane request.
  /// False means no configuration is available; failures remain exceptions.
  Future<bool> reconnect() async =>
      await _channel.invokeMethod<bool>('reconnect') ?? false;

  Future<void> connect(DeviceConfiguration configuration) =>
      _channel.invokeMethod('connect', _connectArguments(configuration));

  /// Linux: the same WireGuard tunnel, whose packets fuzevpnd wraps in its
  /// Xray engine towards [stealth]'s entries, tried in order. `endpoint`
  /// stays the node's real WireGuard endpoint (the destination asked of the
  /// entry); the service builds the loopback endpoint itself. Detached like
  /// [connect]; the reconnect cache then reconnects through stealth.
  Future<StealthConnectResult> connectStealth(
    DeviceConfiguration configuration,
    StealthEntries stealth,
  ) async => StealthConnectResult.fromMap(
    await _channel.invokeMapMethod<Object?, Object?>('connectStealth', {
      ..._connectArguments(configuration),
      'stealth': stealth.toDaemonArgs(),
    }),
  );

  /// Linux: the AmneziaWG key pair, distinct from the WireGuard one and
  /// bound to [accountId] like it. Only the public key crosses the Dart
  /// boundary.
  Future<String> getOrCreateAmneziaWgPublicKey({
    required String accountId,
  }) async =>
      await _channel.invokeMethod<String>('getOrCreateAmneziaWGPublicKey', {
        'accountId': accountId,
      }) ??
      (throw StateError('Clé publique AmneziaWG indisponible.'));

  /// Replaces the AmneziaWG key pair (a key the API revoked is never
  /// accepted again), stopping an AmneziaWG tunnel that uses it.
  Future<String> recreateAmneziaWgIdentity({required String accountId}) async =>
      await _channel.invokeMethod<String>('recreateAmneziaWGIdentity', {
        'accountId': accountId,
      }) ??
      (throw StateError('Clé publique AmneziaWG indisponible.'));

  /// Erases the AmneziaWG key pair, stopping an AmneziaWG tunnel that uses
  /// it. The WireGuard identity is left alone.
  Future<void> resetAmneziaWgIdentity() =>
      _channel.invokeMethod('resetAmneziaWGIdentity');

  /// Linux: the WireGuard tunnel run by fuzevpnd's amneziawg-go engine with
  /// the AmneziaWG key and [profile]'s parameters. The service stops the
  /// previous tunnel first and blocks native IPv6. Detached like [connect];
  /// the reconnect cache then reconnects through AmneziaWG.
  Future<void> connectAmneziaWg(AmneziaWgProfile profile) {
    final configuration = profile.configuration;
    if (configuration == null) {
      throw StateError('Profil AmneziaWG en cours d’activation.');
    }
    return _channel.invokeMethod('connectAmneziaWG', {
      ..._connectArguments(configuration.at(profile.locationId)),
      'amneziawg': profile.toDaemonArgs(),
    });
  }

  /// The AmneziaWG engine fuzevpnd embeds, from `system.hello`. Null on
  /// Windows and with a service older than the protocol, which then is not
  /// offered. A service that cannot be reached is an exception.
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async {
    if (!PlatformFeatures.isLinux) return null;
    try {
      return AmneziaWgEngineInfo.fromHello(await _serviceHello());
    } on MissingPluginException {
      return null;
    }
  }

  Map<String, Object> _connectArguments(DeviceConfiguration configuration) => {
    'deviceId': configuration.deviceId,
    'locationId': ?configuration.locationId,
    'address': configuration.address,
    'addresses': configuration.effectiveAddresses,
    'dns': configuration.dns,
    'serverPublicKey': configuration.serverPublicKey,
    'endpoint': configuration.endpoint,
    'allowedIps': configuration.allowedIps,
    'killSwitch': _killSwitch,
    'dnsProtection': _dnsProtection,
    'webRtcProtection': _webRtcProtection,
    'autoReconnect': _automaticReconnect,
    ..._splitTunnel,
  };

  /// Whether the current WireGuard tunnel goes through the stealth engine.
  /// Windows, and a Linux service older than the mode (`not_implemented`),
  /// have none. Other failures remain exceptions: the state is unknown.
  Future<StealthTunnelState> tunnelTransport() async {
    if (!PlatformFeatures.isLinux) return StealthTunnelState.direct;
    try {
      return StealthTunnelState.fromMap(
        await _channel.invokeMapMethod<Object?, Object?>('tunnelTransport'),
      );
    } on PlatformException catch (error) {
      if (error.code == 'not_implemented') return StealthTunnelState.direct;
      rethrow;
    } on MissingPluginException {
      return StealthTunnelState.direct;
    }
  }

  /// The stealth engine fuzevpnd embeds, from `system.hello`. Null on
  /// Windows and with a service older than the mode, which then is not
  /// offered. A service that cannot be reached is an exception: whether it
  /// has an engine is unknown.
  Future<StealthEngineInfo?> stealthEngine() async {
    if (!PlatformFeatures.isLinux) return null;
    try {
      return StealthEngineInfo.fromHello(await _serviceHello());
    } on MissingPluginException {
      return null;
    }
  }

  // system.hello, asked once for both engines: a request in flight is
  // shared, a successful answer kept for this service instance,
  // and a failure asked again next time.
  Future<Map<Object?, Object?>?>? _hello;

  /// A restarted service may now advertise different engines and versions.
  void invalidateServiceHello() => _hello = null;

  Future<Map<Object?, Object?>?> _serviceHello() {
    final running = _hello;
    if (running != null) return running;
    final request = _system.invokeMapMethod<Object?, Object?>('hello');
    _hello = request;
    request.catchError((Object _) {
      if (identical(_hello, request)) _hello = null;
      return null;
    });
    return request;
  }

  /// Whether the service limits a stop to the VPN of this account when asked
  /// to. An earlier one stops whatever is in place.
  Future<bool> stopsOwnOnly() async {
    try {
      final features = (await _serviceHello())?['features'];
      return features is List && features.contains('disconnectOwnOnly');
    } catch (_) {
      return false;
    }
  }

  Future<void> disconnect() => _channel.invokeMethod('disconnect');

  /// Stops the Linux service's active or prepared protocol in one request.
  Future<void> disconnectAll() => _channel.invokeMethod<void>('disconnectAll');

  /// Stops the adapter without releasing the prepared WFP policy.
  Future<void> suspendForMigration() =>
      _channel.invokeMethod<void>('suspendForMigration');

  /// Linux: the API may be about to place this device in [locationId]. The
  /// service then stops counting on a connection made in another city.
  Future<void> deviceMoved(String locationId) =>
      _channel.invokeMethod<void>('deviceMoved', {'locationId': locationId});

  /// Linux: hands renewed stealth entries to the service, which keeps those
  /// of the last connection to bring it back without this window.
  Future<void> updateStealthEntries({
    required String accountId,
    required DeviceConfiguration configuration,
    required StealthEntries entries,
  }) => _channel.invokeMethod<void>('updateStealthEntries', {
    'accountId': accountId,
    'deviceId': configuration.deviceId,
    'serverPublicKey': configuration.serverPublicKey,
    'endpoint': configuration.endpoint,
    'stealth': entries.toDaemonArgs(),
  });

  /// Stops the local tunnel, removes its restricted configuration, and erases
  /// the native-only WireGuard key pair and its account binding. No key
  /// material crosses into Dart.
  Future<void> resetIdentity() => _channel.invokeMethod('resetIdentity');
}
