// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/foundation.dart' show protected;

import 'daemon_channel.dart';
import 'models.dart';
import 'split_tunnel.dart';
import 'traffic_statistics.dart';

/// The native lifecycle shared by WireGuard and OpenVPN. Each instance has
/// its own options. Identity, enrollment and activation stay protocol-specific.
abstract class TunnelBridge {
  TunnelBridge(this._channel);

  final DaemonChannel _channel;
  bool _killSwitch = true;
  bool _dnsProtection = true;
  bool _webRtcProtection = true;
  bool _automaticReconnect = true;
  Map<String, Object> _splitTunnel = const {};

  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
  }) {
    _killSwitch = killSwitch;
    _dnsProtection = dnsProtection;
    _webRtcProtection = webRtcProtection;
  }

  void configureAutomaticReconnect(bool enabled) {
    _automaticReconnect = enabled;
  }

  void configureSplitTunnel(SplitTunnelSettings settings) {
    _splitTunnel = settings.channelArguments;
  }

  /// Preparation and activation must agree on protection. Only activation
  /// tells the service whether to reconnect after the window closes.
  Map<String, Object> _options({required bool activating}) => {
    'killSwitch': _killSwitch,
    'dnsProtection': _dnsProtection,
    'webRtcProtection': _webRtcProtection,
    if (activating) 'autoReconnect': _automaticReconnect,
    ..._splitTunnel,
  };

  @protected
  Map<String, Object> get connectionOptions => _options(activating: true);

  Future<void> prepareNetworkProtection() => _channel.invokeMethod<void>(
    'prepareConnection',
    _options(activating: false),
  );

  Future<bool> isConnected() async =>
      await _channel.invokeMethod<bool>('isConnected') ?? false;

  Future<bool> isNetworkProtectionActive() async =>
      await _channel.invokeMethod<bool>('isNetworkProtectionActive') ?? false;

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final value = await _channel.invokeMapMethod<Object?, Object?>(
      'networkProtectionStatus',
    );
    if (value == null) throw const FormatException('État réseau absent.');
    return NetworkProtectionStatus.fromMap(value);
  }

  /// A passive read never starts the runtime.
  Future<TrafficStatistics?> trafficStatistics() async =>
      TrafficStatistics.fromChannel(
        await _channel.invokeMethod<Object?>('trafficStatistics'),
      );

  /// False means no configuration is available. Failures remain exceptions.
  Future<bool> reconnect() async =>
      await _channel.invokeMethod<bool>('reconnect') ?? false;

  /// A migration keeps the prepared network policy until the next tunnel
  /// takes it over or the user explicitly disconnects.
  Future<void> suspendForMigration() =>
      _channel.invokeMethod<void>('suspendForMigration');

  Future<void> disconnect() => _channel.invokeMethod<void>('disconnect');
}
