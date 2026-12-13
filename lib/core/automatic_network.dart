// SPDX-License-Identifier: MPL-2.0
import 'daemon_channel.dart';
import 'models.dart';
import 'platform_features.dart';

/// Hints for the selected node on the current physical network. The daemon
/// owns the daily window and checks the network again before each update.
/// Failure to read a hint must never prevent an ordinary connection.
class AutomaticNetwork {
  const AutomaticNetwork();

  static const _timeout = Duration(seconds: 2);
  static const _channel = DaemonChannel('system', timeout: _timeout);

  Future<AutomaticNetworkPlan> forLocation(String locationId) async {
    const empty = AutomaticNetworkPlan._();
    if (!PlatformFeatures.isLinux || locationId.isEmpty) return empty;
    try {
      final reply = await _channel
          .invokeMapMethod<Object?, Object?>('automaticNetwork', {
            'locationId': locationId,
          })
          .timeout(_timeout);
      if (reply case {
        'generation': final String generation,
        'wireguard': final bool wireGuard,
        'amneziawg': final bool amneziaWg,
      } when generation.isNotEmpty) {
        return AutomaticNetworkPlan._(
          locationId: locationId,
          generation: generation,
          wireGuard: wireGuard,
          amneziaWg: amneziaWg,
        );
      }
    } catch (_) {
      // Earlier services and a failed lookup both start with WireGuard.
    }
    return empty;
  }
}

/// A snapshot for one connection. Only direct transports can be skipped.
/// In particular no relay or transport index is saved for Stealth.
class AutomaticNetworkPlan {
  static const empty = AutomaticNetworkPlan._();

  const AutomaticNetworkPlan._({
    this._generation,
    this._locationId,
    this._wireGuard = false,
    this._amneziaWg = false,
  });

  final String? _generation;
  final String? _locationId;
  final bool _wireGuard;
  final bool _amneziaWg;

  bool shouldSkip(VpnProtocolPreference step) => switch (step) {
    VpnProtocolPreference.wireGuard => _wireGuard,
    VpnProtocolPreference.amneziaWg => _amneziaWg,
    _ => false,
  };

  Future<void> markBlocked(VpnProtocolPreference step) => _update(step, true);

  Future<void> markWorking(VpnProtocolPreference step) => _update(step, false);

  Future<void> _update(VpnProtocolPreference step, bool blocked) async {
    if (_generation == null) return;
    final name = switch (step) {
      VpnProtocolPreference.wireGuard => 'wireguard',
      VpnProtocolPreference.amneziaWg => 'amneziawg',
      _ => null,
    };
    if (name == null) return;
    try {
      await AutomaticNetwork._channel
          .invokeMethod<Object?>('automaticNetwork', {
            'locationId': _locationId,
            'generation': _generation,
            'step': name,
            'blocked': blocked,
          })
          .timeout(AutomaticNetwork._timeout);
    } catch (_) {
      // An unavailable cache cannot turn a successful handshake into an error.
    }
  }
}
