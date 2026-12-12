// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';

import 'api_client.dart';
import 'daemon_channel.dart';
import 'platform_features.dart';

/// Whether this computer reaches the Internet, as fuzevpnd sees it. It tells
/// an offline computer from an API that cannot be reached although the
/// Internet works (blocked on this network).
enum ConnectivityState { online, offline, captivePortal, unknown }

ConnectivityState connectivityStateFromService(Object? value) =>
    switch (value) {
      'online' => ConnectivityState.online,
      'offline' => ConnectivityState.offline,
      'captivePortal' => ConnectivityState.captivePortal,
      _ => ConnectivityState.unknown,
    };

/// Asks the Linux service (`system.connectivity`, read-only, no
/// authorization) whether the computer is online. The service checks its
/// links and default routes, then probes with marked sockets, with or
/// without an armed protection: two check URLs and, unless a tunnel is up,
/// a TLS handshake with the API. It caches the answer for 10 s. Its
/// `noAnswer` (nothing answered), Windows, an older service
/// (`not_implemented`) and any failure are [ConnectivityState.unknown]: the
/// existing messages then stay unchanged.
/// Injectable so that controller tests decide the answer.
class ConnectivityProbe {
  const ConnectivityProbe();

  static const _channel = DaemonChannel('system');

  /// The probes of two URLs fit well within it.
  static const _timeout = Duration(seconds: 20);

  Future<ConnectivityState> check() async {
    if (!PlatformFeatures.isLinux) return ConnectivityState.unknown;
    try {
      final value = await _channel
          .invokeMapMethod<Object?, Object?>('connectivity')
          .timeout(_timeout);
      return connectivityStateFromService(value?['state']);
    } catch (_) {
      return ConnectivityState.unknown;
    }
  }

  /// True when [error] already says the computer is offline: fuzevpnd
  /// answers `network_unavailable`, directly or through the API resolver,
  /// instead of a resolution or tunnel failure. No probe is then needed.
  static bool reportsOffline(Object error) => switch (error) {
    PlatformException(code: 'network_unavailable') => true,
    ApiException(localErrorCode: 'network_unavailable') => true,
    _ => false,
  };
}
