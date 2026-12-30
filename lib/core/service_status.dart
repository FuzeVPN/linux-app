// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

/// Recovery uses partial reports too. Older services can omit the reason,
/// the preparation flag and the explicit stop.
typedef TunnelInPlace = ({
  VpnProtocol? protocol,
  bool connected,
  String? reason,
  bool detoured,
  bool announces,
  bool preparing,
  bool reconnecting,
  bool resumable,
  bool protected,
  bool ownedByAnotherUser,
  bool? stopped,
});

TunnelInPlace tunnelInPlace(Map<Object?, Object?> status) {
  final protection = status['protection'];
  final raw = status['tunnel'];
  final tunnel = raw is Map ? raw : null;
  final protocol = tunnel?['protocol'];
  final connected = tunnel?['connected'];
  final reason = tunnel?['reason'];
  final stopped = status['stopped'];
  return (
    protocol: protocol is String ? vpnProtocolFromApi(protocol) : null,
    connected: connected == true,
    reason: connected == false && reason is String ? reason : null,
    detoured: tunnel?['detoured'] == true,
    announces: status.containsKey('preparing'),
    preparing: status['preparing'] == true,
    reconnecting: status['reconnecting'] == true,
    resumable: status['resumable'] == true,
    protected: protection is Map,
    ownedByAnotherUser:
        protection is Map && protection['ownedByAnotherUser'] == true,
    stopped: stopped is bool ? stopped : null,
  );
}

typedef TunnelSnapshot = ({
  bool wireGuard,
  bool openVpn,
  StealthTunnelState? transport,
  TunnelInPlace service,
  OptionsInForce? inForce,
  Map<VpnProtocol, NetworkProtectionStatus>? protection,
});

/// Both protocol bits describe the same observation. An explicit null tunnel
/// means both are down. A missing or malformed tunnel leaves them unknown.
TunnelSnapshot? tunnelSnapshot(Map<Object?, Object?>? status) {
  if (status == null || !status.containsKey('tunnel')) return null;
  final raw = status['tunnel'];
  final tunnel = raw is Map ? raw : null;
  final service = tunnelInPlace(status);
  if (raw != null &&
      (tunnel?['connected'] is! bool || service.protocol == null)) {
    return null;
  }
  final protection = status['protection'];
  return (
    wireGuard: service.connected && service.protocol == VpnProtocol.wireGuard,
    openVpn: service.connected && service.protocol == VpnProtocol.openVpn,
    transport: switch (tunnel?['transport']) {
      'direct' => StealthTunnelState.direct,
      'stealth' => const StealthTunnelState(stealth: true),
      'amneziawg' => StealthTunnelState.amneziaWgTunnel,
      _ => null,
    },
    service: service,
    inForce: protection is Map ? OptionsInForce.fromStatus(protection) : null,
    protection: _protectionByProtocol(status, service),
  );
}

/// Mirrors fuzevpnd's statusFor for both protocols. A partial response, or a
/// transition between the daemon's reads, requires the individual queries.
Map<VpnProtocol, NetworkProtectionStatus>? _protectionByProtocol(
  Map<Object?, Object?> status,
  TunnelInPlace service,
) {
  final release = status['releasePending'];
  final resolver = status['resolverPending'];
  if (!status.containsKey('protection') ||
      release is! bool ||
      resolver is! bool) {
    return null;
  }
  final inactive = NetworkProtectionStatus(
    active: false,
    killSwitch: false,
    phase: 'inactive',
    releasePending: release,
    resolverPending: resolver,
  );
  final result = {for (final p in VpnProtocol.values) p: inactive};
  // currentTunnel checks for a matching tunnel policy before testing the
  // interface and the server. A replaced tunnel has lost that policy.
  final needsTunnelPolicy =
      service.connected ||
      service.reason == 'interfaceLost' ||
      service.reason == 'serverSilent';
  final protection = status['protection'];
  if (protection == null) {
    return needsTunnelPolicy || service.preparing || service.resumable
        ? null
        : result;
  }
  if (protection case {
    'protocol': final String protocol,
    'phase': final String phase,
    'enforced': final bool enforced,
    'splitTunnel': final String split,
    'killSwitch': final bool killSwitch,
    'dnsProtection': final bool dns,
    'webRtcProtection': final bool webRtc,
    'ownedByAnotherUser': final bool other,
    'ownerAway': final bool away,
  }) {
    final owner = vpnProtocolFromApi(protocol);
    if (owner == null ||
        release ||
        !const {'prepared', 'tunnel'}.contains(phase) ||
        !const {'off', 'include', 'exclude'}.contains(split) ||
        (away && !other) ||
        (other && (service.preparing || service.resumable)) ||
        (!enforced && (killSwitch || dns || webRtc)) ||
        (needsTunnelPolicy && phase != 'tunnel') ||
        (phase == 'tunnel' &&
            (service.protocol != owner || service.reason == 'replaced'))) {
      return null;
    }
    result[owner] = NetworkProtectionStatus(
      active: true,
      killSwitch: killSwitch,
      phase: phase,
      splitTunnel: split,
      ownedByAnotherUser: other,
      ownerAway: away,
      resolverPending: resolver,
    );
    return result;
  }
  return null;
}

/// The options the Linux service holds for the connection in progress. They
/// may differ from the saved settings, which apply to the next connection:
/// only a disconnection gives up an option in force.
class OptionsInForce {
  const OptionsInForce({
    required this.killSwitch,
    required this.dnsProtection,
    required this.webRtcProtection,
    required this.splitTunnelMode,
  });

  /// From `system.status.protection`. The three flags read false while the
  /// firewall table is not `enforced`, which gives none of them up.
  factory OptionsInForce.fromStatus(Map<Object?, Object?> protection) {
    bool held(String flag) =>
        protection[flag] != false || protection['enforced'] == false;
    return OptionsInForce(
      killSwitch: held('killSwitch'),
      dnsProtection: held('dnsProtection'),
      webRtcProtection: held('webRtcProtection'),
      splitTunnelMode: switch (protection['splitTunnel']) {
        final String mode => mode,
        _ => 'off',
      },
    );
  }

  final bool killSwitch;
  final bool dnsProtection;
  final bool webRtcProtection;
  final String splitTunnelMode;
}

typedef ServiceOptions = ({
  OptionsInForce? inForce,
  bool reconnecting,
  bool keepsOptions,
});

/// A tunnel observation can stand on its own. Choosing the next connection's
/// options requires rejecting an unreadable protection record.
ServiceOptions? serviceOptions(Map<Object?, Object?>? status) {
  if (status == null) return null;
  final protection = status['protection'];
  if (protection != null && protection is! Map) {
    throw const FormatException('État de protection réseau invalide.');
  }
  return (
    inForce: protection is Map ? OptionsInForce.fromStatus(protection) : null,
    reconnecting: status['reconnecting'] == true,
    // Services reporting preparation also merge the options they hold.
    keepsOptions: status.containsKey('preparing'),
  );
}
