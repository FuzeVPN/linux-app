// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

/// What a failed attempt permits the automatic chain to do. A refusal of
/// the account, device or local runtime never authorizes another transport.
enum ConnectionFallback {
  nextTransport,
  cachedStealth;

  static const _wireGuardFailures = {
    'tunnel_handshake_timeout',
    'tunnel_failure',
    'wireguard_start_failed',
    'endpoint_resolution_failed',
  };
  static const _openVpnFailures = {
    'openvpn_no_server_response',
    'openvpn_connection_timeout',
    'openvpn_client_certificate_unconfirmed',
    'openvpn_tls_handshake_failed',
    'endpoint_resolution_failed',
  };

  /// Linux learns only from a missed handshake. The Windows chain also
  /// tries another engine after a transport failure reported by its broker.
  static ConnectionFallback? afterNative(
    VpnProtocol protocol,
    String code, {
    required bool linux,
  }) {
    return switch ((linux, protocol)) {
      (true, VpnProtocol.wireGuard) when code == 'tunnel_handshake_timeout' =>
        nextTransport,
      (false, VpnProtocol.wireGuard) when _wireGuardFailures.contains(code) =>
        nextTransport,
      (false, VpnProtocol.openVpn) when _openVpnFailures.contains(code) =>
        nextTransport,
      _ => null,
    };
  }

  static bool exhaustedBy(String code) => const {
    ..._wireGuardFailures,
    'stealth_entries_failed',
    'stealth_entries_expired',
  }.contains(code);

  static ConnectionFallback? afterAmneziaWg(String? code) => switch (code) {
    'amneziawg_handshake_timeout' || 'amneziawg_unavailable' => nextTransport,
    'api_blocked' || 'api_unreachable' => cachedStealth,
    _ => null,
  };
}

/// What carried a WireGuard tunnel. Direct is also an explicit choice
/// when restoring a connection after a refused change of server.
enum WireGuardTransport {
  direct,
  stealth,
  amneziaWg;

  static WireGuardTransport observed(StealthTunnelState? state) {
    if (state?.stealth == true) return stealth;
    if (state?.amneziaWg == true) return amneziaWg;
    return direct;
  }

  /// On a reconnect the former engine and the current preference both
  /// count. An exact restoration bypasses this choice altogether.
  WireGuardTransport withPreference(VpnProtocolPreference preference) {
    if (this == stealth || preference == VpnProtocolPreference.stealth) {
      return stealth;
    }
    if (this == amneziaWg || preference == VpnProtocolPreference.amneziaWg) {
      return amneziaWg;
    }
    return direct;
  }
}

/// The first attempt and the only fallback policy allowed to follow it.
/// All WireGuard engines share one native protection owner.
enum ConnectionPlan {
  wireGuard,
  amneziaWg,
  stealth,
  openVpn,
  linuxAutomatic,
  windowsAutomatic;

  VpnProtocol get protocol =>
      this == openVpn ? VpnProtocol.openVpn : VpnProtocol.wireGuard;

  /// Only manual direct attempts teach the network cache here. The Linux
  /// automatic chain records the result of each of its own steps.
  VpnProtocolPreference? get manualStep => switch (this) {
    wireGuard => VpnProtocolPreference.wireGuard,
    amneziaWg => VpnProtocolPreference.amneziaWg,
    _ => null,
  };

  /// AmneziaWG has its own capability. On Linux the automatic chain can
  /// also start with AmneziaWG on a node without plain WireGuard.
  bool supportedBy(Location location) =>
      this == amneziaWg ||
      this == linuxAutomatic ||
      location.supportedProtocols.contains(protocol);
}

/// A point-in-time view of the catalogue and installed engines. Reads no
/// platform or controller state. Recreate it after refreshing capabilities.
final class TransportPolicy {
  const TransportPolicy({
    required this.preference,
    required this.linux,
    required this.openVpnRuntimeAvailable,
    this.stealthLocationIds,
    this.amneziaWgLocationIds,
    this.amneziaWgEngineMissing = false,
  });

  final VpnProtocolPreference preference;
  final bool linux;
  final bool openVpnRuntimeAvailable;
  final Set<String>? stealthLocationIds;
  final Set<String>? amneziaWgLocationIds;
  final bool amneziaWgEngineMissing;

  /// Direct WireGuard has run or was deferred by a network hint. Without a
  /// preferred fallback, retry it before asking for another profile.
  static List<VpnProtocolPreference> linuxFallbacks({
    required bool wireGuardPending,
    required bool amneziaAvailable,
    required VpnProtocolPreference? preferred,
  }) {
    const direct = VpnProtocolPreference.wireGuard;
    const amnezia = VpnProtocolPreference.amneziaWg;
    const stealth = VpnProtocolPreference.stealth;
    final pending = wireGuardPending ? direct : null;
    final offered = amneziaAvailable ? amnezia : null;
    return switch (preferred) {
      VpnProtocolPreference.amneziaWg => [?offered, stealth, ?pending],
      VpnProtocolPreference.stealth => [stealth, ?pending, ?offered],
      _ when wireGuardPending => [direct, ?offered, stealth],
      _ => [stealth, ?offered],
    };
  }

  static bool offersStealth(
    Location location,
    Set<String>? stealthLocationIds,
  ) =>
      location.supportedProtocols.contains(VpnProtocol.wireGuard) &&
      (stealthLocationIds?.contains(location.id) ?? true);

  bool offersOpenVpn(Location location) =>
      openVpnRuntimeAvailable &&
      location.supportedProtocols.contains(VpnProtocol.openVpn);

  VpnProtocol? _availableOpenVpn(Location location) =>
      offersOpenVpn(location) ? VpnProtocol.openVpn : null;

  VpnProtocol? _automatic(Location location) {
    if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return VpnProtocol.wireGuard;
    }
    return _alternative(location);
  }

  /// Only consulted for servers without plain WireGuard.
  VpnProtocol? _alternative(Location location) {
    if (!linux) return _availableOpenVpn(location);
    return !amneziaWgEngineMissing &&
            location.offersAmneziaWg(amneziaWgLocationIds)
        ? VpnProtocol.wireGuard
        : null;
  }

  /// Used to offer a server or confirm a migration before touching a tunnel.
  VpnProtocol? compatibleProtocol(Location location) => switch (preference) {
    VpnProtocolPreference.automatic => _automatic(location),
    VpnProtocolPreference.openVpn => _availableOpenVpn(location),
    VpnProtocolPreference.wireGuard
        when location.supportedProtocols.contains(VpnProtocol.wireGuard) =>
      VpnProtocol.wireGuard,
    VpnProtocolPreference.stealth
        when offersStealth(location, stealthLocationIds) =>
      VpnProtocol.wireGuard,
    VpnProtocolPreference.amneziaWg
        when location.offersAmneziaWg(amneziaWgLocationIds) =>
      VpnProtocol.wireGuard,
    _ => null,
  };

  Location? preferredLocation(List<Location> candidates, {String? selectedId}) {
    // Check compatibility only for the selected id until the search misses.
    if (selectedId != null) {
      for (final node in candidates) {
        if (node.id == selectedId && compatibleProtocol(node) != null) {
          return node;
        }
      }
    }
    if (preference != VpnProtocolPreference.automatic) {
      for (final node in candidates) {
        if (compatibleProtocol(node) != null) return node;
      }
      return null;
    }
    Location? fallback;
    for (final node in candidates) {
      if (node.supportedProtocols.contains(VpnProtocol.wireGuard)) return node;
      if (fallback == null && _alternative(node) != null) fallback = node;
    }
    return fallback;
  }

  /// A forced or explicit protocol is checked *after* verifying the device.
  /// In particular the runtime of a newly installed OpenVPN may be reread.
  VpnProtocol? requestedProtocol(Location? location, {VpnProtocol? forced}) =>
      forced ??
      switch (preference) {
        VpnProtocolPreference.automatic =>
          location == null ? null : _automatic(location),
        VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
        _ => VpnProtocol.wireGuard,
      };

  ConnectionPlan? planFor(
    Location? location, {
    VpnProtocol? forced,
    WireGuardTransport resume = WireGuardTransport.direct,
    WireGuardTransport? restored,
  }) {
    final protocol = requestedProtocol(location, forced: forced);
    if (protocol == null) return null;
    if (protocol == VpnProtocol.openVpn) return ConnectionPlan.openVpn;
    if (forced == null && preference == VpnProtocolPreference.automatic) {
      return linux
          ? ConnectionPlan.linuxAutomatic
          : ConnectionPlan.windowsAutomatic;
    }
    return switch (restored ?? resume.withPreference(preference)) {
      WireGuardTransport.direct => ConnectionPlan.wireGuard,
      WireGuardTransport.stealth => ConnectionPlan.stealth,
      WireGuardTransport.amneziaWg => ConnectionPlan.amneziaWg,
    };
  }
}
