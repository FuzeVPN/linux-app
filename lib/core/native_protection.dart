// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

/// A failed read is unknown. Only an explicit false proves absence.
typedef ProtocolReadings = ({bool? wireGuard, bool? openVpn});

extension ProtocolPresence on ProtocolReadings {
  bool get absent => wireGuard == false && openVpn == false;
  bool get unknown => wireGuard == null || openVpn == null;
  bool get duplicate => wireGuard == true && openVpn == true;

  VpnProtocol? get active => wireGuard == true
      ? VpnProtocol.wireGuard
      : openVpn == true
      ? VpnProtocol.openVpn
      : null;

  /// A confirmed owner always takes precedence over a remembered one.
  VpnProtocol? retaining(VpnProtocol? previous) =>
      active ??
      switch (previous) {
        VpnProtocol.wireGuard when wireGuard == null => previous,
        VpnProtocol.openVpn when openVpn == null => previous,
        _ => null,
      };
}

/// Presence across the two bridges. A stop needs both kinds of evidence,
/// even when no tunnel was recorded here (e.g. an interrupted preparation).
typedef NativePresence = ({ProtocolReadings tunnels, ProtocolReadings filters});

extension StopEvidence on NativePresence {
  bool get idle => tunnels.absent && filters.absent;
  bool get unknown => tunnels.unknown || filters.unknown;

  /// Follow the displayed protocol first. For an unrecorded tunnel or
  /// policy, preserve the legacy WireGuard-first order. If a read failed,
  /// both protocols will be stopped and this is only the recovery hint.
  VpnProtocol? protocolToStop({
    required VpnProtocol? active,
    required VpnProtocol? retained,
    required bool unconfirmed,
  }) {
    if (active != null) return active;
    if (tunnels.wireGuard == true || filters.wireGuard == true) {
      return VpnProtocol.wireGuard;
    }
    if (tunnels.openVpn == true || filters.openVpn == true) {
      return VpnProtocol.openVpn;
    }
    if (retained != null || !unconfirmed) return retained;
    return tunnels.wireGuard == null || filters.wireGuard == null
        ? VpnProtocol.wireGuard
        : VpnProtocol.openVpn;
  }
}

/// The legacy presence bit can keep Disconnect available. It cannot prove
/// that traffic is blocked or that this user owns the protection.
typedef ProtectionReading = ({NetworkProtectionStatus? status, bool? active});

final class NativeProtection {
  final _readings = <VpnProtocol, ProtectionReading>{};
  bool _runtimeAbsent = false;
  bool _releasePending = false;
  bool _resolverPending = false;

  bool get runtimeAbsent => _runtimeAbsent;
  bool get releasePending => _releasePending;
  bool get resolverPending => _resolverPending;
  NetworkProtectionStatus? operator [](VpnProtocol? protocol) =>
      _readings[protocol]?.status;
  ProtocolReadings get presence => (
    wireGuard: _readings[VpnProtocol.wireGuard]?.active,
    openVpn: _readings[VpnProtocol.openVpn]?.active,
  );
  bool get ownedByAnotherUser =>
      _readings.values.any((r) => r.status?.ownedByAnotherUser == true);
  bool get ownerAway => _readings.values.any(
    (r) => r.status?.ownedByAnotherUser == true && r.status?.ownerAway == true,
  );

  void record(
    VpnProtocol protocol,
    ProtectionReading reading, {
    required bool linux,
  }) {
    _readings[protocol] = reading;
    final status = reading.status;
    // Keep the last confirmed runtime and cleanup information on a failed read.
    if (status == null) return;
    _runtimeAbsent = status.runtimeAbsent;
    if (linux) noteRelease(status);
  }

  void noteRelease(NetworkProtectionStatus status) {
    _releasePending = status.releasePending;
    _resolverPending = status.resolverPending;
  }

  void tunnelConnected() {
    _runtimeAbsent = false;
    _releasePending = _resolverPending = false;
  }

  void tunnelDisconnected() {
    // A confirmed stop can still leave firewall or DNS cleanup pending.
    _runtimeAbsent = false;
  }

  VpnStatus observedStatus({
    required VpnProtocol? connected,
    required VpnProtocol? retained,
    required bool preparing,
  }) {
    if (connected != null) return VpnStatus.connected;
    if (retained == null) {
      return releasePending ? VpnStatus.error : VpnStatus.disconnected;
    }
    if (this[retained]?.blocksTraffic == true) return VpnStatus.blocked;
    return preparing ? VpnStatus.disconnected : VpnStatus.error;
  }
}
