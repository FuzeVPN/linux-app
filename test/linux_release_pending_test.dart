// SPDX-License-Identifier: MPL-2.0
// A released protection whose firewall table fuzevpnd could not remove yet
// (audit F056, contract C9): the network stays blocked while the service
// retries, so the interface never shows it as free.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/audit_fixtures.dart' as audit;

const _releasePending =
    'La protection n’a pas pu être retirée : le réseau reste bloqué. Le service réessaie ; si le blocage dure, arrêtez le service avec « sudo systemctl stop fuzevpnd », puis exécutez « sudo fuzevpnd --recover-network ».';

/// The state fuzevpnd shares between both protocols' statuses.
class _Service {
  bool releasePending = false;

  /// fuzevpnd is not answering yet (started after the window).
  bool down = false;

  void check() {
    if (down) throw PlatformException(code: 'broker_unavailable');
  }
}

/// The status map of the service: its inactive form carries
/// releasePending, an older service leaves the key out.
NetworkProtectionStatus _status(bool active, _Service service, bool older) =>
    NetworkProtectionStatus.fromMap({
      'active': active,
      'killSwitch': active,
      'phase': active ? 'tunnel' : 'inactive',
      'ownedByAnotherUser': false,
      'ownerAway': false,
      'runtimeAbsent': false,
      'enforced': active,
      if (!active && !older) 'releasePending': service.releasePending,
    });

class _WireGuard extends audit.ProbeWireGuard {
  _WireGuard(this.service);

  final _Service service;
  bool older = false;

  /// The table removal fails when the protection is released: the service
  /// answers network_protection_failed, and its watchdog keeps retrying.
  bool failRemoval = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      _status(await isNetworkProtectionActive(), service, older);

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }

  /// Arming the protection of a connection replaces the table left behind.
  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await super.connect(configuration);
    service.releasePending = false;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    connected = false;
    protectionActive = false;
    if (failRemoval) {
      service.releasePending = true;
      throw PlatformException(code: 'network_protection_failed');
    }
  }
}

class _OpenVpn extends audit.ProbeOpenVpn {
  _OpenVpn(this.service);

  final _Service service;
  bool older = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      _status(await isNetworkProtectionActive(), service, older);

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }
}

class _Store extends audit.ProbeStore {
  @override
  Future<void> saveVpnProtocol(String value) async {}
}

AppController _make(
  _WireGuard wireGuard,
  _OpenVpn openVpn, {
  bool autoConnect = false,
}) => AppController(
  api: audit.ProbeApi(),
  store: _Store()..autoConnect = autoConnect,
  window: audit.ProbeWindow(),
  wireguard: wireGuard,
  openVpn: openVpn,
);

void main() {
  late _Service service;
  late _WireGuard wireGuard;
  late _OpenVpn openVpn;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    service = _Service();
    wireGuard = _WireGuard(service);
    openVpn = _OpenVpn(service);
  });
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('status', () {
    Map<String, Object?> inactive([Object? releasePending]) => {
      'active': false,
      'killSwitch': false,
      'phase': 'inactive',
      'releasePending': ?releasePending,
    };

    test('releasePending is read from the status, false when an older '
        'service leaves it out', () {
      expect(
        NetworkProtectionStatus.fromMap(inactive()).releasePending,
        isFalse,
      );
      expect(
        NetworkProtectionStatus.fromMap(inactive(true)).releasePending,
        isTrue,
      );
      expect(
        NetworkProtectionStatus.fromMap(inactive(false)).releasePending,
        isFalse,
      );
      expect(
        () => NetworkProtectionStatus.fromMap(inactive('yes')),
        throwsFormatException,
      );
    });
  });

  testWidgets('a disconnect whose table removal is pending is not shown as '
      'free, until the service reports the table removed', (tester) async {
    wireGuard
      ..connected = true
      ..protectionActive = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.connected);

    wireGuard.failRemoval = true;
    await controller.disconnectVpn();
    expect(wireGuard.disconnectCalls, greaterThanOrEqualTo(1));
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.errorMessage, _releasePending);
    // Nothing is left to disconnect: the service retries on its own.
    expect(controller.requiresExplicitDisconnect, isFalse);

    // Still pending on the next passes of the tunnel monitor.
    await controller.checkTunnelHealthNow();
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.errorMessage, _releasePending);

    // The watchdog removed the table.
    service.releasePending = false;
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('another protocol chosen meanwhile changes nothing to the '
      'notice', (tester) async {
    service.releasePending = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    await controller.setProtocolPreference(VpnProtocolPreference.openVpn);
    expect(controller.protocolPreference, VpnProtocolPreference.openVpn);
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.errorMessage, _releasePending);

    service.releasePending = false;
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('a tunnel that drops while the table stays is reported as '
      'blocked, not as an interruption', (tester) async {
    wireGuard
      ..connected = true
      ..protectionActive = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.connected);

    // Released elsewhere, but the table could not be removed.
    wireGuard
      ..connected = false
      ..protectionActive = false;
    service.releasePending = true;
    await controller.checkTunnelHealthNow();
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.errorMessage, _releasePending);

    service.releasePending = false;
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('a table left at startup is reported as blocked', (tester) async {
    service.releasePending = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.errorMessage, _releasePending);

    service.releasePending = false;
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('a table left at startup does not cancel the launch '
      'connection', (tester) async {
    service.releasePending = true;
    final controller = _make(wireGuard, openVpn, autoConnect: true);
    await controller.initialize();
    // The connection armed a new protection, which replaced the table.
    expect(wireGuard.connectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.errorMessage, isNull);
    expect(service.releasePending, isFalse);
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('a launch connection deferred until the service answers is '
      'not dropped by a table left behind', (tester) async {
    service
      ..down = true
      ..releasePending = true;
    final controller = _make(wireGuard, openVpn, autoConnect: true);
    await controller.initialize();
    expect(controller.runtimeVerificationPending, isTrue);
    expect(wireGuard.connectCalls, 0);

    // The service answers on the next automatic verification.
    service.down = false;
    await tester.pump(const Duration(seconds: 1));
    for (var i = 0; i < 20 && wireGuard.connectCalls == 0; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(controller.runtimeVerificationPending, isFalse);
    expect(wireGuard.connectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('an older service without releasePending disconnects as '
      'before', (tester) async {
    wireGuard
      ..older = true
      ..connected = true
      ..protectionActive = true;
    openVpn.older = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  testWidgets('Windows never reads releasePending', (tester) async {
    PlatformFeatures.debugLinuxOverride = false;
    wireGuard
      ..connected = true
      ..protectionActive = true;
    final controller = _make(wireGuard, openVpn);
    await controller.initialize();
    wireGuard
      ..connected = false
      ..protectionActive = false;
    service.releasePending = true;
    await controller.checkTunnelHealthNow();
    await controller.checkTunnelHealthNow();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, 'La connexion VPN s’est interrompue.');
    controller.dispose();
  });
}
