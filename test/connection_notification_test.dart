// SPDX-License-Identifier: MPL-2.0
// The desktop notifications of a connection that fails: one for each time the
// traffic is blocked, whatever the number of attempts, and none after a stop
// asked for by the user.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _killSwitch = 'v3|1|1|1|1';
const _partial = 'v3|0|1|1|1';
const _nothing = 'v3|0|0|0|1';
const _timeout = 'tunnel_handshake_timeout';
const _failed =
    'Connexion VPN impossible / FuzeVPN n’a pas pu établir ou rétablir la protection.';
const _lost =
    'VPN déconnecté / La connexion VPN s’est interrompue de manière inattendue.';
const _connected = 'VPN connecté / Connexion établie sur Alpha 1.';

class _Desktop extends f.ProbeWindow {
  final alerts = <String>[];

  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => alerts.add('$title / $message');
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  // The state the menu of the icon shows.
  var menuState = '';

  void check(
    String name,
    Future<void> Function(LinuxOpening o, _Desktop desktop) body, {
    String protocol = 'wireguard',
    String security = _killSwitch,
    bool launch = false,
    void Function(LinuxOpening o)? before,
  }) => testWidgets(name, (tester) async {
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == 'setContextMenu') {
          final items = call.arguments['menu']['items'] as List;
          menuState = items[1]['label'] as String;
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final o = LinuxOpening(tester, protocol: protocol, launch: launch);
    o.service.records['security_settings'] = security;
    o.service.records['app_language'] = 'fr';
    before?.call(o);
    final desktop = _Desktop();
    late TrayController icon;
    // As the application does: the icon listens before the opening ends.
    o.app = o.computer.window();
    icon = TrayController(o.app, window: desktop);
    unawaited(icon.initialize());
    await o.run(o.app.initialize());
    await body(o, desktop);
    icon.dispose();
    o.close();
  });

  for (final security in [_killSwitch, _nothing]) {
    check('a connection that fails is announced once, $security', (
      o,
      desktop,
    ) async {
      o.service.failures['connect'] = _timeout;
      await o.run(o.app.quickConnect());
      expect(
        o.app.vpnStatus,
        security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      expect(desktop.alerts, [_failed]);
      await o.pass(const Duration(minutes: 2));
      expect(desktop.alerts, [_failed]);
    }, security: security);

    check(
      'the connection of the opening that fails is announced once, $security',
      (o, desktop) async {
        await o.pass(const Duration(seconds: 20));
        expect(
          o.app.vpnStatus,
          security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(desktop.alerts, [_failed]);
      },
      security: security,
      launch: true,
      before: (o) => o.service.failures['connect'] = _timeout,
    );
  }

  check('the attempts under the same block announce nothing more', (
    o,
    desktop,
  ) async {
    o.service.failures['connect'] = _timeout;
    await o.run(o.app.quickConnect());
    await o.run(o.app.retryConnection());
    await o.run(o.app.retryConnection());
    expect(o.app.vpnStatus, VpnStatus.blocked);
    expect(desktop.alerts, [_failed]);

    o.service.failures.clear();
    await o.run(o.app.retryConnection());
    expect(desktop.alerts, [_failed, _connected]);
    // Another block is another episode.
    o.service.failures['connect'] = _timeout;
    await o.run(o.app.disconnectVpn());
    await o.run(o.app.quickConnect());
    expect(desktop.alerts, [_failed, _connected, _failed]);
  });

  check('an interruption, then its attempts: one notification', (
    o,
    desktop,
  ) async {
    await o.run(o.app.quickConnect());
    expect(desktop.alerts, [_connected]);
    o.service
      ..failures['connect'] = _timeout
      ..tunnel = null
      ..phase = 'prepared';
    await o.pass(const Duration(minutes: 3));
    await o.run(o.app.retryConnection());
    expect(o.app.vpnStatus, VpnStatus.blocked);
    expect(desktop.alerts, [_connected, _lost]);
  });

  for (final fails in [false, true]) {
    check(
      'a change of server that goes on, then its end, fails=$fails',
      (o, desktop) async {
        await o.run(o.app.quickConnect());
        o.server
          ..moveStatus = LocationMigrationStatus.activating
          ..moveRetryAfter = 5;
        await o.run(o.app.prepareLocationChange(beta));
        await o.run(o.app.confirmPreparedLocationChange());
        await o.pass(const Duration(seconds: 20));
        expect(o.app.vpnStatus, VpnStatus.blocked);
        expect(desktop.alerts, [_connected]);

        if (fails) o.service.failures['importAndConnect'] = 'openvpn_failed';
        o.server.endMove();
        await o.pass(const Duration(seconds: 20));
        expect(
          o.app.vpnStatus,
          fails ? VpnStatus.blocked : VpnStatus.connected,
        );
        expect(desktop.alerts, [
          _connected,
          fails ? _failed : 'VPN connecté / Connexion établie sur Beta 1.',
        ]);
      },
      protocol: 'openvpn',
    );
  }

  Future<void> changeServer(
    LinuxOpening o, [
    LocationMigrationStatus status = LocationMigrationStatus.activating,
  ]) async {
    o.server
      ..moveStatus = status
      ..moveRetryAfter = 5;
    await o.run(o.app.prepareLocationChange(beta));
    await o.run(o.app.confirmPreparedLocationChange());
  }

  for (final (name, end) in <(String, Future<void> Function(LinuxOpening o))>[
    (
      'that the server gives up',
      (o) async {
        o.server.moveStatus = LocationMigrationStatus.blocked;
        await o.pass(const Duration(seconds: 20));
        expect(o.app.isLocationMigrationActive, isFalse);
      },
    ),
    (
      'that lasts too long to be followed',
      (o) async {
        await o.pass(const Duration(minutes: 3));
        expect(o.app.isLocationMigrationPaused, isTrue);
      },
    ),
    (
      'that the server no longer lets follow',
      (o) async {
        o.server.refusals['follow'] = refusal(409, 'target_unavailable');
        await o.pass(const Duration(seconds: 20));
        expect(o.app.locationMigrationError, isNotNull);
      },
    ),
  ]) {
    check('a change of server $name: one notification', (o, desktop) async {
      await o.run(o.app.quickConnect());
      await changeServer(o);
      await o.pass(const Duration(seconds: 20));
      expect(desktop.alerts, [_connected]);
      await end(o);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(desktop.alerts, [_connected, _failed]);
      await o.pass(const Duration(minutes: 3));
      expect(desktop.alerts, [_connected, _failed]);

      // The next one is another episode.
      o.server.refusals.clear();
      await o.run(o.app.disconnectVpn());
      expect(desktop.alerts, [_connected, _failed]);
    }, protocol: 'openvpn');
  }

  check('a change of server refused at once: one notification', (
    o,
    desktop,
  ) async {
    await o.run(o.app.quickConnect());
    await changeServer(o, LocationMigrationStatus.blocked);
    expect(o.app.vpnStatus, VpnStatus.blocked);
    expect(desktop.alerts, [_connected, _failed]);
  }, protocol: 'openvpn');

  check('a change of server whose connection the user gives up: no '
      'notification', (o, desktop) async {
    await o.run(o.app.quickConnect());
    await changeServer(o);
    await o.pass(const Duration(seconds: 20));
    o.app.cancelMigrationReconnect();
    o.server.endMove();
    await o.pass(const Duration(seconds: 20));
    expect(o.app.vpnStatus, VpnStatus.blocked);
    expect(desktop.alerts, [_connected]);
  }, protocol: 'openvpn');

  check('a change of server followed by the tunnel of the command: only its '
      'connection', (o, desktop) async {
    await o.run(o.app.quickConnect());
    await changeServer(o);
    await o.pass(const Duration(seconds: 20));
    o.service.connected('wireguard');
    // A page opened while the window reads the service.
    o.service.onCall = (_) => o.app.selectSection(
      o.app.section == AppSection.settings
          ? AppSection.connection
          : AppSection.settings,
    );
    await o.announce(ServiceTunnelEvent.connectedElsewhere);
    await o.pass(const Duration(seconds: 20));
    expect(o.app.vpnStatus, VpnStatus.connected);
    expect(desktop.alerts, [_connected, startsWith('VPN connecté / ')]);
  }, protocol: 'openvpn');

  check('a stop asked for during the connection: no notification', (
    o,
    desktop,
  ) async {
    o.service.failures['connect'] = _timeout;
    final connecting = o.app.quickConnect();
    await o.run(o.app.disconnectVpn());
    await o.run(connecting);
    await o.pass(const Duration(minutes: 1));
    expect(o.app.vpnStatus, VpnStatus.disconnected);
    expect(desktop.alerts, isEmpty);
  });

  check('a stop asked for under the block: no notification', (
    o,
    desktop,
  ) async {
    o.service.failures['connect'] = _timeout;
    await o.run(o.app.quickConnect());
    desktop.alerts.clear();
    await o.run(o.app.disconnectVpn());
    expect(o.app.vpnStatus, VpnStatus.disconnected);
    expect(desktop.alerts, isEmpty);
  });

  for (final earlier in [false, true]) {
    for (final (name, end) in <(String, Future<void> Function(LinuxOpening o))>[
      ('a sign-out', (o) => o.app.signOut()),
      (
        'the removal of this computer',
        (o) => o.app.revokeDevice(o.app.devices.single),
      ),
    ]) {
      check(
        '$name under the VPN of another account: no notification, '
        'earlier service=$earlier',
        (o, desktop) async {
          final shown = <VpnStatus>{};
          o.app.addListener(() => shown.add(o.app.vpnStatus));
          await o.run(end(o));
          await o.pass(const Duration(seconds: 20));
          expect(o.service.tunnel, 'wireguard');
          expect(o.computer.binding, isNull);
          expect(shown, {VpnStatus.connected});
          expect(o.app.explicitStopRequested, isFalse);
          expect(desktop.alerts, isEmpty);
        },
        before: (o) {
          o.heldByAnotherAccount();
          if (earlier) o.service.features = null;
        },
      );
    }
  }

  // The availability of Stealth is read again between two protocols, while
  // the previous one has just failed.
  for (final stealth in [true, false]) {
    check(
      'the protocols of one connection: one notification, stealth=$stealth',
      (o, desktop) async {
        o.server.refusals.clear();
        o.service.failures.addAll({
          'connect': _timeout,
          'connectAmneziaWG': _timeout,
          if (!stealth) 'connectStealth': 'stealth_entries_failed',
        });
        // A page opened between two protocols publishes the state of then.
        final published = <VpnStatus>{};
        o.service.onCall = (_) {
          published.add(o.app.vpnStatus);
          o.app.selectSection(
            o.app.section == AppSection.settings
                ? AppSection.connection
                : AppSection.settings,
          );
        };
        await o.run(o.app.quickConnect());
        expect(published, contains(VpnStatus.error));
        expect(
          o.app.vpnStatus,
          stealth ? VpnStatus.connected : VpnStatus.blocked,
        );
        expect(desktop.alerts, [stealth ? _connected : _failed]);
      },
      protocol: 'auto',
      before: (o) {
        o.service
          ..amneziaWgEngine = true
          ..stealthEngine = true;
        o.server
          ..amneziaWgOffered = true
          ..stealthOffered = true
          ..refusals['stealth availability'] = refusal(500, 'server_error');
      },
    );
  }

  for (final security in [_killSwitch, _partial, _nothing]) {
    /// `fuzevpn connect` with OpenVPN takes the place of the WireGuard tunnel.
    Future<void> replaced(LinuxOpening o, {bool announced = true}) async {
      await o.run(o.app.quickConnect());
      o.service
        ..preparedElsewhere('openvpn')
        ..reason = 'replaced';
      if (announced) await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(seconds: 25));
      o.service
        ..tunnel = 'openvpn'
        ..reason = 'connecting';
      if (announced) await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, isNot(VpnStatus.connected));
    }

    for (final announced in [true, false]) {
      check('the command connects with another protocol: only its connection, '
          '$security, announced=$announced', (o, desktop) async {
        await replaced(o, announced: announced);
        expect(desktop.alerts, [_connected]);
        o.service.connected('openvpn');
        await o.announce(ServiceTunnelEvent.connectedElsewhere);
        await o.pass(const Duration(seconds: 25));
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(desktop.alerts, [_connected, startsWith('VPN connecté / ')]);
      }, security: security);
    }

    check('the command fails with another protocol: one interruption, '
        '$security', (o, desktop) async {
      await replaced(o);
      o.service
        ..failures['connect'] = _timeout
        ..preparing = false
        ..tunnel = o.service.reason = null;
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(desktop.alerts, [_connected, _lost]);
      // Without any protection, each connection that fails is announced.
      if (security == _nothing) return;
      await o.pass(const Duration(minutes: 3));
      expect(o.app.vpnStatus, isNot(VpnStatus.connected));
      expect(desktop.alerts, [_connected, _lost]);
    }, security: security);

    check('the command gives up with another protocol, then all is stopped: '
        'no interruption, $security', (o, desktop) async {
      await replaced(o);
      await o.run(o.app.disconnectVpn());
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(desktop.alerts, [_connected]);
    }, security: security);

    check('the command takes the place of an attempt: only its connection, '
        '$security', (o, desktop) async {
      o.service.onCall = (method) {
        if (method != 'connect') return;
        o.service
          ..onCall = null
          ..preparedElsewhere('openvpn')
          ..tunnel = 'openvpn'
          ..reason = 'connecting';
      };
      await o.run(o.app.quickConnect());
      expect(o.service.onCall, isNull);
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, isNot(VpnStatus.connected));
      expect(desktop.alerts, isEmpty);
      o.service.connected('openvpn');
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      expect(desktop.alerts, [startsWith('VPN connecté / ')]);
    }, security: security);
  }

  check('a connection of the command, nothing blocked', (o, desktop) async {
    o.preparedElsewhere();
    await o.announce(ServiceTunnelEvent.reconcile);
    expect(o.app.vpnStatus, VpnStatus.disconnected);
    expect(menuState, 'VPN : préparation');
    expect(desktop.alerts, isEmpty);
    o.service.preparing = false;
    o.service.protection = null;
    await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
    expect(menuState, 'VPN : non protégé');
    expect(desktop.alerts, isEmpty);
  }, security: _partial);

  check('a connection of the command is not a failure', (o, desktop) async {
    o.preparedElsewhere();
    await o.announce(ServiceTunnelEvent.reconcile);
    expect(o.app.vpnStatus, VpnStatus.blocked);
    o.service.connected('wireguard');
    await o.announce(ServiceTunnelEvent.connectedElsewhere);
    expect(desktop.alerts, [startsWith('VPN connecté / ')]);
  });
}
