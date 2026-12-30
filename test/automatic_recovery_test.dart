// SPDX-License-Identifier: MPL-2.0
// After a loss that nobody asked for, the service and the window never try at
// the same time, and the window shows what the service does within a bounded
// time. The exact commands of the window are counted, on a simulated clock.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/diagnostics_controller.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _protocols = ['wireguard', 'amneziawg', 'stealth', 'openvpn', 'auto'];
const _killSwitch = 'v3|1|1|1|1';
const _partial = 'v3|0|1|1|1';
const _nothing = 'v3|0|0|0|1';
const _interrupted =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';

const _interruptedAndRetried =
    '$_interrupted\nLe service rétablit la connexion VPN.';

/// A tunnel to Alpha that this window opened, long enough ago for nothing
/// received then to spare a request now.
class _Loss extends LinuxOpening {
  _Loss(super.tester, {super.protocol, String security = _killSwitch})
    : super(launch: false) {
    service.records['security_settings'] = security;
  }

  Future<void> connected() async {
    await open();
    await run(app.quickConnect());
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, alpha.id);
    computer.now = computer.now.add(const Duration(hours: 1));
    computer.events.clear();
    server.placements.clear();
  }

  /// The service declares the tunnel lost, and tries by itself or not.
  Future<void> lost({
    bool serviceTries = false,
    bool resumable = false,
    bool announced = true,
  }) async {
    service
      ..tunnel = service.reason = null
      ..phase = 'prepared'
      ..reconnecting = serviceTries
      ..resumable = resumable;
    if (announced) await announce(ServiceTunnelEvent.reconcile);
  }

  /// The tunnel stays in place without carrying anything.
  Future<void> silent([String reason = 'serverSilent']) async {
    service.reason = reason;
    await announce(ServiceTunnelEvent.reconcile);
  }

  /// The service brought the same tunnel back.
  void back() {
    final transport = service.transport;
    service
      ..connected(channel)
      ..transport = transport;
  }

  Future<void> network() =>
      computer.connectivity(app, WindowsConnectivityEvent.networkAvailable);

  void unreachable() => server.onRequest = (_) => throw unanswered;
  void reachable() => server.onRequest = null;

  void expectConnected({String city = 'alpha-01'}) {
    expect(app.vpnStatus, VpnStatus.connected, reason: '${computer.events}');
    expect(app.tunnelLocationId, city);
    expect(app.connectedAt, isNotNull);
    expect(app.errorMessage, isNull);
    expect(app.deviceEnrollmentIssue, isNull);
    expect(stops, 0);
  }
}

const _minute = Duration(minutes: 1);

class _Desktop extends f.ProbeWindow {
  final alerts = <String>[];

  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => alerts.add('$title / $message');
}

class _Incidents extends DiagnosticsController {
  final codes = <String>[];

  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) => codes.add(error.code);
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('the service first, then the window:', () {
    for (final protocol in _protocols) {
      for (final security in [_killSwitch, _partial, _nothing]) {
        testWidgets('$protocol, $security', (tester) async {
          final o = _Loss(tester, protocol: protocol, security: security);
          await o.connected();
          await o.lost(serviceTries: true);
          expect(o.app.vpnStatus, isNot(VpnStatus.connected));
          await o.pass(const Duration(seconds: 20));
          await o.network();
          await o.pass(const Duration(seconds: 38));
          await o.network();
          o.expectNoCommand();
          expect(o.service.reconnecting, isTrue);

          await o.pass(const Duration(seconds: 15));
          o.expectConnected();
          expect(o.connections, 1);
          expect(o.resumptions, 0);
          // Its preparation ends the attempts of the service.
          expect(
            o.computer.events.indexWhere(
              (it) => it.endsWith('.prepareConnection'),
            ),
            lessThan(
              o.computer.events.indexWhere(
                (it) =>
                    it.contains('onnect') &&
                    !it.contains('prepare') &&
                    !it.contains('connections'),
              ),
            ),
          );
          expect(o.service.tunnel, o.channel);
          expect(
            o.computer.events.contains('wireguard.connectStealth'),
            protocol == 'stealth',
          );
          expect(
            o.computer.events.contains('wireguard.connectAmneziaWG'),
            protocol == 'amneziawg',
          );
          o.close();
        });
      }
    }

    testWidgets('it succeeds: nothing is sent, and the city stays', (
      tester,
    ) async {
      final o = _Loss(tester, protocol: 'openvpn');
      await o.connected();
      await o.lost(serviceTries: true);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, _interruptedAndRetried);
      await o.pass(const Duration(seconds: 30));
      o.back();
      await o.announce(ServiceTunnelEvent.reconcile);
      o.expectConnected();
      await o.pass(_minute * 10);
      o.expectNoCommand();
      o.expectConnected();
      o.close();
    });

    testWidgets('a sleep does not shorten its time', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost(serviceTries: true);
      await o.pass(const Duration(seconds: 30));
      await o.computer.connectivity(
        o.app,
        WindowsConnectivityEvent.systemResumed,
      );
      await o.pass(const Duration(seconds: 28));
      o.expectNoCommand();
      await o.pass(const Duration(seconds: 15));
      o.expectConnected();
      o.close();
    });

    testWidgets('a stop during the take-over is the last word', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.holdConnections = true;
      await o.lost(serviceTries: true);
      await o.pass(const Duration(seconds: 65));
      expect(o.service.connectionHeld, isTrue);
      o.service.holdConnections = false;
      await o.run(o.app.disconnectVpn());
      o.computer.events.clear();
      await o.pass(_minute * 15);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.service.tunnel, isNull);
      o.close();
    });

    testWidgets('its end is not waited for once it gave up', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost(serviceTries: true);
      await o.pass(const Duration(seconds: 10));
      o.service.reconnecting = false;
      await o.pass(const Duration(seconds: 15));
      o.expectConnected();
      o.close();
    });

    testWidgets('the automatic mode goes on to Stealth when UDP is blocked', (
      tester,
    ) async {
      final o = _Loss(tester, protocol: 'auto');
      o.service.stealthEngine = o.server.stealthOffered = true;
      await o.connected();
      o.service.failures['connect'] = 'tunnel_handshake_timeout';
      await o.lost(serviceTries: true);
      await o.pass(const Duration(seconds: 58));
      o.expectNoCommand();
      await o.pass(const Duration(seconds: 20));
      o.expectConnected();
      expect(o.app.stealthActive, isTrue);
      expect(
        o.computer.events.where((it) => it.startsWith('wireguard.connect')),
        ['wireguard.connect', 'wireguard.connectStealth'],
      );
      o.close();
    });

    testWidgets('no take-over before the account answers', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.unreachable();
      await o.lost(serviceTries: true);
      await o.pass(_minute * 5);
      o.expectNoCommand();
      // One test a minute, not one at each look.
      expect(o.computer.events.where((it) => it == 'list').length, lessThan(6));
      o.reachable();
      await o.pass(const Duration(seconds: 70));
      o.expectConnected();
      o.close();
    });

    testWidgets('a cached transport and the Internet replace that answer', (
      tester,
    ) async {
      final o = _Loss(tester, protocol: 'auto');
      o.service.stealthEngine = o.server.stealthOffered = true;
      await o.connected();
      await o.run(o.app.refreshStealthAvailability());
      o.unreachable();
      o.service
        ..failures['connect'] = 'tunnel_handshake_timeout'
        ..network = 'offline';
      await o.lost(serviceTries: true);
      await o.pass(_minute * 3);
      o.expectNoCommand();
      o.service.network = 'online';
      await o.pass(_minute * 2);
      o.expectConnected();
      expect(o.app.stealthActive, isTrue);
      o.close();
    });

    for (final event in [
      ServiceTunnelEvent.connectedElsewhere,
      ServiceTunnelEvent.disconnectedElsewhere,
    ]) {
      testWidgets('a late online probe cannot take over after $event', (
        tester,
      ) async {
        final o = _Loss(tester, protocol: 'auto');
        o.service.stealthEngine = o.server.stealthOffered = true;
        await o.connected();
        await o.run(o.app.refreshStealthAvailability());
        o.unreachable();
        await o.lost(serviceTries: true);
        final gate = Completer<void>();
        var probing = false;
        o.service
          ..networkGate = gate
          ..onCall = (method) {
            if (method == 'connectivity') probing = true;
          };
        await o.pass(const Duration(seconds: 65));
        expect(probing, isTrue);
        o.expectNoCommand();

        final otherOwner = event == ServiceTunnelEvent.connectedElsewhere;
        o.service.generation++;
        if (otherOwner) {
          o.heldByAnotherAccount();
        } else {
          o.service
            ..reconnecting = false
            ..protection = null
            ..stopped = true;
        }
        await o.announce(event);
        o.reachable();
        gate.complete();
        await o.pass(_minute * 2);
        o.expectNoCommand();
        expect(o.app.runtimeOwnedByAnotherUser, otherOwner);
        expect(o.app.tunnelLocationId, isNull);
        expect(o.service.tunnel, otherOwner ? 'wireguard' : null);
        if (!otherOwner) expect(o.app.vpnStatus, VpnStatus.disconnected);
        o.close();
      });
    }

    for (final (description, change) in <(String, void Function(_Loss))>[
      (
        'another city was chosen',
        (o) {
          o.service.records['selected_location'] = beta.id;
        },
      ),
      (
        'the computer left the account',
        (o) {
          o.service.records
            ..remove('current_device_id')
            ..['device_removed'] = f.account.userId;
        },
      ),
    ]) {
      testWidgets('it stays with the service when $description', (
        tester,
      ) async {
        final o = _Loss(tester);
        await o.connected();
        change(o);
        await o.computer.choicesChanged(o.app);
        await o.run(o.app.refreshDevices());
        o.computer.events.clear();
        await o.lost(serviceTries: true);
        await o.pass(_minute * 5);
        o.expectNoCommand();
        expect(o.computer.events, isNot(contains('register')));
        o.close();
      });
    }

    testWidgets('it stays with the service for a tunnel opened elsewhere', (
      tester,
    ) async {
      final o = _Loss(tester);
      await o.open();
      o.service
        ..connected('wireguard')
        ..transport = 'direct';
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, isNull);
      o.computer.events.clear();
      await o.lost(serviceTries: true);
      await o.pass(_minute * 5);
      o.expectNoCommand();
      expect(o.app.canRetryConnection, isTrue);
      // The service has a copy of it: one replay, never a new connection.
      o.service
        ..reconnecting = false
        ..resumable = true;
      await o.pass(const Duration(seconds: 15));
      expect(o.resumptions, 1);
      expect(o.connections, 0);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, isNull);
      o.close();
    });

    testWidgets('it stays with the service while the account is unknown', (
      tester,
    ) async {
      final o = _Loss(tester);
      o.server.accountUnavailable = true;
      o.service
        ..connected('wireguard')
        ..transport = 'direct';
      await o.open();
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.profile, isNull);
      await o.lost(serviceTries: true);
      await o.pass(_minute * 5);
      o.expectNoCommand();
      o.close();
    });

    testWidgets('a freshly opened window never takes over', (tester) async {
      final o = _Loss(tester)..blocked();
      o.service.reconnecting = true;
      await o.open();
      await o.pass(_minute * 5);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      o.close();
    });
  });

  group('someone else is at work:', () {
    testWidgets('a connection prepared by the command, without limit', (
      tester,
    ) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost();
      o.service.preparing = true;
      await o.pass(_minute * 10);
      o.expectNoCommand();
      o.service.preparing = false;
      await o.pass(const Duration(seconds: 10));
      o.expectConnected();
      o.close();
    });

    testWidgets('another account', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost();
      o.heldByAnotherAccount();
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(_minute * 10);
      o.expectNoCommand();
      expect(o.app.runtimeOwnedByAnotherUser, isTrue);
      expect(o.app.tunnelLocationId, isNull);
      // Its end is no reason to connect.
      o.service
        ..tunnel = o.service.protection = null
        ..ownedByAnother = false;
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(_minute * 10);
      o.expectNoCommand();
      o.close();
    });

    testWidgets('events that change nothing for this account', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost(serviceTries: true);
      for (var i = 0; i < 9; i++) {
        await o.pass(const Duration(seconds: 5));
        await o.announce(ServiceTunnelEvent.reconcile);
        await o.computer.choicesChanged(o.app);
      }
      o.expectNoCommand();
      expect(o.app.errorMessage, _interruptedAndRetried);
      await o.pass(const Duration(seconds: 15));
      o.expectConnected();
      o.close();
    });

    for (final reason in ['interfaceLost', 'connecting']) {
      testWidgets(reason, (tester) async {
        final o = _Loss(tester);
        await o.connected();
        await o.silent(reason);
        await o.pass(_minute * 3);
        o.expectNoCommand();
        o.service.reason = null;
        await o.pass(const Duration(seconds: 25));
        o.expectConnected();
        o.expectNoCommand();
        o.close();
      });
    }

    testWidgets('a connection that began since the last look', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost();
      var looks = 0;
      // Right before the first command of the attempt.
      o.service.onStatus = () {
        if (o.app.isConnectionBusy && looks++ == 0) o.service.preparing = true;
      };
      await o.pass(const Duration(seconds: 30));
      expect(looks, greaterThan(0));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(
        o.app.errorMessage,
        'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.',
      );
      o.close();
    });

    testWidgets('a tunnel that came back since the last look', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.lost();
      o.service.onStatus = () {
        if (o.app.isConnectionBusy && o.service.tunnel == null) o.back();
      };
      await o.pass(const Duration(seconds: 10));
      o.expectConnected();
      o.expectNoCommand();
      o.close();
    });
  });

  group('a server that no longer answers:', () {
    for (final (security, shown) in [
      (_killSwitch, VpnStatus.blocked),
      (_partial, VpnStatus.error),
      (_nothing, VpnStatus.error),
    ]) {
      testWidgets(
        'two readings five seconds apart, then the tunnel is withdrawn, $security',
        (tester) async {
          final o = _Loss(tester, security: security);
          await o.connected();
          // Everything sent through the dead tunnel gets lost.
          o.server.onRequest = (_) {
            if (o.service.tunnel != null) throw unanswered;
          };
          await o.silent();
          expect(o.app.vpnStatus, shown);
          await o.pass(const Duration(seconds: 7));
          o.expectNoCommand();
          await o.pass(const Duration(seconds: 6));
          o.expectConnected();
          expect(o.computer.events, contains('wireguard.suspendForMigration'));
          o.close();
        },
      );
    }

    testWidgets('a new network gives it another chance', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      await o.silent();
      for (var i = 0; i < 5; i++) {
        await o.pass(const Duration(seconds: 6));
        await o.network();
      }
      o.expectNoCommand();
      await o.pass(const Duration(seconds: 12));
      o.expectConnected();
      o.close();
    });

    for (final (security, shown) in [
      ('v3|1|1|1|0', VpnStatus.blocked),
      ('v3|0|1|1|0', VpnStatus.error),
      ('v3|0|0|0|0', VpnStatus.error),
    ]) {
      for (final announced in [true, false]) {
        testWidgets('it answers again without automatic reconnection, '
            '$security, announced=$announced', (tester) async {
          final o = _Loss(tester, security: security);
          await o.connected();
          await o.silent();
          expect(o.app.vpnStatus, shown);
          await o.pass(_minute * 3);
          o.expectNoCommand();
          expect(o.app.vpnStatus, shown);
          o.service.reason = null;
          if (announced) {
            await o.announce(ServiceTunnelEvent.reconcile);
          } else {
            await o.pass(const Duration(seconds: 21));
          }
          o.expectConnected();
          o.expectNoCommand();
          o.close();
        });
      }
    }

    testWidgets('it answers again after two checks of the window', (
      tester,
    ) async {
      final o = _Loss(tester, security: 'v3|0|0|0|0');
      await o.connected();
      o.service.reason = 'serverSilent';
      await o.pass(const Duration(seconds: 9));
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.errorMessage, 'Le serveur VPN ne répond plus.');
      await o.pass(_minute);
      expect(o.app.errorMessage, 'Le serveur VPN ne répond plus.');
      o.service.reason = null;
      await o.pass(const Duration(seconds: 21));
      o.expectConnected();
      o.expectNoCommand();
      o.close();
    });

    testWidgets('it answers again while the account is unknown', (
      tester,
    ) async {
      final o = _Loss(tester, security: 'v3|1|1|1|0');
      o.server.accountUnavailable = true;
      o.service
        ..connected('wireguard')
        ..transport = 'direct';
      await o.open();
      expect(o.app.profile, isNull);
      await o.silent();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      o.service.reason = null;
      await o.pass(const Duration(seconds: 21));
      expect(o.app.vpnStatus, VpnStatus.connected);
      o.expectNoCommand();
      o.close();
    });
  });

  group('a tunnel that may come back is not given up for nothing:', () {
    for (final protocol in ['wireguard', 'openvpn', 'auto']) {
      for (final security in [_killSwitch, _nothing]) {
        testWidgets('the computer is offline, $protocol, $security', (
          tester,
        ) async {
          final o = _Loss(tester, protocol: protocol, security: security);
          await o.connected();
          o.service.network = 'offline';
          o.unreachable();
          await o.silent();
          await o.pass(_minute * 8);
          o.expectNoCommand();
          expect(o.service.tunnel, o.channel);
          expect(o.app.errorMessage, contains('Aucune connexion Internet.'));
          // The network is back, and so is the answer of the server.
          o.service
            ..network = 'online'
            ..reason = null;
          o.reachable();
          await o.pass(const Duration(seconds: 25));
          o.expectConnected();
          o.expectNoCommand();
          o.close();
        });
      }
    }

    for (final returns in [true, false]) {
      testWidgets('offline, towards an unknown city, returns=$returns', (
        tester,
      ) async {
        final o = _Loss(tester);
        o.service.connected('wireguard');
        await o.open();
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(o.app.tunnelLocationId, isNull);
        o.computer.events.clear();
        o.service
          ..network = 'offline'
          ..resumable = true;
        o.unreachable();
        await o.silent();
        await o.pass(_minute * 8);
        o.expectNoCommand();
        expect(o.service.tunnel, 'wireguard');
        expect(o.app.errorMessage, startsWith('Aucune connexion Internet.'));

        o.service.network = 'online';
        if (returns) o.service.reason = null;
        o.reachable();
        await o.network();
        await o.pass(const Duration(seconds: 30));
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(o.resumptions, returns ? 0 : 1);
        expect(o.connections, 0);
        o.close();
      });
    }

    testWidgets('OpenVPN is no longer installed', (tester) async {
      final o = _Loss(tester, protocol: 'openvpn');
      await o.connected();
      o.service.openVpnMissing = true;
      await o.silent();
      await o.pass(_minute * 3);
      o.expectNoCommand();
      expect(o.service.tunnel, 'openvpn');
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(
        o.app.deviceEnrollmentIssue?.message,
        contains('OpenVPN n’est pas installé'),
      );
      o.service.reason = null;
      await o.announce(ServiceTunnelEvent.reconcile);
      o.expectConnected();
      o.close();
    });

    testWidgets('a probe without an answer does not hold the attempt', (
      tester,
    ) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.networkGate = Completer<void>();
      await o.silent();
      await o.pass(const Duration(seconds: 16));
      o.expectConnected();
      expect(o.computer.events, contains('wireguard.suspendForMigration'));
      o.service.networkGate!.complete();
      o.close();
    });
  });

  group('the network changes while the tunnel is up:', () {
    for (final (change, protocol) in [
      ('another owner', VpnProtocol.wireGuard),
      ('another protocol', VpnProtocol.openVpn),
    ]) {
      for (final read in [1, 2]) {
        testWidgets('resume discovers $change on status read $read', (
          tester,
        ) async {
          final o = _Loss(tester);
          await o.connected();
          final seen = <VpnStatus>{};
          o.app.addListener(() => seen.add(o.app.vpnStatus));
          await o.computer.connectivity(
            o.app,
            WindowsConnectivityEvent.systemResumed,
          );
          final otherOwner = protocol == VpnProtocol.wireGuard;
          var reads = 0;
          o.service.onStatus = () {
            if (++reads != read) return;
            if (otherOwner) {
              o.heldByAnotherAccount();
            } else {
              o.service
                ..connected('openvpn')
                ..transport = null;
            }
          };
          // After the resume timer, before the next periodic health check.
          await o.pass(const Duration(seconds: 3));
          o.expectNoCommand();
          // Only the first observation precedes the local command.
          if (read == 1) expect(seen, {VpnStatus.connected});
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.activeProtocol, protocol);
          expect(o.app.runtimeOwnedByAnotherUser, otherOwner);
          expect(o.app.tunnelLocationId, isNull);
          o.close();
        });
      }
    }

    for (final (name, event) in [
      ('network', WindowsConnectivityEvent.networkAvailable),
      ('resume', WindowsConnectivityEvent.systemResumed),
    ]) {
      testWidgets('$name: UDP is blocked there, and something announced the '
          'same tunnel in between', (tester) async {
        final o = _Loss(tester, protocol: 'auto');
        o.service.stealthEngine = o.server.stealthOffered = true;
        await o.connected();
        await o.computer.connectivity(o.app, event);
        await o.announce(ServiceTunnelEvent.reconcile);
        o.service
          ..failures['connect'] = 'tunnel_handshake_timeout'
          // The new attempt takes the place of the tunnel.
          ..onCall = (method) {
            if (method == 'connect') o.service.tunnel = null;
          };
        await o.pass(const Duration(seconds: 20));
        o.expectConnected();
        expect(o.app.stealthActive, isTrue);
        expect(o.resumptions, 0);
        o.close();
      });
    }

    testWidgets('the service refuses, and keeps the tunnel', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.failures['prepareConnection'] = 'permission_denied';
      await o.network();
      await o.pass(_minute);
      int asked() => o.computer.events
          .where((event) => event == 'wireguard.prepareConnection')
          .length;
      expect(asked(), 1);
      o.expectConnected();
      // Another network is another reason to ask.
      await o.network();
      await o.pass(_minute);
      expect(asked(), 2);
      o.close();
    });

    testWidgets('the connection of the command goes first', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.preparing = true;
      await o.network();
      await o.pass(_minute);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.connected);
      o.service.preparing = false;
      await o.pass(const Duration(seconds: 8));
      expect(o.commands, greaterThan(0));
      o.close();
    });

    testWidgets('also when it began right before the attempt', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      var looks = 0;
      o.service.onStatus = () {
        if (o.app.isConnectionBusy && looks++ == 0) o.service.preparing = true;
      };
      await o.network();
      await o.pass(const Duration(seconds: 30));
      expect(looks, greaterThan(0));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, alpha.id);
      o.service.preparing = false;
      await o.pass(const Duration(seconds: 8));
      expect(o.commands, greaterThan(0));
      o.close();
    });
  });

  group('a stop is never shown as an interruption:', () {
    testWidgets('the service did not answer it at once', (tester) async {
      final o = _Loss(tester, security: _nothing);
      await o.connected();
      o.service.onStopped = () => o.service.down = true;
      await o.run(o.app.disconnectVpn());
      expect(o.app.tunnelStatusUnconfirmed, isTrue);
      o.service.down = false;
      await o.pass(const Duration(seconds: 9));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.errorMessage, isNull);
      o.computer.events.clear();
      await o.pass(_minute * 2);
      o.expectNoCommand();
      o.close();
    });

    testWidgets('the tunnel ends some time after it', (tester) async {
      final o = _Loss(tester, security: _nothing);
      await o.connected();
      o.service.failures['disconnectAll'] = 'tunnel_failure';
      await o.run(o.app.disconnectVpn());
      expect(o.app.vpnStatus, VpnStatus.connected);
      o.service.tunnel = null;
      await o.pass(const Duration(seconds: 12));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.errorMessage, isNot(contains('interrompue')));
      o.close();
    });

    testWidgets('its table is still there after a failed attempt', (
      tester,
    ) async {
      final o = _Loss(tester, security: _partial);
      await o.connected();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.lost();
      await o.pass(const Duration(seconds: 5));
      expect(o.app.vpnStatus, VpnStatus.error);
      o.service
        ..protection = null
        ..releasePending = true;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.errorMessage, contains('n’a pas pu être retirée'));
      expect(o.app.protectionReleasePending, isTrue);
      o.service.releasePending = false;
      await o.pass(const Duration(seconds: 5));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.errorMessage, isNull);
      o.close();
    });
  });

  group('the reason on screen stays:', () {
    testWidgets('a captive portal', (tester) async {
      final o = _Loss(tester, security: 'v3|1|1|1|0');
      await o.connected();
      await o.lost();
      o.service.failures['connect'] = 'captive_portal_suspected';
      await o.run(o.app.retryConnection());
      expect(o.app.vpnStatus, VpnStatus.blocked);
      final cause = o.app.errorMessage;
      expect(cause, contains('page de connexion'));
      await o.pass(_minute * 3);
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(_minute);
      expect(o.app.errorMessage, cause);
      o.back();
      await o.pass(const Duration(seconds: 21));
      o.expectConnected();
      o.close();
    });
  });

  group('no last attempt:', () {
    for (final announces in [true, false]) {
      for (final security in [_killSwitch, _nothing]) {
        testWidgets('ten minutes without Internet, $security, '
            'service that tells=$announces', (tester) async {
          final o = _Loss(tester, security: security);
          await o.connected();
          o.service
            ..announces = announces
            ..failures['connect'] = 'tunnel_handshake_timeout'
            ..network = 'offline';
          o.unreachable();
          await o.lost();
          await o.pass(_minute * 10);
          expect(o.app.vpnStatus, isNot(VpnStatus.connected));
          final tried = o.computer.events.length;
          await o.pass(_minute * 20);
          expect(o.computer.events.length, greaterThan(tried));
          // Nothing announces that it is back.
          o.service
            ..failures.clear()
            ..network = 'online';
          o.reachable();
          await o.pass(_minute * 5 + const Duration(seconds: 5));
          o.expectConnected();
          o.close();
        });
      }
    }

    testWidgets('a long outage is one incident', (tester) async {
      final o = _Loss(tester);
      final incidents = o.computer.diagnostics = _Incidents();
      await o.connected();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.lost();
      await o.pass(_minute);
      expect(incidents.codes, isEmpty);
      await o.pass(_minute * 30);
      expect(o.connections, greaterThan(8));
      expect(incidents.codes, hasLength(1));
      o.close();
    });

    testWidgets('the first attempt fails, the second one succeeds', (
      tester,
    ) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.lost();
      await o.pass(const Duration(seconds: 5));
      expect(o.connections, 1);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      o.service.failures.clear();
      await o.pass(const Duration(seconds: 8));
      expect(o.connections, 2);
      o.expectConnected();
      o.close();
    });

    for (final security in [_killSwitch, _nothing]) {
      testWidgets('until the account changes, $security', (tester) async {
        final o = _Loss(tester, security: security);
        await o.connected();
        o.service.failures['connect'] = 'tunnel_failure';
        await o.lost();
        await o.pass(const Duration(seconds: 12));
        await o.run(o.app.signOut());
        expect(o.app.profile, isNull);
        o.service.failures.clear();
        expect(
          await o.app.signIn(
            email: 'second@example.invalid',
            password: 'synthetic',
          ),
          isTrue,
        );
        o.computer.events.clear();
        await o.pass(_minute * 15);
        await o.events();
        await o.pass(_minute);
        o.expectNoCommand();
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        // Its own tunnel is not the former one.
        o.service
          ..connected('wireguard')
          ..transport = 'direct';
        await o.announce(ServiceTunnelEvent.reconcile);
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(o.app.tunnelLocationId, isNull);
        o.close();
      });
    }

    testWidgets('until the setting is turned off', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.lost();
      await o.pass(const Duration(seconds: 12));
      o.service.failures.clear();
      o.service.records['security_settings'] = 'v3|1|1|1|0';
      await o.computer.choicesChanged(o.app);
      o.computer.events.clear();
      await o.pass(_minute * 10);
      o.service.records['security_settings'] = _killSwitch;
      await o.computer.choicesChanged(o.app);
      await o.pass(_minute * 10);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });

    testWidgets('until a stop, and never after it', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.lost();
      await o.pass(_minute * 3);
      expect(o.connections, greaterThan(2));
      await o.run(o.app.disconnectVpn());
      o.service.failures.clear();
      o.computer.events.clear();
      await o.pass(_minute * 15);
      await o.events();
      await o.pass(_minute);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });
  });

  group('an earlier service:', () {
    // The former tunnel is rebuilt whatever its transport, and also once a
    // first attempt failed after it reached the service.
    for (final (protocol, connection) in [
      ('wireguard', 'connect'),
      ('amneziawg', 'connectAmneziaWG'),
      ('stealth', 'connectStealth'),
      ('openvpn', 'importAndConnect'),
      ('auto', 'connect'),
    ]) {
      for (final security in [_killSwitch, _partial]) {
        testWidgets('$protocol under $security', (tester) async {
          final o = _Loss(tester, protocol: protocol, security: security);
          await o.connected();
          o.service
            ..announces = false
            ..failures[connection] = 'tunnel_failure';
          await o.lost();
          await o.pass(const Duration(seconds: 12));
          expect(o.connections, greaterThan(0), reason: '${o.computer.events}');
          expect(o.app.vpnStatus, isNot(VpnStatus.connected));
          o.service.failures.clear();
          await o.pass(_minute);
          o.expectConnected();
          o.close();
        });
      }
    }

    testWidgets('a partial protection blocks nothing, and is not said to', (
      tester,
    ) async {
      final o = _Loss(tester, security: _partial);
      await o.connected();
      o.service.announces = false;
      o.unreachable();
      final seen = <VpnStatus>{};
      o.app.addListener(() => seen.add(o.app.vpnStatus));
      await o.lost();
      await o.pass(_minute);
      expect(seen, isNot(contains(VpnStatus.blocked)));
      expect(seen, contains(VpnStatus.error));
      o.close();
    });
  });

  group('the service refuses the calls of an attempt', () {
    /// Runs [change] once, during the first attempt.
    void during(_Loss o, String moment, void Function() change) {
      var done = false;
      void reached(String name) {
        if (done || name != moment || !o.app.isConnectionCommandRunning) return;
        done = true;
        change();
      }

      o.server.onRequest = reached;
      o.service.onCall = reached;
      addTearDown(() => expect(done, isTrue));
    }

    for (final moment in ['register', 'prepareConnection', 'connect']) {
      for (final security in [
        _killSwitch,
        // Nothing to prepare without a protection.
        if (moment != 'prepareConnection') _nothing,
      ]) {
        testWidgets('that fuzevpn replaced, then failed: $moment, '
            '$security', (tester) async {
          final o = _Loss(tester, security: security);
          o.service.stopped = false;
          await o.connected();
          during(o, moment, () => o.service.preparedElsewhere('wireguard'));
          await o.lost();
          final cause = o.app.errorMessage;
          await o.pass(const Duration(seconds: 8));
          expect(o.app.vpnStatus, isNot(VpnStatus.connected));
          expect(o.app.explicitStopRequested, isFalse);
          expect(o.app.isConnectionBusy, isFalse);
          o.computer.events.clear();
          await o.pass(_minute);
          o.expectNoCommand();

          o.service.preparing = false;
          await o.announce(ServiceTunnelEvent.reconcile);
          expect(o.app.errorMessage, cause);
          await o.pass(_minute * 5);
          o.expectConnected();
          expect(o.connections, 1);
          o.close();
        });

        for (final event in [ServiceTunnelEvent.restarted, null]) {
          testWidgets('after its restart: $moment, $security, '
              'event=$event', (tester) async {
            final o = _Loss(tester, security: security);
            o.service.stopped = false;
            await o.connected();
            during(o, moment, o.service.restarted);
            await o.lost();
            await o.pass(const Duration(seconds: 3));
            if (event != null) await o.announce(event);
            expect(o.app.explicitStopRequested, isFalse);
            await o.pass(const Duration(seconds: 30));
            o.expectConnected();
            expect(o.connections, 1);
            o.close();
          });
        }
      }

      for (final stopped in [true, null]) {
        testWidgets('after a stop that is not announced: $moment, '
            'stopped=$stopped', (tester) async {
          final o = _Loss(tester);
          await o.connected();
          during(
            o,
            moment,
            () => o.service
              ..generation += 1
              ..stopped = stopped
              ..protection = null,
          );
          await o.lost();
          await o.pass(const Duration(seconds: 5));
          o.computer.events.clear();
          await o.pass(_minute * 15);
          o.expectNoCommand();
          expect(o.app.vpnStatus, VpnStatus.disconnected);
          expect(o.app.errorMessage, isNull);
          expect(o.app.explicitStopRequested, isTrue);
          o.close();
        });
      }
    }

    for (final stopped in [true, false]) {
      testWidgets('and tells nothing more for a while, stopped=$stopped', (
        tester,
      ) async {
        final o = _Loss(tester);
        o.service.stopped = false;
        await o.connected();
        during(o, 'prepareConnection', () {
          o.service
            ..restarted()
            ..stopped = stopped
            ..onCall = (method) {
              if (method == 'status') {
                throw PlatformException(code: 'broker_unavailable');
              }
            };
          if (stopped) o.service.protection = null;
        });
        await o.lost();
        await o.pass(const Duration(seconds: 20));
        o.service.onCall = null;
        await o.announce(ServiceTunnelEvent.restarted);
        o.computer.events.clear();
        await o.pass(_minute * 6);
        if (stopped) {
          o.expectNoCommand();
          expect(o.app.vpnStatus, VpnStatus.disconnected);
        } else {
          o.expectConnected();
        }
        o.close();
      });
    }

    testWidgets('because fuzevpn connected', (tester) async {
      final o = _Loss(tester);
      o.service.stopped = false;
      await o.connected();
      during(o, 'connect', () {
        o.service
          ..connected('wireguard')
          ..transport = 'direct'
          ..generation += 1;
      });
      await o.lost();
      await o.pass(const Duration(seconds: 3));
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      o.computer.events.clear();
      await o.pass(_minute * 5);
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, isNull);
      expect(o.app.errorMessage, isNull);
      o.close();
    });
  });

  group('the service stops for a while:', () {
    for (final security in [_killSwitch, _nothing]) {
      for (final seconds in [5, 12, 20]) {
        for (final checks in [0, 1]) {
          testWidgets('$seconds s, $security, noticed after $checks check', (
            tester,
          ) async {
            final o = _Loss(tester, security: security);
            await o.connected();
            o.service.down = true;
            await o.pass(Duration(seconds: seconds));
            o.service
              ..down = false
              ..generation = 0
              ..stopped = false;
            await o.lost(announced: false);
            if (checks > 0) await o.pass(const Duration(seconds: 4));
            await o.announce(ServiceTunnelEvent.restarted);
            await o.pass(const Duration(seconds: 15));
            o.expectConnected();
            o.close();
          });
        }
      }
    }

    testWidgets('during an attempt', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.holdConnections = true;
      await o.lost();
      await o.pass(const Duration(seconds: 5));
      expect(o.service.connectionHeld, isTrue);
      o.service
        ..holdConnections = false
        ..generation = 0
        ..stopped = false
        ..endConnection();
      await o.announce(ServiceTunnelEvent.restarted);
      await o.pass(const Duration(seconds: 15));
      o.expectConnected();
      o.close();
    });

    testWidgets('a lost history hides who opened the tunnel', (tester) async {
      final o = _Loss(tester);
      await o.connected();
      o.service.stopped = false;
      await o.announce(ServiceTunnelEvent.historyLost);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, isNull);
      o.close();
    });

    testWidgets('the interruption is said when nothing can resume', (
      tester,
    ) async {
      final o = _Loss(tester, security: 'v3|0|0|0|0');
      await o.connected();
      o.service.down = true;
      await o.pass(const Duration(seconds: 15));
      o.service.down = false;
      await o.lost(announced: false);
      await o.announce(ServiceTunnelEvent.restarted);
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.errorMessage, 'La connexion VPN s’est interrompue.');
      await o.pass(_minute * 3);
      o.expectNoCommand();
      o.close();
    });

    for (final event in [
      ServiceTunnelEvent.restarted,
      ServiceTunnelEvent.historyLost,
      null,
    ]) {
      for (final stopped in [true, false, null]) {
        testWidgets('while an attempt waits: event=$event stopped=$stopped', (
          tester,
        ) async {
          final o = _Loss(tester);
          await o.connected();
          o.service.failures['connect'] = 'tunnel_failure';
          await o.lost();
          await o.pass(const Duration(seconds: 12));
          expect(o.connections, 2);
          o.service
            ..failures.clear()
            ..generation = 40
            ..stopped = stopped;
          if (stopped ?? false) o.service.protection = null;
          o.computer.events.clear();
          if (event != null) await o.announce(event);
          await o.pass(_minute * 6);
          // An earlier service only tells that it restarted.
          final goesOn =
              stopped == false ||
              (stopped == null && event == ServiceTunnelEvent.restarted);
          if (goesOn) {
            o.expectConnected();
          } else {
            o.expectNoCommand();
            expect(o.app.vpnStatus, isNot(VpnStatus.connected));
          }
          o.close();
        });
      }
    }

    for (final protocol in ['stealth', 'amneziawg', 'wireguard']) {
      final transport = protocol == 'wireguard' ? 'direct' : protocol;
      for (final (moment, stops) in <(String, Future<void> Function(_Loss o))>[
        (
          'while an event is handled',
          (o) async {
            o.service.down = true;
            await o.announce(ServiceTunnelEvent.reconcile);
          },
        ),
        (
          'between the tunnel and its protection',
          (o) async {
            final transport = o.service.transport;
            await o.lost(announced: false);
            o.service
              ..transport = transport
              ..onCall = (method) {
                if (method == 'networkProtectionStatus') o.service.down = true;
              };
            await o.announce(ServiceTunnelEvent.reconcile);
          },
        ),
        (
          'during a reconnection of the tunnel',
          (o) async {
            o.service.onCall = (method) {
              if (method == 'reconnect') o.service.down = true;
            };
            await o.network();
            await o.pass(const Duration(seconds: 5));
          },
        ),
        (
          'during the replay of a lost tunnel, earlier service,',
          (o) async {
            o.service
              ..announces = false
              ..onCall = (method) {
                if (method == 'reconnect') o.service.down = true;
              }
              ..failures['reconnect'] = 'broker_unavailable';
            await o.lost();
            await o.pass(const Duration(seconds: 5));
          },
        ),
        (
          'during the connection that follows a loss',
          (o) async {
            for (final method in const {
              'connect',
              'connectStealth',
              'connectAmneziaWG',
            }) {
              o.service.failures[method] = 'broker_unavailable';
            }
            o.service.onCall = (method) {
              if (o.service.failures.containsKey(method)) o.service.down = true;
            };
            await o.lost();
            await o.pass(const Duration(seconds: 5));
          },
        ),
      ]) {
        for (final returns in [true, false]) {
          testWidgets('a service that stops answering $moment does not change '
              'the transport, $protocol, tunnel back=$returns', (tester) async {
            final o = _Loss(tester, protocol: protocol);
            await o.connected();
            expect(o.service.transport, transport);
            await stops(o);
            expect(o.service.down, isTrue);
            expect(o.app.vpnStatus, isNot(VpnStatus.connected));
            await o.pass(const Duration(seconds: 10));

            o.computer.events.clear();
            o.service
              ..onCall = null
              ..failures.clear()
              ..down = false
              ..stopped = false
              ..transport = transport;
            o.reachable();
            if (returns) {
              o.back();
              await o.announce(ServiceTunnelEvent.reconcile);
              await o.pass(const Duration(seconds: 25));
              o.expectNoCommand();
            } else {
              o.service.restarted();
              await o.lost(announced: false);
              o.service.transport = transport;
              await o.announce(ServiceTunnelEvent.restarted);
              await o.pass(const Duration(minutes: 1));
              expect(o.connections, 1, reason: '${o.computer.events}');
            }
            o.expectConnected();
            expect(o.service.transport, transport);
            o.close();
          });
        }
      }
    }

    testWidgets('a tunnel of the same kind keeps its city after a restart, '
        'another one does not', (tester) async {
      for (final transport in ['direct', 'amneziawg']) {
        final o = _Loss(tester);
        await o.connected();
        o.service
          ..stopped = false
          ..transport = transport;
        await o.announce(ServiceTunnelEvent.restarted);
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(
          o.app.tunnelLocationId,
          transport == 'direct' ? alpha.id : isNull,
        );
        o.close();
      }
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      for (final busy in [false, true]) {
        testWidgets('a connection made by fuzevpn right after its restart '
            'leads to its own city, $protocol, busy=$busy', (tester) async {
          final o = _Loss(tester, protocol: protocol);
          await o.connected();
          void connectsToBeta() {
            o.service
              ..restarted()
              ..stopped = false
              ..connected(protocol)
              ..transport = protocol == 'openvpn' ? null : 'direct'
              ..records['selected_location'] = beta.id;
            o.server.enrolled('dev_1', at: beta);
          }

          if (busy) {
            // A preference is being written when the event arrives.
            final writing = o.app.setAutomaticReconnect(false);
            connectsToBeta();
            await o.announce(ServiceTunnelEvent.restarted);
            await o.run(writing);
            await o.pass(const Duration(seconds: 5));
          } else {
            connectsToBeta();
            await o.announce(ServiceTunnelEvent.restarted);
          }
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.tunnelLocationId, isNull);
          expect(o.app.selectedLocation?.id, beta.id);
          o.expectNoCommand();
          o.close();
        });
      }
    }

    // The first events of a service are lost while it starts, also when it
    // did not run yet at the opening of the window.
    for (final event in [
      ServiceTunnelEvent.restarted,
      ServiceTunnelEvent.subscribed,
    ]) {
      for (final moment in ['prepareConnection', 'connect', null]) {
        for (final other in [false, true]) {
          testWidgets('a connection made here leads to its city, $event during '
              '$moment, other client=$other', (tester) async {
            final o = _Loss(tester);
            await o.open();
            o.service
              ..restarted()
              ..stopped = false;
            var told = false;
            void tell() {
              told = true;
              unawaited(o.computer.tell(o.app, event));
              if (other) {
                unawaited(
                  o.computer.tell(o.app, ServiceTunnelEvent.connectedElsewhere),
                );
              }
            }

            o.service.onCall = (method) {
              if (method == moment && !told) tell();
            };
            await o.run(o.app.quickConnect());
            if (moment == null) tell();
            await o.pass(const Duration(seconds: 30));
            expect(told, isTrue);
            expect(o.app.vpnStatus, VpnStatus.connected);
            expect(o.app.tunnelLocationId, other ? isNull : alpha.id);
            expect(o.connections, 1);
            o.close();
          });
        }
      }
    }
  });

  group('the account cannot be reached:', () {
    for (final protocol in _protocols) {
      testWidgets('$protocol: the service replays its copy', (tester) async {
        final o = _Loss(tester, protocol: protocol);
        await o.connected();
        o.unreachable();
        await o.lost(resumable: true);
        await o.pass(const Duration(seconds: 30));
        o.expectConnected();
        o.close();
      });
    }

    for (final (description, ends, replays) in [
      ('due for renewal', const Duration(days: 10), true),
      ('expired', const Duration(minutes: 30), false),
    ]) {
      for (final announces in [true, false]) {
        testWidgets('OpenVPN certificate $description, '
            'service that tells=$announces', (tester) async {
          final o = _Loss(tester, protocol: 'openvpn');
          o.server.certificateEnds = o.computer.now.add(ends);
          await o.open();
          // Its first use is recent enough not to renew it at once.
          await o.run(o.app.quickConnect());
          expect(o.app.vpnStatus, VpnStatus.connected);
          o.computer.now = o.computer.now.add(const Duration(hours: 1));
          o.computer.events.clear();
          o.unreachable();
          o.service.announces = announces;
          await o.lost(resumable: true);
          await o.pass(const Duration(seconds: 6));
          expect(o.resumptions, replays ? 1 : 0);
          expect(o.connections, 0);
          if (replays) {
            o.expectConnected();
          } else {
            expect(o.app.vpnStatus, VpnStatus.blocked);
          }
          o.close();
        });
      }
    }

    for (final (description, code, replays) in [
      ('only suspected', 'openvpn_client_certificate_unconfirmed', true),
      ('refused', 'openvpn_client_certificate_rejected', false),
    ]) {
      testWidgets('OpenVPN certificate of unknown date, $description', (
        tester,
      ) async {
        final o = _Loss(tester, protocol: 'openvpn');
        // The window opens on a tunnel in place: it never read the date.
        o.service.connected('openvpn');
        await o.open();
        expect(o.app.vpnStatus, VpnStatus.connected);
        o.unreachable();
        o.service.failures['reconnect'] = code;
        await o.lost(resumable: true);
        await o.pass(const Duration(seconds: 6));
        expect(o.resumptions, 1);
        expect(o.app.vpnStatus, VpnStatus.blocked);
        o.service.failures.clear();
        await o.pass(_minute * 2);
        expect(o.resumptions, replays ? 2 : 1);
        expect(o.computer.events, isNot(contains('renew openvpn')));
        expect(
          o.app.vpnStatus,
          replays ? VpnStatus.connected : VpnStatus.blocked,
        );
        o.close();
      });
    }

    testWidgets('OpenVPN certificate the server accepted after all', (
      tester,
    ) async {
      final o = _Loss(tester, protocol: 'openvpn');
      await o.connected();
      o.unreachable();
      o.service.failures['reconnect'] =
          'openvpn_client_certificate_unconfirmed';
      await o.lost(resumable: true);
      await o.pass(const Duration(seconds: 6));
      expect(o.app.vpnStatus, VpnStatus.blocked);
      o.service.failures.clear();
      await o.pass(_minute * 2);
      o.expectConnected();
      o.reachable();
      await o.lost(resumable: true);
      await o.pass(const Duration(seconds: 6));
      o.expectConnected();
      expect(o.computer.events, isNot(contains('renew openvpn')));
      o.close();
    });

    testWidgets('OpenVPN certificate refused: a new one is asked for', (
      tester,
    ) async {
      final o = _Loss(tester, protocol: 'openvpn');
      await o.connected();
      o.service.failures['importAndConnect'] =
          'openvpn_client_certificate_rejected';
      await o.lost(serviceTries: true);
      await o.pass(const Duration(seconds: 70));
      expect(o.connections, 1);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.computer.events, isNot(contains('renew openvpn')));
      o.service.failures.clear();
      await o.pass(const Duration(seconds: 10));
      expect(o.computer.events, contains('renew openvpn'));
      o.expectConnected();
      o.close();
    });
  });

  group('no other tunnel than the former one:', () {
    for (final announces in [true, false]) {
      testWidgets('another city was chosen, renewal due, '
          'service that tells=$announces', (tester) async {
        final o = _Loss(tester, protocol: 'openvpn');
        o.server.certificateEnds = o.computer.now.add(const Duration(days: 5));
        await o.connected();
        o.service.announces = announces;
        await o.lost(announced: false);
        await o.pass(const Duration(seconds: 9));
        expect(o.app.vpnStatus, VpnStatus.blocked);
        o.service.records['selected_location'] = beta.id;
        await o.computer.choicesChanged(o.app);
        await o.pass(_minute * 3);
        expect(o.server.placements, isEmpty);
        expect(o.server.cityOf('dev_1').id, alpha.id);
        expect(o.connections, 0);
        expect(o.app.vpnStatus, VpnStatus.blocked);
        expect(o.app.canRetryConnection, isTrue);
        o.close();
      });
    }

    for (final fromCommand in [true, false]) {
      testWidgets('another protocol was chosen without a protection, '
          'by the command=$fromCommand', (tester) async {
        final o = _Loss(tester, protocol: 'openvpn', security: _nothing);
        await o.connected();
        await o.lost(announced: false);
        await o.announce(ServiceTunnelEvent.restarted);
        if (fromCommand) {
          o.service.records['vpn_protocol'] = 'wireguard';
          await o.computer.choicesChanged(o.app);
        } else {
          await o.run(
            o.app.setProtocolPreference(VpnProtocolPreference.wireGuard),
          );
        }
        expect(o.app.protocolPreference, VpnProtocolPreference.wireGuard);
        await o.pass(_minute * 2);
        o.expectNoCommand();
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        o.close();
      });
    }

    testWidgets('one opened elsewhere has no known city', (tester) async {
      final o = _Loss(tester, protocol: 'openvpn');
      await o.connected();
      await o.lost(serviceTries: true);
      o.back();
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.tunnelLocationId, isNull);
      o.close();
    });
  });

  group('a tunnel that works stays up:', () {
    for (final answer in [
      refusal(503, 'service_unavailable'),
      refusal(429, 'rate_limited'),
      refusal(403, 'subscription_required'),
    ]) {
      testWidgets('the account answers ${answer.statusCode}', (tester) async {
        final o = _Loss(tester, protocol: 'auto');
        await o.connected();
        final since = o.app.connectedAt;
        o.server.onRequest = (_) => throw answer;
        final desktop = _Desktop();
        final icon = TrayController(o.app, window: desktop);
        // Without the plug-in there is no icon, but the notifications stay.
        unawaited(icon.initialize());
        o.app.windowsNotificationsEnabled = true;
        await o.network();
        await o.pass(const Duration(seconds: 10));
        expect(o.computer.events, contains('list'));
        o.expectConnected();
        expect(o.connections, 0);
        expect(o.app.connectedAt, since);
        expect(desktop.alerts, isEmpty);
        icon.dispose();
        o.close();
      });
    }
  });

  group('a computer removed elsewhere is never added again by itself:', () {
    for (final (protocol, connection, failure) in [
      ('stealth', 'connectStealth', 'stealth_entries_failed'),
      ('openvpn', 'importAndConnect', 'openvpn_client_certificate_rejected'),
    ]) {
      for (final announces in [true, false]) {
        testWidgets('$protocol, service that tells=$announces', (tester) async {
          final o = _Loss(tester, protocol: protocol);
          await o.connected();
          o.service
            ..announces = announces
            ..failures['reconnect'] = failure
            ..failures[connection] = failure;
          o.server.removed('dev_1');
          await o.lost(resumable: true);
          await o.pass(_minute * 5);
          expect(o.server.devicesOfAccount, isEmpty);
          expect(o.service.identities, 0);
          expect(
            o.app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.deviceRemoved,
          );
          o.service.failures.clear();
          await o.run(o.app.retryConnection());
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.server.devicesOfAccount, ['dev_new_1']);
          o.close();
        });
      }
    }
  });
}
