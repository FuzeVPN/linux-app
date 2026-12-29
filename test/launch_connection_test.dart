// SPDX-License-Identifier: MPL-2.0
// What the window does when it opens: it observes first, and the connection at
// launch is then served once, or expired, or cancelled. The exact commands
// sent to the service are counted, on a simulated clock.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _protocols = ['wireguard', 'amneziawg', 'stealth', 'openvpn', 'auto'];
const _interrupted =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
const _preparing =
    'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';

void _onEach(
  String description,
  Future<void> Function(WidgetTester tester, String protocol) body,
) => group(description, () {
  for (final protocol in _protocols) {
    testWidgets(protocol, (tester) => body(tester, protocol));
  }
});

void _withAndWithout(
  String description,
  Future<void> Function(WidgetTester tester, bool launch) body,
) => group(description, () {
  for (final launch in [true, false]) {
    testWidgets('launch=$launch', (tester) => body(tester, launch));
  }
});

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('nothing in place:', () {
    _onEach('one connection at launch', (tester, protocol) async {
      final o = LinuxOpening(tester, protocol: protocol);
      await o.open();
      o.expectOneConnection();
      expect(o.resumptions, 0);
      // Automatic runs its whole choice again on a new network.
      if (protocol != 'auto') await o.events();
      await o.pass(const Duration(minutes: 6));
      expect(o.connections, 1);
      o.close();
    });

    testWidgets('none when it is off', (tester) async {
      final o = LinuxOpening(tester, launch: false);
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 6));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });
  });

  _withAndWithout('a tunnel already up is left alone', (tester, launch) async {
    final o = LinuxOpening(tester, launch: launch);
    o.service.connected('wireguard');
    await o.open();
    await o.pass(const Duration(minutes: 1));
    o.expectNoCommand();
    expect(o.app.vpnStatus, VpnStatus.connected);
    // The stop of a tunnel that served the request ends the matter.
    o.service.tunnel = o.service.protection = null;
    await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
    await o.pass(const Duration(minutes: 1));
    o.expectNoCommand();
    o.close();
  });

  group('a protection without a tunnel, which the service can replay:', () {
    _withAndWithout('it does, once', (tester, launch) async {
      final o = LinuxOpening(tester, launch: launch)..blocked(resumable: true);
      await o.open();
      expect(o.resumptions, 1);
      expect(o.connections, 0);
      expect(o.stops, 0);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.profile, isNotNull);
      await o.pass(const Duration(minutes: 1));
      expect(o.resumptions, 1);
      o.close();
    });

    testWidgets('before the account is verified, without any request', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..blocked(resumable: true);
      o.server.accountUnavailable = true;
      await o.open();
      expect(
        o.computer.events.indexOf('wireguard.reconnect'),
        lessThan(o.computer.events.indexOf('me')),
      );
      expect(o.app.vpnStatus, VpnStatus.connected);
      o.close();
    });

    _onEach('it fails, then one connection under the same protection', (
      tester,
      protocol,
    ) async {
      final o = LinuxOpening(tester, protocol: protocol)
        ..blocked(resumable: true, resumes: false);
      await o.open();
      expect(o.resumptions, 1);
      o.expectOneConnection();
      o.close();
    });

    testWidgets('it fails, and launch is off', (tester) async {
      final o = LinuxOpening(tester, launch: false)
        ..blocked(resumable: true, resumes: false);
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 6));
      expect(o.resumptions, 1);
      expect(o.connections + o.stops, 0);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, _interrupted);
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });

    for (final (code, reason, cause) in [
      ('captive_portal_suspected', null, 'Ce réseau semble exiger une page'),
      ('clock_unsynchronized', null, 'l’horloge de cet ordinateur'),
      ('permission_denied', null, 'n’est pas autorisé à piloter le VPN'),
      ('invalid_configuration', 'network_conflict', 'Le réseau local de cet'),
      ('invalid_configuration', 'excluded_range', 'plage exclue par le tunnel'),
    ]) {
      testWidgets('refused for ${reason ?? code}: the cause is said', (
        tester,
      ) async {
        final o = LinuxOpening(tester, launch: false)..blocked(resumable: true);
        o.service.failures['reconnect'] = code;
        if (reason != null) o.service.reasons['reconnect'] = reason;
        await o.open();
        await o.pass(const Duration(minutes: 1));
        expect(o.resumptions, 1);
        expect(o.connections + o.stops, 0);
        expect(o.app.vpnStatus, VpnStatus.blocked);
        expect(o.app.errorMessage, contains(cause));
        o.close();
      });
    }

    testWidgets('refused for its certificate: the next attempt renews it', (
      tester,
    ) async {
      final o = LinuxOpening(tester, protocol: 'openvpn', launch: false)
        ..blocked(resumable: true);
      o.service.failures['reconnect'] = 'openvpn_certificate_expired';
      await o.open();
      expect(o.computer.events, isNot(contains('renew openvpn')));
      o.service.failures.clear();
      await o.run(o.app.retryConnection());
      expect(o.computer.events, contains('renew openvpn'));
      expect(o.resumptions, 1);
      o
        ..expectOneConnection()
        ..close();
    });

    testWidgets('automatic reconnection and launch both off: nothing', (
      tester,
    ) async {
      final o = LinuxOpening(tester, launch: false)..blocked(resumable: true);
      o.service.records['security_settings'] = 'v3|1|1|1|0';
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });
  });

  group('a protection without a tunnel, which the service cannot replay:', () {
    _onEach('one connection, and the protection never falls', (
      tester,
      protocol,
    ) async {
      final o = LinuxOpening(tester, protocol: protocol)..blocked();
      await o.open();
      o.expectOneConnection();
      expect(o.resumptions, 0);
      await o.pass(const Duration(minutes: 6));
      expect(o.connections, 1);
      o.close();
    });

    testWidgets('also with automatic reconnection off', (tester) async {
      final o = LinuxOpening(tester, protocol: 'openvpn')..blocked();
      o.service.records['security_settings'] = 'v3|1|1|1|0';
      await o.open();
      o.expectOneConnection();
      o.close();
    });

    testWidgets('a failed connection leaves the blocked state and Retry', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..blocked();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.open();
      await o.pass(const Duration(minutes: 6));
      expect(o.connections, 1);
      expect(o.stops, 0);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });

    testWidgets('a refusal before any command does not hide the blocking', (
      tester,
    ) async {
      final o = LinuxOpening(tester, protocol: 'amneziawg')..blocked();
      o.server.amneziaWgOffered = false;
      await o.open();
      expect(o.connections + o.stops, 0);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(
        o.app.errorMessage,
        'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.',
      );
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });

    testWidgets('launch off: nothing', (tester) async {
      final o = LinuxOpening(tester, launch: false)..blocked();
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });
  });

  _withAndWithout('the service brings the tunnel back: only observed', (
    tester,
    launch,
  ) async {
    final o = LinuxOpening(tester, launch: launch)..blocked();
    o.service.reconnecting = true;
    await o.open();
    await o.events();
    await o.pass(const Duration(minutes: 2));
    o.expectNoCommand();
    expect(o.app.vpnStatus, VpnStatus.blocked);
    o.service.connected('wireguard');
    await o.announce(ServiceTunnelEvent.reconcile);
    expect(o.app.vpnStatus, VpnStatus.connected);
    await o.pass(const Duration(minutes: 6));
    o.expectNoCommand();
    o.close();
  });

  for (final reason in ['connecting', 'interfaceLost']) {
    testWidgets('a tunnel with the reason $reason is only observed', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..service.connected('wireguard');
      o.service.reason = reason;
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      o.close();
    });
  }

  testWidgets('the service gives up: the request is then served', (
    tester,
  ) async {
    final o = LinuxOpening(tester)..blocked();
    o.service.reconnecting = true;
    await o.open();
    await o.pass(const Duration(minutes: 1));
    o.service.reconnecting = false;
    await o.announce(ServiceTunnelEvent.reconcile);
    o.expectOneConnection();
    o.close();
  });

  group('fuzevpn prepares a connection:', () {
    testWidgets('only observed, and it connects', (tester) async {
      final o = LinuxOpening(tester)..preparedElsewhere();
      await o.open();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, _preparing);
      expect(o.app.canRetryConnection, isTrue);
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.errorMessage, _preparing);
      o.service.connected('wireguard');
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      expect(o.app.vpnStatus, VpnStatus.connected);
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      o.close();
    });

    _withAndWithout('killed, then the request is served', (
      tester,
      launch,
    ) async {
      final o = LinuxOpening(tester, launch: launch)..preparedElsewhere();
      await o.open();
      o.expectNoCommand();
      o.service.preparing = false;
      await o.announce(ServiceTunnelEvent.reconcile);
      if (launch) {
        o.expectOneConnection();
      } else {
        o.expectNoCommand();
        expect(o.app.errorMessage, _interrupted);
        expect(o.app.canRetryConnection, isTrue);
      }
      o.close();
    });

    testWidgets('it begins after the reading: nothing is sent over it', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..blocked();
      // Right before the first command of the window.
      o.service.onStatus = () {
        if (o.app.isConnectionCommandRunning) o.service.preparing = true;
      };
      await o.open();
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.isConnectionBusy, isFalse);
      o.service
        ..onStatus = null
        ..preparing = false;
      await o.pass(const Duration(seconds: 5));
      o.expectOneConnection();
      o.close();
    });

    testWidgets('a connection the user asks for replaces the request', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..preparedElsewhere();
      await o.open();
      o.service.failures['connect'] = 'tunnel_failure';
      await o.run(o.app.retryConnection());
      expect(o.connections, 1);
      o.service.failures.clear();
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(minutes: 1));
      expect(o.connections, 1);
      o.close();
    });

    testWidgets('it is stopped by fuzevpn: the request is cancelled', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..preparedElsewhere();
      await o.open();
      o.service
        ..protection = null
        ..preparing = false;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });
  });

  group('the service refuses the calls of the attempt', () {
    /// Runs [change] once, when [moment] is reached.
    void during(LinuxOpening o, String moment, void Function() change) {
      var done = false;
      void reached(String name) {
        if (done || name != moment) return;
        done = true;
        change();
      }

      o.server.onRequest = reached;
      o.service.onCall = reached;
      addTearDown(() => expect(done, isTrue));
    }

    for (final (moment, replays) in [
      ('register', false),
      ('prepareConnection', false),
      ('connect', false),
      ('prepareConnection', true),
      ('reconnect', true),
    ]) {
      // `stopped` stays true from a stop that came before the opening.
      for (final stopped in [false, true]) {
        final name = '$moment, replays=$replays, stopped before=$stopped';

        testWidgets('that fuzevpn replaced, then failed: $name', (
          tester,
        ) async {
          final o = LinuxOpening(tester)..service.stopped = stopped;
          if (replays) o.blocked(resumable: true);
          during(o, moment, () => o.service.preparedElsewhere('wireguard'));
          await o.open();
          expect(o.app.vpnStatus, VpnStatus.blocked);
          expect(o.app.errorMessage, _preparing);
          expect(o.app.explicitStopRequested, isFalse);
          o.computer.events.clear();
          await o.pass(const Duration(minutes: 1));
          o.expectNoCommand();

          o.service.preparing = false;
          await o.announce(ServiceTunnelEvent.reconcile);
          await o.pass(const Duration(seconds: 5));
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.resumptions, replays ? 1 : 0);
          expect(o.connections, replays ? 0 : 1);
          await o.pass(const Duration(minutes: 6));
          expect(o.resumptions + o.connections, 1);
          expect(o.stops, 0);
          o.close();
        });

        testWidgets('after its restart: $name', (tester) async {
          final o = LinuxOpening(tester)..service.stopped = stopped;
          if (replays) o.blocked(resumable: true);
          during(o, moment, o.service.restarted);
          await o.open();
          await o.announce(ServiceTunnelEvent.restarted);
          await o.pass(const Duration(seconds: 5));
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.errorMessage, isNull);
          expect(o.resumptions + o.connections, 1);
          o.close();
        });

        testWidgets('after a stop: $name', (tester) async {
          final o = LinuxOpening(tester)..service.stopped = stopped;
          if (replays) o.blocked(resumable: true);
          during(o, moment, () {
            o.service
              ..generation += 1
              ..stopped = true
              ..protection = null;
            unawaited(
              o.computer.tell(o.app, ServiceTunnelEvent.disconnectedElsewhere),
            );
          });
          await o.open();
          o.computer.events.clear();
          await o.pass(const Duration(minutes: 6));
          o.expectNoCommand();
          expect(o.app.vpnStatus, VpnStatus.disconnected);
          expect(o.app.errorMessage, isNull);
          o.close();
        });
      }
    }

    testWidgets('a choice made meanwhile ends the request', (tester) async {
      final o = LinuxOpening(tester)..service.stopped = false;
      during(o, 'connect', () {
        o.service
          ..preparedElsewhere('wireguard')
          ..records['selected_location'] = beta.id;
      });
      await o.open();
      await o.computer.choicesChanged(o.app);
      o.service.preparing = false;
      await o.announce(ServiceTunnelEvent.reconcile);
      o.computer.events.clear();
      await o.pass(const Duration(minutes: 6));
      o.expectNoCommand();
      expect(o.app.selectedLocation?.id, beta.id);
      o.close();
    });
  });

  group('the VPN of another account:', () {
    for (final event in [
      ServiceTunnelEvent.disconnectedElsewhere,
      ServiceTunnelEvent.disconnected,
    ]) {
      _withAndWithout('released ($event), the request is served', (
        tester,
        launch,
      ) async {
        final o = LinuxOpening(tester, launch: launch)..heldByAnotherAccount();
        await o.open();
        await o.events();
        await o.pass(const Duration(seconds: 30));
        o.expectNoCommand();
        expect(o.app.runtimeOwnedByAnotherUser, isTrue);

        o.service
          ..tunnel = o.service.protection = null
          ..ownedByAnother = false;
        await o.announce(event);
        await o.pass(const Duration(seconds: 5));
        expect(o.app.profile, isNotNull);
        await o.events();
        await o.pass(const Duration(minutes: 1));
        if (launch) {
          o.expectOneConnection();
        } else {
          // Neither a tunnel nor a kill switch that nobody asked for.
          o.expectNoCommand();
          expect(o.service.protection, isNull);
          expect(o.app.vpnStatus, VpnStatus.disconnected);
        }
        o.close();
      });
    }

    testWidgets('a protection without a tunnel is respected too', (
      tester,
    ) async {
      final o = LinuxOpening(tester)
        ..blocked(resumable: true)
        ..service.ownedByAnother = true;
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.service.protection, 'wireguard');
      o.close();
    });

    testWidgets('it takes the VPN after the reading: nothing is sent over it', (
      tester,
    ) async {
      final o = LinuxOpening(tester);
      o.service.onStatus = () {
        if (!o.app.isConnectionCommandRunning) return;
        o
          ..blocked()
          ..service.ownedByAnother = true;
      };
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.runtimeOwnedByAnotherUser, isTrue);
      o.service
        ..onStatus = null
        ..protection = null
        ..ownedByAnother = false;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await o.pass(const Duration(seconds: 5));
      o.expectOneConnection();
      o.close();
    });

    testWidgets('released after the limit: nothing', (tester) async {
      final o = LinuxOpening(tester)..heldByAnotherAccount();
      await o.open();
      await o.pass(const Duration(minutes: 6));
      o.service
        ..tunnel = o.service.protection = null
        ..ownedByAnother = false;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await o.pass(const Duration(minutes: 1));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.expectNoCommand();
      o.close();
    });
  });

  group('the service does not run at the opening:', () {
    _onEach('back after a minute, one connection', (tester, protocol) async {
      final o = LinuxOpening(tester, protocol: protocol);
      o.service.down = true;
      await o.open();
      expect(o.app.runtimeVerificationPending, isTrue);
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      o.service.down = false;
      await o.pass(const Duration(seconds: 31));
      expect(o.app.autoConnectKnown, isTrue);
      o.expectOneConnection();
      await o.pass(const Duration(minutes: 6));
      expect(o.connections, 1);
      o.close();
    });

    testWidgets('back under a protection it can replay', (tester) async {
      final o = LinuxOpening(tester)..blocked(resumable: true);
      o.service.down = true;
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.service.down = false;
      await o.pass(const Duration(seconds: 31));
      expect(o.resumptions, 1);
      expect(o.connections + o.stops, 0);
      expect(o.app.vpnStatus, VpnStatus.connected);
      await o.pass(const Duration(seconds: 2));
      expect(o.app.profile, isNotNull);
      o.close();
    });

    testWidgets('back after the limit: nothing, and the setting is shown', (
      tester,
    ) async {
      final o = LinuxOpening(tester);
      o.service.records['windows_notifications'] = 'true';
      o.service.down = true;
      await o.open();
      expect(o.app.notificationsEnabledKnown, isFalse);
      await o.pass(const Duration(minutes: 6));
      o.service.down = false;
      await o.announce(ServiceTunnelEvent.restarted);
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.autoConnectOnLaunch, isTrue);
      expect(o.app.windowsNotificationsEnabled, isTrue);
      o.close();
    });

    testWidgets('a stop received since then is obeyed', (tester) async {
      final o = LinuxOpening(tester);
      o.service.down = true;
      await o.open();
      o.service.down = false;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await o.pass(const Duration(minutes: 1));
      expect(o.app.runtimeVerificationPending, isFalse);
      o.expectNoCommand();
      o.close();
    });

    for (final (name, keys) in [
      ('the store', ['auto_connect_on_launch', 'access_token']),
      ('the setting', ['auto_connect_on_launch']),
    ]) {
      testWidgets('only $name could not be read: read again once it can', (
        tester,
      ) async {
        final o = LinuxOpening(tester);
        for (final key in keys) {
          o.service.storeFailures['read $key'] = 'broker_unavailable';
        }
        await o.open();
        await o.pass(const Duration(minutes: 1));
        o.expectNoCommand();
        o.service.storeFailures.clear();
        await o.pass(const Duration(seconds: 31));
        expect(o.app.autoConnectKnown, isTrue);
        o.expectOneConnection();
        await o.pass(const Duration(minutes: 6));
        expect(o.connections, 1);
        o.close();
      });
    }

    testWidgets('only the settings were out of reach: read again first', (
      tester,
    ) async {
      final o = LinuxOpening(tester);
      o.service.storeFailures['read auto_connect_on_launch'] =
          'broker_unavailable';
      await o.open();
      o.expectNoCommand();
      o.service.storeFailures
        ..clear()
        ..['read security_settings'] = 'broker_unavailable';
      await o.announce(ServiceTunnelEvent.restarted);
      await o.pass(const Duration(seconds: 10));
      expect(o.app.autoConnectKnown, isTrue);
      o.expectNoCommand();
      o.service.storeFailures.clear();
      await o.pass(const Duration(seconds: 5));
      o.expectOneConnection();
      o.close();
    });
  });

  group('an earlier service, which does not tell who prepares:', () {
    _withAndWithout('nothing over a protection, and Retry', (
      tester,
      launch,
    ) async {
      final o = LinuxOpening(tester, launch: launch)..blocked(resumable: true);
      o.service.announces = false;
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 6));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.canRetryConnection, isTrue);
      expect(o.app.canDisconnectVpn, isTrue);
      o.close();
    });

    testWidgets('the page offers Retry, which connects', (tester) async {
      final o = LinuxOpening(tester)..blocked();
      o.service.announces = false;
      await o.show();
      o.expectNoCommand();
      final retry = find.byKey(const ValueKey('retry-under-kill-switch'));
      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await o.pass(const Duration(seconds: 2));
      o.expectOneConnection();
      await o.hide();
    });

    testWidgets('one connection when nothing is in place', (tester) async {
      final o = LinuxOpening(tester)..service.announces = false;
      await o.open();
      o.expectOneConnection();
      o.close();
    });
  });

  group('the account cannot be verified at the opening:', () {
    for (final retained in [false, true]) {
      testWidgets('back after a minute, one connection, '
          'protection=$retained', (tester) async {
        final o = LinuxOpening(tester);
        if (retained) o.blocked();
        o.server.accountUnavailable = true;
        await o.open();
        await o.pass(const Duration(minutes: 1));
        o.expectNoCommand();
        o.server.accountUnavailable = false;
        await o.pass(const Duration(seconds: 31));
        o.expectOneConnection();
        await o.pass(const Duration(minutes: 6));
        expect(o.connections, 1);
        o.close();
      });
    }

    testWidgets('back with the network, one connection', (tester) async {
      final o = LinuxOpening(tester);
      o.server.accountUnavailable = true;
      await o.open();
      o.server.accountUnavailable = false;
      await o.computer.networkReturns(o.app);
      o.expectOneConnection();
      o.close();
    });

    testWidgets('back after six minutes: the account only', (tester) async {
      final o = LinuxOpening(tester);
      o.server.accountUnavailable = true;
      await o.open();
      await o.pass(const Duration(minutes: 6));
      o.server.accountUnavailable = false;
      await o.computer.networkReturns(o.app);
      await o.pass(const Duration(minutes: 1));
      expect(o.app.profile, isNotNull);
      o.expectNoCommand();
      o.close();
    });

    testWidgets('a stop or a manual check cancels the request', (tester) async {
      for (final cancel in <Future<void> Function(LinuxOpening)>[
        (o) => o.run(o.app.disconnectVpn()),
        (o) => o.announce(ServiceTunnelEvent.disconnectedElsewhere),
        (o) => o.run(o.app.retrySavedSessionVerification()),
      ]) {
        final o = LinuxOpening(tester);
        o.server.accountUnavailable = true;
        await o.open();
        await cancel(o);
        o.server.accountUnavailable = false;
        await o.computer.networkReturns(o.app);
        await o.pass(const Duration(minutes: 1));
        expect(o.app.profile, isNotNull);
        o.expectNoCommand();
        o.close();
      }
    });
  });

  group('a silent tunnel left by an earlier window:', () {
    testWidgets('a second reading decides', (tester) async {
      final o = LinuxOpening(tester)..service.connected('wireguard');
      o.service.reason = 'serverSilent';
      await o.open();
      await o.pass(const Duration(seconds: 4));
      o.expectNoCommand();
      await o.pass(const Duration(seconds: 2));
      o.expectOneConnection();
      o.close();
    });

    testWidgets('the network that returns gives it another chance', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..service.connected('wireguard');
      o.service.reason = 'serverSilent';
      await o.open();
      await o.pass(const Duration(seconds: 3));
      await o.computer.networkReturns(o.app);
      await o.pass(const Duration(seconds: 4));
      o.expectNoCommand();
      o.service.reason = null;
      await o.pass(const Duration(seconds: 10));
      o.expectNoCommand();
      expect(o.app.vpnStatus, VpnStatus.connected);
      o.close();
    });

    for (final replayed in [true, false]) {
      for (final returns in [true, false]) {
        _withAndWithout('offline, it is left alone, replayed=$replayed, '
            'returns=$returns', (tester, launch) async {
          final o = LinuxOpening(tester, launch: launch)
            ..service.connected('wireguard');
          o.service
            ..reason = 'serverSilent'
            ..resumable = replayed
            ..network = 'offline';
          await o.open();
          await o.pass(const Duration(minutes: 1));
          o.expectNoCommand();
          expect(o.service.tunnel, 'wireguard');
          expect(o.app.vpnStatus, VpnStatus.blocked);
          if (launch || replayed) {
            expect(
              o.app.errorMessage,
              startsWith('Aucune connexion Internet.'),
            );
          }

          o.service.network = 'online';
          if (returns) o.service.reason = null;
          await o.computer.networkReturns(o.app);
          await o.pass(const Duration(seconds: 25));
          if (returns) {
            o.expectNoCommand();
          } else {
            expect(o.resumptions, replayed ? 1 : 0);
            expect(o.connections, launch && !replayed ? 1 : 0);
          }
          expect(
            o.app.vpnStatus,
            returns || launch || replayed
                ? VpnStatus.connected
                : VpnStatus.blocked,
          );
          o.close();
        });
      }
    }

    _withAndWithout('without OpenVPN, it is not given up to be replayed', (
      tester,
      launch,
    ) async {
      final o = LinuxOpening(tester, launch: launch)
        ..service.connected('openvpn');
      o.service
        ..reason = 'serverSilent'
        ..resumable = true
        ..openVpnMissing = true;
      await o.open();
      await o.pass(const Duration(minutes: 1));
      expect(o.resumptions, 0);
      if (launch) {
        // WireGuard is chosen, and does not need it.
        o.expectOneConnection();
      } else {
        o.expectNoCommand();
        expect(o.service.tunnel, 'openvpn');
      }
      o.close();
    });

    _withAndWithout('replaced, without any protection', (tester, launch) async {
      final o = LinuxOpening(tester, launch: launch);
      o.service
        ..records['security_settings'] = 'v3|0|0|0|0'
        ..tunnel = 'wireguard'
        ..reason = 'replaced';
      await o.open();
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.errorMessage, startsWith('Une autre connexion'));
      await o.pass(const Duration(seconds: 4));
      o.expectNoCommand();
      await o.pass(const Duration(minutes: 1));
      if (launch) {
        o.expectOneConnection();
      } else {
        o.expectNoCommand();
        expect(o.app.canRetryConnection, isTrue);
        expect(o.app.requiresExplicitDisconnect, isTrue);
      }
      o.close();
    });
  });

  group('a stop, then the window opens again:', () {
    _withAndWithout('the stop does not hold the launch back', (
      tester,
      launch,
    ) async {
      final o = LinuxOpening(tester, launch: launch);
      await o.open();
      if (launch) await o.run(o.app.disconnectVpn());
      await o.pass(const Duration(minutes: 6));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o
        ..close()
        ..computer.events.clear();
      await o.open();
      launch ? o.expectOneConnection() : o.expectNoCommand();
      o.close();
    });

    testWidgets('after a sign-out, nothing connects nor registers', (
      tester,
    ) async {
      final o = LinuxOpening(tester);
      await o.open();
      await o.run(o.app.signOut());
      o
        ..close()
        ..computer.events.clear();
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.computer.events, isNot(contains('register')));
      o.close();
    });

    testWidgets('after the removal of this computer, it is said', (
      tester,
    ) async {
      final o = LinuxOpening(tester)..blocked(resumable: true);
      o.service.records
        ..remove('current_device_id')
        ..['device_removed'] = f.account.userId;
      await o.open();
      await o.events();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.computer.events, isNot(contains('register')));
      expect(
        o.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceRemoved,
      );
      o.close();
    });
  });

  group('a change of server accepted before the window closed:', () {
    LinuxOpening moving(WidgetTester tester) {
      final o = LinuxOpening(tester, protocol: 'openvpn');
      o.server.moveStatus = LocationMigrationStatus.draining;
      o.service.records['location_migration_state'] = jsonEncode({
        'version': 1,
        'migration': {
          'id': 'mig_1',
          'device': 'dev_1',
          'target': beta.id,
          'user': f.account.userId,
          'selection': alpha.id,
        },
      });
      return o;
    }

    for (final slow in [false, true]) {
      testWidgets('it is followed to its end, which says to connect, '
          'slow=$slow', (tester) async {
        final o = moving(tester);
        await o.server.startLocationMigration(
          token: 'A',
          deviceId: 'dev_1',
          locationId: beta.id,
        );
        if (!slow) o.server.endMove();
        await o.open();
        if (slow) {
          expect(o.app.isLocationMigrationActive, isTrue);
          o.server.endMove();
        }
        await o.pass(const Duration(seconds: 30));
        expect(o.app.isLocationMigrationActive, isFalse);
        expect(o.app.selectedLocation?.id, beta.id);
        o.expectNoCommand();
        expect(o.app.moveAwaitsConnection, isTrue);

        await o.run(o.app.quickConnect());
        o.expectOneConnection();
        expect(o.app.moveAwaitsConnection, isFalse);
        o.close();
      });
    }

    testWidgets('it is followed once the service is back', (tester) async {
      final o = moving(tester);
      await o.server.startLocationMigration(
        token: 'A',
        deviceId: 'dev_1',
        locationId: beta.id,
      );
      o.server.endMove();
      o.service.storeFailures['read location_migration_state'] =
          'broker_unavailable';
      await o.open();
      o.expectNoCommand();
      expect(o.service.records, contains('location_migration_state'));
      o.service.storeFailures.clear();
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(seconds: 30));
      o.expectNoCommand();
      expect(o.app.moveAwaitsConnection, isTrue);
      expect(o.app.selectedLocation?.id, beta.id);
      o.close();
    });

    testWidgets('the Connection page says that it ended', (tester) async {
      final o = moving(tester);
      await o.server.startLocationMigration(
        token: 'A',
        deviceId: 'dev_1',
        locationId: beta.id,
      );
      await o.show();
      final ended = find.textContaining(
        'Serveur modifié. Vous pouvez maintenant vous connecter.',
      );
      expect(ended, findsNothing);
      o.server.endMove();
      await o.pass(const Duration(seconds: 30));
      o.expectNoCommand();
      expect(ended, findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('connection-primary-action')));
      await o.pass(const Duration(seconds: 2));
      o.expectOneConnection();
      expect(ended, findsNothing);
      await o.hide();
    });

    testWidgets('under a protection, nothing is launched over it', (
      tester,
    ) async {
      final o = moving(tester)..blocked(resumable: true);
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });
  });

  group('the catalogue failed to load at the opening:', () {
    testWidgets('Connect reads it again and finds the chosen location', (
      tester,
    ) async {
      final o = LinuxOpening(tester, launch: false);
      o.server.catalogueUnavailable = true;
      await o.open();
      expect(o.app.locations, isEmpty);
      final reads = o.server.catalogueReads;
      o.server.catalogueUnavailable = false;
      await o.run(o.app.quickConnect());
      expect(o.server.catalogueReads, reads + 1);
      o.expectOneConnection();
      expect(o.app.selectedLocation?.id, alpha.id);
      o.close();
    });

    for (final blocked in [false, true]) {
      testWidgets('still out of reach: the cause is said, '
          'protection=$blocked', (tester) async {
        final o = LinuxOpening(tester, launch: false);
        if (blocked) o.blocked();
        o.server.catalogueUnavailable = true;
        await o.open();
        await o.run(blocked ? o.app.retryConnection() : o.app.quickConnect());
        o.expectNoCommand();
        expect(o.app.vpnStatus, blocked ? VpnStatus.blocked : VpnStatus.error);
        expect(
          o.app.errorMessage,
          'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
        );
        expect(o.app.section, AppSection.connection);
        o.close();
      });
    }

    testWidgets('a network that returns during the opening is not lost', (
      tester,
    ) async {
      final o = LinuxOpening(tester, launch: false);
      o.server.catalogueUnavailable = true;
      Future<void>? event;
      o.server.onRequest = (request) {
        if (request != 'list' || event != null) return;
        o.server.catalogueUnavailable = false;
        event = o.computer.hint(
          o.app,
          WindowsConnectivityEvent.networkAvailable,
        );
      };
      await o.open();
      expect(event, isNotNull);
      expect(o.app.locations, isNotEmpty);
      o.close();
    });

    testWidgets('the connection at launch waits for it', (tester) async {
      final o = LinuxOpening(tester)..blocked();
      o.server.catalogueUnavailable = true;
      await o.open();
      await o.pass(const Duration(minutes: 1));
      o.expectNoCommand();
      o.server.catalogueUnavailable = false;
      await o.pass(const Duration(seconds: 31));
      o.expectOneConnection();
      o.close();
    });
  });
}
