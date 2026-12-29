// SPDX-License-Identifier: MPL-2.0
// What the window says of a refusal, for how long, and the way out it offers:
// the state of the traffic and the reason are both on screen, a protection is
// never lifted to connect again, and a text leaves with its cause.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_exit.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _killSwitch = 'v3|1|1|1|1';
const _withoutReconnection = 'v3|1|1|1|0';
const _partial = 'v3|0|1|1|1';
const _nothing = 'v3|0|0|0|1';
const _withoutAnything = 'v3|0|0|0|0';
const _blockedLabel = 'Trafic bloqué par le kill switch';
const _generic =
    'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';
const _interrupted =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
const _partialText =
    'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
const _preparing =
    'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';
const _minute = Duration(minutes: 1);

final _retry = find.byKey(const ValueKey('retry-under-kill-switch'));
final _primary = find.byKey(const ValueKey('connection-primary-action'));

extension on Element {
  String get said => (widget as Text).data!;
}

String _name(ApiException answer) => '${answer.statusCode} ${answer.errorCode}';

/// A window connected to Alpha, whose device the API does not move to Beta.
Future<LinuxOpening> _refusedChange(
  LinuxOpening Function(WidgetTester tester, {String security}) computer,
  WidgetTester tester,
) async {
  final o = computer(tester, security: _withoutReconnection);
  o.computer.enrolled('dev_1');
  o.server.refuses = (city) =>
      city == beta.id ? refusal(409, 'device_location_locked') : null;
  await o.show();
  await o.run(o.app.quickConnect());
  await o.run(o.app.prepareLocationChange(beta));
  await o.run(o.app.confirmPreparedLocationChange());
  await tester.pump();
  expect(o.app.vpnStatus, VpnStatus.connected);
  expect(find.textContaining('lié à l’emplacement'), findsOneWidget);
  return o;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  LinuxOpening computer(
    WidgetTester tester, {
    String protocol = 'wireguard',
    String security = _killSwitch,
    bool enrolled = true,
  }) {
    final o = LinuxOpening(
      tester,
      protocol: protocol,
      launch: false,
      enrolled: enrolled,
    );
    if (protocol == 'stealth') {
      o.service.stealthEngine = o.server.stealthOffered = true;
    }
    o.service.records['security_settings'] = security;
    return o;
  }

  void refuse(LinuxOpening o, ApiException answer) {
    // Stealth carries the WireGuard profile: its own request is refused.
    for (final request in [
      if (o.protocol != 'stealth') ...['register', 'attach wireguard'],
      'attach amneziawg',
      'stealth',
      'attach openvpn',
      'renew openvpn',
    ]) {
      o.server.refusals[request] = answer;
    }
  }

  Future<void> press(LinuxOpening o, Finder button) async {
    await o.tester.ensureVisible(button);
    await o.tester.tap(button);
    await o.pass(const Duration(seconds: 3));
  }

  /// The state, one reason and both ways out, whatever the refusal.
  void expectBlockedWithReason(LinuxOpening o, String reason) {
    expect(o.app.vpnStatus, VpnStatus.blocked);
    expect(find.text(_blockedLabel), findsOneWidget);
    expect(find.textContaining(reason), findsOneWidget);
    expect(find.text('Réessayer'), findsOneWidget);
    expect(
      find.descendant(of: _primary, matching: find.text('Déconnecter')),
      findsOneWidget,
    );
  }

  group('under the kill switch,', () {
    for (final (protocol, answer, reason) in [
      for (final protocol in [
        'wireguard',
        'amneziawg',
        'stealth',
        'openvpn',
      ]) ...[
        (
          protocol,
          refusal(403, 'email_verification_required'),
          'Confirmez votre adresse e-mail',
        ),
        (protocol, refusal(409, 'device_limit'), 'Limite atteinte.'),
        (protocol, refusal(409, 'server_full'), 'complet'),
        (
          protocol,
          refusal(429, 'rate_limited', 20),
          protocol == 'stealth' ? 'Trop de demandes' : 'Délai avant réessai',
        ),
        (protocol, refusal(500, 'server_error'), 'n’a pas pu être établie'),
        (protocol, refusal(503, 'node_unavailable'), 'momentanément'),
        (protocol, refusal(503, 'capacity_unavailable'), 'disponibilité'),
      ],
      (
        'wireguard',
        refusal(409, 'device_exists'),
        'déjà liée à un autre compte',
      ),
      (
        'wireguard',
        refusal(409, 'device_location_locked'),
        'lié à l’emplacement',
      ),
      (
        'amneziawg',
        refusal(409, 'amneziawg_profile_exists'),
        'ont été remplacées',
      ),
      ('openvpn', refusal(409, 'openvpn_operation_pending', 20), 'Réessayer'),
    ]) {
      testWidgets('$protocol, ${_name(answer)}: said, then retried', (
        tester,
      ) async {
        final o = computer(tester, protocol: protocol);
        refuse(o, answer);
        await o.show();
        await press(o, _primary);
        expect(o.connections, 0, reason: '${o.computer.events}');
        expectBlockedWithReason(o, reason);

        // Twenty seconds of readings change nothing, but the end of a wait
        // that the card counted down.
        await o.pass(const Duration(seconds: 25));
        final waits = answer.retryAfterSeconds != null && protocol != 'stealth';
        expectBlockedWithReason(o, waits ? _generic : reason);

        o.server.refusals.clear();
        await press(o, find.text('Réessayer'));
        o.expectOneConnection();
        expect(find.text(_blockedLabel), findsNothing);
        await o.hide();
      });
    }

    for (final answer in [
      refusal(409, 'server_full'),
      refusal(503, 'capacity_unavailable'),
      refusal(503, 'node_unavailable'),
    ]) {
      testWidgets('${_name(answer)}: another server connects', (tester) async {
        final o = computer(tester, enrolled: false);
        o.server.refuses = (city) => city == alpha.id ? answer : null;
        await o.show();
        await press(o, _primary);
        expect(o.app.deviceEnrollmentIssue, isNotNull);
        expect(_retry, findsOneWidget);

        await o.run(o.app.selectLocation(beta));
        // What was said of Alpha left with it, and the traffic is blocked.
        expect(o.app.deviceEnrollmentIssue, isNull);
        expectBlockedWithReason(o, _generic);
        await press(o, _retry);
        o.expectOneConnection();
        expect(o.app.tunnelLocationId, beta.id);
        await o.hide();
      });
    }

    testWidgets('a refusal of the account follows to another server', (
      tester,
    ) async {
      final o = computer(tester);
      refuse(o, refusal(403, 'email_verification_required'));
      await o.open();
      await o.run(o.app.quickConnect());
      await o.run(o.app.selectLocation(beta));
      expect(
        o.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.emailVerificationRequired,
      );
      o.close();
    });

    testWidgets('no access: said, paid, then connected', (tester) async {
      final o = computer(tester)..blocked();
      await o.show();
      o.server.subscribed = false;
      await press(o, _retry);
      // Refused before anything was prepared.
      expectBlockedWithReason(o, 'Le service demande un abonnement');
      o.expectNoCommand();

      o.server.subscribed = true;
      await o.run(o.app.refreshSubscription());
      expect(o.app.deviceEnrollmentIssue, isNull);
      expectBlockedWithReason(o, _generic);
      await press(o, _retry);
      o.expectOneConnection();
      await o.hide();
    });

    testWidgets('no engine for Stealth: said, then another try', (
      tester,
    ) async {
      final o = computer(tester, protocol: 'stealth')..blocked();
      o.service.stealthEngine = false;
      await o.show();
      await press(o, _retry);
      expectBlockedWithReason(o, 'Une mise à jour de FuzeVPN est nécessaire');
      o.expectNoCommand();
      await o.hide();
    });
  });

  group('the same reason with and without the kill switch:', () {
    for (final (protocol, answer) in [
      ('amneziawg', refusal(400, 'amneziawg_version_unsupported')),
      ('amneziawg', refusal(400, 'invalid_location')),
      ('amneziawg', refusal(400, 'invalid_ip_families')),
      (
        'amneziawg',
        const ApiException(
          statusCode: 502,
          errorCode: 'invalid_amneziawg_profile',
        ),
      ),
    ]) {
      testWidgets('$protocol, ${_name(answer)}', (tester) async {
        final said = <String, String?>{};
        for (final security in [_nothing, _killSwitch]) {
          final o = computer(tester, protocol: protocol, security: security);
          refuse(o, answer);
          await o.open();
          await o.run(o.app.quickConnect());
          expect(o.app.deviceEnrollmentIssue, isNull);
          expect(
            o.app.vpnStatus,
            security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          said[security] = o.app.errorMessage;
          o.close();
        }
        expect(said[_nothing], isNotNull);
        expect(said[_killSwitch], said[_nothing]);
      });
    }

    for (final code in ['permission_denied', 'invalid_configuration']) {
      testWidgets('the service answers $code', (tester) async {
        final said = <String?>[];
        for (final security in [_nothing, _killSwitch]) {
          final o = computer(tester, security: security);
          await o.open();
          o.service.failures['connect'] = code;
          await o.run(o.app.quickConnect());
          said.add(o.app.errorMessage);
          o.close();
        }
        expect(said.first, isNotNull);
        expect(said.last, said.first);
      });
    }
  });

  // Nobody asked for the attempt, but its reason is as useful.
  group('an automatic reconnection says why it failed, as a connection:', () {
    void lose(LinuxOpening o, {bool resumable = false}) => o.service
      ..tunnel = null
      ..transport = null
      ..phase = 'prepared'
      ..resumable = resumable;

    for (final (protocol, method, code) in [
      ('wireguard', 'connect', 'permission_denied'),
      ('wireguard', 'connect', 'captive_portal_suspected'),
      ('wireguard', 'connect', 'network_unavailable'),
      ('wireguard', 'prepareConnection', 'permission_denied'),
      ('openvpn', 'importAndConnect', 'openvpn_tls_handshake_failed'),
      ('openvpn', 'importAndConnect', 'openvpn_dns_configuration_failed'),
    ]) {
      for (final security in [
        // Nothing to prepare without a protection.
        if (method != 'prepareConnection') _nothing,
        _killSwitch,
      ]) {
        testWidgets('$method, $code, $security', (tester) async {
          final said = <String?>[];
          for (final automatic in [false, true]) {
            final o = computer(tester, protocol: protocol, security: security);
            await o.open();
            if (automatic) await o.run(o.app.quickConnect());
            o.service.failures[method] = code;
            if (automatic) {
              lose(o);
              await o.announce(ServiceTunnelEvent.reconcile);
              await o.pass(const Duration(seconds: 5));
            } else {
              // Refused before anything blocks the traffic otherwise.
              if (method == 'prepareConnection') o.blocked();
              await o.run(o.app.quickConnect());
            }
            expect(o.app.deviceEnrollmentIssue, isNull);
            expect(
              o.app.vpnStatus,
              security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
            );
            said.add(o.app.errorMessage);
            o.close();
          }
          expect(said.first, isNotNull);
          expect(said.last, said.first);
        });
      }
    }

    // The service only brings the former tunnel back.
    for (final (protocol, method, code, announces) in [
      ('wireguard', 'connect', 'permission_denied', false),
      ('openvpn', 'importAndConnect', 'openvpn_tls_handshake_failed', false),
      ('openvpn', 'importAndConnect', 'openvpn_tls_handshake_failed', true),
    ]) {
      testWidgets('reconnect, $code, announces=$announces', (tester) async {
        final said = <String?>[];
        for (final automatic in [false, true]) {
          final o = computer(tester, protocol: protocol);
          o.service.announces = announces;
          await o.open();
          if (automatic) await o.run(o.app.quickConnect());
          o.service.failures
            ..[method] = code
            ..['reconnect'] = code;
          if (automatic) {
            o.server.onRequest = (_) => throw unanswered;
            lose(o, resumable: true);
            await o.announce(ServiceTunnelEvent.reconcile);
            await o.pass(const Duration(seconds: 8));
            expect(o.resumptions, greaterThan(0));
          } else {
            await o.run(o.app.quickConnect());
          }
          expect(o.app.vpnStatus, VpnStatus.blocked);
          said.add(o.app.errorMessage);
          o.close();
        }
        expect(said.first, isNotNull);
        expect(said.last, said.first);
      });
    }

    testWidgets('an unreadable list of devices', (tester) async {
      final said = <String?>[];
      for (final security in [_nothing, _killSwitch]) {
        final o = computer(tester, security: security);
        await o.open();
        await o.run(o.app.quickConnect());
        o.server.listUnavailable = true;
        lose(o);
        // The command may have moved the device meanwhile.
        o.service.preparing = true;
        await o.announce(ServiceTunnelEvent.reconcile);
        o.service.preparing = false;
        await o.announce(ServiceTunnelEvent.reconcile);
        await o.pass(const Duration(seconds: 30));
        said.add(o.app.errorMessage);
        o.close();
      }
      expect(said.first, isNotNull);
      expect(said.last, said.first);
    });
  });

  // The certificate was renewed: only the connection failed.
  group('after an OpenVPN renewal, the reason of a connection:', () {
    for (final code in [
      'captive_portal_suspected',
      'clock_unsynchronized',
      'network_unavailable',
      'permission_denied',
      'openvpn_dns_configuration_failed',
    ]) {
      for (final security in [_nothing, _killSwitch]) {
        testWidgets('$code, $security', (tester) async {
          final said = <String?>[];
          for (final renewed in [false, true]) {
            final o = computer(tester, protocol: 'openvpn', security: security);
            await o.open();
            if (renewed) await o.run(o.app.quickConnect());
            o.service.failures['importAndConnect'] = code;
            o.service.failures['connect'] = code;
            await o.run(
              renewed ? o.app.renewOpenVpnProfile() : o.app.quickConnect(),
            );
            expect(o.app.deviceEnrollmentIssue, isNull);
            expect(
              o.app.vpnStatus,
              security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
            );
            said.add(o.app.errorMessage);
            o.close();
          }
          expect(said.first, isNotNull);
          expect(said.last, said.first);
        });
      }
    }
  });

  group('an announced wait', () {
    final wait = find.textContaining('Délai avant réessai');
    int seconds() => int.parse(
      RegExp(r': (\d+) s').firstMatch(wait.evaluate().single.said)!.group(1)!,
    );

    for (final (protocol, answer) in [
      ('wireguard', refusal(429, 'rate_limited', 20)),
      ('amneziawg', refusal(503, 'node_unavailable', 20)),
      ('wireguard', refusal(503, 'ipv6_unavailable', 20)),
      ('openvpn', refusal(409, 'openvpn_operation_pending', 20)),
      ('openvpn', refusal(429, 'rate_limited', 20)),
    ]) {
      for (final (security, status, left) in [
        (_killSwitch, VpnStatus.blocked, _generic),
        (_partial, VpnStatus.disconnected, null),
        (_nothing, VpnStatus.disconnected, null),
      ]) {
        testWidgets('is counted down, then leaves, $protocol, '
            '${_name(answer)}, $security', (tester) async {
          final o = computer(tester, protocol: protocol, security: security);
          refuse(o, answer);
          await o.show();
          await press(o, _primary);
          final title = o.app.deviceEnrollmentIssue!.title;
          final start = seconds();
          expect(start, inInclusiveRange(15, 20));
          for (var left = start - 1; left > 0; left--) {
            await o.pass(const Duration(seconds: 1));
            expect(seconds(), left);
          }

          await o.pass(const Duration(seconds: 1));
          expect(wait, findsNothing);
          expect(find.text(title), findsNothing);
          expect(o.app.deviceEnrollmentIssue, isNull);
          expect(o.app.vpnStatus, status);
          expect(o.app.errorMessage, left);

          o.server.refusals.clear();
          await press(o, security == _killSwitch ? _retry : _primary);
          expect(o.app.vpnStatus, VpnStatus.connected);
          await o.hide();
        });
      }
    }

    testWidgets('ends while the computer sleeps', (tester) async {
      final o = computer(tester);
      refuse(o, refusal(429, 'rate_limited', 300));
      await o.show();
      await press(o, _primary);
      expect(seconds(), greaterThan(290));
      o.computer.now = o.computer.now.add(_minute * 10);
      await o.pass(const Duration(seconds: 1));
      expect(wait, findsNothing);
      expect(o.app.errorMessage, _generic);
      await o.hide();
    });

    testWidgets('ends while the window is hidden', (tester) async {
      final o = computer(tester);
      refuse(o, refusal(429, 'rate_limited', 20));
      await o.show();
      await press(o, _primary);
      final lifecycle = tester.binding.handleAppLifecycleStateChanged;
      lifecycle(AppLifecycleState.inactive);
      lifecycle(AppLifecycleState.hidden);
      await o.pass(const Duration(seconds: 25));
      expect(o.app.deviceEnrollmentIssue, isNull);
      lifecycle(AppLifecycleState.inactive);
      lifecycle(AppLifecycleState.resumed);
      await o.pass(const Duration(seconds: 1));
      expect(wait, findsNothing);
      expectBlockedWithReason(o, _generic);
      await o.hide();
    });

    testWidgets('of no time is not announced', (tester) async {
      final o = computer(tester);
      refuse(o, refusal(429, 'rate_limited', 0));
      await o.show();
      await press(o, _primary);
      expectBlockedWithReason(o, 'Réessayez dans quelques instants.');
      expect(wait, findsNothing);
      await o.hide();
    });

    testWidgets('stops the change of server until its end', (tester) async {
      final o = computer(tester);
      await o.show();
      await press(o, _primary);
      o.server.refuses = (city) =>
          city == beta.id ? refusal(429, 'rate_limited', 40) : null;
      // The second one is not asked: the server said how long to wait.
      for (var change = 0; change < 2; change++) {
        await o.run(o.app.prepareLocationChange(beta));
        await o.run(o.app.confirmPreparedLocationChange());
        await tester.pump();
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(wait, change == 0 ? findsNothing : findsOneWidget);
      }
      final start = seconds();
      await o.pass(const Duration(seconds: 5));
      expect(seconds(), start - 5);
      await o.pass(const Duration(seconds: 40));
      expect(wait, findsNothing);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.errorMessage, isNull);
      await o.hide();
    });
  });

  // « Déconnecter » is only there while something is left to disconnect.
  group('an advice that can be followed:', () {
    const disconnect = 'Déconnectez le VPN';
    final stop = find.text('Déconnecter');

    for (final (code, reason, advice) in [
      ('captive_portal_suspected', null, 'Connectez-vous sur cette page'),
      ('clock_unsynchronized', null, 'Corrigez la date et l’heure'),
      ('invalid_configuration', 'excluded_range', 'Retirez cette plage'),
    ]) {
      for (final security in [_killSwitch, _partial, _nothing]) {
        testWidgets('a connection fails, ${reason ?? code}, $security', (
          tester,
        ) async {
          final o = computer(tester, security: security);
          o.service.failures['connect'] = code;
          if (reason != null) o.service.reasons['connect'] = reason;
          await o.show();
          await press(o, _primary);
          final retained = security == _killSwitch;
          expect(o.app.requiresExplicitDisconnect, retained);
          expect(stop, retained ? findsOneWidget : findsNothing);
          expect(
            find.textContaining(disconnect),
            retained ? findsOneWidget : findsNothing,
          );
          expect(
            find.textContaining(advice),
            retained ? findsNothing : findsOneWidget,
          );
          await o.hide();
        });
      }
    }

    for (final security in [_killSwitch, _nothing]) {
      testWidgets('the account cannot be checked at the opening, $security', (
        tester,
      ) async {
        final o = computer(tester, security: security);
        o.server.outOfReach = () => true;
        o.service.network = 'captivePortal';
        final retained = security == _killSwitch;
        if (retained) o.blocked();
        await o.show();
        await o.pass(const Duration(seconds: 20));

        void expectAdvice({required bool retained}) {
          expect(stop, retained ? findsOneWidget : findsNothing);
          expect(
            find.textContaining(disconnect),
            retained ? findsOneWidget : findsNothing,
          );
          expect(
            find.textContaining('Connectez-vous sur cette page, puis'),
            retained ? findsNothing : findsOneWidget,
          );
        }

        expectAdvice(retained: retained);
        if (retained) {
          // The notice stays, and its first step is done.
          await o.run(o.app.disconnectVpn());
          await tester.pump();
          expectAdvice(retained: false);
          // `fuzevpn connect` prepares a protection.
          o.preparedElsewhere();
          await o.announce(ServiceTunnelEvent.reconcile);
          await tester.pump();
          expectAdvice(retained: true);
        }
        await o.hide();
      });
    }

    testWidgets('what the account did not answer', (tester) async {
      final o = computer(tester);
      await o.open();
      o.server.refusals['list'] = unanswered;
      o.server.refusals['subscription'] = unanswered;
      o.server.refusals['ad blocker'] = unanswered;
      o.service.network = 'captivePortal';
      await o.run(o.app.refreshDevices());
      await o.run(o.app.refreshSubscription());
      await o.run(o.app.refreshDnsFilter());
      Iterable<String?> said() => [
        o.app.deviceErrorMessage,
        o.app.subscriptionErrorMessage,
        o.app.dnsFilterErrorMessage,
      ];
      expect(said(), everyElement(isNot(contains(disconnect))));
      expect(said(), everyElement(contains('page de connexion')));
      o.preparedElsewhere();
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(o.app.requiresExplicitDisconnect, isTrue);
      expect(said(), everyElement(contains(disconnect)));
      o.close();
    });
  });

  group('without the Internet, then with it:', () {
    const offline = 'Aucune connexion Internet';

    for (final (security, status, left) in [
      (_killSwitch, VpnStatus.blocked, _generic),
      (_withoutReconnection, VpnStatus.blocked, _generic),
      (_partial, VpnStatus.error, _partialText),
      (_nothing, VpnStatus.disconnected, null),
    ]) {
      for (final event in WindowsConnectivityEvent.values) {
        testWidgets('the text leaves once, $security, ${event.name}', (
          tester,
        ) async {
          final o = computer(tester, security: security);
          final protected = security != _nothing;
          if (protected) o.blocked();
          await o.show();
          var asked = 0;
          o.service
            ..network = 'offline'
            ..failures['connect'] = 'network_unavailable'
            ..onCall = (method) {
              if (method == 'connectivity') asked++;
            };
          await press(o, protected ? _retry : _primary);
          expect(o.app.errorMessage, contains(offline));
          expect(find.textContaining(offline), findsOneWidget);

          for (final state in ['offline', 'noAnswer']) {
            o.service.network = state;
            await o.computer.connectivity(o.app, event);
            await tester.pump();
            expect(find.textContaining(offline), findsOneWidget, reason: state);
          }

          o.service.network = 'online';
          asked = 0;
          await o.computer.connectivity(o.app, event);
          await tester.pump();
          expect(asked, 1);
          expect(find.textContaining(offline), findsNothing);
          expect(o.app.vpnStatus, status);
          expect(o.app.errorMessage, left);
          await o.hide();
        });
      }
    }

    testWidgets('it does not come back behind a connection of the command', (
      tester,
    ) async {
      final o = computer(tester, security: _withoutReconnection);
      await o.open();
      o.service
        ..network = 'offline'
        ..failures['connect'] = 'network_unavailable';
      await o.run(o.app.quickConnect());
      expect(o.app.errorMessage, contains(offline));
      o.preparedElsewhere();
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(o.app.errorMessage, _preparing);
      o.service.network = 'online';
      await o.events();
      o.service.preparing = false;
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, isNot(contains(offline)));
      expect(o.app.errorMessage, isNotNull);
      o.close();
    });

    testWidgets('a change of server that could not start', (tester) async {
      final o = computer(
        tester,
        protocol: 'openvpn',
        security: _withoutReconnection,
      );
      await o.show();
      await press(o, _primary);
      o.service.network = 'offline';
      o.server.refusals['migrate'] = unanswered;
      await o.run(o.app.prepareLocationChange(beta));
      await o.run(o.app.confirmPreparedLocationChange());
      await tester.pump();
      expect(find.textContaining(offline), findsWidgets);
      o.service.network = 'online';
      await o.computer.networkReturns(o.app);
      await tester.pump();
      expect(find.textContaining(offline), findsNothing);
      expect(o.app.errorMessage, _generic);
      await o.hide();
    });

    testWidgets('the account, the ad blocker and the devices are read again', (
      tester,
    ) async {
      final o = computer(tester, security: _nothing);
      await o.open();
      o.service.network = 'offline';
      for (final request in ['subscription', 'ad blocker', 'revoke']) {
        o.server.refusals[request] = unanswered;
      }
      await o.run(o.app.refreshSubscription());
      await o.run(o.app.refreshDnsFilter());
      await o.run(o.app.revokeDevice(o.app.devices.single));
      List<String?> said() => [
        o.app.subscriptionErrorMessage,
        o.app.dnsFilterErrorMessage,
        o.app.deviceErrorMessage,
      ];
      expect(said(), everyElement(contains(offline)));
      o.service.network = 'online';
      o.server.refusals.clear();
      await o.computer.networkReturns(o.app);
      expect(said(), everyElement(isNull));
      o.close();
    });
  });

  group('a service that could not answer, then does:', () {
    for (final security in [_killSwitch, _partial, _nothing]) {
      for (final (name, text) in [
        ('down', 'Le service FuzeVPN ne répond pas.'),
        ('service_stopping', 'redémarre ou est occupé'),
        ('broker_busy', 'redémarre ou est occupé'),
      ]) {
        for (final announced in [true, false]) {
          testWidgets('the text leaves, $name, $security, '
              'announced=$announced', (tester) async {
            final o = computer(tester, security: security);
            if (security != _nothing) o.blocked();
            await o.show();
            if (name == 'down') {
              o.service.down = true;
            } else {
              for (final method in ['prepareConnection', 'connect']) {
                o.service.failures[method] = name;
              }
            }
            await press(o, _retry.evaluate().isEmpty ? _primary : _retry);
            expect(find.textContaining(text), findsOneWidget);

            o.service
              ..down = false
              ..failures.clear()
              ..stopped = false;
            if (announced) {
              o.service.restarted();
              await o.announce(ServiceTunnelEvent.restarted);
            }
            await o.pass(_minute * 1.5);
            expect(find.textContaining(text), findsNothing);
            expect(o.app.vpnStatus, switch (security) {
              _killSwitch => VpnStatus.blocked,
              _partial => VpnStatus.error,
              _ => VpnStatus.disconnected,
            });
            if (security == _nothing) expect(o.app.errorMessage, isNull);
            await press(o, _retry.evaluate().isEmpty ? _primary : _retry);
            expect(o.app.vpnStatus, VpnStatus.connected);
            expect(o.app.errorMessage, isNull);
            await o.hide();
          });
        }
      }
    }
  });

  group('a new attempt', () {
    for (final security in [_nothing, _killSwitch]) {
      testWidgets('says its own failure, not the former one, $security', (
        tester,
      ) async {
        final o = computer(tester, security: security);
        refuse(o, refusal(500, 'server_error'));
        await o.show();
        await press(o, _primary);
        await o.pass(const Duration(seconds: 5));
        expect(find.textContaining('n’a pas pu être établie'), findsOneWidget);

        // Without the kill switch nothing is prepared before the connection.
        o.server.refusals.clear();
        o.service.failures['prepareConnection'] = 'permission_denied';
        o.service.failures['connect'] = 'permission_denied';
        await press(
          o,
          security == _killSwitch ? find.text('Réessayer') : _primary,
        );
        expect(o.app.deviceEnrollmentIssue, isNull);
        expect(find.textContaining('n’est pas autorisé'), findsOneWidget);
        await o.hide();
      });
    }
  });

  group('a solved refusal leaves with its state:', () {
    for (final security in [_nothing, _killSwitch]) {
      testWidgets('a place is free, $security', (tester) async {
        final o = computer(tester, security: security);
        refuse(o, refusal(409, 'device_limit'));
        await o.open();
        final app = o.app;
        await o.run(app.quickConnect());
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.deviceLimit,
        );
        o.server.refusals.clear();
        await o.run(app.refreshDevices());
        expect(app.deviceEnrollmentIssue, isNull);
        expect(
          app.vpnStatus,
          security == _killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
        );
        expect(app.errorMessage, security == _killSwitch ? _generic : isNull);
        o.close();
      });
    }

    testWidgets('another server, nothing in place', (tester) async {
      final o = computer(tester, security: _nothing);
      refuse(o, refusal(409, 'server_full'));
      await o.open();
      await o.run(o.app.quickConnect());
      expect(o.app.vpnStatus, VpnStatus.error);
      await o.run(o.app.selectLocation(beta));
      expect(o.app.deviceEnrollmentIssue, isNull);
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });

    testWidgets('another server chosen by the command', (tester) async {
      final o = computer(tester, security: _nothing);
      refuse(o, refusal(409, 'server_full'));
      await o.open();
      await o.run(o.app.quickConnect());
      o.service.records['selected_location'] = beta.id;
      await o.computer.choicesChanged(o.app);
      expect(o.app.selectedLocation?.id, beta.id);
      expect(o.app.deviceEnrollmentIssue, isNull);
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });

    // The server refuses the protocol, or its entry in the list does not
    // offer it: there is no card, only a text.
    for (final (protocol, answer, security, text) in [
      for (final security in [_nothing, _killSwitch])
        (
          'amneziawg',
          refusal(400, 'invalid_location'),
          security,
          'Ce protocole n’est pas disponible sur cet emplacement.',
        ),
      (
        'openvpn',
        null,
        _nothing,
        'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.',
      ),
      for (final security in [_partial, _killSwitch])
        (
          'openvpn',
          null,
          security,
          'OpenVPN n’est pas encore disponible sur cet emplacement.',
        ),
    ]) {
      testWidgets('$protocol is not offered there, $security', (tester) async {
        final o = computer(tester, protocol: protocol, security: security);
        // Under a protection in place, the connection is asked for again.
        final retries = answer == null && security != _nothing;
        if (retries) o.blocked();
        if (answer == null) {
          o.server.withoutOpenVpn.add(alpha.id);
        } else {
          refuse(o, answer);
        }
        await o.open();
        final app = o.app;
        await o.run(retries ? app.retryConnection() : app.quickConnect());
        final state = app.vpnStatus;
        expect(app.errorMessage, text);

        // The same server again: nothing changed.
        await o.run(app.selectLocation(alpha));
        expect(app.errorMessage, text);

        await o.run(app.selectLocation(beta));
        final (left, shown) = switch (security) {
          _killSwitch => (VpnStatus.blocked, _generic),
          _partial => (VpnStatus.error, _partialText),
          _ => (VpnStatus.disconnected, null),
        };
        if (security != _nothing) expect(state, left);
        expect(app.vpnStatus, left);
        expect(app.errorMessage, shown);
        o.close();
      });
    }

    for (final (key, value) in [
      ('selected_location', beta.id),
      ('vpn_protocol', 'wireguard'),
    ]) {
      testWidgets('a text about a protocol there, then the command changes '
          '$key', (tester) async {
        final o = computer(tester, protocol: 'amneziawg', security: _nothing);
        refuse(o, refusal(400, 'invalid_location'));
        await o.open();
        await o.run(o.app.quickConnect());
        expect(o.app.errorMessage, isNotNull);
        o.service.records[key] = value;
        await o.computer.choicesChanged(o.app);
        expect(o.app.errorMessage, isNull);
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        o.close();
      });
    }

    for (final (protocol, answer, other, elsewhere) in [
      (
        'openvpn',
        refusal(409, 'openvpn_profile_revoked'),
        VpnProtocolPreference.wireGuard,
        false,
      ),
      (
        'openvpn',
        refusal(409, 'openvpn_profile_revoked'),
        VpnProtocolPreference.wireGuard,
        true,
      ),
      (
        'wireguard',
        refusal(429, 'rate_limited', 30),
        VpnProtocolPreference.openVpn,
        false,
      ),
      (
        'wireguard',
        refusal(409, 'device_exists'),
        VpnProtocolPreference.openVpn,
        false,
      ),
    ]) {
      testWidgets('${_name(answer)} of $protocol, then another protocol, '
          'elsewhere=$elsewhere', (tester) async {
        final o = computer(tester, protocol: protocol, security: _nothing);
        refuse(o, answer);
        await o.open();
        await o.run(o.app.quickConnect());
        expect(o.app.deviceEnrollmentIssue, isNotNull);
        expect(o.app.vpnStatus, VpnStatus.error);
        if (elsewhere) {
          o.service.records['vpn_protocol'] = other.name.toLowerCase();
          await o.computer.choicesChanged(o.app);
        } else {
          await o.run(o.app.setProtocolPreference(other));
        }
        expect(o.app.protocolPreference, other);
        expect(o.app.deviceEnrollmentIssue, isNull);
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        o.close();
      });
    }

    testWidgets('an unreadable key, then another protocol', (tester) async {
      final o = computer(tester, security: _nothing);
      await o.open();
      o.service.failures['getOrCreatePublicKey'] = 'key_unavailable';
      await o.run(o.app.quickConnect());
      expect(
        o.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.localIdentityUnavailable,
      );
      await o.run(o.app.setProtocolPreference(VpnProtocolPreference.openVpn));
      expect(o.app.deviceEnrollmentIssue, isNull);
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      o.close();
    });

    testWidgets('the account has nothing to do with the protocol', (
      tester,
    ) async {
      final o = computer(tester, security: _nothing);
      refuse(o, refusal(403, 'email_verification_required'));
      await o.open();
      await o.run(o.app.quickConnect());
      await o.run(o.app.setProtocolPreference(VpnProtocolPreference.openVpn));
      expect(
        o.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.emailVerificationRequired,
      );
      expect(o.app.vpnStatus, VpnStatus.error);
      o.close();
    });
  });

  group('a tunnel opened by the command', () {
    for (final (protocol, answer) in [
      ('openvpn', refusal(409, 'openvpn_profile_revoked')),
      ('wireguard', refusal(409, 'device_limit')),
      ('wireguard', refusal(500, 'server_error')),
    ]) {
      testWidgets('ends the refusal ${_name(answer)}, then only the '
          'interruption is said', (tester) async {
        final o = computer(tester, protocol: protocol);
        refuse(o, answer);
        await o.open();
        await o.run(o.app.quickConnect());
        expect(o.app.deviceEnrollmentIssue, isNotNull);

        o.service.connected(o.channel);
        await o.announce(ServiceTunnelEvent.connectedElsewhere);
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(o.app.deviceEnrollmentIssue, isNull);
        expect(o.app.errorMessage, isNull);

        o.service
          ..tunnel = null
          ..phase = 'prepared';
        await o.announce(ServiceTunnelEvent.reconcile);
        expect(o.app.vpnStatus, VpnStatus.blocked);
        expect(o.app.errorMessage, _interrupted);
        expect(o.app.canRetryConnection, isTrue);
        o.close();
      });
    }

    for (final security in [_nothing, _partial]) {
      for (final (protocol, answer) in [
        ('openvpn', refusal(409, 'openvpn_profile_revoked')),
        ('wireguard', refusal(500, 'server_error')),
      ]) {
        testWidgets('ends the refusal ${_name(answer)} although it was '
            'prepared first, $security', (tester) async {
          final o = computer(tester, protocol: protocol, security: security);
          refuse(o, answer);
          await o.open();
          await o.run(o.app.quickConnect());
          expect(o.app.deviceEnrollmentIssue, isNotNull);

          o.preparedElsewhere();
          await o.announce(ServiceTunnelEvent.reconcile);
          expect(o.app.vpnStatus, VpnStatus.disconnected);
          o.service
            ..preparing = false
            ..connected(o.channel);
          await o.announce(ServiceTunnelEvent.connectedElsewhere);
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.deviceEnrollmentIssue, isNull);
          expect(o.app.errorMessage, isNull);
          o.close();
        });
      }
    }

    testWidgets('ends the text of an interruption seen by the readings', (
      tester,
    ) async {
      final o = computer(tester, security: _withoutReconnection);
      await o.open();
      await o.run(o.app.quickConnect());
      o.service
        ..tunnel = null
        ..phase = 'prepared';
      await o.run(o.app.checkTunnelHealthNow());
      await o.run(o.app.checkTunnelHealthNow());
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, _interrupted);
      o.service.connected('wireguard');
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.errorMessage, isNull);
      o.close();
    });

    testWidgets('then stopped by it: nothing of the refusal is left', (
      tester,
    ) async {
      final o = computer(tester);
      refuse(o, refusal(500, 'server_error'));
      await o.open();
      await o.run(o.app.quickConnect());
      expect(o.app.vpnStatus, VpnStatus.blocked);
      o.service.protection = null;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.deviceEnrollmentIssue, isNull);
      expect(o.app.errorMessage, isNull);
      o.close();
    });
  });

  group('without the kill switch, what still gets through is said', () {
    for (final (answer, title) in [
      (refusal(401, 'unauthorized'), 'Session expirée'),
      (refusal(403, 'subscription_required'), 'Abonnement requis'),
      (refusal(409, 'device_limit'), 'Limite atteinte.'),
    ]) {
      testWidgets('beside the card ${_name(answer)}', (tester) async {
        // The protections of an earlier tunnel are still in place.
        final o = computer(tester, security: _partial)..blocked();
        await o.show();
        expect(find.text(_partialText), findsOneWidget);
        refuse(o, answer);
        await press(o, _retry);
        expect(o.app.vpnStatus, VpnStatus.error);
        expect(o.app.deviceEnrollmentIssue, isNotNull);
        expect(find.textContaining(title), findsWidgets);
        expect(find.text(_partialText), findsOneWidget);
        await o.hide();
      });
    }

    testWidgets('and a full block needs no such text', (tester) async {
      final o = computer(tester);
      refuse(o, refusal(409, 'device_limit'));
      await o.show();
      await press(o, _primary);
      expect(o.app.deviceEnrollmentIssue, isNotNull);
      expect(find.textContaining(_partialText), findsNothing);
      await o.hide();
    });

    testWidgets('and nothing invites to connect during a preparation', (
      tester,
    ) async {
      const invitation = 'Choisissez un emplacement et activez le VPN.';
      final o = computer(tester, security: _partial);
      await o.show();
      expect(find.text(invitation), findsOneWidget);
      o.preparedElsewhere();
      await o.announce(ServiceTunnelEvent.reconcile);
      await o.pass(const Duration(seconds: 2));
      expect(o.app.connectionPreparedElsewhere, isTrue);
      expect(find.text(invitation), findsNothing);
      await o.hide();
    });
  });

  group('a kill switch for the listed addresses only', () {
    const full = 'Le kill switch empêche toute fuite';

    Future<void> leaves(LinuxOpening o) async {
      final closing = requestAppExit(
        o.tester.element(find.byType(Scaffold).first),
        o.app,
      );
      await o.pass(const Duration(seconds: 1));
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.textContaining(full), findsNothing);
      expect(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text(_partialText),
        ),
        findsOneWidget,
      );
      await o.tester.tap(find.text('Annuler'));
      await o.pass(const Duration(seconds: 1));
      await closing;
    }

    for (final security in [_killSwitch, _partial]) {
      testWidgets('leaves the rest open, and it is said, $security', (
        tester,
      ) async {
        final o = computer(tester, security: security)..blocked();
        o.service.splitTunnel = 'include';
        await o.show();
        expect(o.app.vpnStatus, VpnStatus.error);
        expect(find.text(_blockedLabel), findsNothing);
        expect(find.text(_partialText), findsOneWidget);
        expect(_retry, findsOneWidget);
        await leaves(o);

        // The state is no failure while the command prepares its connection.
        o.service.preparing = true;
        await o.announce(ServiceTunnelEvent.reconcile);
        await tester.pump();
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        await leaves(o);

        o.service.preparing = false;
        await o.announce(ServiceTunnelEvent.reconcile);
        await press(o, _retry);
        o.expectOneConnection();
        await o.hide();
      });
    }

    testWidgets('and an exclusion still blocks everything', (tester) async {
      final o = computer(tester)..blocked();
      o.service.splitTunnel = 'exclude';
      await o.show();
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(find.text(_blockedLabel), findsOneWidget);
      await o.hide();
    });

    testWidgets('and a wait for an OpenVPN profile promises no more', (
      tester,
    ) async {
      final o = computer(tester, protocol: 'openvpn')..blocked();
      o.service
        ..splitTunnel = 'include'
        ..records['split_tunnel_settings'] =
            '{"v":1,"enabled":true,'
            '"mode":"include","exclude":[],"include":["10.1.0.0/16"],'
            '"lan":false}';
      o.server.refusals['attach openvpn'] = refusal(
        409,
        'openvpn_operation_pending',
        5,
      );
      await o.show();
      final said = <String?>{};
      o.app.addListener(() => said.add(o.app.errorMessage));
      final connecting = o.app.retryConnection();
      await o.pass(const Duration(seconds: 3));
      expect(o.computer.events, contains('attach openvpn'));
      expect(said.whereType<String>(), isNot(contains(contains(full))));
      expect(
        said.whereType<String>().where((text) => text.contains('kill switch')),
        isEmpty,
      );
      o.server.refusals.clear();
      await o.run(connecting);
      await o.hide();
    });
  });

  group('what the service does is said,', () {
    for (final (reason, text) in [
      ('serverSilent', 'Le serveur VPN ne répond plus.'),
      ('interfaceLost', 'Le service rétablit la connexion VPN.'),
      (
        'replaced',
        'Une autre connexion a été préparée. La précédente ne laisse plus passer le trafic.',
      ),
    ]) {
      for (final security in [_killSwitch, _partial]) {
        testWidgets('$reason, $security, with both ways out', (tester) async {
          final o = computer(tester, security: security);
          await o.show();
          await press(o, _primary);
          expect(o.app.vpnStatus, VpnStatus.connected);
          o.service.reason = reason;
          await o.announce(ServiceTunnelEvent.reconcile);
          await tester.pump();
          expect(
            o.app.errorMessage,
            security == _killSwitch ? text : '$text\n$_partialText',
          );
          expect(find.textContaining(text), findsOneWidget);
          expect(
            find.text(_blockedLabel),
            security == _killSwitch ? findsOneWidget : findsNothing,
          );
          expect(_retry, findsOneWidget);
          expect(
            find.descendant(of: _primary, matching: find.text('Déconnecter')),
            findsOneWidget,
          );
          // It works again: the text leaves with its cause.
          o.service.reason = null;
          await o.pass(const Duration(seconds: 25));
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.errorMessage, isNull);
          expect(_retry, findsNothing);
          await o.hide();
        });
      }
    }

    // Every protection is off: the tunnel that carries nothing is all that is
    // left to stop.
    for (final announced in [true, false]) {
      for (final retries in [true, false]) {
        testWidgets('a replaced tunnel without any protection, '
            'announced=$announced, then ${retries ? 'Retry' : 'Disconnect'}', (
          tester,
        ) async {
          const text =
              'Une autre connexion a été préparée. La précédente ne laisse plus passer le trafic.';
          final o = computer(tester, security: _withoutAnything);
          await o.show();
          await press(o, _primary);
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.service.protection, isNull);
          o.service.reason = 'replaced';
          if (announced) {
            await o.announce(ServiceTunnelEvent.reconcile);
            await tester.pump();
          } else {
            await o.pass(const Duration(seconds: 12));
          }
          Future<void> expectBothWaysOut() async {
            expect(o.app.vpnStatus, VpnStatus.error);
            expect(o.app.errorMessage, text);
            expect(find.text(text), findsWidgets);
            expect(find.text('Non protégé'), findsNothing);
            expect(find.textContaining('protections partielles'), findsNothing);
            expect(_retry, findsOneWidget);
            expect(
              find.descendant(of: _primary, matching: find.text('Déconnecter')),
              findsOneWidget,
            );
          }

          await expectBothWaysOut();
          await o.pass(_minute);
          await expectBothWaysOut();
          o.computer.events.clear();
          if (retries) {
            await press(o, _retry);
            o.expectOneConnection();
          } else {
            await press(o, _primary);
            expect(o.stops, 1);
            expect(o.app.vpnStatus, VpnStatus.disconnected);
            expect(o.app.errorMessage, isNull);
          }
          expect(_retry, findsNothing);
          await o.hide();
        });
      }
    }

    for (final security in [_killSwitch, _partial]) {
      testWidgets('another VPN takes the traffic, then stops, $security', (
        tester,
      ) async {
        const repaired = 'Le service rétablit la connexion VPN.';
        const taken =
            'Un autre VPN ou programme prend le trafic de cet ordinateur. Arrêtez-le : la connexion reprendra seule.';
        final o = computer(tester, security: security);
        await o.show();
        await press(o, _primary);
        expect(o.app.vpnStatus, VpnStatus.connected);
        o.computer.events.clear();
        Future<void> expectSaid(String text) async {
          expect(
            o.app.errorMessage,
            security == _killSwitch ? text : '$text\n$_partialText',
          );
          expect(find.textContaining(text), findsOneWidget);
          expect(_retry, findsOneWidget);
          expect(
            find.descendant(of: _primary, matching: find.text('Déconnecter')),
            findsOneWidget,
          );
        }

        o.service
          ..reason = 'interfaceLost'
          ..detoured = true;
        await o.announce(ServiceTunnelEvent.reconcile);
        await tester.pump();
        await expectSaid(taken);
        // The service repairs nothing, and only the user can stop the other
        // program: nothing is tried meanwhile.
        await o.pass(_minute * 3);
        await expectSaid(taken);
        o.expectNoCommand();

        // Something is really missing now, and no announcement came.
        o.service.detoured = false;
        await o.pass(const Duration(seconds: 25));
        await expectSaid(repaired);
        o.service.detoured = true;
        await o.pass(const Duration(seconds: 25));
        await expectSaid(taken);

        o.service
          ..reason = null
          ..detoured = false;
        await o.pass(const Duration(seconds: 25));
        expect(o.app.vpnStatus, VpnStatus.connected);
        expect(o.app.errorMessage, isNull);
        expect(_retry, findsNothing);
        o.expectNoCommand();
        await o.hide();
      });
    }

    testWidgets('a replaced tunnel without any protection, until it is gone', (
      tester,
    ) async {
      final o = computer(tester, security: _withoutAnything);
      o.service
        ..tunnel = 'wireguard'
        ..reason = 'replaced';
      await o.open();
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.errorMessage, contains('Une autre connexion'));
      expect(o.app.requiresExplicitDisconnect, isTrue);
      expect(o.app.canRetryConnection, isTrue);

      // A refused stop leaves it, and it is still said.
      o.service.failures['disconnectAll'] = 'permission_denied';
      await o.run(o.app.disconnectVpn());
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.requiresExplicitDisconnect, isTrue);

      // Stopped by the command, without any announcement.
      o.service.tunnel = o.service.reason = null;
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(o.app.errorMessage, isNull);
      expect(o.app.requiresExplicitDisconnect, isFalse);
      o.close();
    });

    testWidgets('a connection of the command, without any protection', (
      tester,
    ) async {
      final o = computer(tester, security: _withoutAnything);
      await o.show();
      o.service
        ..tunnel = 'wireguard'
        ..reason = 'connecting';
      await o.announce(ServiceTunnelEvent.reconcile);
      await tester.pump();
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(find.text('Préparation de la connexion'), findsOneWidget);
      expect(_retry, findsOneWidget);
      expect(
        find.descendant(of: _primary, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      o.service.tunnel = o.service.reason = null;
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(find.text('Non protégé'), findsOneWidget);
      expect(_retry, findsNothing);
      await o.hide();
    });

    testWidgets('a connection of the command that fails without a word', (
      tester,
    ) async {
      final o = computer(tester);
      await o.show();
      o.preparedElsewhere();
      await o.announce(ServiceTunnelEvent.reconcile);
      await tester.pump();
      expect(o.app.errorMessage, _preparing);
      expect(find.text('Information'), findsOneWidget);
      expect(_retry, findsOneWidget);
      // Nothing announces the end of the attempt.
      o.service.preparing = false;
      await o.pass(const Duration(seconds: 25));
      expectBlockedWithReason(o, _interrupted);
      await press(o, _retry);
      o.expectOneConnection();
      await o.hide();
    });

    testWidgets('a connection of the command, without the kill switch', (
      tester,
    ) async {
      final o = computer(tester, security: _partial);
      await o.show();
      o.preparedElsewhere();
      await o.announce(ServiceTunnelEvent.reconcile);
      await tester.pump();
      // It is not a failure, and nothing is blocked.
      expect(o.app.vpnStatus, VpnStatus.disconnected);
      expect(find.text('Préparation de la connexion'), findsOneWidget);
      expect(find.text('Non protégé'), findsNothing);
      expect(_retry, findsOneWidget);
      expect(
        find.descendant(of: _primary, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      o.service.preparing = false;
      await o.pass(const Duration(seconds: 25));
      expect(o.app.vpnStatus, VpnStatus.error);
      expect(o.app.errorMessage, _partialText);
      await press(o, _retry);
      o.expectOneConnection();
      await o.hide();
    });

    testWidgets('the attempts of the service, until they end', (tester) async {
      final o = computer(tester, security: _withoutReconnection);
      await o.open();
      await o.run(o.app.quickConnect());
      o.service
        ..tunnel = null
        ..phase = 'prepared'
        ..reconnecting = true;
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(
        o.app.errorMessage,
        '$_interrupted\nLe service rétablit la connexion VPN.',
      );
      o.service.reconnecting = false;
      await o.pass(const Duration(seconds: 25));
      expect(o.app.errorMessage, _interrupted);
      o.close();
    });

    testWidgets('an older service: never a preparation', (tester) async {
      final o = computer(tester);
      o.service.announces = false;
      await o.open();
      o.blocked();
      await o.announce(ServiceTunnelEvent.reconcile);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, _interrupted);
      expect(o.app.canRetryConnection, isTrue);
      o.close();
    });

    testWidgets('the reason of the last attempt stays over the readings', (
      tester,
    ) async {
      final o = computer(tester);
      await o.open();
      o.service.failures['connect'] = 'permission_denied';
      await o.run(o.app.quickConnect());
      final reason = o.app.errorMessage;
      expect(reason, contains('n’est pas autorisé'));
      await o.pass(_minute * 2);
      expect(o.app.vpnStatus, VpnStatus.blocked);
      expect(o.app.errorMessage, reason);
      o.close();
    });

    for (final announced in [true, false]) {
      Future<void> after(LinuxOpening o) async {
        if (announced) await o.announce(ServiceTunnelEvent.reconcile);
        await o.pass(const Duration(seconds: 25));
      }

      for (final (security, status, preparing) in [
        (_killSwitch, VpnStatus.blocked, _preparing),
        (_partial, VpnStatus.disconnected, 'Préparation de la connexion'),
      ]) {
        testWidgets('that reason gives way to a connection of the command, '
            '$security, announced=$announced', (tester) async {
          final o = computer(tester, security: security);
          await o.open();
          o.service.failures['connect'] = 'permission_denied';
          await o.run(o.app.quickConnect());
          var reason = o.app.errorMessage;
          expect(reason, contains('n’est pas autorisé'));

          o.preparedElsewhere();
          if (security == _partial) reason = '$reason\n$_partialText';
          await o.announce(ServiceTunnelEvent.reconcile);
          expect(o.app.vpnStatus, status);
          expect(o.app.errorMessage, preparing);
          // It failed too: the reason known here is the only one.
          o.service.preparing = false;
          await after(o);
          expect(o.app.errorMessage, reason);
          expect(
            o.app.vpnStatus,
            security == _killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );

          o.service.preparing = true;
          await after(o);
          o.service.connected('wireguard');
          await o.announce(ServiceTunnelEvent.connectedElsewhere);
          expect(o.app.vpnStatus, VpnStatus.connected);
          expect(o.app.errorMessage, isNull);
          // Nothing of it comes back with a later interruption.
          o.service
            ..tunnel = null
            ..phase = 'prepared'
            ..stopped = false
            ..preparing = true;
          await after(o);
          o.service.preparing = false;
          await after(o);
          expect(o.app.errorMessage, isNot(contains('n’est pas autorisé')));
          o.close();
        });
      }

      for (final (security, preparing) in [
        (_killSwitch, _preparing),
        (_partial, 'Préparation de la connexion'),
        (_nothing, 'Préparation de la connexion'),
      ]) {
        for (final answer in [
          refusal(500, 'server_error'),
          refusal(403, 'subscription_required'),
        ]) {
          testWidgets('a refusal gives way to it as well, ${_name(answer)}, '
              '$security, announced=$announced', (tester) async {
            final o = computer(tester, security: security, enrolled: false);
            o.server.refusals['register'] = answer;
            await o.show();
            await press(o, _primary);
            final card = o.app.deviceEnrollmentIssue;
            expect(card, isNotNull);
            final said = find.text(card!.title);
            expect(said, findsWidgets);

            if (security == _nothing) {
              o.service
                ..tunnel = 'wireguard'
                ..reason = 'connecting';
            } else {
              o.service.preparedElsewhere('wireguard');
            }
            await after(o);
            await tester.pump();
            expect(find.text(preparing), findsOneWidget);
            expect(said, findsNothing);
            expect(_retry, findsOneWidget);

            // It ends without a tunnel: the refusal is still the reason here.
            o.service.preparing = false;
            if (security == _nothing) {
              o.service.tunnel = o.service.reason = null;
            }
            await after(o);
            await tester.pump();
            expect(find.text(preparing), findsNothing);
            expect(said, findsWidgets);

            o.service.preparedElsewhere('wireguard');
            await after(o);
            o.service.connected('wireguard');
            await o.announce(ServiceTunnelEvent.connectedElsewhere);
            await tester.pump();
            expect(o.app.vpnStatus, VpnStatus.connected);
            expect(said, findsNothing);
            await o.hide();
          });
        }
      }

      testWidgets('that reason stays beside the attempts of the service, '
          'announced=$announced', (tester) async {
        final o = computer(tester);
        await o.open();
        o.service.failures['connect'] = 'permission_denied';
        await o.run(o.app.quickConnect());
        final reason = o.app.errorMessage;
        o.service.reconnecting = true;
        await after(o);
        expect(
          o.app.errorMessage,
          '$reason\nLe service rétablit la connexion VPN.',
        );
        expect(o.app.vpnStatus, VpnStatus.blocked);
        o.service.reconnecting = false;
        await after(o);
        expect(o.app.errorMessage, reason);
        o.close();
      });
    }
  });

  group('a change of server refused while connected, then', () {
    for (final (name, change, reason)
        in <(String, void Function(LinuxService), String)>[
          (
            'another VPN takes the traffic',
            (service) => service
              ..reason = 'interfaceLost'
              ..detoured = true,
            'Un autre VPN ou programme prend le trafic',
          ),
          (
            'the server is silent',
            (service) => service.reason = 'serverSilent',
            'Le serveur VPN ne répond plus',
          ),
          (
            'fuzevpn prepares another connection, and fails',
            (service) => service.reason = 'replaced',
            'Une autre connexion a été préparée',
          ),
          (
            'the tunnel is lost',
            (service) => service
              ..tunnel = null
              ..phase = 'prepared',
            _interrupted,
          ),
        ]) {
      for (final announced in [true, false]) {
        testWidgets('$name: said, announced=$announced', (tester) async {
          final o = await _refusedChange(computer, tester);
          change(o.service);
          if (announced) await o.announce(ServiceTunnelEvent.reconcile);
          await o.pass(const Duration(seconds: 25));
          expect(o.app.deviceEnrollmentIssue, isNull);
          expectBlockedWithReason(o, reason);
          await o.hide();
        });
      }
    }

    for (final announced in [true, false]) {
      testWidgets('the service stops: said, announced=$announced', (
        tester,
      ) async {
        final o = await _refusedChange(computer, tester);
        o.service.down = true;
        if (announced) await o.announce(ServiceTunnelEvent.reconcile);
        await o.pass(const Duration(seconds: 25));
        expect(o.app.vpnStatus, VpnStatus.error);
        expect(o.app.errorMessage, contains('fuzevpnd'));
        expect(find.textContaining('fuzevpnd'), findsOneWidget);
        expect(find.textContaining('lié à l’emplacement'), findsNothing);
        await o.hide();
      });
    }

    testWidgets('fuzevpn connects: nothing is left of it', (tester) async {
      final o = await _refusedChange(computer, tester);
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      await tester.pump();
      expect(o.app.vpnStatus, VpnStatus.connected);
      expect(o.app.deviceEnrollmentIssue, isNull);
      expect(find.textContaining('lié à l’emplacement'), findsNothing);
      await o.hide();
    });
  });

  group('the VPN of another account,', () {
    testWidgets('comes before a removed computer, which comes back after', (
      tester,
    ) async {
      final o = computer(tester, enrolled: false);
      o.service.records['device_removed'] = f.account.userId;
      await o.show();
      expect(find.textContaining('Appareil non enregistré'), findsWidgets);

      o.heldByAnotherAccount();
      await o.announce(ServiceTunnelEvent.connectedElsewhere);
      await tester.pump();
      expect(find.textContaining('utilisé par un autre compte'), findsWidgets);
      expect(find.textContaining('Appareil non enregistré'), findsNothing);

      o.service
        ..tunnel = null
        ..protection = null
        ..ownedByAnother = false;
      await o.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await o.pass(const Duration(seconds: 5));
      expect(find.textContaining('utilisé par un autre compte'), findsNothing);
      expect(find.textContaining('Appareil non enregistré'), findsWidgets);
      await o.hide();
    });

    for (final event in [
      ServiceTunnelEvent.disconnectedElsewhere,
      ServiceTunnelEvent.reconcile,
      null,
    ]) {
      testWidgets('its notice leaves at the release, $event', (tester) async {
        final o = computer(tester);
        o.heldByAnotherAccount();
        await o.open();
        await o.run(o.app.quickConnect());
        expect(o.app.errorMessage, contains('utilisé par un autre compte'));
        o.service
          ..tunnel = null
          ..protection = null
          ..ownedByAnother = false;
        if (event == null) {
          await o.pass(_minute);
        } else {
          await o.announce(event);
        }
        expect(o.app.vpnStatus, VpnStatus.disconnected);
        expect(o.app.errorMessage, isNull);
        o.close();
      });
    }
  });
}
