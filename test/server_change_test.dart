// SPDX-License-Identifier: MPL-2.0
// A change of server on Linux ends connected to the new city, back on the
// former one with the reason, or in a wait that is shown with an action. The
// real bridges and the real store talk to a synthetic service and account.

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/vpn_notification_policy.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'package:fuzevpn_linux/main.dart' show FuzeVpnApp;

import 'support/audit_fixtures.dart' as f;
import 'support/linux_service.dart';

/// Every state that the window showed, and the notifications they give.
class _Shown {
  _Shown(AppController app) {
    var previous = app.vpnStatus;
    void listen() {
      final current = app.vpnStatus;
      final event = vpnNotificationEventFor(
        previous: previous,
        current: current,
        initialized: app.isInitialized,
        enabled: true,
      );
      if (event != null) notifications.add(event);
      previous = current;
    }

    app.addListener(listen);
    addTearDown(() => app.removeListener(listen));
  }

  final notifications = <VpnNotificationEvent>[];
}

extension on LinuxComputer {
  /// The move that the window keeps, if any.
  Map<String, dynamic>? get marker {
    final state = service.records['location_migration_state'];
    return state == null
        ? null
        : (jsonDecode(state) as Map)['migration'] as Map<String, dynamic>?;
  }

  void changeMarker(Map<String, Object?> changes) =>
      service.records['location_migration_state'] = jsonEncode({
        ...jsonDecode(service.records['location_migration_state']!) as Map,
        'migration': {...marker!, ...changes},
      });
}

extension on AppController {
  /// The user picks [target] in the list and confirms the change.
  Future<void> moveTo(Location target) async {
    expect(
      await prepareLocationChange(target),
      LocationChangePreparation.confirmationRequired,
    );
    await confirmPreparedLocationChange();
    await settle();
  }
}

const _refused = 'Votre appareil reste sur son emplacement actuel.';
const _locked =
    'Cet ordinateur est lié à l’emplacement Alpha 1. Revenez à cet emplacement, ou retirez l’appareil pour changer d’emplacement.';
const _unavailable =
    'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';
const _signIn = 'Connectez-vous à votre compte avant de vous connecter.';

/// Security settings with and without the kill switch.
const _killSwitches = {true: 'v3|1|1|1|1', false: 'v3|0|0|0|1'};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  /// A window connected to [alpha].
  Future<(LinuxComputer, AppController)> connected({
    String protocol = 'wireguard',
    String security = 'v3|1|1|1|1',
    bool wireGuard = true,
    bool amneziaWg = false,
    List<Location> cities = const [alpha, beta],
  }) async {
    final computer = LinuxComputer(protocol: protocol)
      ..enrolled(
        'dev_1',
        wireGuard: wireGuard,
        openVpn: protocol == 'openvpn',
        amneziaWg: amneziaWg,
      )
      ..server.cities = cities;
    // The background would give it one.
    computer.service.withoutPreparation = !wireGuard;
    computer.service.records['security_settings'] = security;
    final app = await computer.openWindow();
    await app.quickConnect();
    await settle();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, alpha.id);
    computer.events.clear();
    computer.server.placements.clear();
    return (computer, app);
  }

  group('protections that do not block the traffic', () {
    const partial = 'v3|0|1|1|1';

    test('a change that the server prepares is not a failure', () async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        security: partial,
      );
      computer.server.moveStatus = LocationMigrationStatus.activating;
      final shown = _Shown(app);
      await app.moveTo(beta);

      void pending() {
        expect(app.migrationReconnectPending, isTrue);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.errorMessage, isNull);
        expect(app.incompleteProtectionNotice, isNull);
        expect(app.requiresExplicitDisconnect, isTrue);
        expect(shown.notifications, isNot(contains(_importantError)));
      }

      pending();
      // What the service announces of this very change says nothing new.
      await computer.announce(app, ServiceTunnelEvent.reconcile);
      pending();

      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.service.stops, isEmpty);
      expect(shown.notifications, isNot(contains(_importantError)));
    });

    /// [reason] and what is not blocked, each of them once, and they stay.
    Future<void> expectReason(
      LinuxComputer computer,
      AppController app,
      String reason,
    ) async {
      for (var reading = 0; reading < 2; reading++) {
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.requiresExplicitDisconnect, isTrue);
        final notice = app.incompleteProtectionNotice;
        expect(notice, contains('n’est pas entièrement bloqué'));
        final shown = {app.locationMigrationError, app.errorMessage}.nonNulls;
        expect(shown.join('\n').split('\n'), [reason, notice]);
        await computer.announce(app, ServiceTunnelEvent.reconcile);
      }
    }

    for (final (protocol, reason) in [
      ('wireguard', 'Le changement de serveur n’a pas pu être effectué.'),
      (
        'openvpn',
        'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.',
      ),
    ]) {
      test('they are said with the failure of a change, $protocol', () async {
        final (computer, app) = await connected(
          protocol: protocol,
          security: partial,
        );
        // The tunnel is down, and the answer that says so is lost.
        computer.service
          ..failures['suspendForMigration'] = 'broker_response_timeout'
          ..loseAnswers.add('suspendForMigration');
        await app.moveTo(beta);
        expect(computer.service.tunnel, isNull);
        await expectReason(computer, app, reason);
      });
    }

    for (final (protocol, code, reason) in [
      ('wireguard', null, _unverified),
      (
        'wireguard',
        'captive_portal_suspected',
        'Ce réseau semble exiger une page de connexion. Déconnectez le VPN pour lever la protection, connectez-vous sur cette page, puis reconnectez le VPN.',
      ),
      (
        'openvpn',
        'openvpn_dns_configuration_failed',
        'Windows n’a pas pu configurer le DNS du tunnel OpenVPN.',
      ),
    ]) {
      test('they are said with the failure of another attempt, '
          '${code ?? 'device not verified'}', () async {
        final (computer, app) = await connected(
          protocol: protocol,
          security: partial,
        );
        computer.service
          ..tunnel = null
          ..phase = 'prepared';
        await computer.announce(app, ServiceTunnelEvent.reconcile);
        expect(app.errorMessage, app.incompleteProtectionNotice);
        if (code == null) {
          // Another client changed the device, and nothing says where it is.
          computer.service.records['current_device_id'] = 'dev_9';
          computer.server.listUnavailable = true;
        } else {
          for (final method in ['connect', 'importAndConnect']) {
            computer.service.failures[method] = code;
          }
        }
        await app.retryConnection();
        await expectReason(computer, app, reason);
      });
    }

    for (final end in ['cancelled', 'blocked', 'forgotten']) {
      test('they are shown once no connection will follow: $end', () async {
        final (computer, app) = await connected(
          protocol: 'openvpn',
          security: partial,
        );
        computer.server.moveStatus = LocationMigrationStatus.activating;
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.disconnected);
        switch (end) {
          case 'cancelled':
            app.cancelMigrationReconnect();
          case 'blocked':
            computer.server.moveStatus = LocationMigrationStatus.blocked;
            await app.pollLocationMigrationNow();
          case 'forgotten':
            computer.server.forgetMove();
            await app.pollLocationMigrationNow();
        }
        await settle();
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.incompleteProtectionNotice, isNotNull);
        expect(app.errorMessage, app.incompleteProtectionNotice);
        expect(app.requiresExplicitDisconnect, isTrue);
        expect(computer.service.stops, isEmpty);
      });
    }
  });

  group('the answer of the account', () {
    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      for (final protocol in ['wireguard', 'stealth', 'openvpn', 'auto']) {
        final name = '$protocol, kill switch=$killSwitch';

        test('accepted: connected to the new city, $name', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
          );
          await app.moveTo(beta);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(app.selectedLocation?.id, beta.id);
          expect(computer.service.records['selected_location'], beta.id);
          expect(computer.server.placements, [
            protocol == 'openvpn' ? 'migrate beta-01' : 'register beta-01',
          ]);
          expect(app.locationMigrationError, isNull);
          expect(app.errorMessage, isNull);
          // Without a kill switch nothing keeps the traffic during the change.
          if (killSwitch) expect(computer.service.stops, isEmpty);
        });

        for (final (status, code) in [
          (
            503,
            protocol == 'openvpn' ? 'target_unavailable' : 'node_unavailable',
          ),
          (503, 'server_full'),
          (409, 'device_location_locked'),
        ]) {
          test('$code: back in the former city, $name', () async {
            final (computer, app) = await connected(
              protocol: protocol,
              security: security,
            );
            final transport = app.activeProtocol;
            computer.server.refuses = (city) =>
                city == beta.id ? refusal(status, code) : null;
            await app.moveTo(beta);

            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.activeProtocol, transport);
            expect(app.tunnelLocationId, alpha.id);
            expect(app.selectedLocation?.id, alpha.id);
            expect(computer.service.records['selected_location'], alpha.id);
            expect(computer.server.cityOf('dev_1').id, alpha.id);
            // One request to the new city, whatever brings the former back.
            expect(
              computer.server.placements.where((e) => e.contains('beta')),
              [protocol == 'openvpn' ? 'migrate beta-01' : 'register beta-01'],
            );
            if (protocol != 'openvpn') {
              expect(computer.server.placements.last, 'register alpha-01');
            }
            if (killSwitch) expect(computer.service.stops, isEmpty);
            final shown = app.localizeLocationChangeFailure((text) => text);
            if (code == 'device_location_locked') {
              expect(shown, _locked);
              expect(app.deviceEnrollmentIssue?.city?.id, alpha.id);
              // Already there: only the removal is left to offer.
              expect(app.returnableDeviceCity, isNull);
            } else {
              expect(shown, isNotNull);
              expect(app.locationMigrationError, shown);
              if (code != 'server_full') {
                expect(shown, endsWith(_refused));
              }
            }
            // What the service announces next does not take the reason away.
            await computer.announce(app, ServiceTunnelEvent.reconcile);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.localizeLocationChangeFailure((text) => text), shown);
          });
        }
      }
    }

    for (final chosen in ['stealth', 'amneziawg']) {
      test('the former tunnel comes back as it was, not as chosen since: '
          '$chosen', () async {
        final computer = LinuxComputer()..enrolled('dev_1');
        computer.server.stealthOffered = computer.server.amneziaWgOffered =
            true;
        computer.service.stealthEngine = computer.service.amneziaWgEngine =
            true;
        final app = await computer.openWindow();
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        // `fuzevpn set protocol`, for the next connection.
        computer.service.records['vpn_protocol'] = chosen;
        await computer.choicesChanged(app);
        expect(app.protocolPreference.name.toLowerCase(), chosen);
        computer.events.clear();
        computer.server.refuses = (city) =>
            city == beta.id ? refusal(503, 'server_full') : null;
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(computer.events, isNot(contains('attach amneziawg')));
        expect(
          computer.events.where((e) => e.startsWith('wireguard.connect')),
          ['wireguard.connect'],
        );
      });
    }

    test('another choice made during a refused change is kept', () async {
      final (computer, app) = await connected();
      computer.server
        ..refuses = ((city) =>
            city == beta.id ? refusal(503, 'server_full') : null)
        ..onRequest = (request) {
          if (request == 'register') {
            computer.server.onRequest = null;
            computer.service.records['selected_location'] = 'gamma-01';
          }
        };
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(computer.service.records['selected_location'], 'gamma-01');
    });

    test('an earlier service without a conditional removal', () async {
      final (computer, app) = await connected();
      computer.service.records.remove('selected_location');
      computer.service.storeFailures['compareAndSet selected_location'] =
          'invalid_argument';
      computer.server.refuses = (city) =>
          city == beta.id ? refusal(503, 'server_full') : null;
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.localizeLocationChangeFailure((text) => text), isNotNull);
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      test('no answer: the next connection goes to the new city, '
          '$protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        if (protocol == 'openvpn') {
          computer.server.losesMoveAnswer = true;
        } else {
          computer.server.refuses = (city) =>
              const ApiException(statusCode: 408, errorCode: 'request_timeout');
        }
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.errorMessage, isNotNull);
        expect(app.canRetryConnection, isTrue);
        expect(computer.service.records['selected_location'], beta.id);
        expect(computer.server.placements, hasLength(1));

        computer.server.refuses = null;
        computer.server.placements.clear();
        await app.retryConnection();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, beta.id);
        expect(
          computer.server.placements,
          protocol == 'openvpn' ? isEmpty : ['register beta-01'],
        );
        expect(computer.service.stops, isEmpty);
      });
    }

    test('a move already running for this device promises nothing', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.refuses = (_) =>
          refusal(409, 'location_migration_pending');
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canRetryConnection, isTrue);
      expect(
        app.locationMigrationError,
        'Un changement de serveur est déjà en cours pour cet appareil. Réessayez dans quelques minutes.',
      );
      expect(app.isLocationMigrationActive, isFalse);
      expect(computer.service.records['selected_location'], beta.id);

      computer.server.refuses = null;
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(app.locationMigrationError, isNull);
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      test('the session ends during the request, $protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        computer.server.refuses = (_) => refusal(401, 'unauthorized');
        await app.moveTo(beta);
        expect(app.profile, isNull);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.errorMessage, isNotNull);
        expect(computer.service.records['selected_location'], beta.id);
        expect(computer.service.stops, isEmpty);
        // The connection is what the sign-in is asked for.
        expect(app.takeSignInConnectionRequest(), isTrue);

        // Under a protection, the user disconnects before signing in.
        computer.server.refuses = null;
        await app.disconnectVpn();
        await app.signIn(email: 'user@example.test', password: 'synthetic');
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, beta.id);
      });
    }
  });

  group('the city that a refused change comes back to', () {
    const cities = [alpha, beta, gamma];

    void back(LinuxComputer computer, AppController app, String protocol) {
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(app.selectedLocation?.id, beta.id);
      expect(computer.service.records['selected_location'], beta.id);
      expect(computer.server.cityOf('dev_1').id, beta.id);
      expect(
        computer.server.placements,
        protocol == 'openvpn'
            ? ['migrate gamma-01']
            : ['register gamma-01', 'register beta-01'],
      );
      expect(app.localizeLocationChangeFailure((text) => text), isNotNull);
      expect(computer.service.stops, isEmpty);
    }

    for (final protocol in ['wireguard', 'stealth', 'auto', 'openvpn']) {
      for (final open in [false, true]) {
        test('is where the command brought the tunnel, $protocol, '
            'list read with the question open=$open', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            cities: cities,
          );
          // `fuzevpn connect beta-01`, while the list cannot be read.
          computer.server
            ..listUnavailable = true
            ..enrolled('dev_1', at: beta, openVpn: protocol == 'openvpn')
            ..refuses = (city) =>
                city == gamma.id ? refusal(503, 'node_unavailable') : null;
          computer.service.records['selected_location'] = beta.id;
          computer.service.connected(
            protocol == 'openvpn' ? 'openvpn' : 'wireguard',
          );
          await computer.choicesChanged(app);
          await computer.announce(app, ServiceTunnelEvent.connectedElsewhere);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, isNull);

          if (!open) computer.server.listUnavailable = false;
          expect(
            await app.prepareLocationChange(gamma),
            LocationChangePreparation.confirmationRequired,
          );
          if (open) {
            computer.server.listUnavailable = false;
            await app.refreshDevices();
            await settle();
          }
          await app.confirmPreparedLocationChange();
          await settle();
          back(computer, app, protocol);
        });
      }

      for (final readable in [true, false]) {
        test('is read when the window opened over the tunnel, $protocol, '
            'list readable=$readable', () async {
          final computer = LinuxComputer(protocol: protocol)..enrolled('dev_1');
          computer.server
            ..cities = cities
            ..listUnavailable = true
            ..enrolled('dev_1', at: beta, openVpn: protocol == 'openvpn')
            ..refuses = (city) =>
                city == gamma.id ? refusal(503, 'node_unavailable') : null;
          computer.service
            ..records['selected_location'] = beta.id
            ..transport = switch (protocol) {
              'stealth' => 'stealth',
              'openvpn' => null,
              _ => 'direct',
            }
            ..connected(protocol == 'openvpn' ? 'openvpn' : 'wireguard');
          final app = await computer.openWindow();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.realDeviceLocation, isNull);
          computer.server
            ..listUnavailable = !readable
            ..placements.clear();
          computer.events.clear();
          await app.moveTo(gamma);
          if (readable) return back(computer, app, protocol);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.errorMessage, _unverified);
          expect(computer.service.records['selected_location'], beta.id);
          expect(computer.server.placements, isEmpty);
          expect(computer.events.where((e) => e.contains('.')), isEmpty);
        });
      }
    }
  });

  group('a wait that the server asked for', () {
    /// The tunnel to [alpha] is not touched, and the reason says how long.
    void untouched(LinuxComputer computer, AppController app) {
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.selectedLocation?.id, alpha.id);
      expect(computer.service.records['selected_location'], alpha.id);
      expect(computer.server.placements, isEmpty);
      expect(computer.events.where((e) => e.contains('.')), isEmpty);
      expect(
        app.localizeLocationChangeFailure((text) => text),
        matches(RegExp(r'^Réessayez dans \d+ secondes\.$')),
      );
      expect(app.pendingTargetLocation, isNull);
    }

    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      for (final protocol in ['wireguard', 'stealth', 'auto']) {
        for (final answer in [
          refusal(429, 'rate_limited', 40),
          refusal(503, 'server_full', 40),
        ]) {
          test('${answer.errorCode}: the tunnel is not cut for it, $protocol, '
              'kill switch=$killSwitch', () async {
            final (computer, app) = await connected(
              protocol: protocol,
              security: security,
            );
            computer.server.refuses = (city) => city == beta.id ? answer : null;
            await app.moveTo(beta);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, alpha.id);
            expect(computer.server.placements.first, 'register beta-01');

            computer
              ..events.clear()
              ..server.placements.clear();
            await app.moveTo(beta);
            untouched(computer, app);

            computer.server.refuses = null;
            computer.now = computer.now.add(const Duration(seconds: 41));
            await app.moveTo(beta);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, beta.id);
            expect(app.deviceEnrollmentIssue, isNull);
          });
        }

        test('met by the preparation in the background, $protocol, '
            'kill switch=$killSwitch', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
          );
          computer.now = computer.now.add(const Duration(minutes: 6));
          computer.server.refusals['attach wireguard'] = refusal(
            429,
            'rate_limited',
            60,
          );
          await app.refreshDevices();
          await settle();
          expect(computer.events, contains('attach wireguard'));
          computer.events.clear();
          await app.moveTo(beta);
          untouched(computer, app);
        });
      }
    }

    test('one for WireGuard is not awaited to go where only AmneziaWG is '
        'offered', () async {
      final only = Location(
        id: beta.id,
        city: beta.city,
        countryCode: beta.countryCode,
        displayName: beta.displayName,
        supportedProtocols: const {},
        amneziaWg: const AmneziaWgCapability(
          protocolVersions: ['3.1'],
          ipFamilies: {IpFamily.ipv4},
        ),
      );
      final computer = LinuxComputer(protocol: 'auto')..enrolled('dev_1');
      computer.service.amneziaWgEngine = true;
      computer.server.cities = [alpha, only];
      final app = await computer.openWindow();
      await app.quickConnect();
      await settle();
      expect(app.tunnelLocationId, alpha.id);
      computer.now = computer.now.add(const Duration(minutes: 6));
      computer.server.refusals['attach wireguard'] = refusal(
        429,
        'rate_limited',
        60,
      );
      await app.refreshDevices();
      await settle();
      expect(computer.events, contains('attach wireguard'));

      await app.moveTo(only);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(app.amneziaWgActive, isTrue);
    });

    test('a limit of the Stealth entries, that the new city needs', () async {
      final (computer, app) = await connected(protocol: 'stealth');
      computer.now = computer.now.add(const Duration(days: 3));
      computer.server.refusals['stealth'] = refusal(429, 'rate_limited', 60);
      await app.refreshDevices();
      await app.checkTunnelHealthNow();
      await settle();
      expect(computer.events, contains('stealth'));
      computer
        ..events.clear()
        ..server.placements.clear();
      await app.moveTo(beta);
      untouched(computer, app);
    });

    test(
      'the renewal of a certificate does not cut the tunnel either',
      () async {
        final (computer, app) = await connected(protocol: 'openvpn');
        computer.server.refusals['renew openvpn'] = refusal(
          429,
          'rate_limited',
          60,
        );
        await app.renewOpenVpnProfile();
        await settle();
        expect(app.vpnStatus, VpnStatus.blocked);
        await app.retryConnection();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        computer.events.clear();
        await app.renewOpenVpnProfile();
        await settle();
        untouched(computer, app);
        expect(computer.events, isNot(contains('renew openvpn')));
      },
    );
  });

  group('a network that only lets the tunnel through', () {
    /// The API answers through the tunnel only.
    void block(LinuxComputer computer) =>
        computer.server.outOfReach = () =>
            computer.service.tunnel == null || computer.service.reason != null;

    for (final protocol in ['wireguard', 'stealth', 'amneziawg', 'auto']) {
      test('a city never asked for costs nothing, $protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        block(computer);
        await app.disconnectVpn();
        await app.selectLocation(beta);
        computer.service.announcedCities.clear();
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.errorMessage, contains('service FuzeVPN'));
        expect(computer.service.records['selected_location'], beta.id);
        // The service may bring the former city back again. It is told nothing
        // before the AmneziaWG profile is given back.
        expect(
          computer.service.announcedCities,
          protocol == 'amneziawg' ? isEmpty : [beta.id, alpha.id],
        );

        await app.selectLocation(alpha);
        await app.retryConnection();
        await settle();
        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(computer.server.placements, isEmpty);
      });

      test('a change of server comes back to its city, $protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        block(computer);
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(app.selectedLocation?.id, alpha.id);
        expect(computer.service.records['selected_location'], alpha.id);
        expect(
          app.localizeLocationChangeFailure((text) => text),
          contains('service FuzeVPN'),
        );
        expect(computer.service.stops, isEmpty);
      });

      // An AmneziaWG profile is given back before the request that names the
      // new city: nothing is kept of the former one.
      final kept = protocol != 'amneziawg';
      for (final doubt in ['choice', if (kept) 'answer']) {
        test('the kept profile connects although the list cannot be read, '
            '$protocol, doubt raised by a lost $doubt', () async {
          final (computer, app) = await connected(protocol: protocol);
          await app.disconnectVpn();
          if (doubt == 'choice') {
            block(computer);
            // `fuzevpn connect beta-01`, which could not go any further.
            computer.service.records['selected_location'] = beta.id;
            await computer.choicesChanged(app);
          } else {
            computer.server.refuses = (_) => unanswered;
            await app.selectLocation(beta);
            await app.quickConnect();
            await settle();
            block(computer);
          }
          await app.selectLocation(alpha);
          await (doubt == 'choice'
              ? app.quickConnect()
              : app.retryConnection());
          await settle();
          expect(app.errorMessage, isNull);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, alpha.id);
        });
      }
    }

    test('without Internet the city that was agreed to stays', () async {
      final (computer, app) = await connected();
      block(computer);
      computer.service.network = 'offline';
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, contains('Aucune connexion Internet'));
      expect(app.selectedLocation?.id, beta.id);
      expect(computer.service.records['selected_location'], beta.id);
    });

    test('a city without a kept profile arms nothing', () async {
      final (computer, app) = await connected();
      await app.disconnectVpn();
      block(computer);
      computer.service.records['selected_location'] = beta.id;
      await computer.choicesChanged(app);
      computer.events.clear();
      await app.quickConnect();
      await settle();
      expect(app.errorMessage, _unverified);
      expect(app.vpnStatus, VpnStatus.error);
      expect(computer.events, isNot(contains('wireguard.prepareConnection')));
    });

    test(
      'nothing comes back without the user while the city is in doubt',
      () async {
        final (computer, app) = await connected();
        block(computer);
        computer.service.records['selected_location'] = beta.id;
        await computer.choicesChanged(app);
        await app.selectLocation(alpha);
        computer.service.reason = 'serverSilent';
        await computer.announce(app, ServiceTunnelEvent.reconcile);
        expect(app.vpnStatus, VpnStatus.blocked);
        computer.events.clear();
        await computer.networkReturns(app);
        expect(computer.events, contains('list'));
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(computer.events, isNot(contains('wireguard.connect')));
      },
    );
  });

  group('stopped by the user', () {
    for (final protocol in ['wireguard', 'openvpn']) {
      for (final sent in [false, true]) {
        test(
          'nothing connects any more, $protocol, request sent=$sent',
          () async {
            final (computer, app) = await connected(protocol: protocol);
            computer.server.refuses = (city) =>
                city == beta.id ? refusal(503, 'server_full') : null;
            Future<void>? stop;
            if (sent) {
              computer.server.onRequest = (request) {
                if (request == 'register' || request == 'migrate') {
                  stop ??= app.disconnectVpn();
                }
              };
            } else {
              computer.service.onPrepared = () async {
                stop ??= app.disconnectVpn();
              };
            }
            await app.moveTo(beta);
            await stop;
            await settle();
            expect(stop, isNotNull);
            expect(app.vpnStatus, VpnStatus.disconnected);
            expect(computer.service.tunnel, isNull);
            expect(computer.service.protection, isNull);
            expect(computer.service.stops, hasLength(1));
            expect(computer.server.placements, hasLength(sent ? 1 : 0));
            // The user agreed to go there: the next connection does.
            expect(computer.service.records['selected_location'], beta.id);
            computer.server
              ..refuses = null
              ..onRequest = null;
            computer.service.onPrepared = null;
            await app.quickConnect();
            await settle();
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, beta.id);
          },
        );
      }
    }
  });

  group('refused before the tunnel is touched', () {
    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      for (final protocol in ['wireguard', 'stealth', 'openvpn', 'auto']) {
        test(
          'the session has ended, $protocol, kill switch=$killSwitch',
          () async {
            final (computer, app) = await connected(
              protocol: protocol,
              security: security,
            );
            computer.server.onRequest = (request) =>
                throw refusal(401, 'unauthorized');
            await app.refreshDevices();
            await settle();
            expect(app.profile, isNull);
            expect(app.vpnStatus, VpnStatus.connected);
            computer.events.clear();

            await app.moveTo(beta);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, alpha.id);
            expect(app.errorMessage, _signIn);
            expect(app.localizeLocationChangeFailure((text) => text), _signIn);
            expect(app.pendingTargetLocation, isNull);
            expect(app.selectedLocation?.id, alpha.id);
            expect(computer.service.records['selected_location'], alpha.id);
            expect(computer.service.stops, isEmpty);
            expect(
              computer.events.where((e) => e.contains('.')),
              isEmpty,
              reason: 'the service received no command',
            );
            expect(computer.server.placements, isEmpty);
          },
        );
      }
    }

    test('the choice cannot be saved', () async {
      final (computer, app) = await connected();
      computer.service.storeFailures['write selected_location'] =
          'storage_failure';
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.errorMessage, isNotNull);
      expect(app.errorMessage, app.experienceSettingsError);
      expect(computer.server.placements, isEmpty);
      expect(computer.events.where((e) => e.contains('.')), isEmpty);
    });

    test('the service cannot prepare the change', () async {
      final (computer, app) = await connected();
      computer.service.failures['prepareConnection'] =
          'network_protection_failed';
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.errorMessage, _notMade);
      expect(computer.events, isNot(contains('wireguard.suspendForMigration')));
      expect(computer.service.records['selected_location'], alpha.id);
      expect(computer.server.placements, isEmpty);
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      test('the service cannot suspend the tunnel, $protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        computer.service.failures['suspendForMigration'] = 'tunnel_failure';
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(app.errorMessage, isNot(contains('Réessayez la déconnexion')));
        expect(app.localizeLocationChangeFailure((text) => text), isNotNull);
        expect(computer.service.records['selected_location'], alpha.id);
        expect(computer.server.placements, isEmpty);
      });
    }
  });

  group('a device with an AmneziaWG profile', () {
    /// What the service still enforces when each request about the device is
    /// sent, for [request].
    List<String> watch(LinuxComputer computer, String request) {
      final seen = <String>[];
      computer.server.onRequest = (name) {
        if (name != request) return;
        final service = computer.service;
        seen.add('${service.tunnel} ${service.protection} ${service.phase}');
      };
      return seen;
    }

    int releases(LinuxComputer computer) =>
        computer.events.where((e) => e == 'release amneziawg').length;

    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      for (final protocol in [
        'wireguard',
        'stealth',
        'openvpn',
        'amneziawg',
        'auto',
      ]) {
        final name = '$protocol, kill switch=$killSwitch';

        test('changes city by itself, $name', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
            amneziaWg: true,
          );
          final watched = watch(computer, 'release amneziawg');
          final shown = _Shown(app);
          await app.moveTo(beta);

          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(app.selectedLocation?.id, beta.id);
          expect(app.errorMessage, isNull);
          expect(app.localizeLocationChangeFailure((text) => text), isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(shown.notifications, isNot(contains(_importantError)));
          // The same device, moved after its profile was given back.
          expect(computer.server.devicesOfAccount, ['dev_1']);
          expect(computer.server.cityOf('dev_1').id, beta.id);
          expect(computer.server.placements, [
            'migrate beta-01',
            // Its configuration there.
            if (const {'wireguard', 'stealth', 'auto'}.contains(protocol))
              'register beta-01',
          ]);
          expect(releases(computer), 1);
          expect(
            computer.events.indexOf('release amneziawg'),
            lessThan(computer.events.indexOf('migrate')),
          );
          expect(computer.service.amneziaWgIdentities, 1);
          // Another one only for a tunnel that uses it.
          expect(
            computer.server.hasAmneziaWg('dev_1'),
            protocol == 'amneziawg',
          );
          if (killSwitch) {
            final held = protocol == 'openvpn' ? 'openvpn' : 'wireguard';
            expect(watched, ['null $held prepared']);
            expect(computer.service.stops, isEmpty);
          }
        });

        test(
          'stays there when its profile cannot be given back, $name',
          () async {
            final (computer, app) = await connected(
              protocol: protocol,
              security: security,
              amneziaWg: true,
            );
            final transport = app.activeProtocol;
            computer.server.refusals['release amneziawg'] = refusal(
              503,
              'service_unavailable',
            );
            await app.moveTo(beta);

            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.activeProtocol, transport);
            expect(app.tunnelLocationId, alpha.id);
            expect(app.selectedLocation?.id, alpha.id);
            expect(computer.service.records['selected_location'], alpha.id);
            expect(
              app.localizeLocationChangeFailure((text) => text),
              _unavailable,
            );
            expect(app.deviceEnrollmentIssue, isNull);
            expect(releases(computer), 1);
            expect(computer.events, isNot(contains('migrate')));
            expect(computer.server.cityOf('dev_1').id, alpha.id);
            expect(computer.server.hasAmneziaWg('dev_1'), isTrue);
            expect(computer.service.amneziaWgIdentities, 0);
            if (killSwitch) expect(computer.service.stops, isEmpty);

            // The next request does it.
            computer.server.refusals.clear();
            await app.moveTo(beta);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, beta.id);
            expect(computer.server.devicesOfAccount, ['dev_1']);
          },
        );

        test('stays there when the answer is lost, $name', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
            amneziaWg: true,
          );
          computer.server.losesReleaseAnswer = true;
          await app.moveTo(beta);

          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, alpha.id);
          expect(computer.service.records['selected_location'], alpha.id);
          expect(
            app.localizeLocationChangeFailure((text) => text),
            _unavailable,
          );
          expect(app.deviceEnrollmentIssue, isNull);
          expect(computer.events, isNot(contains('migrate')));
          expect(computer.server.cityOf('dev_1').id, alpha.id);
          // The list told that the profile is gone: so is its key.
          expect(computer.service.amneziaWgIdentities, 1);
          if (killSwitch) expect(computer.service.stops, isEmpty);

          computer.server.losesReleaseAnswer = false;
          await app.moveTo(beta);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(releases(computer), protocol == 'amneziawg' ? 2 : 1);
          expect(computer.server.devicesOfAccount, ['dev_1']);
        });

        test('nothing follows a stop, $name', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
            amneziaWg: true,
          );
          final gate = computer.server.releaseGate = Completer<void>();
          final change = app.moveTo(beta);
          await until(() => releases(computer) == 1);
          final stop = app.disconnectVpn();
          await settle();
          // Nor a second request, whatever is asked for meanwhile.
          final connection = app.quickConnect();
          await settle();
          expect(releases(computer), 1);
          gate.complete();
          await (change, stop, connection).wait;
          await settle();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.errorMessage, isNull);
          expect(computer.service.tunnel, isNull);
          expect(computer.service.protection, isNull);
          expect(computer.events, isNot(contains('migrate')));
          expect(computer.server.placements, isEmpty);
          expect(computer.server.cityOf('dev_1').id, alpha.id);

          // The city stays the one that the user chose.
          computer.server.releaseGate = null;
          await app.quickConnect();
          await settle();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(app.errorMessage, isNull);
          expect(releases(computer), 1);
          expect(computer.server.devicesOfAccount, ['dev_1']);
        });

        test('goes to the city chosen without a tunnel, $name', () async {
          final (computer, app) = await connected(
            protocol: protocol,
            security: security,
            amneziaWg: true,
          );
          await app.disconnectVpn();
          await app.selectLocation(beta);
          await settle();
          expect(releases(computer), 0);
          await app.quickConnect();
          await settle();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(app.errorMessage, isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(releases(computer), 1);
          expect(computer.server.devicesOfAccount, ['dev_1']);
          expect(computer.server.cityOf('dev_1').id, beta.id);
        });
      }

      test('that has nothing else is registered again there, '
          'kill switch=$killSwitch', () async {
        final (computer, app) = await connected(
          protocol: 'amneziawg',
          security: security,
          wireGuard: false,
          amneziaWg: true,
        );
        final watched = watch(computer, 'create amneziawg');
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, beta.id);
        expect(app.errorMessage, isNull);
        expect(app.localizeLocationChangeFailure((text) => text), isNull);
        expect(computer.server.devicesOfAccount, ['dev_new_1']);
        expect(computer.server.placements, ['create beta-01']);
        expect(computer.binding, 'dev_new_1');
        // Nobody removed this computer.
        expect(computer.deviceRemoved, isNull);
        expect(app.deviceEnrollmentIssue, isNull);
        if (killSwitch) {
          expect(watched, ['null wireguard prepared']);
          expect(computer.service.stops, isEmpty);
        }
      });

      test('that has nothing else comes back when the answer is lost, '
          'kill switch=$killSwitch', () async {
        final (computer, app) = await connected(
          protocol: 'amneziawg',
          security: security,
          wireGuard: false,
          amneziaWg: true,
        );
        computer.server.losesReleaseAnswer = true;
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(app.localizeLocationChangeFailure((text) => text), _unavailable);
        expect(computer.server.devicesOfAccount, ['dev_new_1']);
        expect(computer.server.cityOf('dev_new_1').id, alpha.id);
        expect(computer.deviceRemoved, isNull);
        expect(app.deviceEnrollmentIssue, isNull);
        if (killSwitch) expect(computer.service.stops, isEmpty);
      });
    }

    for (final protocol in ['wireguard', 'stealth', 'openvpn', 'auto']) {
      test(
        'that has nothing else reaches the city chosen for $protocol',
        () async {
          final computer = LinuxComputer(protocol: protocol)
            ..enrolled('dev_1', wireGuard: false, amneziaWg: true)
            ..service.records['selected_location'] = beta.id;
          final app = await computer.openWindow();
          // Nothing is given back before a connection.
          expect(releases(computer), 0);
          await app.quickConnect();
          await settle();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, beta.id);
          expect(app.errorMessage, isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(computer.deviceRemoved, isNull);
          expect(releases(computer), 1);
          expect(computer.server.devicesOfAccount, ['dev_new_1']);
          expect(computer.server.cityOf('dev_new_1').id, beta.id);
        },
      );
    }

    test('gets the WireGuard profile that a move needs', () async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        wireGuard: false,
        amneziaWg: true,
      );
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(
        computer.events.where(
          (e) => const {
            'attach wireguard',
            'release amneziawg',
            'migrate',
          }.contains(e),
        ),
        ['attach wireguard', 'release amneziawg', 'migrate'],
      );
      expect(computer.server.devicesOfAccount, ['dev_1']);
    });

    test('that another client removed meanwhile is told as such', () async {
      final (computer, app) = await connected(amneziaWg: true);
      computer.server.onRequest = (request) {
        if (request == 'release amneziawg') computer.server.removed('dev_1');
      };
      await app.moveTo(beta);
      expect(computer.server.devicesOfAccount, isEmpty);
      expect(app.deviceEnrollmentIssue?.title, 'Appareil non enregistré');
      expect(app.tunnelLocationId, isNull);
      expect(computer.service.protection, 'wireguard');
    });

    test('is not taken for free by the refusal of another server', () async {
      final (computer, app) = await connected(amneziaWg: true);
      computer.server.refusals['release amneziawg'] = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: '',
      );
      await app.moveTo(beta);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.localizeLocationChangeFailure((text) => text), _unavailable);
      expect(computer.events, isNot(contains('migrate')));
      expect(computer.service.amneziaWgIdentities, 0);
    });

    for (final protocol in ['wireguard', 'openvpn', 'amneziawg']) {
      test('comes back when the new city refuses it, $protocol', () async {
        final (computer, app) = await connected(
          protocol: protocol,
          amneziaWg: true,
        );
        computer.server.refuses = (city) =>
            city == beta.id ? refusal(503, 'server_full') : null;
        await app.moveTo(beta);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(app.amneziaWgActive, protocol == 'amneziawg');
        expect(computer.service.records['selected_location'], alpha.id);
        expect(app.localizeLocationChangeFailure((text) => text), isNotNull);
        expect(computer.server.cityOf('dev_1').id, alpha.id);
        expect(computer.server.devicesOfAccount, ['dev_1']);
        expect(computer.service.stops, isEmpty);
      });
    }

    for (final protocol in ['wireguard', 'openvpn']) {
      test('that this window did not know, $protocol', () async {
        final (computer, app) = await connected(protocol: protocol);
        // `fuzevpn` gave it one since the last list.
        computer.server.enrolled(
          'dev_1',
          openVpn: protocol == 'openvpn',
          amneziaWg: true,
        );
        await app.moveTo(beta);
        if (protocol == 'openvpn') {
          // The API told it, once the tunnel was cut.
          expect(app.tunnelLocationId, alpha.id);
          expect(
            app.localizeLocationChangeFailure((text) => text),
            _unavailable,
          );
          expect(app.deviceEnrollmentIssue, isNull);
          await app.moveTo(beta);
        }
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, beta.id);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(releases(computer), 1);
        expect(computer.server.devicesOfAccount, ['dev_1']);
      });
    }

    test('that this window did not know, and cannot give back', () async {
      final (computer, app) = await connected();
      computer.server
        ..enrolled('dev_1', amneziaWg: true)
        ..refusals['release amneziawg'] = refusal(503, 'service_unavailable');
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.localizeLocationChangeFailure((text) => text), _unavailable);
      // No card asks to remove this computer for that.
      expect(app.deviceEnrollmentIssue, isNull);
      expect(releases(computer), 1);
      expect(computer.server.hasAmneziaWg('dev_1'), isTrue);
    });

    test('keeps it while another account has the tunnel', () async {
      final (computer, app) = await connected(amneziaWg: true);
      await app.disconnectVpn();
      await app.selectLocation(beta);
      computer.service
        ..connected('wireguard')
        ..ownedByAnother = true;
      await computer.announce(app, ServiceTunnelEvent.reconcile);
      await app.quickConnect();
      await settle();
      expect(app.tunnelLocationId, isNot(beta.id));
      expect(releases(computer), 0);
      expect(computer.server.hasAmneziaWg('dev_1'), isTrue);
    });

    test('that leaves is seen gone before the answer', () async {
      final (computer, app) = await connected(
        protocol: 'amneziawg',
        wireGuard: false,
        amneziaWg: true,
      );
      final gate = computer.server.releaseGate = Completer<void>();
      final change = app.moveTo(beta);
      await until(() => releases(computer) == 1);
      await app.refreshDevices();
      expect(app.currentDeviceId, isNull);
      expect(app.deviceEnrollmentIssue, isNull);
      gate.complete();
      await change;
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(app.errorMessage, isNull);
      expect(computer.deviceRemoved, isNull);
      expect(computer.server.devicesOfAccount, ['dev_new_1']);
    });

    test('a lock that no such profile explains names each way out', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.refuses = (city) =>
          city == beta.id ? refusal(409, 'device_location_locked') : null;
      await app.disconnectVpn();
      expect(app.deviceEnrollmentIssue, isNull);

      // The choice stays the user's.
      await app.selectLocation(beta);
      await app.quickConnect();
      await settle();
      expect(computer.server.placements, ['migrate beta-01']);
      expect(releases(computer), 0);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.localizeLocationChangeFailure((text) => text), _locked);
      expect(app.errorMessage, isNot(contains('préparation')));
      expect(computer.service.records['selected_location'], beta.id);
      expect(app.returnableDeviceCity?.id, alpha.id);

      final stops = computer.service.stops.length;
      await app.returnToDeviceCity();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(computer.service.records['selected_location'], alpha.id);
      expect(computer.service.stops, hasLength(stops));
    });

    test('the WireGuard choice never gives this device one', () async {
      final computer = LinuxComputer()
        ..server.amneziaWgOffered = true
        ..service.amneziaWgEngine = true;
      final app = await computer.openWindow();
      await app.quickConnect();
      await settle();
      expect(app.tunnelLocationId, alpha.id);
      expect(computer.events, isNot(contains('attach amneziawg')));
      await app.moveTo(beta);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.events, isNot(contains('attach amneziawg')));
    });
  });

  group('the move goes on without this window', () {
    /// A move that the account accepted, and a window opened during it.
    Future<(LinuxComputer, AppController)> reopened({
      String security = 'v3|1|1|1|1',
      LocationMigrationStatus status = LocationMigrationStatus.activating,
    }) async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        security: security,
      );
      computer.server.moveStatus = status;
      await app.moveTo(beta);
      expect(app.migrationReconnectPending, isTrue);
      expect(computer.service.records['selected_location'], beta.id);
      computer.closeWindow(app);
      computer.server.placements.clear();
      return (computer, await computer.openWindow());
    }

    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      test('one attempt connects to the new city once it is ready, '
          'kill switch=$killSwitch', () async {
        final (computer, app) = await reopened(security: security);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        computer.server.endMove();
        await (killSwitch ? app.retryConnection() : app.quickConnect());
        // Without a protection, the follow-up already resumed at startup.
        if (!killSwitch) await app.pollLocationMigrationNow();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, beta.id);
        expect(app.selectedLocation?.id, beta.id);
        expect(computer.server.placements, isEmpty);
        expect(computer.marker, isNull);
      });
    }

    test('an attempt made before the end waits for it', () async {
      // The device list still shows the former city.
      final (computer, app) = await reopened();
      await app.retryConnection();
      await settle();
      expect(computer.server.cityOf('dev_1').id, alpha.id);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.migrationReconnectPending, isTrue);
      expect(app.isLocationMigrationActive, isTrue);

      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.server.placements, isEmpty);
      expect(computer.service.stops, isEmpty);
    });

    test('a first reading refused at startup does not end it', () async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        security: _killSwitches[false]!,
      );
      computer.server.moveStatus = LocationMigrationStatus.activating;
      await app.moveTo(beta);
      computer.closeWindow(app);
      computer.server
        ..placements.clear()
        ..onRequest = (request) {
          if (request == 'follow') throw refusal(503, 'service_unavailable');
        };
      final again = await computer.openWindow();
      computer.server
        ..onRequest = null
        ..endMove();
      await again.quickConnect();
      await settle();
      await again.pollLocationMigrationNow();
      await settle();
      expect(again.vpnStatus, VpnStatus.connected);
      expect(again.tunnelLocationId, beta.id);
      expect(computer.server.placements, isEmpty);
    });

    test('a move left by an earlier window ends in its city', () async {
      // That window wrote the city only at the end of the move.
      final (computer, app) = await reopened();
      computer.closeWindow(app);
      computer.service.records['selected_location'] = alpha.id;
      expect(computer.marker?['selection'], beta.id);
      computer.changeMarker({'selection': alpha.id});
      final again = await computer.openWindow();
      computer.server.endMove();
      await again.retryConnection();
      await settle();
      expect(again.vpnStatus, VpnStatus.connected);
      expect(again.tunnelLocationId, beta.id);
      expect(computer.server.placements, isEmpty);
    });

    test('the former city chosen since then is respected', () async {
      final (computer, app) = await reopened();
      await app.selectLocation(alpha);
      expect(computer.service.records['selected_location'], alpha.id);
      computer.server.endMove();
      await app.retryConnection();
      await settle();
      expect(app.tunnelLocationId, isNot(beta.id));
      expect(app.selectedLocation?.id, alpha.id);
      expect(computer.service.records['selected_location'], alpha.id);
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(computer.server.placements, ['migrate alpha-01']);
    });

    test('the move of another account is left alone', () async {
      final (computer, app) = await reopened();
      computer.closeWindow(app);
      expect(computer.marker?['user'], f.account.userId);
      computer.changeMarker({'user': 'another-user'});
      computer.server.forgetMove();
      computer.service.records['selected_location'] = alpha.id;
      computer.events.clear();
      final other = await computer.openWindow();
      await other.retryConnection();
      await settle();
      expect(other.vpnStatus, VpnStatus.connected);
      expect(other.tunnelLocationId, alpha.id);
      expect(computer.events, isNot(contains('follow')));
      expect(computer.server.placements, isEmpty);
    });

    test('the command of this computer finds the confirmed city', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.draining;
      await app.moveTo(beta);
      // Read by `fuzevpn connect` without a city, window open or not.
      expect(computer.service.records['selected_location'], beta.id);
    });

    test('a deleted device takes its move with it', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.activating;
      await app.moveTo(beta);
      expect(app.isLocationMigrationActive, isTrue);
      // `fuzevpn logout`, then another device bound by `fuzevpn`.
      computer.server.enrolled('dev_2', openVpn: true);
      computer.service.records['current_device_id'] = 'dev_2';
      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      expect(app.currentDeviceId, 'dev_2');
      expect(app.isLocationMigrationActive, isFalse);
      expect(app.locationMigration, isNull);
      expect(computer.marker, isNull);
      computer.server.placements.clear();
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.server.placements, ['migrate beta-01']);
    });
  });

  group('a move that the account forgot', () {
    test('the city chosen stays, and nothing connects elsewhere', () async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        security: _killSwitches[false]!,
      );
      await app.setAutoConnectOnLaunch(true);
      computer.server.moveStatus = LocationMigrationStatus.draining;
      await app.moveTo(beta);
      computer
        ..closeWindow(app)
        ..server.forgetMove()
        ..server.placements.clear()
        ..events.clear();
      final again = await computer.openWindow();
      expect(again.selectedLocation?.id, beta.id);
      expect(computer.service.records['selected_location'], beta.id);
      expect(computer.marker, isNull);
      expect(again.vpnStatus, isNot(VpnStatus.connected));
      expect(computer.events, isNot(contains('openvpn.importAndConnect')));
      expect(again.locationMigrationError, _abandoned);
      expect(again.isLocationMigrationActive, isFalse);
      expect(again.realDeviceLocation?.id, alpha.id);
    });

    test('the next attempt asks for that city again', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.draining;
      await app.moveTo(beta);
      computer
        ..closeWindow(app)
        ..server.forgetMove()
        ..server.moveStatus = LocationMigrationStatus.ready
        ..server.placements.clear();
      final again = await computer.openWindow();
      await again.retryConnection();
      await settle();
      expect(again.selectedLocation?.id, beta.id);
      expect(again.errorMessage, _abandoned);
      expect(computer.server.placements, isEmpty);
      expect(again.vpnStatus, VpnStatus.blocked);
      await again.retryConnection();
      await settle();
      expect(again.vpnStatus, VpnStatus.connected);
      expect(again.tunnelLocationId, beta.id);
      expect(computer.server.placements, ['migrate beta-01']);
    });
  });

  // Windows, and Linux without a saved choice: the city of the device becomes
  // the choice again.
  for (final linux in [true, false]) {
    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      // There, Windows first tries the tunnel that it had.
      if (!linux && killSwitch) continue;
      testWidgets('a forgotten move gives its reason to the connection that '
          'waited for it, linux=$linux, kill switch=$killSwitch', (
        tester,
      ) async {
        PlatformFeatures.debugLinuxOverride = linux;
        final computer = LinuxComputer(protocol: 'openvpn')
          ..enrolled('dev_1', openVpn: true);
        computer.service
          ..withoutPreparation = true
          ..records['app_language'] = 'fr'
          ..records['security_settings'] = security
          ..records.remove('selected_location')
          ..records[linux ? 'recent_locations' : 'selected_location'] = beta.id;
        computer.server.moveStatus = LocationMigrationStatus.draining;
        final former = computer.window();
        await tester.pumpWidget(FuzeVpnApp(controller: former));
        await _run(tester);
        await _run(tester, former.quickConnect);
        expect(computer.marker, isNotNull);
        await tester.pumpWidget(const SizedBox.shrink());
        computer.closeWindow(former);

        // The next window cannot follow the move when it opens.
        computer.server.onRequest = (request) {
          if (request == 'follow') throw refusal(503, 'service_unavailable');
        };
        final app = computer.window();
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await _run(tester);
        computer.server
          ..onRequest = null
          ..forgetMove();
        await _run(tester, killSwitch ? app.retryConnection : app.quickConnect);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.vpnStatus == VpnStatus.blocked, killSwitch);
        expect(app.errorMessage, _abandoned);
        expect(find.text(_abandoned), findsWidgets);
        expect(
          find.byKey(const ValueKey('retry-under-kill-switch')),
          killSwitch ? findsOneWidget : findsNothing,
        );
        await tester.pumpWidget(const SizedBox.shrink());
        computer.closeWindow(app);
      });
    }
  }

  test('Windows: a session that ends during a move asks for an account '
      'only', () async {
    PlatformFeatures.debugLinuxOverride = false;
    final (computer, app) = await connected(protocol: 'openvpn');
    computer.server.refuses = (_) => refusal(401, 'unauthorized');
    await app.moveTo(beta);
    expect(app.profile, isNull);
    expect(app.takeSignInConnectionRequest(), isFalse);
  });

  group('a move still running', () {
    test('its follow-up resumes with the network, once', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server
        ..moveStatus = LocationMigrationStatus.draining
        ..moveRetryAfter = 300;
      await app.moveTo(beta);
      expect(app.isLocationMigrationPaused, isTrue);
      expect(app.migrationReconnectPending, isTrue);
      computer.events.clear();

      computer.server
        ..moveRetryAfter = 0
        ..endMove();
      await computer.networkReturns(app);
      expect(computer.events.where((e) => e == 'follow'), hasLength(1));
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.service.stops, isEmpty);
    });

    test('a restart of the service does not lose it', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.activating;
      await app.moveTo(beta);
      await computer.announce(app, ServiceTunnelEvent.restarted);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isLocationMigrationActive, isTrue);
      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      if (app.vpnStatus != VpnStatus.connected) {
        expect(app.canRetryConnection, isTrue);
        await app.retryConnection();
        await settle();
      }
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.server.placements, ['migrate beta-01']);
      expect(computer.service.stops, isEmpty);
    });

    test('its follow-up waits for the delay of the account', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server
        ..moveStatus = LocationMigrationStatus.draining
        ..onRequest = (request) {
          if (request == 'follow') {
            throw const ApiException(
              statusCode: 429,
              observedHttpStatus: 429,
              errorCode: 'rate_limited',
              retryAfterSeconds: 300,
            );
          }
        };
      await app.moveTo(beta);
      await app.pollLocationMigrationNow();
      await settle();
      expect(app.isLocationMigrationPaused, isTrue);
      computer.events.clear();
      await computer.networkReturns(app);
      expect(computer.events, isNot(contains('follow')));
      expect(app.migrationReconnectPending, isTrue);
    });

    for (final protocol in ['openvpn', 'wireguard']) {
      test('connecting again asks for the connection at its end, '
          '$protocol', () async {
        final (computer, app) = await connected(protocol: 'openvpn');
        computer.server.moveStatus = LocationMigrationStatus.draining;
        await app.moveTo(beta);
        app.cancelMigrationReconnect();
        await app.disconnectVpn();
        expect(app.migrationReconnectPending, isFalse);
        await app.setProtocolPreference(
          protocol == 'openvpn'
              ? VpnProtocolPreference.openVpn
              : VpnProtocolPreference.wireGuard,
        );
        await app.quickConnect();
        await settle();
        expect(app.migrationReconnectPending, isTrue);

        computer.server.endMove();
        await app.pollLocationMigrationNow();
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol?.name.toLowerCase(), protocol);
        expect(app.tunnelLocationId, beta.id);
      });
    }

    test('a stop after that click wins', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.draining;
      await app.moveTo(beta);
      await app.disconnectVpn();
      await app.quickConnect();
      await settle();
      await app.disconnectVpn();
      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(computer.service.tunnel, isNull);
      expect(app.selectedLocation?.id, beta.id);
    });

    for (final MapEntry(key: killSwitch, value: security)
        in _killSwitches.entries) {
      test('one that needs help is named, not called a wait, '
          'kill switch=$killSwitch', () async {
        final (computer, app) = await connected(
          protocol: 'openvpn',
          security: security,
        );
        computer.server.moveStatus = LocationMigrationStatus.draining;
        await app.moveTo(beta);
        computer.server.moveStatus = LocationMigrationStatus.blocked;
        await app.pollLocationMigrationNow();
        await settle();
        final reason = app.locationMigrationError;
        expect(reason, contains('assistance'));
        expect(app.errorMessage, killSwitch ? _interrupted : isNull);
        for (final city in [alpha, beta]) {
          await app.selectLocation(city);
          await (killSwitch ? app.retryConnection() : app.quickConnect());
          await settle();
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(app.vpnStatus == VpnStatus.blocked, killSwitch);
          expect(app.errorMessage, reason, reason: city.id);
        }
      });
    }
  });

  group('what stays on screen', () {
    test('a cancelled wait that ends keeps a way to connect', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      computer.server.moveStatus = LocationMigrationStatus.draining;
      await app.moveTo(beta);
      expect(app.errorMessage, contains('continue'));
      app.cancelMigrationReconnect();
      var active = true;
      app.addListener(() => active = app.isLocationMigrationActive);
      computer.server.endMove();
      await app.pollLocationMigrationNow();
      await settle();
      expect(active, isFalse, reason: 'the screens are told of the end');
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _interrupted);
      expect(app.canRetryConnection, isTrue);
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.service.stops, isEmpty);
    });

    for (final next in ['connect', 'disconnect']) {
      test('the refusal of an ended change leaves with the next command: '
          '$next', () async {
        final (computer, app) = await connected(protocol: 'openvpn');
        await app.disconnectVpn();
        await app.selectLocation(beta);
        computer.server.refuses = (_) => refusal(503, 'target_unavailable');
        await app.quickConnect();
        await settle();
        expect(app.locationMigrationError, endsWith(_refused));
        expect(app.pendingTargetLocation, isNull);
        computer.server.refuses = null;
        await (next == 'connect' ? app.retryConnection() : app.disconnectVpn());
        await settle();
        expect(app.locationMigrationError, isNull);
        expect(app.locationMigrationMessage, isNull);
        if (next == 'connect') expect(app.tunnelLocationId, beta.id);
      });
    }
  });

  group('the choice of a city', () {
    test('a closed question no longer holds the next change', () async {
      final (computer, app) = await connected(
        protocol: 'openvpn',
        amneziaWg: true,
      );
      expect(
        await app.prepareLocationChange(beta),
        LocationChangePreparation.confirmationRequired,
      );
      app.cancelPreparedLocationChange(beta);
      expect(app.pendingTargetLocation, isNull);
      expect(app.isPreparedTargetCurrent(beta), isFalse);
      await app.disconnectVpn();
      // `fuzevpn connect beta-01` writes its choice before it connects.
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      computer.service.records['selected_location'] = beta.id;
      await app.quickConnect();
      await settle();
      expect(computer.server.placements, [
        'migrate beta-01',
        'register beta-01',
      ]);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
    });

    test('a change that cannot even be asked for says so', () async {
      final (computer, app) = await connected(protocol: 'openvpn');
      await app.disconnectVpn();
      await app.selectLocation(beta);
      // The vault stops answering once the protection is armed.
      computer.service.onPrepared = () async =>
          computer.service.storeFailures['read access_token'] =
              'storage_failure';
      await app.quickConnect();
      await settle();
      expect(computer.server.placements, isEmpty);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.locationMigrationError, isNotNull);
      expect(app.errorMessage, app.locationMigrationError);
      expect(app.pendingTargetLocation, isNull);
      expect(app.canRetryConnection, isTrue);
    });

    test('the city of the tunnel replaces another choice', () async {
      final (computer, app) = await connected();
      // Written by a command that failed before it stopped the tunnel.
      computer.service.records['selected_location'] = beta.id;
      await computer.choicesChanged(app);
      expect(app.selectedLocation?.id, beta.id);
      computer.events.clear();
      expect(
        await app.prepareLocationChange(alpha),
        LocationChangePreparation.alreadyOnTarget,
      );
      expect(app.selectedLocation?.id, alpha.id);
      expect(computer.service.records['selected_location'], alpha.id);
      expect(computer.events.where((e) => e.contains('.')), isEmpty);
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('under the VPN of another account it is only saved', () async {
      final computer = LinuxComputer()
        ..enrolled('dev_1')
        ..service.connected('wireguard')
        ..service.ownedByAnother = true;
      final app = await computer.openWindow();
      expect(app.runtimeOwnedByAnotherUser, isTrue);
      computer.events.clear();
      expect(
        await app.prepareLocationChange(beta),
        LocationChangePreparation.selectedLocally,
      );
      expect(computer.service.records['selected_location'], beta.id);
      expect(computer.events.where((e) => e.contains('.')), isEmpty);
      expect(computer.service.tunnel, 'wireguard');
    });
  });

  group('the window', () {
    Future<(LinuxComputer, AppController)> open(
      WidgetTester tester, {
      bool amneziaWg = false,
    }) async {
      tester.view.physicalSize = const Size(1280, 1400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final computer = LinuxComputer(protocol: 'openvpn')
        ..enrolled('dev_1', openVpn: true, amneziaWg: amneziaWg);
      computer.service
        ..withoutPreparation = true
        ..records['app_language'] = 'fr';
      final app = computer.window();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await _run(tester);
      expect(app.isInitialized, isTrue);
      return (computer, app);
    }

    Future<void> close(
      WidgetTester tester,
      LinuxComputer computer,
      AppController app,
    ) async {
      await tester.pumpWidget(const SizedBox.shrink());
      computer.closeWindow(app);
    }

    Future<void> pickBeta(WidgetTester tester, AppController app) async {
      app.selectSection(AppSection.locations);
      await _run(tester);
      final select = find.byKey(const ValueKey('location-select-country-PL'));
      await tester.ensureVisible(select);
      await tester.tap(select);
      await _run(tester);
      expect(find.text('Changer de serveur ?'), findsOneWidget);
    }

    testWidgets('a question closed without an answer is forgotten', (
      tester,
    ) async {
      final (computer, app) = await open(tester);
      await _run(tester, app.quickConnect);
      await pickBeta(tester, app);
      await tester.tap(find.text('Annuler'));
      await _run(tester);
      expect(app.pendingTargetLocation, isNull);
      expect(app.isPreparedTargetCurrent(beta), isFalse);
      expect(app.tunnelLocationId, alpha.id);
      await close(tester, computer, app);
    });

    testWidgets('a refused change says why, and names each way out', (
      tester,
    ) async {
      final (computer, app) = await open(tester);
      computer.server.refuses = (city) =>
          city == beta.id ? refusal(409, 'device_location_locked') : null;
      await _run(tester, app.quickConnect);
      expect(app.tunnelLocationId, alpha.id);
      await pickBeta(tester, app);
      await tester.tap(find.widgetWithText(FilledButton, 'Changer de serveur'));
      await _run(tester);
      expect(
        find.descendant(
          of: find.byType(SnackBar),
          matching: find.text(_locked),
        ),
        findsOneWidget,
      );
      app.selectSection(AppSection.connection);
      await _run(tester);
      expect(find.text(_locked), findsWidgets);
      expect(find.text('Retirer l’appareil'), findsOneWidget);
      // The tunnel is already there.
      expect(find.text('Revenir à Alpha 1'), findsNothing);

      await _run(tester, app.disconnectVpn);
      await _run(tester, () => app.selectLocation(beta));
      await _run(tester, app.quickConnect);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(find.text(_locked), findsWidgets);
      expect(find.text('Retirer l’appareil'), findsOneWidget);
      final back = find.text('Revenir à Alpha 1');
      await tester.ensureVisible(back);
      await tester.tap(back);
      await _run(tester);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(find.text(_locked), findsNothing);
      // Each request got its answer from the account.
      expect(computer.server.placements, [
        'migrate beta-01',
        'migrate beta-01',
      ]);

      await _run(tester, app.disconnectVpn);
      await _run(tester, () => app.selectLocation(beta));
      await _run(tester, app.quickConnect);
      final remove = find.text('Retirer l’appareil');
      await tester.ensureVisible(remove);
      await tester.tap(remove);
      await _run(tester);
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(computer.events, isNot(contains('revoke')));
      await close(tester, computer, app);
    });

    testWidgets('a wait shows what it waits for, and its action', (
      tester,
    ) async {
      final (computer, app) = await open(tester);
      await _run(tester, app.quickConnect);
      computer.server
        ..moveStatus = LocationMigrationStatus.draining
        ..moveRetryAfter = 300;
      await _run(tester, () async {
        await app.prepareLocationChange(beta);
        await app.confirmPreparedLocationChange();
      });
      expect(app.isLocationMigrationPaused, isTrue);
      expect(find.text('Reconnexion automatique'), findsNothing);
      expect(find.textContaining('La préparation continue'), findsNothing);
      expect(find.text('Actualiser le suivi'), findsOneWidget);

      // The end of the move, once nobody waits for its connection.
      app.cancelMigrationReconnect();
      computer.server.endMove();
      await _run(tester, app.pollLocationMigrationNow);
      expect(find.text(_interrupted), findsOneWidget);
      final retry = find.byKey(const ValueKey('retry-under-kill-switch'));
      expect(retry, findsOneWidget);
      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await _run(tester);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      expect(computer.service.stops, isEmpty);
      await close(tester, computer, app);
    });

    testWidgets('a refusal under the kill switch can be tried again', (
      tester,
    ) async {
      final (computer, app) = await open(tester);
      computer.server.refuses = (_) => refusal(503, 'target_unavailable');
      await _run(tester, () => app.selectLocation(beta));
      await _run(tester, app.quickConnect);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.migrationShowsConnectionError, isTrue);
      final retry = find.byKey(const ValueKey('retry-under-kill-switch'));
      expect(retry, findsOneWidget);
      computer.server.refuses = null;
      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await _run(tester);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
      await close(tester, computer, app);
    });
  });

  for (final renewal in [false, true]) {
    test('a tunnel of the other protocol is stopped as what it is, '
        'renewal=$renewal', () async {
      // `fuzevpn connect beta-01` prepared OpenVPN, then failed: the WireGuard
      // tunnel still stands, and the service suspends it under its own name.
      final computer = LinuxComputer(protocol: 'openvpn')
        ..enrolled('dev_1', openVpn: true);
      computer.service
        ..records['selected_location'] = renewal ? alpha.id : beta.id
        ..tunnel = 'wireguard'
        ..reason = 'no_handshake'
        ..protection = 'openvpn'
        ..phase = 'prepared';
      final app = await computer.openWindow();
      expect(app.vpnStatus, VpnStatus.blocked);
      computer.events.clear();
      await (renewal ? app.renewOpenVpnProfile() : app.retryConnection());
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(app.tunnelLocationId, renewal ? alpha.id : beta.id);
      expect(
        computer.server.placements,
        renewal ? isEmpty : ['migrate beta-01'],
      );
      final commands = computer.events.where((e) => e.contains('.')).toList();
      expect(commands, contains('wireguard.suspendForMigration'));
      expect(
        commands.indexOf('wireguard.suspendForMigration'),
        lessThan(commands.indexOf('openvpn.importAndConnect')),
      );
      expect(computer.service.stops, isEmpty);
    });
  }
}

/// The window runs on the clock of the test, its service and its account
/// outside of it.
Future<void> _run(
  WidgetTester tester, [
  Future<void> Function()? action,
]) async {
  var done = action == null;
  if (action != null) unawaited(action().whenComplete(() => done = true));
  for (var i = 0; i < 40; i++) {
    await tester.pump(const Duration(milliseconds: 50));
    await tester.runAsync(() => settle(4));
  }
  expect(done, isTrue);
}

const _abandoned =
    'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.';
const _interrupted =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';

const _notMade = 'Le changement de serveur n’a pas pu être effectué.';
const _unverified = 'Impossible de vérifier l’emplacement de cet appareil.';
const _importantError = VpnNotificationEvent.importantError;
