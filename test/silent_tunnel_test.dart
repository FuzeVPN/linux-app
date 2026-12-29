// SPDX-License-Identifier: MPL-2.0
// The way to the API follows the tunnel. A request must never be sent on a
// connection opened through a tunnel that is gone, nor into a tunnel whose
// server no longer answers. Synthetic values only.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'subscription_models_test.dart' show subscriptionJson;
import 'support/linux_service.dart';

const _otherAccount =
    'Le VPN est utilisé par un autre compte de cet ordinateur. Ce compte peut l’arrêter depuis sa session, ou un administrateur peut exécuter « sudo fuzevpn disconnect ».';

/// No request follows a call that may have changed the route without a new
/// connection in between.
void _expectFreshConnections(List<String> events) {
  String? changed;
  for (final event in events) {
    if (event == 'new connections') {
      changed = null;
    } else if (event.contains('.')) {
      changed = event;
    } else {
      expect(changed, isNull, reason: '$event after $changed in $events');
    }
  }
}

void _expectOrder(List<String> events, List<String> expected) {
  var from = 0;
  for (final event in expected) {
    final at = events.indexOf(event, from);
    expect(at, isNot(-1), reason: '$event after ${events.take(from)}: $events');
    from = at + 1;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  test('every answer that may change the route is told, and only those', () {
    return TestAsyncUtils.guard(() async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      const channels = [
        MethodChannel('com.fuzevpn/windows_wireguard'),
        MethodChannel('com.fuzevpn/windows_openvpn'),
        MethodChannel('com.fuzevpn/linux_system'),
        MethodChannel('com.fuzevpn/windows_secure_store'),
      ];
      var answered = false;
      for (final channel in channels) {
        messenger.setMockMethodCallHandler(channel, (call) async {
          await Future<void>.delayed(Duration.zero);
          answered = true;
          if (call.arguments == 'refuse') {
            throw PlatformException(code: 'tunnel_failure');
          }
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      }
      var told = 0;
      void listener() {
        expect(answered, isTrue);
        told++;
      }

      DaemonChannel.addRouteListener(listener);
      addTearDown(() => DaemonChannel.removeRouteListener(listener));
      Future<int> after(String channel, String method, {bool ok = true}) async {
        told = 0;
        answered = false;
        final call = DaemonChannel(
          channel,
        ).invokeMethod<Object?>(method, ok ? null : 'refuse');
        ok ? await call : await expectLater(call, throwsA(anything));
        return told;
      }

      for (final channel in ['wireguard', 'openvpn']) {
        for (final method in [
          'prepareConnection',
          'suspendForMigration',
          'connect',
          'reconnect',
          'disconnect',
          'resetIdentity',
        ]) {
          expect(await after(channel, method), 1, reason: method);
          expect(await after(channel, method, ok: false), 1, reason: method);
        }
        for (final method in [
          'isConnected',
          'networkProtectionStatus',
          'trafficStatistics',
          'getPublicKeyForPreparation',
          'updateStealthEntries',
          'deviceMoved',
          'resolveApiAddresses',
        ]) {
          expect(await after(channel, method), 0, reason: method);
        }
      }
      expect(await after('system', 'status'), 0);
      expect(await after('store', 'write'), 0);
      await DaemonChannel.interruptConnection();
      expect(told, 1);
      DaemonChannel.removeRouteListener(listener);
      expect(await after('wireguard', 'connect'), 0);
    });
  });

  void renewableSession(LinuxComputer c) =>
      c.service.records['renewable_session'] = RenewableSession(
        tokens: AccountServer.session('B', c.now.add(const Duration(hours: 1))),
      ).encode();

  group('no request reuses a connection of the tunnel just stopped:', () {
    Future<(LinuxComputer, AppController)> connected() async {
      final c = LinuxComputer(protocol: 'openvpn')
        ..enrolled('dev_1', openVpn: true);
      c.service.connected('openvpn');
      renewableSession(c);
      final app = await c.openWindow();
      expect(app.vpnStatus, VpnStatus.connected);
      // The session is due: its renewal goes through the tunnel in place.
      c.now = c.now.add(const Duration(minutes: 58));
      c.events.clear();
      return (c, app);
    }

    test('a server change', () async {
      final (c, app) = await connected();
      expect(
        await app.prepareLocationChange(beta),
        LocationChangePreparation.confirmationRequired,
      );
      await app.confirmPreparedLocationChange();
      await settle();
      _expectOrder(c.events, [
        'rotate',
        'openvpn.suspendForMigration',
        'new connections',
        'migrate',
      ]);
      _expectFreshConnections(c.events);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, beta.id);
    });

    test('an OpenVPN renewal', () async {
      final (c, app) = await connected();
      await app.renewOpenVpnProfile();
      await settle();
      _expectOrder(c.events, [
        'rotate',
        'openvpn.suspendForMigration',
        'new connections',
        'renew openvpn',
      ]);
      _expectFreshConnections(c.events);
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('the removal of this computer', () async {
      final (c, app) = await connected();
      expect(
        await app.revokeDevice(app.devices.single),
        DeviceRevocationResult.revoked,
      );
      await app.refreshDevices();
      _expectOrder(c.events, [
        'revoke',
        'wireguard.disconnectAll',
        'new connections',
        'list',
      ]);
      _expectFreshConnections(c.events);
    });
  });

  group('a tunnel that is not connected any more, at Retry:', () {
    /// The tunnel catches every request until it is stopped.
    Future<(LinuxComputer, AppController)> interrupted({
      required String reason,
      String tunnel = 'openvpn',
      bool swallows = true,
    }) async {
      final c = LinuxComputer(protocol: tunnel)
        ..enrolled('dev_1', openVpn: true);
      c.service
        ..records['security_settings'] = 'v3|1|1|1|0'
        ..connected(tunnel);
      renewableSession(c);
      final app = await c.openWindow();
      c.service.reason = reason;
      if (swallows) {
        c.server.onRequest = (_) {
          if (c.service.tunnel != null && c.service.reason != null) {
            throw const SocketException('synthetic');
          }
        };
      }
      await c.announce(app, ServiceTunnelEvent.historyLost);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canRetryConnection, isTrue);
      c.events.clear();
      return (c, app);
    }

    for (final tunnel in ['openvpn', 'wireguard']) {
      test('a silent server, $tunnel: the API is reached beside it', () async {
        final (c, app) = await interrupted(
          reason: 'serverSilent',
          tunnel: tunnel,
        );
        await app.retryConnection();
        await settle();
        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(c.events.take(4), [
          '$tunnel.prepareConnection',
          'new connections',
          '$tunnel.suspendForMigration',
          'new connections',
        ]);
        expect(
          c.events.where((event) => event == '$tunnel.suspendForMigration'),
          hasLength(1),
        );
        expect(c.service.stops, isEmpty);
        expect(c.events.where((it) => it.endsWith('.disconnect')), isEmpty);
        _expectFreshConnections(c.events);
      });
    }

    test('a silent server: what the API answers is shown', () async {
      final (c, app) = await interrupted(reason: 'serverSilent');
      c.server.subscribed = false;
      await app.retryConnection();
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
      expect(c.service.protection, 'openvpn');
      expect(c.service.stops, isEmpty);
      // The next attempt finds no tunnel left to stop.
      c
        ..server.subscribed = true
        ..events.clear();
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(c.events, isNot(contains('openvpn.suspendForMigration')));
    });

    for (final (name, renew) in [('renewal', true), ('new identity', false)]) {
      test('a silent server, $name', () async {
        final (c, app) = await interrupted(
          reason: 'serverSilent',
          tunnel: renew ? 'openvpn' : 'wireguard',
        );
        // The session is due: renewing it is the first request.
        c.now = c.now.add(const Duration(minutes: 58));
        await (renew
            ? app.renewOpenVpnProfile()
            : app.retryAfterIdentityReset());
        await settle();
        expect(app.vpnStatus, VpnStatus.connected);
        _expectOrder(c.events, [
          '${renew ? 'openvpn' : 'wireguard'}.suspendForMigration',
          'rotate',
        ]);
        expect(c.events.where((event) => event == 'rotate'), hasLength(1));
        expect(c.service.stops, isEmpty);
        _expectFreshConnections(c.events);
      });
    }

    test('the server answers again meanwhile: the tunnel stays', () async {
      final (c, app) = await interrupted(reason: 'serverSilent');
      c.service.onPrepared = () async => c.service.reason = null;
      await app.retryConnection();
      expect(c.events, isNot(contains('openvpn.suspendForMigration')));
      expect(c.service.stops, isEmpty);
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('a suspension that fails ends the attempt, protected', () async {
      final (c, app) = await interrupted(reason: 'serverSilent');
      c.service.failures['suspendForMigration'] = 'tunnel_failure';
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isConnectionBusy, isFalse);
      expect(c.events, isNot(contains('subscription')));
      expect(c.service.stops, isEmpty);
      expect(c.service.protection, 'openvpn');
    });

    test('the service is bringing it back: its attempt ends first', () async {
      final (c, app) = await interrupted(reason: 'connecting');
      c.service
        ..reconnecting = true
        // Its preparation ends that attempt, and the tunnel with it.
        ..onPrepared = () async => c.service.tunnel = c.service.reason = null;
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(c.events.take(2), [
        'openvpn.prepareConnection',
        'new connections',
      ]);
      expect(c.events, isNot(contains('openvpn.suspendForMigration')));
      expect(c.service.stops, isEmpty);
      _expectFreshConnections(c.events);
    });

    for (final (reason, reconnecting) in [
      ('serverSilent', false),
      ('connecting', true),
    ]) {
      for (final offline in [true, false]) {
        test('$reason: it stays when the attempt cannot succeed, '
            '${offline ? 'offline' : 'without OpenVPN'}', () async {
          final (c, app) = await interrupted(reason: reason);
          c.service.reconnecting = reconnecting;
          offline
              ? c.service.network = 'offline'
              : c.service.openVpnMissing = true;
          await app.retryConnection();
          expect(c.events.toSet().difference({'new connections'}), isEmpty);
          expect(c.service.tunnel, 'openvpn');
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.isConnectionBusy, isFalse);
          expect(
            offline ? app.errorMessage : app.deviceEnrollmentIssue?.message,
            contains(
              offline
                  ? 'Aucune connexion Internet.'
                  : 'OpenVPN n’est pas installé',
            ),
          );
        });
      }
    }

    for (final reason in ['interfaceLost', 'connecting', 'unknown']) {
      test('$reason: nothing is stopped before the requests', () async {
        final (c, app) = await interrupted(reason: reason, swallows: false);
        await app.retryConnection();
        final before = c.events.takeWhile((event) => event != 'subscription');
        expect(before.where((event) => event.contains('.')), isEmpty);
        expect(c.events, contains('subscription'));
        expect(c.events, isNot(contains('openvpn.suspendForMigration')));
      });
    }

    test('an earlier service gives no reason: nothing is stopped', () async {
      final (c, app) = await interrupted(reason: '', swallows: false);
      await app.retryConnection();
      expect(c.events.first, isNot('openvpn.prepareConnection'));
      expect(c.events, isNot(contains('openvpn.suspendForMigration')));
    });

    test('taken over by another account: no request, no write', () async {
      final (c, app) = await interrupted(reason: 'serverSilent');
      final saved = {...c.service.records};
      c.service.ownedByAnother = true;
      await app.retryConnection();
      expect(app.errorMessage, _otherAccount);
      expect(app.isConnectionBusy, isFalse);
      expect(c.events.toSet().difference({'new connections'}), isEmpty);
      expect(c.service.records, saved);
    });
  });

  group('a tunnel replaced, or a service between two attempts:', () {
    late HttpServer http;
    late List<String> requests;
    late bool Function() lost;

    setUp(() async {
      // The test binding answers every HttpClient request with 400.
      final overrides = HttpOverrides.current;
      HttpOverrides.global = null;
      addTearDown(() => HttpOverrides.global = overrides);
      requests = [];
      lost = () => false;
      http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => http.close(force: true));
      http.listen((request) async {
        requests.add(request.uri.path);
        if (lost()) {
          (await request.response.detachSocket(writeHeaders: false)).destroy();
          return;
        }
        request.response
          ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
          ..write(
            jsonEncode(switch (request.uri.path) {
              '/v1/me' => {'user_id': 'audit-user', 'email_verified': true},
              '/v1/locations' => {
                'locations': [
                  for (final location in [alpha, beta])
                    {
                      'id': location.id,
                      'city': location.city,
                      'country_code': location.countryCode,
                      'display_name': location.displayName,
                      'supported_protocols': ['wireguard', 'openvpn'],
                    },
                ],
              },
              '/v1/devices' => {
                'limit': 5,
                'devices': [
                  {
                    'device_id': 'dev_1',
                    'location': {
                      'id': alpha.id,
                      'city': alpha.city,
                      'country_code': alpha.countryCode,
                      'display_name': alpha.displayName,
                    },
                  },
                ],
              },
              _ => {...subscriptionJson(), 'has_access': false},
            }),
          );
        await request.response.close();
      });
    });

    Future<(LinuxComputer, AppController)> replaced({
      bool preparing = false,
      String protocol = 'wireguard',
    }) async {
      final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
      c.service
        ..records['security_settings'] = 'v3|1|1|1|0'
        ..connected('wireguard');
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${http.port}'),
      );
      addTearDown(api.close);
      final app = await c.openWindow(api: api);
      while (app.isLoadingDevices || app.profile == null) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      c.service
        ..reason = 'replaced'
        ..preparing = preparing
        ..phase = 'prepared'
        ..protection = 'openvpn';
      await c.announce(app, ServiceTunnelEvent.historyLost);
      expect(app.canRetryConnection, isTrue);
      c.events.clear();
      requests.clear();
      return (c, app);
    }

    int subscriptions() =>
        requests.where((path) => path == '/v1/billing/subscription').length;

    test('nothing is stopped while the API answers', () async {
      final (c, app) = await replaced();
      await app.retryConnection();
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
      expect(requests.where((path) => path != '/v1/devices'), [
        '/v1/billing/subscription',
      ]);
      expect(c.events, isEmpty);
      expect(c.service.tunnel, 'wireguard');
    });

    test('a first request that fails is sent once more without it', () async {
      final (c, app) = await replaced();
      lost = () => c.service.tunnel != null;
      await app.retryConnection();
      expect(c.events, [
        'wireguard.prepareConnection',
        'wireguard.suspendForMigration',
      ]);
      expect(requests.first, requests[1]);
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
      expect(c.service.protection, 'wireguard');
      expect(c.service.stops, isEmpty);
    });

    test('also when it is not the first one', () async {
      final (c, app) = await replaced();
      lost = () => c.service.tunnel != null && requests.length > 1;
      await app.retryConnection();
      expect(requests.toSet(), hasLength(greaterThan(1)));
      expect(c.events, contains('wireguard.suspendForMigration'));
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
    });

    for (final offline in [true, false]) {
      test('it stays when the attempt cannot succeed, '
          '${offline ? 'offline' : 'without OpenVPN'}', () async {
        final (c, app) = await replaced(protocol: 'openvpn');
        offline
            ? c.service.network = 'offline'
            : c.service.openVpnMissing = true;
        lost = () => true;
        await app.retryConnection();
        expect(c.events, isEmpty);
        expect(c.service.tunnel, 'wireguard');
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(
          offline ? app.errorMessage : app.deviceEnrollmentIssue?.message,
          contains(
            offline
                ? 'Aucune connexion Internet.'
                : 'OpenVPN n’est pas installé',
          ),
        );
      });
    }

    /// The tunnel is gone, and the service waits before its next attempt.
    Future<(LinuxComputer, AppController)> between() async {
      final (c, app) = await replaced();
      c.service
        ..tunnel = c.service.reason = null
        ..protection = 'wireguard'
        ..reconnecting = true;
      return (c, app);
    }

    void attempts(LinuxComputer c) => c.service
      ..tunnel = 'wireguard'
      ..reason = 'connecting';

    test('between two attempts, the requests go first', () async {
      final (c, app) = await between();
      await app.retryConnection();
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
      expect(c.events, isEmpty);
      expect(c.service.reconnecting, isTrue);
    });

    test('an attempt that begins meanwhile is ended', () async {
      final (c, app) = await between();
      c.service.onPrepared = () async =>
          c.service.tunnel = c.service.reason = null;
      lost = () {
        if (c.service.reconnecting) attempts(c);
        return c.service.tunnel != null;
      };
      await app.retryConnection();
      expect(c.events, ['wireguard.prepareConnection']);
      expect(requests.first, requests[1]);
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
      expect(c.service.stops, isEmpty);
    });

    test('an attempt that is over already is not', () async {
      final (c, app) = await between();
      lost = () => requests.length == 1;
      await app.retryConnection();
      expect(c.events, isEmpty);
      expect(requests.first, requests[1]);
      expect(app.deviceEnrollmentIssue?.title, 'Abonnement requis');
    });

    test('an API that never answers is asked once more only', () async {
      final (c, app) = await between();
      lost = () => true;
      await app.retryConnection();
      expect(requests.where((path) => path == requests.first), hasLength(2));
      expect(app.isConnectionBusy, isFalse);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(c.service.stops, isEmpty);
    });

    test('once only, whatever follows', () async {
      final (c, app) = await replaced();
      lost = () => true;
      await app.retryConnection();
      expect(
        c.events.where((event) => event == 'wireguard.suspendForMigration'),
        hasLength(1),
      );
      expect(subscriptions(), lessThanOrEqualTo(2));
      expect(app.isConnectionBusy, isFalse);
      expect(c.service.stops, isEmpty);
    });

    test('never while its new connection is being prepared', () async {
      final (c, app) = await replaced(preparing: true);
      lost = () => c.service.tunnel != null;
      await app.retryConnection();
      expect(c.events, isNot(contains('wireguard.suspendForMigration')));
    });
  });
}
