// SPDX-License-Identifier: MPL-2.0
// A computer removed from the account comes back only when its user asks for
// a connection: neither the background preparation, nor the connection at
// launch, nor an automatic reconnection registers it again, in this window
// or in the next ones. Synthetic values only.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as audit;
import 'support/linux_service.dart';

const _key = 'device_removed';
final _account = audit.account.userId;

int _registrations(LinuxComputer c) =>
    c.events.where((event) => event == 'register').length;

void _expectRemovedShown(AppController app) {
  final issue = app.deviceEnrollmentIssue;
  expect(issue?.kind, DeviceEnrollmentIssueKind.deviceRemoved);
  expect(issue?.title, 'Appareil non enregistré');
  expect(
    issue?.message,
    'Cet ordinateur n’est pas enregistré dans votre compte. Cliquez sur Connecter pour l’ajouter.',
  );
  expect(app.isConnectionBusy, isFalse);
}

/// An automatic reconnection waits for a real delay.
Future<void> _later(bool Function() ready) async {
  for (var i = 0; i < 400 && !ready(); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 25));
  }
  expect(ready(), isTrue);
  await settle();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  const protocols = ['auto', 'wireguard', 'stealth', 'openvpn'];

  /// The user removes this computer in the window, then closes it.
  Future<LinuxComputer> removedHere({
    String protocol = 'wireguard',
    bool launch = false,
  }) async {
    final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
    if (launch) c.service.records['auto_connect_on_launch'] = 'true';
    if (launch) c.service.connected('wireguard');
    final app = await c.openWindow();
    expect(
      await app.revokeDevice(app.devices.single),
      DeviceRevocationResult.revoked,
    );
    expect(app.vpnStatus, VpnStatus.disconnected);
    await settle();
    c.closeWindow(app);
    c.events.clear();
    return c;
  }

  Future<void> expectConnectionRegisters(
    LinuxComputer c,
    AppController app,
  ) async {
    c.events.clear();
    await app.quickConnect();
    await settle();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.deviceEnrollmentIssue, isNull);
    expect(c.server.devicesOfAccount, ['dev_new_1']);
    expect(c.binding, 'dev_new_1');
    expect(c.deviceRemoved, isNull);
  }

  group('a removal the server does not accept:', () {
    late LinuxComputer c;
    late AppController app;
    setUp(() async {
      c = LinuxComputer()..enrolled('dev_1');
      c.server.enrolled('dev_2');
      app = await c.openWindow();
      expect(app.devices, hasLength(2));
      c.events.clear();
    });
    VpnDevice device(String id) =>
        app.devices.singleWhere((device) => device.deviceId == id);
    Iterable<String> shown() => app.devices.map((device) => device.deviceId);

    test('another computer is already removed', () async {
      final removed = device('dev_2');
      c.server.removed('dev_2');
      expect(await app.revokeDevice(removed), DeviceRevocationResult.revoked);
      expect(shown(), ['dev_1']);
      expect(app.deviceErrorMessage, isNull);
      expect(app.currentDeviceId, 'dev_1');
      expect(c.binding, 'dev_1');
    });

    test('this computer is already removed', () async {
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      final removed = device('dev_1');
      c.server.removed('dev_1');
      expect(await app.revokeDevice(removed), DeviceRevocationResult.revoked);
      await settle();
      expect(shown(), ['dev_2']);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(c.service.tunnel, isNull);
      expect(c.binding, isNull);
      expect(c.deviceRemoved, _account);
    });

    for (final (name, answer) in [
      ('another', refusal(404, 'not_found')),
      ('a damaged', ApiException.fromResponse(statusCode: 404, body: null)),
    ]) {
      test('$name 404 removes nothing the account still lists', () async {
        c.server.refusals['revoke'] = answer;
        expect(
          await app.revokeDevice(device('dev_1')),
          DeviceRevocationResult.failed,
        );
        expect(shown(), ['dev_1', 'dev_2']);
        expect(c.binding, 'dev_1');
        expect(app.deviceErrorMessage, 'Cet appareil n’a pas pu être retiré.');
      });
    }

    test('the session has ended', () async {
      c.server.refusals['revoke'] = refusal(401, 'unauthorized');
      expect(
        await app.revokeDevice(device('dev_2')),
        DeviceRevocationResult.failed,
      );
      await settle();
      expect(app.profile, isNull);
      expect(app.deviceErrorMessage, isNull);
    });

    for (final (name, answer, network, advice) in [
      ('a limit', refusal(429, 'rate_limited', 60), 'online', false),
      ('a server failure', refusal(500, 'internal'), 'online', false),
      ('no answer, API blocked', unanswered, 'online', false),
      ('no answer', unanswered, 'unknown', true),
    ]) {
      test('$name: advice about the connection, $advice', () async {
        c.service.network = network;
        c.server.refusals['revoke'] = answer;
        for (var attempt = 0; attempt < 2; attempt++) {
          expect(
            await app.revokeDevice(device('dev_2')),
            DeviceRevocationResult.failed,
          );
          expect(shown(), ['dev_1', 'dev_2']);
          expect(app.profile, isNotNull);
          expect(app.deviceErrorMessage, isNotNull);
          expect(
            app.deviceErrorMessage!.contains(_checkConnection),
            advice,
            reason: app.deviceErrorMessage,
          );
        }
      });
    }

    test('no answer and no network', () async {
      c.service.network = 'offline';
      c.server.refusals['revoke'] = unanswered;
      await app.revokeDevice(device('dev_2'));
      expect(app.deviceErrorMessage, contains('Aucune connexion Internet'));
    });
  });

  test('without a removal, this computer is still registered', () async {
    final c = LinuxComputer();
    await c.openWindow();
    expect(_registrations(c), 1);
    expect(c.binding, 'dev_new_1');

    final launched = LinuxComputer(protocol: 'openvpn');
    launched.service
      ..withoutPreparation = true
      ..records['auto_connect_on_launch'] = 'true';
    final app = await launched.openWindow();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(launched.binding, 'dev_new_1');
  });

  for (final protocol in protocols) {
    test('$protocol: removed in the window, then opened again', () async {
      final c = await removedHere(protocol: protocol);
      expect(c.deviceRemoved, _account);
      expect(c.binding, isNull);
      final app = await c.openWindow();
      await app.refreshDevices();
      await settle();
      expect(_registrations(c), 0);
      expect(app.vpnStatus, VpnStatus.disconnected);
      _expectRemovedShown(app);
      await expectConnectionRegisters(c, app);
      expect(
        c.events.contains('wireguard.connectStealth'),
        protocol == 'stealth',
      );
    });

    test('$protocol: removed in the window, connection at launch', () async {
      final c = await removedHere(protocol: protocol, launch: true);
      final app = await c.openWindow();
      expect(_registrations(c), 0);
      // Nothing was cut for an attempt that could not connect.
      expect(c.events, isNot(contains(endsWith('.prepareConnection'))));
      expect(c.service.protection, isNull);
      _expectRemovedShown(app);
      await expectConnectionRegisters(c, app);
    });

    test('$protocol: removed elsewhere, automatic reconnection', () async {
      final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
      c.service
        ..withoutPreparation = true
        ..records['auto_connect_on_launch'] = 'true'
        ..records['security_settings'] = 'v3|0|1|1|1';
      final app = await c.openWindow();
      expect(app.vpnStatus, VpnStatus.connected);
      // The profile received for this connection no longer spares the request.
      c.now = c.now.add(const Duration(hours: 1));
      c.events.clear();
      c.server.removed('dev_1');
      c.service.tunnel = c.service.protection = null;
      await c.announce(app, ServiceTunnelEvent.restarted);
      await _later(() => app.deviceEnrollmentIssue != null);
      _expectRemovedShown(app);
      expect(c.server.devicesOfAccount, isEmpty);
      expect(c.service.identities, 0);
      expect(c.deviceRemoved, _account);
      expect(c.binding, isNull);

      c.closeWindow(app);
      c.events.clear();
      c.service.withoutPreparation = false;
      final next = await c.openWindow();
      expect(_registrations(c), 0);
      _expectRemovedShown(next);
      await next.quickConnect();
      await settle();
      expect(next.vpnStatus, VpnStatus.connected);
      expect(c.binding, 'dev_new_1');
      expect(c.deviceRemoved, isNull);
    });

    test('$protocol: a removal kept during the connection at launch', () async {
      final c = LinuxComputer(protocol: protocol);
      c.service
        ..withoutPreparation = true
        ..records['auto_connect_on_launch'] = 'true'
        ..onPrepared = () async => c.service.records[_key] = _account;
      final app = await c.openWindow();
      expect(_registrations(c), 0);
      expect(c.binding, isNull);
      expect(app.deviceEnrollmentIssue?.kind, _removed);
    });

    test('$protocol: the key of this computer is refused at launch', () async {
      // Signed out, then removed from another computer: no device is bound
      // and the service still has the key.
      final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
      c.server.removed('dev_1');
      c.service
        ..withoutPreparation = true
        ..records.remove('current_device_id')
        ..records['auto_connect_on_launch'] = 'true';
      final app = await c.openWindow();
      expect(_registrations(c), 1);
      expect(c.server.devicesOfAccount, isEmpty);
      expect(c.service.identities, 0);
      expect(c.deviceRemoved, _account);
      expect(app.deviceEnrollmentIssue?.kind, _removed);
      await app.disconnectVpn();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(c.service.identities, 1);
      expect(c.binding, 'dev_new_1');
      expect(c.deviceRemoved, isNull);
    });

    test('$protocol: refused key and unreadable list at launch', () async {
      final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
      c.server
        ..removed('dev_1')
        ..onRequest = (request) {
          if (request == 'register') c.server.listUnavailable = true;
        };
      c.service
        ..withoutPreparation = true
        ..records.remove('current_device_id')
        ..records['auto_connect_on_launch'] = 'true';
      final app = await c.openWindow();
      expect(_registrations(c), 1);
      expect(c.server.devicesOfAccount, isEmpty);
      expect(c.service.identities, 0);
      expect(c.deviceRemoved, isNull);
      expect(app.deviceEnrollmentIssue?.kind, isNot(_removed));
      expect(app.vpnStatus, isNot(VpnStatus.connected));
    });
  }

  test('removed elsewhere, seen in a list of this window', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    c.server.removed('dev_1');
    await app.refreshDevices();
    await settle();
    expect(c.deviceRemoved, _account);
    expect(c.binding, isNull);
    expect(app.vpnStatus, VpnStatus.disconnected);
    _expectRemovedShown(app);

    // `fuzevpn connect` adds this computer again.
    c.server.enrolled('dev_2');
    c.service.records['current_device_id'] = 'dev_2';
    await app.refreshDevices();
    expect(app.deviceEnrollmentIssue, isNull);
    c.server.removed('dev_2');

    // The removal replaces no other notice.
    const other = DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.unknown,
      title: 'synthetic',
      message: 'synthetic',
    );
    app.deviceEnrollmentIssue = other;
    await app.refreshDevices();
    expect(c.binding, isNull);
    expect(app.deviceEnrollmentIssue, same(other));
    c.closeWindow(app);
    c.events.clear();
    final next = await c.openWindow();
    expect(_registrations(c), 0);
    await expectConnectionRegisters(c, next);
  });

  group('the preparation in the background learns of the removal:', () {
    for (final readable in [true, false]) {
      test('its key is refused, readable list=$readable', () async {
        // Signed out, removed from another computer, then signed in again.
        final c = LinuxComputer()..enrolled('dev_1');
        c.server
          ..removed('dev_1')
          ..onRequest = (request) {
            if (request == 'register') c.server.listUnavailable = !readable;
          };
        c.service.records.remove('current_device_id');
        final app = await c.openWindow();
        expect(_registrations(c), 1);
        expect(c.service.identities, 0);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(c.deviceRemoved, readable ? _account : isNull);
        if (!readable) return expect(app.deviceEnrollmentIssue, isNull);
        _expectRemovedShown(app);
        await app.refreshDevices();
        await c.networkReturns(app);
        expect(_registrations(c), 1);
      });
    }

    test('its device left the list', () async {
      final c = LinuxComputer()..enrolled('dev_1');
      var lists = 0;
      c.server.onRequest = (request) {
        if (request == 'list' && ++lists == 2) c.server.removed('dev_1');
      };
      final app = await c.openWindow();
      expect(_registrations(c), 0);
      expect(c.binding, isNull);
      expect(c.deviceRemoved, _account);
      expect(app.vpnStatus, VpnStatus.disconnected);
      _expectRemovedShown(app);
    });
  });

  test('an unreadable list says nothing about this computer', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    c.server
      ..removed('dev_1')
      ..listUnavailable = true;
    await app.refreshDevices();
    expect(c.deviceRemoved, isNull);
    expect(c.binding, 'dev_1');
  });

  test('the removal outlives a sign-out', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    await app.revokeDevice(app.devices.single);
    await app.signOut();
    expect(c.deviceRemoved, _account);
    c.closeWindow(app);
    c.events.clear();
    c.service.records['access_token'] = 'synthetic-session';
    final next = await c.openWindow();
    expect(next.profile, isNotNull);
    expect(_registrations(c), 0);
    await expectConnectionRegisters(c, next);
  });

  test('signing in again in the same window registers nothing', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    await app.revokeDevice(app.devices.single);
    await app.signOut();
    c.events.clear();
    expect(await app.signIn(email: 'synthetic', password: 'synthetic'), isTrue);
    await settle();
    expect(app.profile?.userId, _account);
    expect(_registrations(c), 0);
    await expectConnectionRegisters(c, app);
  });

  test('the removal concerns one account only', () async {
    final c = LinuxComputer();
    c.service.records[_key] = 'another-account';
    final app = await c.openWindow();
    expect(_registrations(c), 1);
    await app.quickConnect();
    await settle();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(c.deviceRemoved, 'another-account');
  });

  test('another account left its device on this computer', () async {
    final c = LinuxComputer();
    c.service.records
      ..remove('access_token')
      ..['current_device_id'] = 'dev_of_another_account';
    final app = await c.openWindow();
    expect(app.profile, isNull);
    expect(await app.signIn(email: 'synthetic', password: 'synthetic'), isTrue);
    await settle();
    expect(c.binding, isNull);
    expect(_registrations(c), 0);
    // This account never had the computer: nothing says that it was removed.
    await app.refreshDevices();
    _expectRemovedShown(app);
    await expectConnectionRegisters(c, app);
  });

  test('only a connection the user asked for ends the removal', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.service
      ..withoutPreparation = true
      ..records[_key] = _account
      ..records['auto_connect_on_launch'] = 'true';
    final app = await c.openWindow();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(c.binding, 'dev_1');
    expect(c.deviceRemoved, _account);
  });

  group('the user asks for a connection:', () {
    test('refused before any registration: still removed', () async {
      final c = await removedHere();
      final app = await c.openWindow();
      c.server.onRequest = (request) {
        if (request == 'register') throw refusal(503, 'node_unavailable');
      };
      await app.quickConnect();
      expect(_registrations(c), 1);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.deviceRemoved, _account);
      expect(c.binding, isNull);
    });

    test('registered, then stopped: no longer removed', () async {
      final c = await removedHere();
      final app = await c.openWindow();
      c.service.holdConnections = true;
      final connecting = app.quickConnect();
      await until(() => c.service.connectionHeld);
      expect(c.deviceRemoved, isNull);
      await app.disconnectVpn();
      await connecting;
      expect(c.binding, 'dev_new_1');
      expect(c.deviceRemoved, isNull);
    });

    test('a store that fails: the next connection ends the removal', () async {
      final c = await removedHere();
      final app = await c.openWindow();
      c.service.storeFailures['delete $_key'] = 'storage_error';
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(c.deviceRemoved, _account);
      c.service.storeFailures.clear();
      await app.disconnectVpn();
      expect(c.deviceRemoved, _account);
      await app.quickConnect();
      await settle();
      expect(c.deviceRemoved, isNull);
    });

    test('its device is in the list read by this attempt', () async {
      final c = LinuxComputer(protocol: 'openvpn')..enrolled('dev_1');
      c.service.records[_key] = _account;
      final app = await c.openWindow();
      expect(c.deviceRemoved, _account);
      c.service.failures['importAndConnect'] = 'tunnel_failure';
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.deviceRemoved, isNull);
    });
  });

  group('a store that cannot keep the removal:', () {
    for (final launch in [false, true]) {
      test('an earlier service, connection at launch=$launch', () async {
        final c = LinuxComputer()..enrolled('dev_1');
        c.service.storeFailures[_key] = 'invalid_argument';
        var app = await c.openWindow();
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        expect(c.binding, isNull);
        await app.refreshDevices();
        await settle();
        expect(_registrations(c), 0);
        c.closeWindow(app);
        if (launch) c.service.records['auto_connect_on_launch'] = 'true';
        app = await c.openWindow();
        expect(_registrations(c), 0);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(app.errorMessage, launch ? _storeUnavailable : null);
        expect(c.service.protection, isNull);
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(c.binding, 'dev_new_1');
      });
    }

    test('the window remembers it until it closes', () async {
      final c = LinuxComputer()..enrolled('dev_1');
      c.service
        ..connected('wireguard')
        ..records['automatic_reconnect'] = 'true'
        ..records['security_settings'] = 'v3|0|1|1|1'
        ..storeFailures['write $_key'] = 'storage_error';
      final app = await c.openWindow();
      c.server.removed('dev_1');
      await app.refreshDevices();
      expect(c.binding, isNull);
      expect(c.deviceRemoved, isNull);
      c.service.storeFailures.clear();
      c.service.tunnel = c.service.protection = null;
      await c.announce(app, ServiceTunnelEvent.restarted);
      await _later(() => app.deviceEnrollmentIssue != null);
      _expectRemovedShown(app);
      expect(_registrations(c), 0);
      await expectConnectionRegisters(c, app);
    });
  });

  for (final here in [false, true]) {
    for (final late in [false, true]) {
      test('another client binds a device meanwhile, '
          'here=$here late=$late', () async {
        final c = LinuxComputer()..enrolled('dev_1');
        final app = await c.openWindow();
        final calls = <String>[];
        final asked = here ? 'revoke' : 'list';
        c.events.clear();
        c.service.onStore = (call) {
          calls.add(call);
          final bound = late
              ? call == 'write $_key'
              : call == 'read current_device_id' && c.events.contains(asked);
          if (!bound || c.binding != 'dev_1') return;
          c.service.records['current_device_id'] = 'dev_2';
          c.server.enrolled('dev_2');
        };
        if (here) {
          await app.revokeDevice(app.devices.single);
        } else {
          c.server.removed('dev_1');
          await app.refreshDevices();
        }
        expect(c.binding, 'dev_2');
        expect(c.deviceRemoved, isNull);
        expect(calls.contains('write $_key'), late);
        expect(app.deviceEnrollmentIssue, isNull);
      });
    }
  }
}

const _checkConnection = 'Vérifiez votre connexion';

const _removed = DeviceEnrollmentIssueKind.deviceRemoved;
const _storeUnavailable =
    'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
