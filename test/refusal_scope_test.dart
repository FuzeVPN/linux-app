// SPDX-License-Identifier: MPL-2.0
// What a refusal of the server stops: only the protocol and the server it is
// about, and only while it holds.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/linux_service.dart';

const _limit = (429, 'rate_limited');
const _serverRefusals = [
  (503, 'node_unavailable'),
  (409, 'server_full'),
  (409, 'capacity_unavailable'),
  (503, 'ipv6_unavailable'),
  (409, 'openvpn_operation_pending'),
];

/// The request of a protocol for a device already registered.
const _requests = {
  'wireguard': 'attach wireguard',
  'amneziawg': 'attach amneziawg',
  'openvpn': 'attach openvpn',
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  LinuxComputer computer(String protocol) {
    return LinuxComputer(protocol: protocol)..enrolled(
      'dev_1',
      openVpn: protocol == 'openvpn',
      amneziaWg: protocol == 'amneziawg',
    );
  }

  int asked(LinuxComputer it, String protocol) => it.events
      .where((event) => event == _requests[protocol] || event == 'register')
      .length;

  for (final protocol in _requests.keys) {
    for (final (status, code) in _serverRefusals) {
      if (code == 'openvpn_operation_pending' && protocol != 'openvpn') {
        continue;
      }
      test('$protocol, $code: another server is asked at once', () async {
        final it = computer(protocol);
        it.server.refusals[_requests[protocol]!] = refusal(status, code, 300);
        final app = await it.openWindow();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(it.service.tunnel, isNull);

        it.server.refusals.clear();
        final before = asked(it, protocol);
        await app.selectLocation(beta);
        await settle();
        await app.retryConnection();
        await settle();
        expect(asked(it, protocol), greaterThan(before));
        expect(app.vpnStatus, VpnStatus.connected);
        expect(it.server.cityOf(app.currentDeviceId!).id, beta.id);
      });
    }

    test('$protocol, a limit holds for every server until its end', () async {
      final it = computer(protocol);
      it.server.refusals[_requests[protocol]!] = refusal(
        _limit.$1,
        _limit.$2,
        300,
      );
      final app = await it.openWindow();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.blocked);

      it.server.refusals.clear();
      final before = asked(it, protocol);
      it.now = it.now.add(const Duration(seconds: 299));
      await app.retryConnection();
      await settle();
      expect(asked(it, protocol), before);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.rateLimited,
      );
      expect(app.canRetryConnection, isTrue);

      it.now = it.now.add(const Duration(seconds: 2));
      await app.retryConnection();
      await settle();
      expect(asked(it, protocol), greaterThan(before));
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('$protocol, a clock set back does not lengthen the wait', () async {
      final it = computer(protocol)..clockError = const Duration(hours: 2);
      it.server.refusals[_requests[protocol]!] = refusal(
        _limit.$1,
        _limit.$2,
        60,
      );
      final app = await it.openWindow();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.blocked);

      it.server.refusals.clear();
      it.clockError = Duration.zero;
      it.now = it.now.add(const Duration(seconds: 61));
      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
    });
  }

  for (final protocol in ['wireguard', 'amneziawg']) {
    test('$protocol, a limit leaves the profile of the last connection '
        'usable', () async {
      final it = computer(protocol);
      final first = await it.openWindow();
      await first.quickConnect();
      expect(first.vpnStatus, VpnStatus.connected);
      await first.disconnectVpn();
      it.closeWindow(first);

      it.server.refusals[_requests[protocol]!] = refusal(429, 'rate_limited');
      final app = await it.openWindow();
      for (var attempt = 0; attempt < 2; attempt++) {
        it.events.clear();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected, reason: '$attempt');
        // Asked again only once the wait is over.
        expect(asked(it, protocol), protocol == 'amneziawg' ? 1 - attempt : 0);
        await app.disconnectVpn();
      }
    });
  }

  test(
    'Stealth entries: a clock set back does not lengthen the wait',
    () async {
      final it = computer('stealth')..clockError = const Duration(hours: 2);
      it.server.refusals['stealth'] = refusal(429, 'rate_limited', 60);
      final app = await it.openWindow();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.blocked);
      final before = it.events.where((event) => event == 'stealth').length;

      it.server.refusals.clear();
      it.clockError = Duration.zero;
      it.now = it.now.add(const Duration(seconds: 59));
      await app.retryConnection();
      expect(it.events.where((event) => event == 'stealth').length, before);
      expect(app.vpnStatus, VpnStatus.blocked);

      it.now = it.now.add(const Duration(seconds: 2));
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
    },
  );

  for (final status in [400, 404]) {
    for (final background in [true, false]) {
      test('a damaged HTTP $status does not end the Stealth protocol, '
          'background=$background', () async {
        final it = computer('stealth');
        it.service.withoutPreparation = !background;
        it.server.refusals['stealth'] = ApiException.fromResponse(
          statusCode: status,
          body: null,
        );
        final app = await it.openWindow();
        expect(it.events.contains('stealth'), background);
        if (!background) {
          await app.quickConnect();
          expect(app.vpnStatus, isNot(VpnStatus.connected));
        }
        it.server.refusals.clear();
        await (background ? app.quickConnect() : app.retryConnection());
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
      });
    }

    test('nor does a damaged HTTP $status to its availability', () async {
      final it = computer('stealth');
      it.server.refusals['stealth availability'] = ApiException.fromResponse(
        statusCode: status,
        body: null,
      );
      final app = await it.openWindow();
      expect(app.stealthStatus, isNot(StealthStatus.unsupportedService));
      it.server.refusals.clear();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
    });
  }

  test('a server change taken up again after a clock set back waits no longer '
      'than announced', () async {
    final it = computer('openvpn')..clockError = const Duration(hours: 2);
    it.server.moveStatus = LocationMigrationStatus.draining;
    var app = await it.openWindow();
    await app.selectLocation(beta);
    await app.quickConnect();
    expect(it.events, contains('migrate'));
    it.server.refusals['follow'] = refusal(429, 'rate_limited', 60);
    await app.pollLocationMigrationNow();
    expect(it.events, contains('follow'));
    it.closeWindow(app);

    it.server.refusals.clear();
    it.clockError = Duration.zero;
    it.events.clear();
    app = await it.openWindow();
    await app.resumeLocationMigration();
    expect(it.events, isNot(contains('follow')));

    it.now = it.now.add(const Duration(seconds: 61));
    await app.resumeLocationMigration();
    expect(it.events, contains('follow'));
  });
}
