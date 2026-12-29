// SPDX-License-Identifier: MPL-2.0
// `fuzevpn connect` moves the device of this computer, then its own
// connection fails: nothing announces the move to the window, which holds a
// profile it received a moment ago for the former city.

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/linux_service.dart';

const _everything = 'v3|1|1|1|1';
const _nothing = 'v3|0|0|0|1';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  /// A window that was connected to [alpha], and where [beta] is chosen.
  Future<(LinuxComputer, AppController)> chosen(
    String protocol,
    String security,
  ) async {
    final computer = LinuxComputer(protocol: protocol)..enrolled('dev_1');
    computer.service
      ..records['security_settings'] = security
      // A server that does not have the device does not answer.
      ..refusesConnection = (city) => computer.server.cityOf('dev_1').id == city
          ? null
          : protocol == 'stealth'
          ? 'stealth_entries_failed'
          : 'tunnel_handshake_timeout';
    final app = await computer.openWindow();
    await app.quickConnect();
    await settle();
    expect(app.tunnelLocationId, alpha.id);
    await app.disconnectVpn();
    await app.selectLocation(beta);
    await settle();
    return (computer, app);
  }

  for (final protocol in ['wireguard', 'auto', 'stealth']) {
    for (final released in [true, false]) {
      test('a preparation seen here is enough, $protocol, '
          'released=$released', () async {
        final (computer, app) = await chosen(protocol, _everything);
        final service = computer.service
          ..protection = 'wireguard'
          ..phase = 'prepared'
          ..preparing = true;
        await computer.announce(app, ServiceTunnelEvent.reconcile);
        // Read in time to see the device where it was.
        await app.refreshDevices();
        computer.server.enrolled('dev_1', at: beta);
        service.preparing = false;
        if (released) service.protection = null;
        await computer.announce(
          app,
          released
              ? ServiceTunnelEvent.disconnectedElsewhere
              : ServiceTunnelEvent.reconcile,
        );

        await app.selectLocation(alpha);
        await (released ? app.quickConnect() : app.retryConnection());
        await settle();
        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(computer.server.cityOf('dev_1').id, alpha.id);
      });
    }

    for (final readable in [true, false]) {
      test('otherwise the silence of the server is, $protocol, '
          'list readable=$readable', () async {
        final (computer, app) = await chosen(protocol, _nothing);
        computer.server.enrolled('dev_1', at: beta);
        await app.selectLocation(alpha);
        computer.server
          ..placements.clear()
          ..listUnavailable = !readable;
        await app.quickConnect();
        await settle();
        if (!readable) {
          expect(app.vpnStatus, VpnStatus.error);
          expect(computer.server.placements, isEmpty);
          // Nothing calls the kept profile into question, but this attempt
          // asks for it.
          await app.quickConnect();
          await settle();
        }
        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, alpha.id);
        expect(computer.server.placements, ['register alpha-01']);
        // This network blocks nothing.
        expect(computer.service.blocked, isEmpty);
      });
    }
  }

  test(
    'Automatic does not tie the device to the city it was moved to',
    () async {
      final (computer, app) = await chosen('auto', _nothing);
      computer.server
        ..amneziaWgOffered = true
        ..enrolled('dev_1', at: beta)
        ..refuses = ((_) => refusal(503, 'node_unavailable'));
      computer.service.amneziaWgEngine = true;
      await computer.announce(app, ServiceTunnelEvent.restarted);
      await app.refreshLocations();
      await app.selectLocation(alpha);
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.error);
      expect(computer.server.hasAmneziaWg('dev_1'), isFalse);

      computer.server.refuses = null;
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
    },
  );

  test('a silent server that still has the device means a blocked '
      'network', () async {
    final computer = LinuxComputer(protocol: 'auto')..enrolled('dev_1');
    computer
      ..server.stealthOffered = true
      ..service.stealthEngine = true
      ..service.failures['connect'] = 'tunnel_handshake_timeout';
    final app = await computer.openWindow();
    computer.server.placements.clear();
    await app.quickConnect();
    await settle();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.stealthActive, isTrue);
    expect(computer.server.placements, isEmpty);
    expect(computer.service.blocked, {'wireguard'});
  });
}
