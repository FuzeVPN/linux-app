// SPDX-License-Identifier: MPL-2.0
// A stop that removed the tunnel and its protection before the service could
// put the DNS settings of the computer back: nothing is blocked, and the
// window says why names may not resolve until the service has succeeded.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as audit;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _notice =
    'Le VPN est arrêté, mais les réglages DNS de cet ordinateur ne sont pas encore rétablis : certains sites peuvent ne pas s’ouvrir. Le service réessaie ; si cela dure, redémarrez-le avec « sudo systemctl restart fuzevpnd ».';

/// The restore of the DNS settings fails when the tunnel stops.
class _FailedRestore extends audit.ProbeWireGuard {
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final active = await isNetworkProtectionActive();
    return NetworkProtectionStatus(
      active: active,
      killSwitch: active,
      phase: active ? 'tunnel' : 'inactive',
      resolverPending: !active,
    );
  }

  @override
  Future<void> disconnect() async => connected = protectionActive = false;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  Future<void> passes(AppController app) async {
    for (var i = 0; i < 5; i++) {
      await app.checkTunnelHealthNow();
    }
  }

  void expectNotice(AppController app, Matcher message) {
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(app.requiresExplicitDisconnect, isFalse);
    expect(app.errorMessage, message);
  }

  test('the member is false when an older service leaves it out', () {
    NetworkProtectionStatus read([Object? value]) =>
        NetworkProtectionStatus.fromMap({
          'active': false,
          'killSwitch': false,
          'phase': 'inactive',
          'resolverPending': ?value,
        });
    expect(read().resolverPending, isFalse);
    expect(read(true).resolverPending, isTrue);
    expect(read(false).resolverPending, isFalse);
    expect(() => read('yes'), throwsFormatException);
  });

  for (final protocol in ['wireguard', 'openvpn']) {
    late LinuxComputer c;
    Future<AppController> connected() async {
      c = LinuxComputer(protocol: protocol)..enrolled('dev_1', openVpn: true);
      c.service.resolverPending = false;
      final app = await c.openWindow();
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.errorMessage, isNull);
      return app;
    }

    test(
      '$protocol: a stop of this window, then the settings are back',
      () async {
        final app = await connected();
        c.service.onStopped = () => c.service.resolverPending = true;
        await app.disconnectVpn();
        expectNotice(app, equals(_notice));
        await passes(app);
        expectNotice(app, equals(_notice));

        c.service.resolverPending = false;
        await passes(app);
        expectNotice(app, isNull);
      },
    );

    test('$protocol: a stop of another client', () async {
      final app = await connected();
      c.service
        ..tunnel = null
        ..protection = null
        ..resolverPending = true;
      await c.announce(app, ServiceTunnelEvent.disconnected);
      expectNotice(app, equals(_notice));
      c.service.resolverPending = false;
      await passes(app);
      expectNotice(app, isNull);
    });

    test('$protocol: a new tunnel ends the notice', () async {
      final app = await connected();
      c.service.onStopped = () => c.service.resolverPending = true;
      await app.disconnectVpn();
      expectNotice(app, equals(_notice));
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.errorMessage, isNull);
      await passes(app);
      expect(app.errorMessage, isNull);
    });
  }

  test('a window that opens meanwhile says it too', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.service.resolverPending = true;
    final app = await c.openWindow();
    expectNotice(app, equals(_notice));
  });

  test('a network still blocked is said first', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.service
      ..releasePending = true
      ..resolverPending = true;
    final app = await c.openWindow();
    expect(app.vpnStatus, VpnStatus.error);
    expect(app.errorMessage, contains('le réseau reste bloqué'));

    c.service.releasePending = false;
    await app.checkTunnelHealthNow();
    expectNotice(app, equals(_notice));
  });

  test('an older service says nothing', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    await app.quickConnect();
    await app.disconnectVpn();
    await passes(app);
    expectNotice(app, isNull);
  });

  testWidgets('the page shows the notice', (tester) async {
    final o = LinuxOpening(tester, launch: false);
    o.service.resolverPending = true;
    await o.show();
    expect(find.textContaining('réglages DNS'), findsOneWidget);
    o.service.resolverPending = false;
    // Read again at each turn of the monitor.
    await o.pass(const Duration(seconds: 5));
    expect(find.textContaining('réglages DNS'), findsNothing);
    await o.hide();
  });

  testWidgets('Windows never reads the member', (tester) async {
    PlatformFeatures.debugLinuxOverride = false;
    final app = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: audit.ProbeWindow(),
      wireguard: _FailedRestore()
        ..connected = true
        ..protectionActive = true,
      openVpn: audit.ProbeOpenVpn(),
    );
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.connected);
    await app.disconnectVpn();
    expectNotice(app, isNull);
    app.dispose();
  });
}
