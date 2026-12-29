// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as audit;

// On Linux the `fuzevpn` command, root and other accounts act on the same
// service as this window. These cover how the shared controller follows
// what they do. The Linux service announces tunnel changes; here the test
// hands them over as the connectivity loop would.

class _ServiceWindow extends audit.ProbeWindow {
  ServiceTunnelEventHandler? tunnelListener;
  DateTime Function()? clock;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    tunnelListener = handler;
    this.clock = clock;
  }

  /// Hands over an announcement that arrives now.
  Future<void> announce(ServiceTunnelEvent event) =>
      tunnelListener!(event, [(clock ?? DateTime.now)()]);
}

// The service refuses every change from a session that is no longer the
// active one, before changing anything.
class _InactiveSessionWireGuard extends audit.ProbeWireGuard {
  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    throw PlatformException(code: 'permission_denied');
  }
}

// After a restart of the service, nothing is cached for a resume.
class _NoResumeCacheWireGuard extends audit.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

class _SignedOutStore extends audit.ProbeStore {
  @override
  Future<String?> token() async => null;
}

/// The catalogue is still loading when the service announces a change:
/// startup is not done yet.
class _SlowCatalogApi extends audit.ProbeApi {
  final gate = Completer<void>();
  bool reached = false;

  @override
  Future<List<Location>> locations() async {
    reached = true;
    await gate.future;
    return super.locations();
  }
}

/// The OpenVPN runtime is still being detected when the service announces
/// a change: startup has read the tunnels, not decided its resume yet.
class _SlowAvailabilityOpenVpn extends audit.ProbeOpenVpn {
  final gate = Completer<void>();
  bool reached = false;

  @override
  Future<bool> isAvailable() async {
    reached = true;
    await gate.future;
    return false;
  }
}

const _dualSource = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

/// Both protocols are offered, and the enrollment can be held.
class _DualProtocolApi extends audit.ProbeApi {
  Completer<void>? registerGate;
  int registerCalls = 0;

  @override
  Future<List<Location>> locations() async => [_dualSource];

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registerCalls++;
    await registerGate?.future;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

class _AutomaticPreferenceStore extends audit.ProbeStore {
  @override
  Future<String?> vpnProtocol() async => 'auto';
}

class _AvailableOpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

void main() {
  group('a disconnect sent elsewhere while this window connects', () {
    late _ServiceWindow window;
    late _DualProtocolApi api;
    late audit.ProbeWireGuard wg;
    late _AvailableOpenVpn openVpn;

    Future<AppController> start() async {
      window = _ServiceWindow();
      api = _DualProtocolApi();
      wg = audit.ProbeWireGuard();
      openVpn = _AvailableOpenVpn();
      final controller = AppController(
        api: api,
        store: _AutomaticPreferenceStore(),
        window: window,
        wireguard: wg,
        openVpn: openVpn,
      );
      await controller.initialize();
      expect(controller.protocolPreference, VpnProtocolPreference.automatic);
      expect(controller.openVpnRuntimeAvailable, isTrue);
      return controller;
    }

    // Lets the command and the handler finish, their timers included.
    Future<void> settle(WidgetTester tester, List<Future<void>> pending) async {
      var done = false;
      unawaited(
        Future.wait(pending).then((_) => done = true, onError: (_) => true),
      );
      for (var turn = 0; turn < 600 && !done; turn++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(done, isTrue);
    }

    Future<void> expectStopped(
      WidgetTester tester,
      AppController controller,
    ) async {
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.activeProtocol, isNull);
      expect(controller.errorMessage, isNull);
      expect(controller.isConnectionBusy, isFalse);
      expect(wg.connected, isFalse);
      expect(wg.protectionActive, isFalse);
      expect(openVpn.connected, isFalse);
      expect(openVpn.protectionActive, isFalse);
      // The stop holds: nothing connects on its own afterwards.
      final connects = wg.connectCalls;
      await tester.pump(const Duration(minutes: 2));
      expect(wg.connectCalls, connects);
      expect(wg.reconnectCalls, 0);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.disconnected);
    }

    testWidgets('the automatic chain does not go on to the next protocol', (
      tester,
    ) async {
      final controller = await start();
      wg.connectGate = Completer<void>();
      final connecting = controller.quickConnect();
      for (var turn = 0; turn < 50 && wg.connectCalls == 0; turn++) {
        await tester.pump();
      }
      expect(wg.connectCalls, 1);
      expect(controller.isConnectionBusy, isTrue);

      // `fuzevpn disconnect`: the service cancels the connection in flight,
      // which fails like any tunnel failure, and releases the protection.
      wg
        ..failConnect = true
        ..protectionActive = false;
      final announced = window.announce(ServiceTunnelEvent.disconnected);
      await tester.pump();
      wg.connectGate!.complete();
      await settle(tester, [announced, connecting]);

      expect(openVpn.importCalls, 0);
      await expectStopped(tester, controller);

      // The user connects again here: the stop is over.
      wg
        ..failConnect = false
        ..connectGate = null;
      await controller.quickConnect();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.wireGuard);
      wg.connected = false;
      await tester.pump(const Duration(seconds: 30));
      expect(wg.reconnectCalls, 1);
      controller.dispose();
    });

    testWidgets('a command still enrolling does not connect afterwards', (
      tester,
    ) async {
      final controller = await start();
      api.registerGate = Completer<void>();
      final connecting = controller.quickConnect();
      for (var turn = 0; turn < 50 && api.registerCalls == 0; turn++) {
        await tester.pump();
      }
      expect(api.registerCalls, 1);
      expect(wg.connectCalls, 0);

      // The protection this command prepared is released by the stop.
      wg.protectionActive = false;
      final announced = window.announce(ServiceTunnelEvent.disconnected);
      await tester.pump();
      api.registerGate!.complete();
      await settle(tester, [announced, connecting]);

      expect(wg.connectCalls, 0);
      await expectStopped(tester, controller);
      controller.dispose();
    });
  });

  testWidgets('a disconnect sent elsewhere is an explicit stop: nothing '
      'reconnects and no interruption is reported', (tester) async {
    final window = _ServiceWindow();
    final wg = audit.ProbeWireGuard()
      ..connected = true
      ..protectionActive = true;
    final controller = audit.makeController(window: window, wg: wg);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.connected);
    final statuses = <VpnStatus>[];
    controller.addListener(() {
      if (statuses.isEmpty || statuses.last != controller.vpnStatus) {
        statuses.add(controller.vpnStatus);
      }
    });

    // `fuzevpn disconnect` releases the tunnel and the protection.
    wg
      ..connected = false
      ..protectionActive = false;
    await window.announce(ServiceTunnelEvent.disconnected);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    // Never straight from connected to disconnected, which the
    // notification area reports as an unexpected interruption.
    expect(statuses, [VpnStatus.disconnecting, VpnStatus.disconnected]);

    await tester.pump(const Duration(minutes: 2));
    expect(wg.reconnectCalls, 0);
    expect(wg.connectCalls, 0);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    controller.dispose();
  });

  testWidgets('a tunnel started elsewhere is followed at an unconfirmed '
      'location, and resumed like a connection of this window', (tester) async {
    final window = _ServiceWindow();
    final wg = audit.ProbeWireGuard();
    final controller = audit.makeController(window: window, wg: wg);
    await controller.initialize();
    await controller.quickConnect();
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.tunnelLocationId, isNotNull);
    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    // What the notification area reads when it announces the connection.
    var sawConnected = false;
    String? locationWhenConnected;
    controller.addListener(() {
      if (!sawConnected && controller.vpnStatus == VpnStatus.connected) {
        sawConnected = true;
        locationWhenConnected = controller.tunnelLocationId;
      }
    });

    // `fuzevpn connect`, possibly to another location.
    wg
      ..connected = true
      ..protectionActive = true;
    await window.announce(ServiceTunnelEvent.connected);
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.activeProtocol, VpnProtocol.wireGuard);
    expect(controller.tunnelLocationId, isNull);
    // Never this window's old location, not even in the first notification.
    expect(sawConnected, isTrue);
    expect(locationWhenConnected, isNull);

    // The user connected again: a drop of that tunnel is resumed.
    wg.connected = false;
    await tester.pump(const Duration(seconds: 30));
    expect(wg.reconnectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('this window’s own disconnect, handed over late, is still its '
      'own', (tester) async {
    var now = DateTime.utc(2026, 1, 1, 12);
    final window = _ServiceWindow();
    final wg = audit.ProbeWireGuard();
    final controller = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: window,
      wireguard: wg,
      openVpn: audit.ProbeOpenVpn(),
      now: () => now,
    );
    await controller.initialize();
    await controller.quickConnect();
    expect(controller.vpnStatus, VpnStatus.connected);

    // The service announces this window's disconnect while it runs...
    final arrival = now;
    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    now = now.add(const Duration(seconds: 1));
    await controller.quickConnect();
    expect(controller.vpnStatus, VpnStatus.connected);

    // ...and the announcement is handed over a minute later, behind a slow
    // handler.
    now = now.add(const Duration(minutes: 1));
    await window.tunnelListener!(ServiceTunnelEvent.disconnected, [arrival]);
    expect(controller.vpnStatus, VpnStatus.connected);

    // Not taken for a stop sent elsewhere: a drop of the new tunnel is still
    // resumed.
    wg.connected = false;
    await tester.pump(const Duration(seconds: 30));
    expect(wg.reconnectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('another account’s tunnel never shows this window’s last '
      'location', (tester) async {
    final window = _ServiceWindow();
    final wg = audit.ProbeWireGuard();
    final controller = audit.makeController(window: window, wg: wg);
    await controller.initialize();
    await controller.quickConnect();
    expect(controller.tunnelLocationId, isNotNull);
    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.disconnected);

    // Another account connects wherever it chose.
    wg
      ..connected = true
      ..protectionActive = true
      ..ownedByAnotherUser = true;
    await window.announce(ServiceTunnelEvent.connected);
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.tunnelLocationId, isNull);
    controller.dispose();
  });

  testWidgets('a resume the service refuses keeps the live tunnel connected', (
    tester,
  ) async {
    var now = DateTime.utc(2026, 1, 1, 12);
    final window = audit.ProbeWindow();
    final wg = _InactiveSessionWireGuard()
      ..connected = true
      ..protectionActive = true;
    final controller = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: window,
      wireguard: wg,
      openVpn: audit.ProbeOpenVpn(),
      now: () => now,
    );
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.connected);

    // Another user switched in; a network change asks for a resume.
    now = now.add(const Duration(minutes: 1));
    await window.listener!(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(seconds: 5));
    expect(wg.prepareCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.activeProtocol, VpnProtocol.wireGuard);
    expect(controller.errorMessage, isNull);
    expect(controller.retainsBlockingProtection, isFalse);

    await tester.pump(const Duration(minutes: 2));
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(wg.reconnectCalls, 0);
    controller.dispose();
  });

  testWidgets('under its retained kill switch, the owner can retry without '
      'lifting it (Linux)', (tester) async {
    addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
    PlatformFeatures.debugLinuxOverride = true;
    // The service restarted under the protection, and does not tell whether
    // it, or the command, is at work: the window only observes.
    final wg = _NoResumeCacheWireGuard()..protectionActive = true;
    final controller = audit.makeController(wg: wg);
    await controller.initialize();
    expect(wg.reconnectCalls, 0);
    expect(wg.prepareCalls, 0);
    expect(controller.vpnStatus, VpnStatus.blocked);
    // The service lets the owner reach the API under its own protection.
    expect(controller.profile, isNotNull);
    expect(controller.locations, isNotEmpty);
    // Nothing was resumed and no reconnection was tried: the text is the
    // one this state has when the window only observes it, never a failed
    // automatic reconnection (left by a failed `fuzevpn connect`, too).
    expect(
      controller.errorMessage,
      'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
    );
    expect(controller.canRetryConnection, isTrue);

    await controller.retryConnection();
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(wg.connectCalls, 1);
    // The kill switch was never lifted on the way.
    expect(wg.disconnectCalls, 0);
    controller.dispose();
  });

  testWidgets('the catalogue deferred under another account’s protection is '
      'loaded once it is released', (tester) async {
    final wg = audit.ProbeWireGuard()
      ..protectionActive = true
      ..ownedByAnotherUser = true;
    final controller = audit.makeController(store: _SignedOutStore(), wg: wg);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.locations, isEmpty);

    wg
      ..protectionActive = false
      ..ownedByAnotherUser = false;
    await tester.pump(const Duration(seconds: 5));
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.apiReachable, isTrue);
    expect(controller.locations, isNotEmpty);
    expect(controller.selectedLocation, isNotNull);
    controller.dispose();
  });

  testWidgets('a disconnect sent elsewhere under the retained kill switch '
      'clears its text (Linux)', (tester) async {
    addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
    PlatformFeatures.debugLinuxOverride = true;
    final window = _ServiceWindow();
    final wg = _NoResumeCacheWireGuard()..protectionActive = true;
    final controller = audit.makeController(window: window, wg: wg);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.errorMessage, contains('kill switch'));

    // `fuzevpn disconnect` releases the protection.
    wg.protectionActive = false;
    await window.announce(ServiceTunnelEvent.disconnected);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    controller.dispose();
  });

  group('announced while startup loads the catalogue (audit F035)', () {
    AppController make(
      _ServiceWindow window,
      audit.ProbeApi api,
      audit.ProbeWireGuard wg, {
      audit.ProbeOpenVpn? openVpn,
    }) => AppController(
      api: api,
      store: audit.ProbeStore(),
      window: window,
      wireguard: wg,
      openVpn: openVpn ?? audit.ProbeOpenVpn(),
    );

    testWidgets('a disconnect sent elsewhere is the explicit stop it is', (
      tester,
    ) async {
      final window = _ServiceWindow();
      final api = _SlowCatalogApi();
      // The service restarted meanwhile: nothing is cached for a resume.
      final wg = _NoResumeCacheWireGuard()
        ..connected = true
        ..protectionActive = true;
      final controller = make(window, api, wg);
      final startup = controller.initialize();
      for (var i = 0; i < 100 && !api.reached; i++) {
        await tester.pump();
      }
      expect(api.reached, isTrue);
      expect(controller.isInitialized, isFalse);
      expect(controller.vpnStatus, VpnStatus.connected);

      // `fuzevpn disconnect` releases the tunnel and the protection.
      wg
        ..connected = false
        ..protectionActive = false;
      await window.announce(ServiceTunnelEvent.disconnected);
      api.gate.complete();
      await startup;
      expect(controller.isInitialized, isTrue);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);

      // Nothing re-arms the kill switch on its own.
      await tester.pump(const Duration(seconds: 30));
      expect(wg.prepareCalls, 0);
      expect(wg.reconnectCalls, 0);
      expect(wg.protectionActive, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      controller.dispose();
    });

    testWidgets('a tunnel started elsewhere is shown, at an unconfirmed '
        'location', (tester) async {
      final window = _ServiceWindow();
      final api = _SlowCatalogApi();
      final wg = audit.ProbeWireGuard();
      final controller = make(window, api, wg);
      final startup = controller.initialize();
      for (var i = 0; i < 100 && !api.reached; i++) {
        await tester.pump();
      }
      expect(api.reached, isTrue);
      expect(controller.vpnStatus, VpnStatus.disconnected);

      // `fuzevpn connect`.
      wg
        ..connected = true
        ..protectionActive = true;
      await window.announce(ServiceTunnelEvent.connected);
      api.gate.complete();
      await startup;
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.wireGuard);
      expect(controller.tunnelLocationId, isNull);
      controller.dispose();
    });

    testWidgets('a disconnect sent elsewhere before the resume under the '
        'retained kill switch keeps it released (Linux)', (tester) async {
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      PlatformFeatures.debugLinuxOverride = true;
      final window = _ServiceWindow();
      final openVpn = _SlowAvailabilityOpenVpn();
      // The service restarted under the protection: nothing is cached for a
      // resume.
      final wg = _NoResumeCacheWireGuard()..protectionActive = true;
      final controller = make(window, audit.ProbeApi(), wg, openVpn: openVpn);
      final startup = controller.initialize();
      for (
        var i = 0;
        i < 100 &&
            !(openVpn.reached && controller.vpnStatus == VpnStatus.blocked);
        i++
      ) {
        await tester.pump();
      }
      // The tunnels are read, the resume is not decided yet.
      expect(openVpn.reached, isTrue);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.isInitialized, isFalse);

      // `fuzevpn disconnect` releases the protection.
      wg.protectionActive = false;
      await window.announce(ServiceTunnelEvent.disconnected);
      openVpn.gate.complete();
      await startup;
      expect(controller.isInitialized, isTrue);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);

      // Nothing re-arms the kill switch on its own.
      await tester.pump(const Duration(seconds: 30));
      expect(wg.prepareCalls, 0);
      expect(wg.reconnectCalls, 0);
      expect(wg.protectionActive, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      controller.dispose();
    });

    testWidgets('a tunnel started and stopped elsewhere while nothing ran '
        'here keeps the launch connection', (tester) async {
      final window = _ServiceWindow();
      final api = _SlowCatalogApi();
      final store = audit.ProbeStore()..autoConnect = true;
      final wg = audit.ProbeWireGuard();
      final controller = AppController(
        api: api,
        store: store,
        window: window,
        wireguard: wg,
        openVpn: audit.ProbeOpenVpn(),
      );
      final startup = controller.initialize();
      for (var i = 0; i < 100 && !api.reached; i++) {
        await tester.pump();
      }
      expect(api.reached, isTrue);
      expect(controller.isInitialized, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);

      // Another account runs `fuzevpn connect`, then `fuzevpn disconnect`,
      // before this window has read whose tunnel it was.
      await window.announce(ServiceTunnelEvent.connected);
      await window.announce(ServiceTunnelEvent.disconnected);
      api.gate.complete();
      await startup;
      await tester.pump();
      expect(controller.isInitialized, isTrue);
      // Nothing of this window was stopped: the launch connection runs.
      expect(wg.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });
  });

  testWidgets('a wall-clock step never stretches the window in which '
      'network events are ignored (audit F045)', (tester) async {
    var now = DateTime.utc(2026, 1, 1, 12);
    var elapsed = Duration.zero;
    final window = audit.ProbeWindow();
    final wg = audit.ProbeWireGuard();
    final controller = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: window,
      wireguard: wg,
      openVpn: audit.ProbeOpenVpn(),
      now: () => now,
      elapsed: () => elapsed,
    );
    await controller.initialize();
    // Connecting ignores the network events it causes itself for 12 s.
    await controller.quickConnect();
    expect(controller.vpnStatus, VpnStatus.connected);
    final reconnects = wg.reconnectCalls;

    // NTP steps the clock back two hours; 13 s really pass.
    now = now.subtract(const Duration(hours: 2));
    elapsed += const Duration(seconds: 13);
    await window.listener!(WindowsConnectivityEvent.networkAvailable);
    // The proactive resume runs 3 s later.
    await tester.pump(const Duration(seconds: 4));
    expect(wg.reconnectCalls, reconnects + 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('a resume is never ignored, even inside the window opened just '
      'before the suspend (audit F045)', (tester) async {
    var elapsed = Duration.zero;
    final window = audit.ProbeWindow();
    final wg = audit.ProbeWireGuard();
    final controller = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: window,
      wireguard: wg,
      openVpn: audit.ProbeOpenVpn(),
      elapsed: () => elapsed,
    );
    await controller.initialize();
    // Connecting ignores the network events it causes itself for 12 s.
    await controller.quickConnect();
    expect(controller.vpnStatus, VpnStatus.connected);
    final reconnects = wg.reconnectCalls;

    // The lid closes 5 s later: the monotonic clock stands still while the
    // computer sleeps, so the window still seems open at the resume.
    elapsed += const Duration(seconds: 5);
    await window.listener!(WindowsConnectivityEvent.systemResumed);
    // The resume reconnects 2 s later.
    await tester.pump(const Duration(seconds: 3));
    expect(wg.reconnectCalls, reconnects + 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });
}
