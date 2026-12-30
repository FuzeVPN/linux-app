// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'support/audit_fixtures.dart' as audit;

class _Window extends audit.ProbeWindow {
  ServiceTunnelEventHandler? _events;
  DateTime Function()? _clock;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    _events = handler;
    _clock = clock;
  }

  Future<void> announce(ServiceTunnelEvent event) =>
      _events!(event, [_clock!()]);

  // Exercise passive recovery independently of the real socket listener.
  Future<void> deliver(
    ServiceEventCursor cursor,
    Map<Object?, Object?> reply,
  ) async {
    switch (cursor.accept(reply)) {
      case 'tunnelConnected':
        await announce(ServiceTunnelEvent.connected);
      case 'tunnelDisconnected':
        await announce(ServiceTunnelEvent.disconnected);
      case 'networkAvailable':
        await listener!(WindowsConnectivityEvent.networkAvailable);
    }
  }
}

class _HeldEnrollment extends audit.ProbeApi {
  Completer<void>? hold;
  int started = 0;
  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    started++;
    await hold?.future;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

// Counts the renewals of the API sockets after a route change.
class _RouteApi extends audit.ProbeApi {
  int resets = 0;
  @override
  void resetConnections() {
    resets++;
    super.resetConnections();
  }
}

class _InstalledOpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class _LegacyTransport extends audit.ProbeWireGuard {
  int reads = 0;
  final delayed = Completer<StealthTunnelState>();

  @override
  Future<StealthTunnelState> tunnelTransport() async => switch (++reads) {
    1 => StealthTunnelState.amneziaWgTunnel,
    2 => throw PlatformException(code: 'broker_unavailable'),
    3 => await delayed.future,
    _ => StealthTunnelState.direct,
  };
}

// The switch completes after the service has sampled WireGuard and before
// the controller reads OpenVPN. The two tunnels are never up together.
class _SwitchingWireGuard extends audit.ProbeWireGuard {
  _SwitchingWireGuard(this.ovpn) {
    connected = protectionActive = true;
  }
  final audit.ProbeOpenVpn ovpn;
  @override
  Future<bool> isConnected() async {
    final wasUp = connected;
    if (wasUp) {
      connected = protectionActive = false;
      ovpn.connected = ovpn.protectionActive = true;
    }
    return wasUp;
  }
}

class _UnavailableWireGuard extends audit.ProbeWireGuard {
  Completer<void>? protectionGate;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final gate = protectionGate;
    protectionGate = null;
    if (gate != null) await gate.future;
    return super.networkProtectionStatus();
  }

  bool unavailable = false;
  bool tunnelUnavailable = false;
  bool failNextRead = false;
  @override
  Future<bool> isConnected() async {
    if (tunnelUnavailable || failNextRead) {
      failNextRead = false;
      throw StateError('tunnel status unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (unavailable) throw StateError('unavailable');
    return super.isNetworkProtectionActive();
  }
}

class _PendingLogin extends audit.ProbeApi {
  final request = Completer<AuthSession>();

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) => request.future;
}

void main() {
  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
  });
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
  });

  testWidgets('the system snapshot supplies both protocol states at startup', (
    tester,
  ) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    const system = MethodChannel('com.fuzevpn/linux_system');
    const wg = MethodChannel('com.fuzevpn/windows_wireguard');
    const ovpn = MethodChannel('com.fuzevpn/windows_openvpn');
    var statusReads = 0;
    final protocolCalls = <String>[];
    messenger.setMockMethodCallHandler(system, (call) async {
      if (call.method != 'status') return <String, Object>{};
      statusReads++;
      return {
        'tunnel': {'protocol': 'openvpn', 'connected': true},
      };
    });
    for (final channel in [wg, ovpn]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        protocolCalls.add(call.method);
        final active = channel == ovpn;
        return switch (call.method) {
          'isAvailable' || 'isConnected' => true,
          'isNetworkProtectionActive' => active,
          'networkProtectionStatus' => {
            'active': active,
            'killSwitch': true,
            'phase': active ? 'tunnel' : 'inactive',
          },
          _ => null,
        };
      });
    }
    final app = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: _Window(),
    );
    try {
      await app.initialize();
      expect(statusReads, 1);
      expect(protocolCalls, isNot(contains('isConnected')));
      expect(protocolCalls, isNot(contains('disconnect')));
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(app.vpnStatus, VpnStatus.connected);
    } finally {
      app.dispose();
      for (final channel in [system, wg, ovpn]) {
        messenger.setMockMethodCallHandler(channel, null);
      }
    }
  });

  testWidgets('each reconciliation reads protection from one complete status '
      'or falls back to both protocol bridges', (tester) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    const system = MethodChannel('com.fuzevpn/linux_system');
    const wg = MethodChannel('com.fuzevpn/windows_wireguard');
    const ovpn = MethodChannel('com.fuzevpn/windows_openvpn');
    final reads = <String>[];
    // The fields returned by fuzevpnd's system.status with no live tunnel.
    final status = <String, Object?>{
      'protection': null,
      'tunnel': null,
      'autoConnect': false,
      'autoConnectReady': null,
      'releasePending': false,
      'resolverPending': false,
      'killSwitchGapAtStart': false,
      'reconnecting': false,
      'connectionLost': false,
      'stopped': false,
      'preparing': false,
      'resumable': false,
    };
    const protection = {
      'protocol': 'wireguard',
      'phase': 'prepared',
      'killSwitch': true,
      'dnsProtection': true,
      'webRtcProtection': true,
      'splitTunnel': 'off',
      'ownedByAnotherUser': false,
      'ownerAway': false,
      'enforced': true,
    };
    messenger.setMockMethodCallHandler(system, (call) async {
      if (call.method != 'status') return <String, Object>{};
      reads.add('status');
      return status;
    });
    for (final (channel, name) in [(wg, 'wireguard'), (ovpn, 'openvpn')]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'isAvailable') return true;
        reads.add('$name.${call.method}');
        if (call.method != 'networkProtectionStatus') return null;
        // The legacy reads confirm a full block, unlike the partial snapshot.
        final active = channel == wg;
        return {
          'active': active,
          'phase': active ? 'prepared' : 'inactive',
          'killSwitch': active,
        };
      });
    }
    final window = _Window();
    final app = AppController(
      api: audit.ProbeApi(),
      store: audit.ProbeStore(),
      window: window,
    );
    Future<void> reconcile({String? missing}) async {
      reads.clear();
      await window.announce(ServiceTunnelEvent.reconcile);
      expect(reads, [
        'status',
        if (missing != null) ...[
          'wireguard.networkProtectionStatus',
          'openvpn.networkProtectionStatus',
        ],
      ], reason: missing);
    }

    try {
      await app.initialize();
      status['protection'] = {
        ...protection,
        'ownedByAnotherUser': true,
        'ownerAway': true,
      };
      await reconcile();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.runtimeOwnedByAnotherUser, isTrue);
      expect(app.runtimeOwnerAway, isTrue);

      status['protection'] = {
        ...protection,
        'protocol': 'openvpn',
        'splitTunnel': 'include',
      };
      await reconcile();
      expect(app.runtimeOwnedByAnotherUser, isFalse);
      expect(app.runtimeOwnerAway, isFalse);
      expect(app.partialProtectionInPlace, isNotNull);

      for (final key in ['releasePending', 'resolverPending']) {
        status.remove(key);
        await reconcile(missing: key);
        expect(app.vpnStatus, VpnStatus.blocked);
        status[key] = false;
      }
      status['protection'] = {...protection}..remove('phase');
      await reconcile(missing: 'protection.phase');
      expect(app.vpnStatus, VpnStatus.blocked);

      status['protection'] = null;
      status['releasePending'] = true;
      await reconcile();
      expect(app.protectionReleasePending, isTrue);
      expect(app.partialProtectionInPlace, isNull);
    } finally {
      app.dispose();
      for (final channel in [system, wg, ovpn]) {
        messenger.setMockMethodCallHandler(channel, null);
      }
    }
  });

  testWidgets('a tunnel change from the command line renews API sockets', (
    tester,
  ) async {
    // 18/12 and 20/12: the account opened after `fuzevpn connect` waited
    // for a keep-alive socket of the former route until its timeout.
    final window = _Window();
    final api = _RouteApi();
    final app = audit.makeController(api: api, window: window);
    try {
      await app.initialize();
      final before = api.resets;
      await window.announce(ServiceTunnelEvent.subscribed);
      await tester.pump();
      expect(api.resets, before);
      await window.announce(ServiceTunnelEvent.connectedElsewhere);
      await tester.pump();
      expect(api.resets, greaterThan(before));
      final connected = api.resets;
      await window.announce(ServiceTunnelEvent.disconnectedElsewhere);
      await tester.pump();
      expect(api.resets, greaterThan(connected));
    } finally {
      app.dispose();
    }
  });

  testWidgets('service recovery and physical network changes renew sockets', (
    tester,
  ) async {
    final window = _Window();
    final api = _RouteApi();
    final wg = audit.ProbeWireGuard()
      ..connected = true
      ..protectionActive = true;
    final app = audit.makeController(api: api, window: window, wg: wg);
    try {
      await app.initialize();
      final before = api.resets;
      // The service reconnected to the same server between two polls.
      // Recovery emits statusChanged, not tunnelConnected.
      await window.announce(ServiceTunnelEvent.reconcile);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(api.resets, before + 1);
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      expect(api.resets, before + 2);
      await window.listener!(WindowsConnectivityEvent.systemResumed);
      expect(api.resets, before + 3);
    } finally {
      app.dispose();
    }
  });

  testWidgets('passive checks renew sockets only on a confirmed change', (
    tester,
  ) async {
    final window = _Window();
    final api = _RouteApi();
    final wg = audit.ProbeWireGuard();
    final app = audit.makeController(api: api, window: window, wg: wg);
    try {
      await app.initialize();
      final before = api.resets;
      // Idle polls have no event receipt. An unchanged snapshot must
      // preserve the connection pool.
      for (var i = 0; i < 5; i++) {
        await app.checkTunnelHealthNow();
      }
      expect(api.resets, before);
      wg.connected = wg.protectionActive = true;
      for (var i = 0; i < 5; i++) {
        await app.checkTunnelHealthNow();
      }
      expect(app.vpnStatus, VpnStatus.connected);
      expect(api.resets, before + 1);
      wg.connected = wg.protectionActive = false;
      await app.checkTunnelHealthNow();
      expect(api.resets, before + 1);
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(api.resets, before + 2);
    } finally {
      app.dispose();
    }
  });

  testWidgets('legacy transport retries are scoped to one tunnel', (
    tester,
  ) async {
    final window = _Window();
    final wg = _LegacyTransport()
      ..connected = true
      ..protectionActive = true;
    final app = audit.makeController(window: window, wg: wg);
    try {
      await app.initialize();
      expect(app.amneziaWgActive, isTrue);
      await window.announce(ServiceTunnelEvent.connectedElsewhere);
      await tester.pump();
      expect(app.amneziaWgActive, isFalse);
      expect(app.tunnelTransportUnknown, isTrue);
      // A retry starts at the next health check, and only one runs.
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 4));
      expect(wg.reads, 3);
      await window.announce(ServiceTunnelEvent.connectedElsewhere);
      await tester.pump();
      expect(wg.reads, 4);
      expect(app.tunnelTransportUnknown, isFalse);
      wg.delayed.complete(StealthTunnelState.amneziaWgTunnel);
      await tester.pump();
      expect(app.amneziaWgActive, isFalse);
      expect(app.stealthActive, isFalse);
    } finally {
      app.dispose();
    }
  });

  testWidgets('a local connection keeps its timestamp after its event', (
    tester,
  ) async {
    final window = _Window();
    final app = audit.makeController(window: window);
    try {
      await app.initialize();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      final since = app.connectedAt;
      expect(since, isNotNull);
      await window.announce(ServiceTunnelEvent.connected);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.connectedAt, since);
    } finally {
      app.dispose();
    }
  });

  testWidgets(
    'a second connection from the CLI does not keep the previous location',
    (tester) async {
      final window = _Window();
      final wg = audit.ProbeWireGuard();
      final app = audit.makeController(window: window, wg: wg);
      try {
        await app.initialize();
        await app.quickConnect();
        await window.announce(ServiceTunnelEvent.connected);
        expect(app.tunnelLocationId, audit.source.id);
        // CLI replaces source with target between two polls, same account.
        // The service only announces the new connection, with no location.
        wg.connected = false;
        await tester.pump(const Duration(milliseconds: 500));
        wg.connected = true;
        await window.announce(ServiceTunnelEvent.connected);
        expect(app.vpnStatus, VpnStatus.connected);
        final action = await app.prepareLocationChange(audit.source);
        expect(
          (app.tunnelLocationId, action),
          (null, LocationChangePreparation.confirmationRequired),
        );
      } finally {
        app.dispose();
      }
    },
  );

  testWidgets(
    'a switch between the two startup samples must not stop the new connection',
    (tester) async {
      final ovpn = _InstalledOpenVpn();
      final wg = _SwitchingWireGuard(ovpn);
      final app = AppController(
        api: audit.ProbeApi(),
        store: audit.ProbeStore(),
        window: _Window(),
        wireguard: wg,
        openVpn: ovpn,
      );
      try {
        await app.initialize();
        expect(
          (
            wg.connected,
            ovpn.connected,
            ovpn.disconnectCalls,
            app.activeProtocol,
          ),
          (false, true, 0, VpnProtocol.openVpn),
        );
      } finally {
        app.dispose();
      }
    },
  );

  for (final scenario in [
    'same epoch with cursor',
    'new epoch',
    'before first reply',
    'same epoch with overflow',
  ]) {
    testWidgets('follow a connection made while waiting again: $scenario', (
      tester,
    ) async {
      final window = _Window();
      final wg = audit.ProbeWireGuard();
      final app = audit.makeController(window: window, wg: wg);
      try {
        await app.initialize();
        expect(app.vpnStatus, VpnStatus.disconnected);
        final cursor = ServiceEventCursor();
        if (scenario != 'before first reply') {
          cursor.accept({
            'event': 'none',
            'seq': 0,
            'epoch': scenario == 'new epoch' ? 'old' : 'a',
          });
        }
        wg
          ..connected = true
          ..protectionActive = true;
        // The service has published tunnelConnected seq=1 in run a.
        if (scenario == 'same epoch with overflow') {
          for (var seq = 2; seq <= 33; seq++) {
            await window.deliver(cursor, {
              'event': 'networkAvailable',
              'seq': seq,
              'epoch': 'a',
            });
          }
        } else {
          await window.deliver(cursor, {
            'event': scenario == 'same epoch with cursor'
                ? 'tunnelConnected'
                : 'none',
            'seq': 1,
            'epoch': 'a',
          });
        }
        await tester.pump(const Duration(minutes: 2));
        await app.checkTunnelHealthNow();
        expect(wg.connected, isTrue);
        expect(app.vpnStatus, VpnStatus.connected);
      } finally {
        app.dispose();
      }
    });
  }

  for (final change in [
    ServiceTunnelEvent.connectedElsewhere,
    ServiceTunnelEvent.historyLost,
  ]) {
    testWidgets(
      'a replacement without a local echo forgets the old city: $change',
      (tester) async {
        final window = _Window();
        final app = audit.makeController(window: window);
        try {
          await app.initialize();
          await app.quickConnect();
          expect(app.tunnelLocationId, audit.source.id);
          expect(app.connectedAt, isNotNull);
          await window.announce(change);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, isNull);
          expect(app.connectedAt, isNull);
          await window.announce(ServiceTunnelEvent.reconcile);
          expect(app.tunnelLocationId, isNull);
        } finally {
          app.dispose();
        }
      },
    );
  }
  testWidgets('a fallback read of another tunnel clears the previous city', (
    tester,
  ) async {
    final window = _Window();
    final wg = _UnavailableWireGuard();
    final app = audit.makeController(window: window, wg: wg);
    try {
      await app.initialize();
      await app.quickConnect();
      expect(app.tunnelLocationId, isNotNull);
      wg.failNextRead = true;
      await window.announce(ServiceTunnelEvent.connectedElsewhere);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.connectedAt, isNull);
      expect(app.tunnelLocationId, isNull);
      await window.announce(ServiceTunnelEvent.reconcile);
      expect(app.tunnelLocationId, isNull);
    } finally {
      app.dispose();
    }
  });

  for (final atStartup in [true, false]) {
    testWidgets(
      'recovery after unreadable service status, startup=$atStartup',
      (tester) async {
        final window = _Window();
        final wg = _UnavailableWireGuard()
          ..tunnelUnavailable = atStartup
          ..unavailable = atStartup;
        final app = audit.makeController(window: window, wg: wg);
        try {
          await app.initialize();
          if (atStartup) {
            for (var i = 0; i < 5; i++) {
              await tester.pump(const Duration(seconds: 5));
            }
            expect(app.runtimeVerificationPending, isTrue);
          } else {
            await app.quickConnect();
            expect(app.vpnStatus, VpnStatus.connected);
            wg.tunnelUnavailable = wg.unavailable = true;
            await window.announce(ServiceTunnelEvent.reconcile);
            expect(app.vpnStatus, VpnStatus.error);
            expect(app.canDisconnectVpn, isTrue);
          }
          wg.tunnelUnavailable = wg.unavailable = false;
          wg.connected = wg.protectionActive = true;
          if (atStartup) {
            await window.announce(ServiceTunnelEvent.connectedElsewhere);
          }
          await tester.pump(const Duration(seconds: 4));
          expect(app.runtimeVerificationPending, isFalse);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.canDisconnectVpn, isTrue);
        } finally {
          app.dispose();
        }
      },
    );
  }
  for (final seconds in [1, 4, 6]) {
    testWidgets(
      'a CLI stop during enrollment holds $seconds s after a local disconnect',
      (tester) async {
        var now = DateTime.utc(2026, 1, 1);
        final window = _Window();
        final wg = audit.ProbeWireGuard();
        final api = _HeldEnrollment();
        final app = AppController(
          api: api,
          store: audit.ProbeStore(),
          window: window,
          wireguard: wg,
          openVpn: audit.ProbeOpenVpn(),
          now: () => now,
        );
        try {
          await app.initialize();
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
          // Let the prepared profile expire while still connected. The next
          // command must enter enrollment for the CLI to interrupt it.
          now = now.add(const Duration(minutes: 6));
          await app.disconnectVpn();
          await window.announce(ServiceTunnelEvent.disconnected);
          expect(app.vpnStatus, VpnStatus.disconnected);
          now = now.add(Duration(seconds: seconds));
          final before = api.started;
          final connects = wg.connectCalls;
          api.hold = Completer<void>();
          final starting = app.quickConnect();
          for (var i = 0; i < 50 && api.started == before; i++) {
            await tester.pump();
          }
          expect(api.started, greaterThan(before));
          expect(wg.connectCalls, connects);
          // The CLI stops this new request after preparation, before native connect.
          wg.protectionActive = false;
          // A pending snapshot must leave the listener free to deliver a stop.
          await window.announce(ServiceTunnelEvent.reconcile);
          final stop = window.announce(ServiceTunnelEvent.disconnected);
          await tester.pump();
          api.hold!.complete();
          var done = false;
          unawaited(Future.wait([starting, stop]).then((_) => done = true));
          for (var i = 0; i < 600 && !done; i++) {
            await tester.pump(const Duration(milliseconds: 100));
          }
          expect(done, isTrue);
          expect(
            (wg.connectCalls - connects, app.vpnStatus),
            (0, VpnStatus.disconnected),
          );
        } finally {
          app.dispose();
        }
      },
    );
  }
  for (final delayed in [false, true]) {
    testWidgets(
      'a new user command takes precedence over a previous external stop, delayed=$delayed',
      (tester) async {
        var now = DateTime.utc(2026, 1, 1);
        final window = _Window();
        final api = _HeldEnrollment()..hold = Completer<void>();
        final wg = audit.ProbeWireGuard();
        final app = AppController(
          api: api,
          store: audit.ProbeStore(),
          window: window,
          wireguard: wg,
          openVpn: audit.ProbeOpenVpn(),
          now: () => now,
        );
        try {
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.disconnected);
          // The socket has received a CLI stop, now the event queue must deliver it.
          final receipt = now;
          final previousHandler = Completer<void>();
          final delivered = Completer<void>();
          final queue = CoalescingEventQueue<Object>((event) async {
            if (event is WindowsConnectivityEvent) {
              await previousHandler.future;
              return;
            }
            await window._events!(event as ServiceTunnelEvent, [receipt]);
            delivered.complete();
          });
          if (delayed) queue.add(WindowsConnectivityEvent.networkAvailable);
          queue.add(ServiceTunnelEvent.disconnected);
          if (!delayed) await delivered.future;
          now = now.add(const Duration(seconds: 1));
          final connection = app.quickConnect();
          for (var i = 0; i < 50 && api.started == 0; i++) {
            await tester.pump();
          }
          expect(api.started, 1);
          previousHandler.complete();
          await tester.pump();
          api.hold!.complete();
          var done = false;
          unawaited(
            Future.wait([
              connection,
              delivered.future,
            ]).then((_) => done = true),
          );
          for (var i = 0; i < 600 && !done; i++) {
            await tester.pump(const Duration(milliseconds: 100));
          }
          expect(done, isTrue);
          expect((wg.connectCalls, app.vpnStatus), (1, VpnStatus.connected));
        } finally {
          app.dispose();
        }
      },
    );
  }
  for (final delayed in [true, false]) {
    testWidgets(
      'La dernière connexion réactive la reprise, livraison différée = $delayed',
      (tester) async {
        final window = _Window();
        final wg = audit.ProbeWireGuard()
          ..connected = true
          ..protectionActive = true;
        final app = audit.makeController(window: window, wg: wg);
        try {
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.connected);
          wg.connected = wg.protectionActive = delayed;
          await window.announce(ServiceTunnelEvent.disconnected);
          wg.connected = wg.protectionActive = true;
          await window.announce(ServiceTunnelEvent.connected);
          expect(app.vpnStatus, VpnStatus.connected);
          final previousCalls = wg.reconnectCalls;
          await window.listener!(WindowsConnectivityEvent.systemResumed);
          await tester.pump(const Duration(seconds: 3));
          expect(wg.reconnectCalls, previousCalls + 1);
        } finally {
          app.dispose();
        }
      },
    );
  }
  testWidgets('La fin d’une écriture rejoue une observation différée', (
    tester,
  ) async {
    final window = _Window();
    final store = audit.ProbeStore();
    final wg = audit.ProbeWireGuard();
    final app = audit.makeController(window: window, store: store, wg: wg);
    try {
      await app.initialize();
      store.selectionGate = Completer<void>();
      final changing = app.selectLocation(audit.target);
      await tester.pump();
      expect(store.selectionWriteStarted, true);
      expect(app.isConnectionBusy, true);
      wg.connected = wg.protectionActive = true;
      final announcement = window.announce(ServiceTunnelEvent.connected);
      await tester.pump();
      store.selectionGate!.complete();
      await changing;
      for (var i = 0; i < 8; i++) {
        await tester.pump(const Duration(seconds: 4));
      }
      await announcement;
      expect(app.isConnectionBusy, false);
      expect(wg.connected, true);
      expect(app.vpnStatus, VpnStatus.connected);
    } finally {
      app.dispose();
    }
  });
  testWidgets(
    'Un changement externe sans annonce de connexion finit par être détecté',
    (tester) async {
      final window = _Window();
      final wg = audit.ProbeWireGuard();
      final app = audit.makeController(window: window, wg: wg);
      try {
        await app.initialize();
        wg.protectionActive = true;
        for (var i = 0; i < 10; i++) {
          await tester.pump(const Duration(seconds: 4));
        }
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.canDisconnectVpn, true);
      } finally {
        app.dispose();
      }
    },
  );
  for (final healthCheck in [false, true]) {
    testWidgets(
      'a login during a pending protection read, health check=$healthCheck',
      (tester) async {
        final api = _PendingLogin();
        final window = _Window();
        final wg = _UnavailableWireGuard();
        final app = audit.makeController(api: api, window: window, wg: wg);
        try {
          await app.initialize();
          if (healthCheck) {
            await app.quickConnect();
            wg.connected = false;
            await app.checkTunnelHealthNow();
          } else {
            wg.connected = wg.protectionActive = true;
          }
          final gate = wg.protectionGate = Completer<void>();
          final reading = healthCheck
              ? app.checkTunnelHealthNow()
              : window.announce(ServiceTunnelEvent.reconcile);
          await tester.pump();
          expect(wg.protectionGate, isNull);
          final login = app.signIn(email: 'a@example.invalid', password: '');
          gate.complete();
          await reading;
          // A superseded observation cannot publish a half-read tunnel. The
          // machine's actual filters must still be shown after a tunnel loss.
          expect(app.activeProtocol, isNull);
          expect(
            app.vpnStatus,
            healthCheck ? VpnStatus.blocked : VpnStatus.disconnected,
          );
          expect(app.canDisconnectVpn, healthCheck);
          api.request.completeError(StateError('simulated cancellation'));
          expect(await login, isFalse);
        } finally {
          app.dispose();
        }
      },
    );
  }

  for (final unavailable in [false, true]) {
    testWidgets('F61 interruption avec état indisponible = $unavailable', (
      tester,
    ) async {
      final wg = _UnavailableWireGuard();
      final app = audit.makeController(wg: wg);
      try {
        await app.initialize();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        wg.connected = false;
        wg.unavailable = unavailable;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();

        expect(wg.protectionActive, true);
        expect(app.canDisconnectVpn, true);
        if (unavailable) {
          expect(app.vpnStatus, VpnStatus.error);
          wg.unavailable = false;
          await app.checkTunnelHealthNow();
          await app.checkTunnelHealthNow();
        }
        expect(app.vpnStatus, VpnStatus.blocked);
        await app.disconnectVpn();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.canDisconnectVpn, false);
      } finally {
        app.dispose();
      }
    });
  }
}
