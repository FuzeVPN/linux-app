// SPDX-License-Identifier: MPL-2.0
// A simulated Linux service lets the controller observe responses, commands
// and event receipts independently, including a delayed local activation.
import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'support/audit_fixtures.dart' as f;

class _Window extends f.ProbeWindow {
  ServiceTunnelEventHandler? receiver;
  DateTime Function()? clock;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    receiver = handler;
    this.clock = clock;
  }

  Future<void> send(ServiceTunnelEvent event) => receiver!(event, [clock!()]);
}

class _Store extends f.ProbeStore {
  SecuritySettings? _saved;
  @override
  Future<SecuritySettings> securitySettings() async =>
      _saved ?? await super.securitySettings();
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async =>
      _saved = value;
}

class _Api extends f.ProbeApi {
  Completer<void>? release;
  Completer<void>? releaseActivation;
  int started = 0;
  int profiles = 0;
  static const location = Location(
    id: 'source',
    city: 'Source',
    countryCode: 'DE',
    displayName: 'Source',
    supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  );
  @override
  Future<List<Location>> locations() async =>
      offline ? super.locations() : [location, f.target];
  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    profiles++;
    await releaseActivation?.future;
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }

  Completer<void>? releaseProfile;
  @override
  Future<UserProfile> me(String value) async {
    await releaseProfile?.future;
    return super.me(value);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    started++;
    await release?.future;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

class _Service {
  String? tunnel;
  Completer<void>? releaseConnect;
  bool cached = true;
  bool kill = true;

  /// Null: an older service, which does not tell who is at work.
  bool? preparing;
  String transport = 'direct';
  bool failTransportOnce = false;
  int transportReads = 0;
  String? owner;
  String generation = 'service:1';
  final actions = <String>[];
  static const system = MethodChannel('com.fuzevpn/linux_system');
  static const wg = MethodChannel('com.fuzevpn/windows_wireguard');
  static const ovpn = MethodChannel('com.fuzevpn/windows_openvpn');

  void install(WidgetTester tester) {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(system, (call) async {
      if (call.method != 'status') return {};
      return {
        'stopGeneration': generation,
        'preparing': ?preparing,
        'tunnel': tunnel == null
            ? null
            : {'connected': true, 'protocol': tunnel, 'transport': transport},
      };
    });
    for (final channel in [wg, ovpn]) {
      final protocol = channel == wg ? 'wireguard' : 'openvpn';
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'tunnelTransport':
            transportReads++;
            if (failTransportOnce) {
              failTransportOnce = false;
              throw PlatformException(code: 'broker_unavailable');
            }
            return {
              'stealth': transport == 'stealth',
              'amneziawg': transport == 'amneziawg',
            };
          case 'isAvailable':
            return true;
          case 'isConnected':
            return tunnel == protocol;
          case 'networkProtectionStatus':
            return {
              'active': owner == protocol,
              'killSwitch': owner == protocol && kill,
              'phase': owner != protocol
                  ? 'inactive'
                  : (tunnel == null ? 'prepared' : 'tunnel'),
            };
          case 'isNetworkProtectionActive':
            return owner == protocol;
          case 'getOrCreatePublicKey':
            return 'synthetic';
          case 'prepareConnection':
            actions.add('prepare $protocol $generation');
            owner = protocol;
            return {'stopGeneration': generation};
          case 'getOrCreateCsr':
            return 'synthetic';
          case 'importAndConnect':
          case 'reconnect':
          case 'connect':
            actions.add(
              '${call.method} $protocol ${call.arguments['stopGeneration']}',
            );
            if (call.arguments['stopGeneration'] != generation) {
              throw PlatformException(code: 'operation_cancelled');
            }
            if (call.method == 'reconnect' && !cached) return false;
            tunnel = owner = protocol;
            await releaseConnect?.future;
            if (call.method == 'reconnect') return true;
            return null;
          case 'disconnect':
          case 'disconnectAll':
            actions.add('stop $protocol ${call.arguments}');
            if (owner == protocol || tunnel == protocol) tunnel = owner = null;
            return null;
        }
        return null;
      });
    }
    addTearDown(() {
      for (final channel in [wg, ovpn, system]) {
        messenger.setMockMethodCallHandler(channel, null);
      }
    });
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);
  late _Service s;
  late _Api api;
  late _Window win;
  late AppController app;
  Future<void> init(WidgetTester tester) async {
    s = _Service()..install(tester);
    api = _Api();
    win = _Window();
    app = AppController(api: api, store: _Store(), window: win);
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.disconnected);
  }

  for (final replacement in ['wireguard', 'openvpn']) {
    for (final announce in [false, true]) {
      testWidgets(
        'EV1 CLI stop and replacement with $replacement while enrollment waits, event=$announce',
        (tester) async {
          await init(tester);
          try {
            api.release = Completer<void>();
            final local = app.quickConnect();
            await tester.pump();
            expect(api.started, 1);
            expect(s.actions, ['prepare wireguard service:1']);
            s.generation = 'service:3';
            s.owner = s.tunnel = null;
            final stop = announce
                ? win.send(ServiceTunnelEvent.disconnectedElsewhere)
                : Future<void>.value();
            await tester.pump();
            // La CLI a réussi une seconde connexion avant le retour de l’API de la fenêtre.
            s.tunnel = s.owner = replacement;
            api.release!.complete();
            await tester.pump();
            await Future.wait([local, stop]);
            // Le pont livre les événements dans l'ordre, un à la fois.
            await win.send(ServiceTunnelEvent.reconcile);
            await win.send(ServiceTunnelEvent.connectedElsewhere);
            expect(s.tunnel, replacement);
            expect(
              s.actions.where((call) => call.startsWith('stop ')),
              isEmpty,
            );
            expect(
              app.activeProtocol,
              replacement == 'openvpn'
                  ? VpnProtocol.openVpn
                  : VpnProtocol.wireGuard,
            );
          } finally {
            app.dispose();
          }
        },
      );
    }
  }

  testWidgets(
    'EV1 stop during OpenVPN enrollment preserves the new WireGuard tunnel',
    (tester) async {
      await init(tester);
      try {
        app.protocolPreference = VpnProtocolPreference.openVpn;
        api.releaseActivation = Completer<void>();
        final connecting = app.quickConnect();
        await tester.pump();
        expect(api.profiles, 1);
        s.generation = 'service:2';
        s.owner = null;
        await win.send(ServiceTunnelEvent.disconnectedElsewhere);
        s.generation = 'service:3';
        s.owner = s.tunnel = 'wireguard';
        await win.send(ServiceTunnelEvent.connectedElsewhere);
        api.releaseActivation!.complete();
        await connecting;
        expect(s.actions.where((call) => call.startsWith('stop ')), isEmpty);
        expect(s.tunnel, 'wireguard');
        expect(app.activeProtocol, VpnProtocol.wireGuard);
      } finally {
        app.dispose();
      }
    },
  );

  for (final external in [false, true]) {
    testWidgets('EV2 timer after system resume, CLI replacement=$external', (
      tester,
    ) async {
      await init(tester);
      try {
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        s.actions.clear();
        await win.listener!(WindowsConnectivityEvent.systemResumed);
        if (external) {
          // Un connect CLI peut remplacer le tunnel sans demander de disconnect.
          s.owner = 'openvpn';
          await win.send(ServiceTunnelEvent.reconcile);
          s.tunnel = 'openvpn';
          // L’activation d’OpenVPN a retiré le cache WireGuard.
          s.cached = false;
          await win.send(ServiceTunnelEvent.connectedElsewhere);
          expect(app.activeProtocol, VpnProtocol.openVpn);
        }
        await tester.pump(const Duration(seconds: 3));
        if (external) {
          expect(s.actions, isEmpty);
          expect(app.activeProtocol, VpnProtocol.openVpn);
        } else {
          expect(s.actions, contains('reconnect wireguard service:1'));
        }
      } finally {
        app.dispose();
      }
    });
  }

  testWidgets('EV2 a snapshot alone can identify a protocol replacement', (
    tester,
  ) async {
    await init(tester);
    try {
      await app.quickConnect();
      s.actions.clear();
      await win.listener!(WindowsConnectivityEvent.systemResumed);
      s.tunnel = s.owner = 'openvpn';
      await win.send(ServiceTunnelEvent.reconcile);
      await tester.pump(const Duration(seconds: 3));
      expect(s.actions, isEmpty);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(app.tunnelLocationId, isNull);
    } finally {
      app.dispose();
    }
  });

  for (final replacement in [null, 'openvpn', 'wireguard']) {
    testWidgets(
      'EV2 generation changes before notification, replacement=$replacement',
      (tester) async {
        await init(tester);
        try {
          await app.quickConnect();
          s.actions.clear();
          await win.listener!(WindowsConnectivityEvent.systemResumed);
          await tester.pump();
          s.generation = 'service:4';
          s.owner = s.tunnel = replacement;
          await tester.pump(const Duration(seconds: 3));
          expect(s.actions, isEmpty);
          expect(s.tunnel, replacement);
          expect(
            app.vpnStatus,
            replacement == null ? VpnStatus.disconnected : VpnStatus.connected,
          );
          expect(app.tunnelLocationId, isNull);
        } finally {
          app.dispose();
        }
      },
    );
  }

  testWidgets('EV3 CLI preparation followed by a successful connection', (
    tester,
  ) async {
    await init(tester);
    try {
      s
        ..owner = 'wireguard'
        ..preparing = true;
      await win.send(ServiceTunnelEvent.reconcile);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, contains('préparation'));
      await win.send(ServiceTunnelEvent.reconcile);
      expect(app.errorMessage, contains('préparation'));
      s
        ..tunnel = 'wireguard'
        ..preparing = false;
      await win.send(ServiceTunnelEvent.connectedElsewhere);
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(seconds: 4));
      }
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.errorMessage, isNull);
    } finally {
      app.dispose();
    }
  });

  for (final announces in [true, false]) {
    testWidgets('EV3 CLI preparation that failed, announced=$announces', (
      tester,
    ) async {
      await init(tester);
      try {
        s
          ..owner = 'wireguard'
          ..preparing = announces ? true : null;
        await win.send(ServiceTunnelEvent.reconcile);
        expect(
          app.errorMessage,
          announces ? contains('préparation') : isNot(contains('préparation')),
        );
        if (announces) s.preparing = false;
        // The end of the attempt may not be announced.
        for (var i = 0; i < 10; i++) {
          await tester.pump(const Duration(seconds: 4));
        }
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(
          app.errorMessage,
          'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
        );
        expect(app.canRetryConnection, isTrue);
      } finally {
        app.dispose();
      }
    });
  }

  testWidgets('EV3 a new connection preserves an unrelated error', (
    tester,
  ) async {
    await init(tester);
    try {
      s.owner = 'wireguard';
      await win.send(ServiceTunnelEvent.reconcile);
      app.errorMessage = 'diagnostics unavailable';
      s.tunnel = 'wireguard';
      await win.send(ServiceTunnelEvent.connectedElsewhere);
      expect(app.errorMessage, 'diagnostics unavailable');
    } finally {
      app.dispose();
    }
  });

  for (final event in [
    ServiceTunnelEvent.restarted,
    ServiceTunnelEvent.subscribed,
  ]) {
    testWidgets('EV4 first position after a missing connection, $event', (
      tester,
    ) async {
      await init(tester);
      try {
        await app.quickConnect();
        expect(app.tunnelLocationId, f.source.id);
        // Une autre connexion WireGuard a remplacé la ville avant le premier waitEvent.
        // Le service n'indique que le protocole et le fait que le tunnel est actif.
        final cursor = ServiceEventCursor();
        if (event == ServiceTunnelEvent.restarted) {
          cursor.accept({
            'event': 'none',
            'seq': 0,
            'epoch': 'old',
            'own': false,
          });
        }
        expect(
          cursor.accept({
            'event': 'none',
            'seq': 4,
            'epoch': 'new',
            'own': false,
          }),
          isNull,
        );
        expect(cursor.needsSnapshot, isTrue);
        await win.send(
          cursor.restarted
              ? ServiceTunnelEvent.restarted
              : ServiceTunnelEvent.subscribed,
        );
        for (var i = 0; i < 10; i++) {
          await tester.pump(const Duration(seconds: 4));
        }
        final action = await app.prepareLocationChange(f.source);
        expect(app.tunnelLocationId, isNull);
        expect(action, LocationChangePreparation.confirmationRequired);
      } finally {
        app.dispose();
      }
    });
  }

  for (final lost in [false, true]) {
    testWidgets('EV5 CLI stop after a timer was armed, lost=$lost', (
      tester,
    ) async {
      await init(tester);
      try {
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        s.actions.clear();
        await win.listener!(WindowsConnectivityEvent.systemResumed);
        s.generation = 'service:3';
        s.owner = s.tunnel = null;
        s.cached = false;
        if (lost) {
          final cursor = ServiceEventCursor();
          cursor.accept({
            'event': 'none',
            'seq': 12,
            'epoch': 'a',
            'own': false,
          });
          // seq=13 était l’arrêt CLI. Les 32 positions conservées commencent à 14.
          expect(
            cursor.accept({
              'event': 'networkAvailable',
              'seq': 14,
              'epoch': 'a',
              'own': false,
            }),
            'networkAvailable',
          );
          expect(cursor.historyLost, isTrue);
          await win.send(ServiceTunnelEvent.historyLost);
          await win.listener!(WindowsConnectivityEvent.networkAvailable);
        } else {
          await win.send(ServiceTunnelEvent.disconnectedElsewhere);
        }
        expect(app.vpnStatus, VpnStatus.disconnected);
        await tester.pump(const Duration(seconds: 4));
        expect(s.actions, isEmpty);
        expect(app.vpnStatus, VpnStatus.disconnected);
      } finally {
        app.dispose();
      }
    });
  }

  for (final delayed in [false, true]) {
    testWidgets(
      'EV6 CLI replaces local tunnel, delayed acknowledgement=$delayed',
      (tester) async {
        await init(tester);
        try {
          if (delayed) s.releaseConnect = Completer<void>();
          final local = app.quickConnect();
          await tester.pump();
          expect(s.tunnel, 'wireguard');
          await win.send(ServiceTunnelEvent.connectedElsewhere);
          s.releaseConnect?.complete();
          await tester.pump();
          await local;
          for (var i = 0; i < 10; i++) {
            await tester.pump(const Duration(seconds: 4));
          }
          final action = await app.prepareLocationChange(f.source);
          expect(app.tunnelLocationId, isNull);
          expect(action, LocationChangePreparation.confirmationRequired);
        } finally {
          app.dispose();
        }
      },
    );
  }

  for (final (delayed, replacement) in const [
    (false, false),
    (true, false),
    (true, true),
  ]) {
    testWidgets('EV7 CLI stop during profile recovery after offline startup, '
        'delayed=$delayed, replacement=$replacement', (tester) async {
      s = _Service()..install(tester);
      api = _Api()..offline = true;
      win = _Window();
      app = AppController(
        api: api,
        store: f.ProbeStore()..autoConnect = true,
        window: win,
      );
      try {
        await app.initialize();
        expect(app.savedSessionVerificationPending, isTrue);
        expect(s.actions, isEmpty);
        api.offline = false;
        api.releaseProfile = Completer<void>();
        final stopHandled = Completer<void>();
        final receipts = <DateTime>[];
        final queue = CoalescingEventQueue<Object>((event) async {
          if (event is WindowsConnectivityEvent) {
            await win.listener!(event);
          } else {
            await win.receiver!(event as ServiceTunnelEvent, receipts);
            if (!stopHandled.isCompleted) stopHandled.complete();
          }
        });
        if (delayed) {
          queue.add(WindowsConnectivityEvent.networkAvailable);
          await tester.pump();
        }
        s.generation = 'service:3';
        for (var i = 0; i < (delayed ? 2 : 1); i++) {
          receipts.add(win.clock!());
          queue.add(ServiceTunnelEvent.disconnectedElsewhere, moveToEnd: true);
        }
        if (!delayed) queue.add(WindowsConnectivityEvent.networkAvailable);
        await tester.pump();
        expect(app.isVerifyingSavedSession, isTrue);
        expect(stopHandled.isCompleted, isTrue);
        if (replacement) {
          s.tunnel = s.owner = 'openvpn';
          await win.send(ServiceTunnelEvent.connectedElsewhere);
          expect(app.activeProtocol, VpnProtocol.openVpn);
        }
        api.releaseProfile!.complete();
        await tester.pump();
        await tester.pump(const Duration(seconds: 5));
        expect(s.actions, isEmpty);
        expect(app.profile, isNotNull);
        if (replacement) {
          expect(app.activeProtocol, VpnProtocol.openVpn);
        } else {
          expect(app.vpnStatus, VpnStatus.disconnected);
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
        }
      } finally {
        app.dispose();
      }
    });
  }

  for (final retained in [false, true]) {
    for (final restart in [false, true]) {
      testWidgets(
        'EV8 OpenVPN restart before health checks, retained=$retained restart=$restart',
        (tester) async {
          s = _Service()
            ..install(tester)
            ..kill = retained;
          win = _Window();
          api = _Api();
          app = AppController(
            api: api,
            store: f.ProbeStore()..killSwitchSetting = retained,
            window: win,
          );
          try {
            await app.initialize();
            expect(app.automaticReconnectEnabled, isTrue);
            app.protocolPreference = VpnProtocolPreference.openVpn;
            await app.quickConnect();
            expect(app.activeProtocol, VpnProtocol.openVpn);
            expect(api.profiles, 1);
            s.actions.clear();
            api.profiles = 0;
            s.tunnel = null;
            s.owner = retained ? 'openvpn' : null;
            s.generation = 'next-service:0';
            s.cached = false;
            if (restart) await win.send(ServiceTunnelEvent.restarted);
            for (var i = 0; i < 35; i++) {
              await tester.pump(const Duration(seconds: 4));
            }
            expect(api.profiles, greaterThan(0));
            expect(app.activeProtocol, VpnProtocol.openVpn);
          } finally {
            app.dispose();
          }
        },
      );
    }
  }

  // rocky9, I2: the service keeps no OpenVPN tunnel across its restart, and
  // this window does not rebuild one it did not start, at a location it
  // cannot confirm. Nothing was tried: the text says the connection was
  // interrupted, never that an automatic reconnection failed, and Retry
  // rebuilds it under the same kill switch.
  testWidgets('EV8 a command-line OpenVPN tunnel lost in a restart is shown '
      'as interrupted, and Retry keeps the kill switch', (tester) async {
    s = _Service()..install(tester);
    win = _Window();
    api = _Api();
    app = AppController(
      api: api,
      store: f.ProbeStore()..killSwitchSetting = true,
      window: win,
    );
    try {
      await app.initialize();
      expect(app.automaticReconnectEnabled, isTrue);
      app.protocolPreference = VpnProtocolPreference.openVpn;
      s.tunnel = s.owner = 'openvpn';
      await win.send(ServiceTunnelEvent.connectedElsewhere);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(app.tunnelLocationId, isNull);
      s.actions.clear();
      s.tunnel = null;
      s.generation = 'next-service:0';
      s.cached = false;
      await win.send(ServiceTunnelEvent.restarted);
      for (var i = 0; i < 35; i++) {
        await tester.pump(const Duration(seconds: 4));
      }
      expect(api.profiles, 0);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.errorMessage,
        'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
      );
      expect(app.canRetryConnection, isTrue);

      await app.retryConnection();
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(api.profiles, 1);
      expect(s.actions.where((call) => call.startsWith('stop ')), isEmpty);
    } finally {
      app.dispose();
    }
  });

  for (final stopped in [false, true]) {
    testWidgets(
      'EV8 restart after explicit stop=$stopped or disabled recovery',
      (tester) async {
        await init(tester);
        try {
          app.protocolPreference = VpnProtocolPreference.openVpn;
          await app.quickConnect();
          expect(app.activeProtocol, VpnProtocol.openVpn);
          if (!stopped) {
            await app.setAutomaticReconnect(false);
            expect(app.automaticReconnectEnabled, isFalse);
          }
          s.actions.clear();
          api.profiles = 0;
          s.owner = s.tunnel = null;
          s.cached = false;
          if (stopped) await win.send(ServiceTunnelEvent.disconnectedElsewhere);
          s.generation = 'new-service:0';
          await win.send(ServiceTunnelEvent.restarted);
          await tester.pump(const Duration(seconds: 140));
          expect(s.actions, isEmpty);
          expect(api.profiles, 0);
          expect(app.vpnStatus, VpnStatus.disconnected);
        } finally {
          app.dispose();
        }
      },
    );
  }

  for (final failure in [false, true]) {
    testWidgets(
      'EV9 transport read fails once after a CLI replacement, fail=$failure',
      (tester) async {
        await init(tester);
        try {
          s.owner = s.tunnel = 'wireguard';
          s.transport = 'amneziawg';
          await win.send(ServiceTunnelEvent.connectedElsewhere);
          await tester.pump();
          expect(app.amneziaWgActive, isTrue);
          // Une connexion lancée depuis la CLI remplace AmneziaWG par WireGuard.
          // system.status renvoie déjà transport=direct.
          s.transport = 'direct';
          s.failTransportOnce = failure;
          await win.send(ServiceTunnelEvent.connectedElsewhere);
          for (var i = 0; i < 10; i++) {
            await tester.pump(const Duration(seconds: 4));
          }
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.amneziaWgActive, isFalse);
          expect(app.tunnelTransportUnknown, isFalse);
          expect(s.transportReads, 0);
        } finally {
          app.dispose();
        }
      },
    );
  }
}
