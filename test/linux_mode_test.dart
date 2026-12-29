// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_exit.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/core/windows_update_bridge.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/framework_localizations.dart';
import 'package:fuzevpn_linux/main.dart';
import 'package:fuzevpn_linux/windows_update_panel.dart';

import 'support/audit_fixtures.dart' as fixtures;

// Model the launcher provided by the installed package on a development host.
bool _hasPackagedLauncher(String program, String? path) =>
    program == '/usr/bin/fuzevpn-gui';

// The shared suite runs in Windows mode with method-channel doubles
// (test/flutter_test_config.dart). These run the Linux branches of the
// interface: the service events read from the service's socket, the
// installation the Quit confirmation relies on, launch at login, and the
// entries the Linux build hides (update settings).

/// A FuzeVPN service on a temporary socket that stays up across requests.
/// Each request gets the next scripted result; once the script is over,
/// requests are held open, as the service holds a `waitEvent` until it has
/// something to announce.
class _FakeService {
  _FakeService._(this._server, this._results) {
    _server.listen((socket) => unawaited(_serve(socket)));
  }

  static Future<_FakeService> bind(
    String path,
    List<Map<String, Object?>> results,
  ) async {
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    return _FakeService._(server, results);
  }

  final ServerSocket _server;
  final List<Map<String, Object?>> _results;
  final _held = <Socket>[];
  final _waiting = Completer<void>();

  /// Every request received, in order.
  final requests = <Map<String, Object?>>[];

  /// Completes once every scripted result was sent and the next request is
  /// held.
  Future<void> get waiting => _waiting.future;

  Future<void> _serve(Socket socket) async {
    final line = await utf8.decoder
        .bind(socket)
        .transform(const LineSplitter())
        .first;
    requests.add(jsonDecode(line) as Map<String, Object?>);
    final index = requests.length - 1;
    if (index >= _results.length) {
      _held.add(socket);
      if (!_waiting.isCompleted) _waiting.complete();
      return;
    }
    await _answer(socket, _results[index]);
  }

  static Future<void> _answer(
    Socket socket,
    Map<String, Object?> result,
  ) async {
    socket.add(utf8.encode('${jsonEncode({'result': result})}\n'));
    await socket.flush();
    await socket.close();
  }

  /// Answers the held requests with [result], then stops listening.
  Future<void> close(Map<String, Object?> result) async {
    for (final socket in _held) {
      await _answer(socket, result);
    }
    _held.clear();
    await _server.close();
  }
}

/// A healthy tunnel that a Disconnect would stop, as the Quit confirmation
/// reads it. The installation mode comes from the real update controller.
class _TunnelController extends AppController {
  _TunnelController() : super(updates: WindowsUpdateController());

  int stopRequests = 0;

  @override
  bool get isConnectionBusy => false;
  @override
  bool get canCancelConnection => false;
  @override
  bool get canDisconnectVpn => true;
  @override
  bool get isStoppingVpn => false;
  @override
  bool get retainsBlockingProtection => false;
  @override
  bool get requiresExplicitDisconnect => true;
  @override
  bool get runtimeVerificationPending => false;

  @override
  Future<void> disconnectVpn() async {
    stopRequests++;
  }
}

class _SignedOutStore extends fixtures.ProbeStore {
  @override
  Future<String?> token() async => null;
}

class _PresenceOnlyWireGuard extends fixtures.ProbeWireGuard {
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      throw PlatformException(code: 'not_implemented');
}

/// The real shell on [section], signed in or not; nothing is loaded.
class _ShellController extends AppController {
  _ShellController({required AppSection section, required bool signedIn})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    if (signedIn) profile = fixtures.account;
    language = AppLanguage.french;
    this.section = section;
    launchWithWindowsKnown = true;
    isInitialized = true;
  }

  @override
  Future<void> initialize() async {}
}

Widget _host(AppController controller) => MaterialApp(
  locale: const Locale('en'),
  supportedLocales: AppStrings.supportedLocales,
  localizationsDelegates: [
    AppLocalizations.delegate,
    ...appFrameworkLocalizationsDelegates,
  ],
  home: Scaffold(
    body: Builder(
      builder: (context) => TextButton(
        onPressed: () => requestAppExit(context, controller),
        child: const Text('Open exit confirmation'),
      ),
    ),
  ),
);

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('service events', () {
    const epoch = 'boot-1';
    const script = <Map<String, Object?>>[
      {'event': 'networkAvailable', 'seq': 1, 'epoch': epoch},
      {'event': 'tunnelConnected', 'seq': 2, 'epoch': epoch},
      {'event': 'systemResumed', 'seq': 3, 'epoch': epoch},
      {'event': 'tunnelDisconnected', 'seq': 4, 'epoch': epoch},
      // A long poll that timed out: no event, the current number.
      {'event': 'none', 'seq': 4, 'epoch': epoch},
    ];

    test('are read from the service in order, each request naming the '
        'last event received', () async {
      final directory = Directory.systemTemp.createTempSync('fuzevpn-events-');
      addTearDown(() => directory.deleteSync(recursive: true));
      final path = '${directory.path}/daemon.sock';
      final service = await _FakeService.bind(path, script);
      addTearDown(
        () => service.close({'event': 'none', 'seq': 4, 'epoch': epoch}),
      );
      DaemonChannel.debugRouteThroughMethodChannels = false;
      DaemonChannel.debugSocketPathOverride = path;
      addTearDown(() {
        DaemonChannel.debugSocketPathOverride = null;
        DaemonChannel.debugRouteThroughMethodChannels = true;
      });

      final delivered = <Object>[];
      final receipts = <List<DateTime>>[];
      final arrival = DateTime.utc(2026, 12, 1, 8);
      const bridge = WindowBridge();
      bridge.setServiceTunnelEventHandler((event, receivedAt) async {
        delivered.add(event);
        receipts.add(receivedAt);
      }, clock: () => arrival);
      bridge.startConnectivityListener((event) async {
        delivered.add(event);
      });
      // Runs first: the loop ends with the held request it is waiting on.
      addTearDown(() {
        bridge.stopConnectivityListener();
        bridge.setServiceTunnelEventHandler(null);
      });

      await service.waiting;
      await pumpEventQueue();

      expect(service.requests.first, {
        'v': DaemonChannel.protocolVersion,
        'channel': 'system',
        'method': 'waitEvent',
        'args': {'sync': true},
      });
      expect(service.requests.map((request) => request['args']).toList(), [
        {'sync': true},
        for (final seq in [1, 2, 3, 4, 4])
          {'sync': true, 'after': seq, 'epoch': epoch},
      ]);
      expect(delivered, [
        ServiceTunnelEvent.subscribed,
        WindowsConnectivityEvent.networkAvailable,
        ServiceTunnelEvent.connected,
        WindowsConnectivityEvent.systemResumed,
        ServiceTunnelEvent.disconnected,
      ]);
      expect(receipts, [
        [arrival],
        [arrival],
        [arrival],
      ]);
    });
    test(
      'a stop queued behind a snapshot predates a newer manual click',
      () async {
        final directory = Directory.systemTemp.createTempSync('fuzevpn-order-');
        addTearDown(() => directory.deleteSync(recursive: true));
        final path = '${directory.path}/daemon.sock';
        final service = await _FakeService.bind(path, [
          {'event': 'none', 'seq': 1, 'epoch': epoch},
          {
            'event': 'tunnelDisconnected',
            'seq': 2,
            'epoch': epoch,
            'own': false,
          },
        ]);
        addTearDown(
          () => service.close({'event': 'none', 'seq': 2, 'epoch': epoch}),
        );
        DaemonChannel.debugRouteThroughMethodChannels = false;
        DaemonChannel.debugSocketPathOverride = path;
        const bridge = WindowBridge();
        final snapshot = Completer<void>();
        addTearDown(() {
          if (!snapshot.isCompleted) snapshot.complete();
          bridge.stopConnectivityListener();
          bridge.setServiceTunnelEventHandler(null);
          DaemonChannel.debugSocketPathOverride = null;
          DaemonChannel.debugRouteThroughMethodChannels = true;
        });
        final arrival = DateTime.utc(2026, 12, 1, 8);
        bridge.setServiceTunnelEventHandler((event, receipts) async {
          if (event == ServiceTunnelEvent.subscribed) await snapshot.future;
        }, clock: () => arrival);
        bridge.startConnectivityListener((_) async {});
        await service.waiting;
        expect(bridge.hasPendingServiceStop(null), isTrue);
        expect(bridge.hasPendingServiceStop(arrival), isTrue);
        final click = arrival.add(const Duration(microseconds: 1));
        expect(bridge.hasPendingServiceStop(click), isFalse);
        snapshot.complete();
        await pumpEventQueue();
        expect(bridge.hasPendingServiceStop(null), isFalse);
      },
    );

    test(
      'a restarted service, echoes and dropped events on the socket',
      () async {
        final directory = Directory.systemTemp.createTempSync('fuzevpn-sync-');
        addTearDown(() => directory.deleteSync(recursive: true));
        final path = '${directory.path}/daemon.sock';
        final service = await _FakeService.bind(path, [
          {'event': 'none', 'seq': 8, 'epoch': 'a', 'own': false},
          {'event': 'tunnelConnected', 'seq': 9, 'epoch': 'a', 'own': true},
          {'event': 'tunnelDisconnected', 'seq': 10, 'epoch': 'a', 'own': true},
          {'event': 'statusChanged', 'seq': 11, 'epoch': 'a', 'own': false},
          {'event': 'tunnelConnected', 'seq': 12, 'epoch': 'a', 'own': false},
          {
            'event': 'tunnelDisconnected',
            'seq': 13,
            'epoch': 'a',
            'own': false,
          },
          {'event': 'networkAvailable', 'seq': 20, 'epoch': 'a', 'own': false},
          {'event': 'none', 'seq': 0, 'epoch': 'b', 'own': false},
        ]);
        addTearDown(
          () => service.close({'event': 'none', 'seq': 0, 'epoch': 'b'}),
        );
        DaemonChannel.debugRouteThroughMethodChannels = false;
        DaemonChannel.debugSocketPathOverride = path;
        const bridge = WindowBridge();
        addTearDown(() {
          bridge.stopConnectivityListener();
          bridge.setServiceTunnelEventHandler(null);
          DaemonChannel.debugSocketPathOverride = null;
          DaemonChannel.debugRouteThroughMethodChannels = true;
        });
        final changes = <Object>[];
        bridge.setServiceTunnelEventHandler((event, receipts) async {
          changes.add(event);
        });
        bridge.startConnectivityListener((event) async => changes.add(event));
        await service.waiting;
        await pumpEventQueue();
        expect(changes, [
          ServiceTunnelEvent.subscribed,
          ServiceTunnelEvent.reconcile,
          ServiceTunnelEvent.connectedElsewhere,
          ServiceTunnelEvent.disconnectedElsewhere,
          ServiceTunnelEvent.historyLost,
          WindowsConnectivityEvent.networkAvailable,
          ServiceTunnelEvent.restarted,
        ]);
        expect(service.requests.last['args'], {
          'sync': true,
          'after': 0,
          'epoch': 'b',
        });
      },
    );

    test('a preference written by another client is announced, this '
        'window\'s own writes and unknown events are not', () async {
      final directory = Directory.systemTemp.createTempSync('fuzevpn-prefs-');
      addTearDown(() => directory.deleteSync(recursive: true));
      final path = '${directory.path}/daemon.sock';
      final service = await _FakeService.bind(path, [
        {'event': 'none', 'seq': 3, 'epoch': 'a', 'own': false},
        // `fuzevpn set protocol auto` in a terminal.
        {'event': 'preferencesChanged', 'seq': 4, 'epoch': 'a', 'own': false},
        // The window saved a setting itself.
        {'event': 'preferencesChanged', 'seq': 5, 'epoch': 'a', 'own': true},
        {'event': 'somethingNewer', 'seq': 6, 'epoch': 'a', 'own': false},
        // The command wrote several keys in a row.
        {'event': 'preferencesChanged', 'seq': 7, 'epoch': 'a', 'own': false},
        {'event': 'preferencesChanged', 'seq': 8, 'epoch': 'a', 'own': false},
        {'event': 'preferencesChanged', 'seq': 9, 'epoch': 'a', 'own': false},
      ]);
      addTearDown(
        () => service.close({'event': 'none', 'seq': 9, 'epoch': 'a'}),
      );
      DaemonChannel.debugRouteThroughMethodChannels = false;
      DaemonChannel.debugSocketPathOverride = path;
      const bridge = WindowBridge();
      final reading = Completer<void>();
      addTearDown(() {
        if (!reading.isCompleted) reading.complete();
        bridge.stopConnectivityListener();
        bridge.setServiceTunnelEventHandler(null);
        bridge.setServicePreferencesHandler(null);
        DaemonChannel.debugSocketPathOverride = null;
        DaemonChannel.debugRouteThroughMethodChannels = true;
      });
      final changes = <Object>[];
      var announcements = 0;
      bridge.setServiceTunnelEventHandler((event, receipts) async {
        changes.add(event);
      });
      bridge.setServicePreferencesHandler(() async {
        announcements++;
        // The read after the terminal's write is still in flight when the
        // burst arrives.
        if (announcements == 2) await reading.future;
      });
      bridge.startConnectivityListener((event) async => changes.add(event));
      await service.waiting;
      await pumpEventQueue();
      // The first position, then the write made in the terminal.
      expect(announcements, 2);
      reading.complete();
      await pumpEventQueue();
      // The burst received meanwhile is handed over once.
      expect(announcements, 3);
      expect(changes, [ServiceTunnelEvent.subscribed]);
      expect(service.requests.last['args'], {
        'sync': true,
        'after': 9,
        'epoch': 'a',
      });
    });
  }, skip: !Platform.isLinux);

  group('installed service', () {
    for (final (label, blocked) in [
      ('partial', false),
      ('unknown', null),
      ('listed addresses only', false),
      ('confirmed', true),
    ]) {
      testWidgets('Quit and the tray respect the $label protection status', (
        tester,
      ) async {
        final inclusion = label == 'listed addresses only';
        final wg = blocked == null
            ? _PresenceOnlyWireGuard()
            : (fixtures.ProbeWireGuard()
                ..appliedKillSwitch = blocked || inclusion
                ..appliedSplitTunnel = inclusion ? 'include' : 'off');
        wg.protectionActive = true;
        final controller = fixtures.makeController(
          wg: wg,
          store: _SignedOutStore(),
        );
        final tray = TrayController(controller);
        final messenger = tester.binding.defaultBinaryMessenger;
        const channel = MethodChannel('tray_manager');
        const window = MethodChannel('fuzevpn/window');
        messenger.setMockMethodCallHandler(window, (_) async => null);
        String? status;
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'setContextMenu') {
            final menu = call.arguments['menu'] as Map;
            status = (menu['items'] as List)[1]['label'] as String;
          }
          return null;
        });
        try {
          await controller.initialize();
          expect(controller.canDisconnectVpn, isTrue);
          await tray.initialize();
          await tester.pumpWidget(_host(controller));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Open exit confirmation'));
          await tester.pumpAndSettle();
          final disconnect = find.byKey(const ValueKey('exit-disconnect'));
          expect(
            tester.widget<OutlinedButton>(disconnect).onPressed,
            isNotNull,
          );
          final full = find.text(
            'The kill switch prevents leaks. Disconnecting restores Internet access.',
          );
          if (blocked == true) {
            expect(controller.vpnStatus, VpnStatus.blocked);
            expect(status, 'VPN : trafic bloqué');
            expect(full, findsOneWidget);
          } else {
            expect(controller.vpnStatus, VpnStatus.error);
            expect(full, findsNothing);
            final message = controller.errorMessage!;
            expect(
              message,
              contains(blocked == null ? 'confirmé' : 'partielles'),
            );
            expect(status, message);
            expect(
              find.text(
                AppStrings.forLanguage(AppLanguage.english).text(message),
              ),
              findsOneWidget,
            );
          }
        } finally {
          await tester.pumpWidget(const SizedBox.shrink());
          messenger.setMockMethodCallHandler(channel, null);
          messenger.setMockMethodCallHandler(window, null);
          tray.dispose();
          controller.dispose();
        }
      }, skip: !Platform.isLinux && !Platform.isWindows);
    }

    test('the package is an installation, never a portable copy', () async {
      final environment = await const WindowsUpdateBridge().getEnvironment();
      expect(environment.installationMode, WindowsInstallationMode.installed);

      final updates = WindowsUpdateController();
      addTearDown(updates.dispose);
      await updates.ensureInstallationMode();
      expect(updates.installationModeKnown, isTrue);
      expect(updates.canUseInstaller, isTrue);
      expect(updates.isPortable, isFalse);
    });

    testWidgets('Quit leaves the tunnel to the service', (tester) async {
      const channel = MethodChannel('fuzevpn/window');
      var quitCalls = 0;
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'quit') quitCalls++;
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final controller = _TunnelController()..vpnStatus = VpnStatus.connected;
      await tester.pumpWidget(_host(controller));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open exit confirmation'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      // Read by the dialog itself: no update check loaded it beforehand.
      expect(controller.updates.canUseInstaller, isTrue);
      // A portable copy would stop the tunnel on Quit; here it stays.
      expect(find.byKey(const ValueKey('exit-disconnect')), findsNothing);

      await tester.tap(find.widgetWithText(FilledButton, 'Quit FuzeVPN'));
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsNothing);
      expect(quitCalls, 1);
      expect(controller.stopRequests, 0);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    });
  });

  group('entries the Linux build hides', () {
    const consent = 'Envoyer automatiquement les rapports d’erreurs importants';

    Future<void> mount(
      WidgetTester tester, {
      required bool linux,
      AppSection section = AppSection.settings,
      bool signedIn = true,
    }) async {
      // tearDown restores Windows mode.
      PlatformFeatures.debugLinuxOverride = linux;
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1000);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final app = _ShellController(section: section, signedIn: signedIn);
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
    }

    Finder category(String name) =>
        find.byKey(ValueKey('settings-category-$name'));

    testWidgets('an unknown XDG preference offers a retry instead of off', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1000);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final app = _ShellController(section: AppSection.settings, signedIn: true)
        ..launchWithWindowsKnown = false;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      final toggle = find.widgetWithText(SwitchListTile, 'Lancer avec Linux');
      expect(toggle, findsNothing);
      expect(find.text('Indisponible'), findsOneWidget);
      await tester.tap(find.byTooltip('Réessayer'));
      await tester.pumpAndSettle();
      expect(toggle, findsOneWidget);
      expect(tester.widget<SwitchListTile>(toggle).value, isFalse);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    for (final linux in [true, false]) {
      final mode = linux ? 'Linux' : 'Windows';

      testWidgets('$mode startup describes the window fallback accurately', (
        tester,
      ) async {
        await mount(tester, linux: linux);
        expect(find.text('Lancer avec $mode'), findsOneWidget);
        expect(
          find.text(
            'Démarre discrètement près de l’horloge, sans ouvrir la fenêtre.',
          ),
          linux ? findsNothing : findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox.shrink());
      });

      testWidgets('$mode: update settings ${linux ? 'absent' : 'present'}', (
        tester,
      ) async {
        await mount(tester, linux: linux);
        for (final name in ['general', 'connection', 'privacy']) {
          expect(category(name), findsOneWidget, reason: name);
        }
        expect(category('updates'), linux ? findsNothing : findsOneWidget);
        expect(find.byType(ChoiceChip), findsNWidgets(linux ? 3 : 4));
        if (linux) {
          // No category leads to the update panel.
          for (final name in ['general', 'connection', 'privacy']) {
            await tester.tap(category(name));
            await tester.pumpAndSettle();
            expect(find.byType(WindowsUpdatePanel), findsNothing, reason: name);
          }
        } else {
          await tester.tap(category('updates'));
          await tester.pumpAndSettle();
          expect(find.byType(WindowsUpdatePanel), findsOneWidget);
        }
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
      });

      for (final reports in linux ? [true, false] : [true]) {
        testWidgets('$mode: diagnostic report '
            '${reports ? 'present' : 'absent'} in Help', (tester) async {
          PlatformFeatures.debugLinuxDiagnosticReportsOverride = reports;
          addTearDown(
            () => PlatformFeatures.debugLinuxDiagnosticReportsOverride = null,
          );
          await mount(tester, linux: linux, section: AppSection.help);
          final shown = reports ? findsOneWidget : findsNothing;
          expect(find.widgetWithText(SwitchListTile, consent), shown);
          expect(find.widgetWithText(FilledButton, 'Diagnostic'), shown);
          // Each leads to Web support.
          expect(find.text('Ouvrir l’assistance Web'), findsWidgets);
          expect(tester.takeException(), isNull);
          await tester.pumpWidget(const SizedBox.shrink());
        });
      }

      testWidgets('$mode: sign-in links to the local diagnostic'
          '${linux ? '' : ' and to updates'}', (tester) async {
        await mount(tester, linux: linux, signedIn: false);
        expect(find.text('Créer un compte sur le Web'), findsOneWidget);
        for (final (label, shown) in [
          ('Mises à jour', !linux),
          ('Diagnostic local', true),
        ]) {
          expect(
            find.widgetWithText(TextButton, label),
            shown ? findsOneWidget : findsNothing,
            reason: label,
          );
        }
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
      });
    }
  });

  group('launch at login', () {
    const bridge = WindowBridge(executableAvailable: _hasPackagedLauncher);
    const entryName = 'com.fuzevpn.FuzeVPN.desktop';
    late Directory directory;
    late File entry;

    setUp(() {
      directory = Directory.systemTemp.createTempSync('fuzevpn-autostart-');
      entry = File('${directory.path}/config/autostart/$entryName');
      WindowBridge.debugEnvironment = {
        'XDG_CONFIG_HOME': '${directory.path}/config',
        'HOME': '${directory.path}/home',
      };
    });

    tearDown(() {
      WindowBridge.debugEnvironment = null;
      directory.deleteSync(recursive: true);
    });

    test('writes, reads and removes the entry in XDG_CONFIG_HOME', () async {
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);

      await bridge.setLaunchAtStartup(true);
      expect(entry.readAsStringSync(), WindowBridge.linuxAutostartEntry);
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
      // Nothing is written under HOME while XDG_CONFIG_HOME is set.
      expect(Directory('${directory.path}/home').existsSync(), isFalse);

      await bridge.setLaunchAtStartup(false);
      expect(entry.existsSync(), isFalse);
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      // Turning off what is already off is not an error.
      await bridge.setLaunchAtStartup(false);
    });

    test('an entry the desktop turned off is off; turning it on again '
        'replaces it', () async {
      await bridge.setLaunchAtStartup(true);

      entry.writeAsStringSync(
        '${WindowBridge.linuxAutostartEntry}Hidden=true\n',
      );
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      entry.writeAsStringSync(
        WindowBridge.linuxAutostartEntry.replaceAll(
          'X-GNOME-Autostart-enabled=true',
          'X-GNOME-Autostart-enabled=false',
        ),
      );
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);

      await bridge.setLaunchAtStartup(true);
      expect(entry.readAsStringSync(), WindowBridge.linuxAutostartEntry);
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
    });

    test('a relative XDG_CONFIG_HOME falls back to HOME/.config; without '
        'either, nothing can be written', () async {
      WindowBridge.debugEnvironment = {
        'XDG_CONFIG_HOME': 'relative/config',
        'HOME': '${directory.path}/home',
      };
      await bridge.setLaunchAtStartup(true);
      expect(
        File(
          '${directory.path}/home/.config/autostart/$entryName',
        ).readAsStringSync(),
        WindowBridge.linuxAutostartEntry,
      );
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);

      WindowBridge.debugEnvironment = const {};
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      await expectLater(
        bridge.setLaunchAtStartup(true),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'startup_update_failed',
          ),
        ),
      );
    });
  }, skip: !(Platform.isLinux || Platform.isMacOS));
}
