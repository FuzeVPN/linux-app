// SPDX-License-Identifier: MPL-2.0
// Keyboard, screen reader and texts of the window's pages, against synthetic
// accounts, tunnels and stores.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/brand_config.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;

class _Store extends fixture.ProbeStore {
  /// Holds the writes of the settings while set.
  Completer<void>? gate;

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async =>
      gate?.future;
  @override
  Future<void> saveSelectedLocation(String value) async => gate?.future;
  @override
  Future<void> saveVpnProtocol(String value) async => gate?.future;
  @override
  Future<SplitTunnelSettings> updateSplitTunnelSettings(
    SplitTunnelSettings before,
    SplitTunnelSettings after,
  ) async {
    await gate?.future;
    return after;
  }
}

class _App extends AppController {
  _App._(this.store)
    : super(
        api: fixture.ProbeApi(),
        store: store,
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
        window: fixture.ProbeWindow(),
      ) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    profile = fixture.account;
    locations = [fixture.source, fixture.target];
    selectedLocation = fixture.source;
  }
  factory _App() => _App._(_Store());

  final _Store store;
  final actions = <String>[];
  bool busy = false;

  @override
  bool get isConnectionBusy => busy || super.isConnectionBusy;
  @override
  bool get amneziaWgOffered => true;
  @override
  Future<void> initialize() async {}
  @override
  Future<void> refreshStealthAvailability() async {}
  @override
  Future<void> refreshAmneziaWg() async {}
  @override
  Future<void> refreshDnsFilter() async {}
  @override
  Future<void> refreshSubscription() async {}
  @override
  Future<void> quickConnect() async => actions.add('connect');
  @override
  Future<void> disconnectVpn() async => actions.add('disconnect');

  void show(VpnStatus status, {bool busy = false}) {
    this.busy = busy;
    vpnStatus = status;
    activeProtocol = status == VpnStatus.connected ? VpnProtocol.openVpn : null;
    notifyListeners();
  }
}

const _range = '203.0.113.0/24';

Finder _key(String name) => find.byKey(ValueKey(name));

Future<_App> _mount(
  WidgetTester tester, {
  Size size = const Size(1100, 760),
  void Function(_App app)? before,
}) async {
  final app = _App();
  before?.call(app);
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
  addTearDown(() async {
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });
  return app;
}

Future<void> _shortcut(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
  await tester.sendKeyEvent(key);
  await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
  await tester.pumpAndSettle();
}

bool _focused(Finder finder) {
  final target = finder.evaluate().single;
  final current = FocusManager.instance.primaryFocus?.context;
  var found = target == current;
  current?.visitAncestorElements((ancestor) {
    if (ancestor == target) found = true;
    return !found;
  });
  return found;
}

Future<void> _tabTo(WidgetTester tester, Finder control) async {
  for (var step = 0; step < 40; step++) {
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.pumpAndSettle();
    if (_focused(control)) return;
  }
  fail('Tab never reaches the control.');
}

Future<void> _press(WidgetTester tester, Finder control) async {
  await tester.ensureVisible(control);
  await tester.pumpAndSettle();
  await tester.tap(control);
  await tester.pumpAndSettle();
}

Future<void> _openSettings(WidgetTester tester, String category) async {
  await _shortcut(tester, LogicalKeyboardKey.comma);
  await _press(tester, _key('settings-category-$category'));
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  testWidgets('a shortcut closes the navigation menu of a narrow window', (
    tester,
  ) async {
    final app = await _mount(tester, size: const Size(640, 700));
    ScaffoldState scaffold() =>
        tester.state<ScaffoldState>(find.byType(Scaffold).first);
    for (final (key, section) in [
      (LogicalKeyboardKey.digit2, AppSection.locations),
      (LogicalKeyboardKey.keyF, AppSection.locations),
      (LogicalKeyboardKey.comma, AppSection.settings),
      // Also when the page does not change.
      (LogicalKeyboardKey.comma, AppSection.settings),
      (LogicalKeyboardKey.digit1, AppSection.connection),
    ]) {
      await tester.tap(find.byType(DrawerButton));
      await tester.pumpAndSettle();
      expect(scaffold().isDrawerOpen, isTrue);
      await _shortcut(tester, key);
      expect(scaffold().isDrawerOpen, isFalse, reason: '$key');
      expect(app.section, section);
    }
    expect(app.actions, isEmpty);
  });

  for (final section in [AppSection.settings, AppSection.locations]) {
    testWidgets('Tab goes through the menu, then the page, ${section.name}', (
      tester,
    ) async {
      await _mount(tester, before: (app) => app.section = section);
      final inMenu = <bool>[];
      for (var step = 0; step < 12; step++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pumpAndSettle();
        final box =
            FocusManager.instance.primaryFocus!.context!.findRenderObject()!
                as RenderBox;
        inMenu.add(box.localToGlobal(Offset.zero).dx < 220);
      }
      // Five pages and the account.
      expect(inMenu, [for (var step = 0; step < 12; step++) step < 6]);
    });
  }

  testWidgets('the menu and the account are announced as buttons', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    try {
      await _mount(tester);
      expect(
        tester.getSemantics(find.widgetWithText(InkWell, 'Connexion')),
        isSemantics(isButton: true, isSelected: true, hasTapAction: true),
      );
      expect(
        tester.getSemantics(find.widgetWithText(InkWell, 'Emplacements')),
        isSemantics(isButton: true, isSelected: false, hasTapAction: true),
      );
      expect(
        tester.getSemantics(
          find.widgetWithText(InkWell, fixture.account.firstName),
        ),
        isSemantics(isButton: true, hasTapAction: true),
      );
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('a server is read once, with the reason it cannot be used', (
    tester,
  ) async {
    const incompatible = Location(
      id: 'old',
      city: 'Lyon',
      countryCode: 'FR',
      displayName: 'Lyon 1',
      supportedProtocols: {VpnProtocol.openVpn},
    );
    const usable = Location(
      id: 'new',
      city: 'New York',
      countryCode: 'US',
      displayName: 'New York 1',
      p2pAllowed: true,
    );
    final semantics = tester.ensureSemantics();
    try {
      await _mount(
        tester,
        before: (app) => app
          ..section = AppSection.locations
          ..protocolPreference = VpnProtocolPreference.wireGuard
          ..locations = [incompatible, usable]
          ..selectedLocation = usable
          ..favoriteLocationIds = {'new'}
          ..recentLocationIds = ['new'],
      );
      await tester.enterText(_key('location-search'), '1');
      await tester.pumpAndSettle();
      expect(
        tester.getSemantics(_key('location-server-new')),
        isSemantics(
          isButton: true,
          label:
              'New York 1, New York, États-Unis, P2P autorisé, Favori, Récent, Sélectionné',
        ),
      );
      expect(
        tester.getSemantics(_key('location-server-old')),
        isSemantics(
          isButton: true,
          isEnabled: false,
          label:
              'Lyon 1, Lyon, France, Aucun serveur compatible avec le protocole choisi.',
        ),
      );
      // The star stays a button of its own.
      for (final tooltip in ['Retirer des favoris', 'Ajouter aux favoris']) {
        expect(
          tester.getSemantics(find.byTooltip(tooltip)),
          isSemantics(isButton: true, hasTapAction: true, tooltip: tooltip),
        );
      }
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('a missing OpenVPN package leads to the choice of the protocol', (
    tester,
  ) async {
    final app = await _mount(
      tester,
      before: (app) => app.deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        title: 'OpenVPN indisponible',
        message: 'OpenVPN indisponible',
      ),
    );
    bool selected(String category) =>
        tester.widget<ChoiceChip>(_key('settings-category-$category')).selected;
    await _press(tester, find.text('Voir les réglages'));
    expect(app.section, AppSection.settings);
    expect(selected('connection'), isTrue);
    expect(_key('protocol-preference-wireGuard'), findsOneWidget);
    // The menu opens the first category again.
    await _shortcut(tester, LogicalKeyboardKey.digit1);
    await _shortcut(tester, LogicalKeyboardKey.comma);
    expect(selected('general'), isTrue);
  });

  for (final signedIn in [true, false]) {
    testWidgets(
      'a browser that cannot open is reported in the dialog, signedIn=$signedIn',
      (tester) async {
        const channel = MethodChannel('plugins.flutter.io/url_launcher');
        final messenger = tester.binding.defaultBinaryMessenger;
        var opens = false;
        messenger.setMockMethodCallHandler(channel, (_) async => opens);
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final semantics = tester.ensureSemantics();
        try {
          await _mount(
            tester,
            before: (app) => signedIn ? null : app.profile = null,
          );
          if (signedIn) await _press(tester, find.byTooltip('Mon compte'));
          final dialog = find.byType(AlertDialog);
          Finder shown(String text) =>
              find.descendant(of: dialog, matching: find.text(text));
          final button = shown(
            signedIn
                ? 'Gérer mon abonnement sur le Web'
                : 'Créer un compte sur le Web',
          );
          final url = signedIn
              ? BrandConfig.portalDashboard
              : BrandConfig.portalRegister;
          const failure = 'Le navigateur n’a pas pu être ouvert.';
          expect(shown(failure), findsNothing);
          await _press(tester, button);
          expect(shown(failure).hitTestable(), findsOneWidget);
          expect(shown('$url').hitTestable(), findsOneWidget);
          expect(find.byType(SnackBar), findsNothing);
          expect(
            find.semantics.byPredicate(
              (node) =>
                  node.getSemanticsData().flagsCollection.isLiveRegion &&
                  node.getSemanticsData().label.contains(failure),
            ),
            findsOne,
          );
          opens = true;
          await _press(tester, button);
          expect(shown(failure), findsNothing);
        } finally {
          semantics.dispose();
        }
      },
    );
  }

  testWidgets('the main button keeps the keyboard through a connection', (
    tester,
  ) async {
    final app = await _mount(tester);
    final primary = _key('connection-primary-action');
    await _tabTo(tester, primary);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.enter);
    expect(app.actions, ['connect']);
    app.show(VpnStatus.connected);
    await tester.pump();
    expect(_focused(primary), isTrue);
    // The key still held down does not press Disconnect.
    await tester.sendKeyRepeatEvent(LogicalKeyboardKey.enter);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.enter);
    expect(app.actions, ['connect']);

    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    expect(app.actions, ['connect', 'disconnect']);
    // Disabled during the stop, moved by the notice that follows it.
    app.show(VpnStatus.disconnecting, busy: true);
    await tester.pumpAndSettle();
    expect(tester.widget<FilledButton>(primary).onPressed, isNull);
    expect(_focused(primary), isTrue);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    app.errorMessage = 'La connexion VPN a échoué.';
    app.show(VpnStatus.error);
    await tester.pumpAndSettle();
    expect(_focused(primary), isTrue);
    expect(app.section, AppSection.connection);
    expect(app.actions, ['connect', 'disconnect']);
  });

  testWidgets('a button that changes the page leaves no action to Enter', (
    tester,
  ) async {
    final app = await _mount(tester);
    await _tabTo(tester, _key('connection-location-action'));
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(app.section, AppSection.locations);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(app.section, AppSection.locations);
    expect(find.byType(AlertDialog), findsNothing);
  });

  testWidgets('choosing a server keeps the keyboard on its row', (
    tester,
  ) async {
    final app = await _mount(
      tester,
      before: (app) => app
        ..section = AppSection.locations
        ..protocolPreference = VpnProtocolPreference.wireGuard,
    );
    await tester.enterText(_key('location-search'), 'Target');
    await tester.pumpAndSettle();
    final row = _key('location-server-target');
    await _tabTo(tester, row);
    final gate = app.store.gate = Completer<void>();
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(app.isConnectionBusy, isTrue);
    expect(_focused(row), isTrue);
    gate.complete();
    await tester.pumpAndSettle();
    expect(app.selectedLocation, fixture.target);
    expect(_focused(row), isTrue);
  });

  group('settings', () {
    final split = SplitTunnelSettings.disabled
        .copyWith(enabled: true)
        .withAddedRange(_range, error: fail)!;

    testWidgets('a change being saved keeps the focus and asks nothing', (
      tester,
    ) async {
      final app = await _mount(
        tester,
        size: const Size(1100, 1600),
        before: (app) => app.splitTunnel = split,
      );
      void expectNoRequest() =>
          expect(find.textContaining('Déconnectez'), findsNothing);
      await _openSettings(tester, 'privacy');

      final dns = find.widgetWithText(SwitchListTile, 'Protection DNS');
      await _tabTo(tester, dns);
      var gate = app.store.gate = Completer<void>();
      await tester.sendKeyEvent(LogicalKeyboardKey.space);
      await tester.pump();
      expect(app.isConnectionBusy, isTrue);
      expect(_focused(dns), isTrue);
      expectNoRequest();
      gate.complete();
      await tester.pumpAndSettle();
      expect(app.dnsProtectionEnabled, isFalse);
      expect(_focused(dns), isTrue);

      final field = _key('split-tunnel-range-field');
      await tester.ensureVisible(field);
      await tester.enterText(field, '198.51.100.0/24');
      gate = app.store.gate = Completer<void>();
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pump();
      expect(app.isConnectionBusy, isTrue);
      expect(_focused(field), isTrue);
      expectNoRequest();
      gate.complete();
      await tester.pumpAndSettle();
      expect(app.splitTunnel.ranges, hasLength(2));
      expect(_focused(field), isTrue);
      expect(tester.widget<TextField>(field).controller!.text, isEmpty);

      // A running tunnel still locks both, and says so.
      app.show(VpnStatus.connected);
      await tester.pumpAndSettle();
      expect(field, findsNothing);
      expect(tester.widget<SwitchListTile>(dns).onChanged, isNull);
      expect(find.textContaining('Déconnectez'), findsNWidgets(2));
    });

    testWidgets('a protocol being saved keeps the focus, a tunnel locks it', (
      tester,
    ) async {
      const locked = 'Déconnectez-vous avant de modifier le protocole VPN.';
      final app = await _mount(tester, size: const Size(1100, 1200));
      await _openSettings(tester, 'connection');
      final openVpn = _key('protocol-preference-openVpn');
      final gate = app.store.gate = Completer<void>();
      await _tabTo(tester, _key('protocol-preference-automatic'));
      for (var step = 0; step < 5 && !_focused(openVpn); step++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
      }
      expect(app.isConnectionBusy, isTrue);
      expect(_focused(openVpn), isTrue);
      expect(find.text(locked), findsNothing);
      gate.complete();
      await tester.pumpAndSettle();
      expect(app.protocolPreference, VpnProtocolPreference.openVpn);
      expect(app.errorMessage, isNull);
      expect(_focused(openVpn), isTrue);

      for (final status in [VpnStatus.connected, VpnStatus.blocked]) {
        app.show(status);
        await tester.pumpAndSettle();
        expect(find.text(locked), findsOneWidget, reason: status.name);
        expect(
          tester.widget<RadioListTile<VpnProtocolPreference>>(openVpn).enabled,
          isFalse,
        );
      }
      app.show(VpnStatus.disconnected);
      await tester.pumpAndSettle();
      expect(find.text(locked), findsNothing);
    });

    for (final action in ['typing', 'removal', 'mode']) {
      testWidgets('the error of a range goes away with its cause, $action', (
        tester,
      ) async {
        await _mount(
          tester,
          size: const Size(1100, 1600),
          before: (app) => app.splitTunnel = split,
        );
        await _openSettings(tester, 'privacy');
        final field = _key('split-tunnel-range-field');
        String? error() =>
            tester.widget<TextField>(field).decoration!.errorText;
        await tester.enterText(field, _range);
        await _press(tester, _key('split-tunnel-add'));
        expect(error(), 'Cette plage figure déjà dans la liste.');
        switch (action) {
          case 'typing':
            await tester.enterText(field, '198.51.100.0/24');
            await tester.pumpAndSettle();
          case 'removal':
            await _press(tester, find.byTooltip('Retirer'));
          case 'mode':
            await _press(tester, find.text('Seulement via le VPN'));
        }
        expect(error(), isNull);
      });
    }

    testWidgets('WebRTC protection says that an inclusion list disables it', (
      tester,
    ) async {
      final app = await _mount(
        tester,
        size: const Size(1100, 1600),
        before: (app) => app.splitTunnel = split,
      );
      await _openSettings(tester, 'privacy');
      final webRtc = find.widgetWithText(SwitchListTile, 'Protection WebRTC');
      Finder says(String text) =>
          find.descendant(of: webRtc, matching: find.textContaining(text));
      expect(says('Bloque l’UDP hors du tunnel'), findsOneWidget);
      await app.setSplitTunnel(
        split.copyWith(
          mode: SplitTunnelMode.include,
          includedRanges: split.excludedRanges,
        ),
      );
      await tester.pumpAndSettle();
      expect(says('ne s’applique pas'), findsOneWidget);
      expect(says('Bloque l’UDP hors du tunnel'), findsNothing);
    });

    for (final linux in [true, false]) {
      testWidgets('split tunneling with AmneziaWG, linux=$linux', (
        tester,
      ) async {
        PlatformFeatures.debugLinuxOverride = linux;
        await _mount(
          tester,
          size: const Size(1100, 1200),
          before: (app) =>
              app.protocolPreference = VpnProtocolPreference.amneziaWg,
        );
        await _openSettings(tester, 'connection');
        final tile = _key('protocol-preference-amneziaWg');
        expect(
          find.descendant(
            of: tile,
            matching: find.textContaining('split tunneling'),
          ),
          linux ? findsNothing : findsOneWidget,
        );
      });
    }
  });
}
