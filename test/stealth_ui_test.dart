// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

const _automaticWithStealth =
    'Choisit pour vous : WireGuard d’abord, puis OpenVPN, puis Stealth si la connexion reste bloquée.';
const _automaticWithoutStealth =
    'WireGuard est prioritaire. OpenVPN est essayé une seule fois si WireGuard ne peut pas démarrer.';
const _linuxAutomatic =
    'Recommandé. FuzeVPN utilise la connexion la plus rapide et ne change de protocole que si votre réseau la bloque. Vous n’avez rien à régler.';
const _wireGuardDescription =
    'Le plus rapide. Connexion quasi instantanée et débits élevés, avec un chiffrement moderne : le bon choix au quotidien, pour le streaming et les jeux.';
const _amneziaWgDescription =
    'Pour les réseaux qui bloquent WireGuard. À choisir seulement si la connexion échoue autrement.';
const _openVpnDescription =
    'La valeur sûre. Un protocole éprouvé depuis plus de vingt ans, audité à plusieurs reprises et reconnu pour sa fiabilité.';
const _stealthDescription =
    'En dernier recours, pour les réseaux qui bloquent tous les VPN. Plus lent que les autres protocoles : à utiliser seulement si aucun autre ne se connecte.';
const _engineOutdatedNote =
    'Une mise à jour de FuzeVPN est nécessaire pour utiliser le mode Stealth.';
const _unavailableNote =
    'Le mode Stealth n’est pas disponible pour ce compte ou cet appareil.';
const _locationsOffline =
    'Cet ordinateur n’est pas connecté à Internet. Les emplacements se chargeront au retour de la connexion.';
const _devicesOffline =
    'Cet ordinateur n’est pas connecté à Internet. Vos appareils se chargeront au retour de la connexion.';

/// The Stealth state the pages read, set directly: the controller rules
/// behind it are covered by stealth_controller_test.
class _StealthUiController extends AppController {
  _StealthUiController({AppSection section = AppSection.settings})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    profile = fixtures.account;
    language = AppLanguage.french;
    this.section = section;
    isInitialized = true;
    isLoadingLocations = false;
  }

  bool offered = false;
  StealthStatus status = StealthStatus.unknown;
  bool active = false;
  bool unknownTransport = false;
  Set<String>? stealthLocations;
  int availabilityRefreshes = 0;
  final preferences = <VpnProtocolPreference>[];

  @override
  Future<void> initialize() async {}

  @override
  bool get stealthOffered => offered;

  @override
  StealthStatus get stealthStatus => status;

  @override
  bool get stealthActive => active;

  @override
  bool get tunnelTransportUnknown => unknownTransport;

  @override
  Set<String>? get stealthLocationIds => stealthLocations;

  @override
  Future<void> refreshStealthAvailability() async {
    availabilityRefreshes++;
  }

  @override
  Future<void> refreshAmneziaWg() async {}

  @override
  Future<void> setProtocolPreference(VpnProtocolPreference value) async {
    preferences.add(value);
    protocolPreference = value;
    notifyListeners();
  }

  void rebuild() => notifyListeners();
}

Finder _tile(VpnProtocolPreference value) =>
    find.byKey(ValueKey('protocol-preference-${value.name}'));

void main() {
  Future<void> mount(WidgetTester tester, _StealthUiController app) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 720);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
  }

  Future<void> openConnectionSettings(WidgetTester tester) async {
    await tester.tap(
      find.byKey(const ValueKey('settings-category-connection')),
    );
    await tester.pumpAndSettle();
  }

  group('Linux protocol choices', () {
    setUp(() => PlatformFeatures.debugLinuxOverride = true);
    tearDown(() => PlatformFeatures.debugLinuxOverride = false);

    testWidgets(
      'automatic is selected and all five choices follow the procedure order',
      (tester) async {
        final app = _StealthUiController();
        await mount(tester, app);
        await openConnectionSettings(tester);
        const expected = [
          VpnProtocolPreference.automatic,
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
          VpnProtocolPreference.openVpn,
          VpnProtocolPreference.stealth,
        ];
        final group = find.byType(RadioGroup<VpnProtocolPreference>);
        expect(
          tester.widget<RadioGroup<VpnProtocolPreference>>(group).groupValue,
          VpnProtocolPreference.automatic,
        );
        final sameTransport = find.textContaining('Rétablit le même protocole');
        expect(sameTransport, findsNothing);
        final choices = find.byType(RadioListTile<VpnProtocolPreference>);
        for (final offered in [false, true]) {
          app
            ..offered = offered
            ..rebuild();
          await tester.pumpAndSettle();
          final tiles = tester.widgetList<RadioListTile<VpnProtocolPreference>>(
            choices,
          );
          expect(tiles.map((t) => t.value), expected);
          expect(tiles.every((t) => t.enabled == true), isTrue);
          expect(tiles.map((t) => (t.title! as Text).data), [
            'Automatique',
            'WireGuard',
            'AmneziaWG',
            'OpenVPN',
            'Furtif',
          ]);
          // Each choice says what it brings.
          expect(tiles.map((t) => (t.subtitle! as Text).data), [
            _linuxAutomatic,
            _wireGuardDescription,
            _amneziaWgDescription,
            _openVpnDescription,
            _stealthDescription,
          ]);
        }
        for (final choice in expected.skip(1)) {
          await tester.ensureVisible(_tile(choice));
          await tester.pumpAndSettle();
          await tester.tap(_tile(choice));
          await tester.pumpAndSettle();
          expect(app.preferences.last, choice);
          expect(sameTransport, findsOneWidget);
        }
        app
          ..status = StealthStatus.unavailable
          ..rebuild();
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Le mode Furtif n’est pas disponible pour ce compte ou cet appareil.',
          ),
          findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );

    testWidgets('active mode and translated summary agree', (tester) async {
      final app = _StealthUiController(section: AppSection.connection)
        ..vpnStatus = VpnStatus.connected
        ..activeProtocol = VpnProtocol.wireGuard
        ..active = true;
      await mount(tester, app);
      expect(find.text('Protocole VPN : Furtif'), findsOneWidget);
      app
        ..language = AppLanguage.english
        ..rebuild();
      await tester.pumpAndSettle();
      expect(find.textContaining('Stealth'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    test('every language sells automatic without listing the protocols', () {
      for (final language in AppLanguage.values) {
        final strings = AppStrings.forLanguage(language);
        final hint = strings.text(_linuxAutomatic);
        for (final protocol in [
          'WireGuard',
          'OpenVPN',
          'AmneziaWG',
          strings.stealthModeName,
        ]) {
          expect(hint, isNot(contains(protocol)), reason: language.name);
        }
        expect(
          strings.text(_amneziaWgDescription),
          contains('WireGuard'),
          reason: language.name,
        );
      }
      final fr = AppStrings.forLanguage(AppLanguage.french);
      expect(fr.text('Activation sur Stealth 1…'), 'Activation sur Stealth 1…');
    });
  });

  testWidgets('offered Stealth adds a fourth protocol with its description', (
    tester,
  ) async {
    final app = _StealthUiController()..offered = true;
    await mount(tester, app);
    expect(app.availabilityRefreshes, 0);
    await openConnectionSettings(tester);
    // Opening the connection settings asks once, not on every rebuild.
    expect(app.availabilityRefreshes, 1);
    app.rebuild();
    await tester.pumpAndSettle();
    expect(app.availabilityRefreshes, 1);

    expect(find.byType(RadioGroup<VpnProtocolPreference>), findsOneWidget);
    expect(find.byType(RadioListTile<VpnProtocolPreference>), findsNWidgets(4));
    for (final (value, title, description) in [
      (VpnProtocolPreference.automatic, 'Automatique', _automaticWithStealth),
      (VpnProtocolPreference.wireGuard, 'WireGuard', _wireGuardDescription),
      (VpnProtocolPreference.openVpn, 'OpenVPN', _openVpnDescription),
      (VpnProtocolPreference.stealth, 'Stealth', _stealthDescription),
    ]) {
      expect(
        find.descendant(of: _tile(value), matching: find.text(title)),
        findsOneWidget,
      );
      expect(
        find.descendant(of: _tile(value), matching: find.text(description)),
        findsOneWidget,
      );
      expect(
        tester
            .widget<RadioListTile<VpnProtocolPreference>>(_tile(value))
            .enabled,
        isTrue,
      );
    }
    expect(find.text(_automaticWithoutStealth), findsNothing);

    await tester.ensureVisible(_tile(VpnProtocolPreference.stealth));
    await tester.tap(_tile(VpnProtocolPreference.stealth));
    await tester.pumpAndSettle();
    expect(app.preferences, [VpnProtocolPreference.stealth]);
    expect(
      tester
          .widget<RadioGroup<VpnProtocolPreference>>(
            find.byType(RadioGroup<VpnProtocolPreference>),
          )
          .groupValue,
      VpnProtocolPreference.stealth,
    );

    // Each opening of the category asks again.
    await tester.tap(find.byKey(const ValueKey('settings-category-general')));
    await tester.pumpAndSettle();
    await openConnectionSettings(tester);
    expect(app.availabilityRefreshes, 2);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('without Stealth the three protocols keep the former hint', (
    tester,
  ) async {
    final app = _StealthUiController();
    await mount(tester, app);
    await openConnectionSettings(tester);
    expect(find.byType(RadioListTile<VpnProtocolPreference>), findsNWidgets(3));
    expect(_tile(VpnProtocolPreference.stealth), findsNothing);
    expect(find.text('Stealth'), findsNothing);
    expect(find.text(_stealthDescription), findsNothing);
    expect(
      find.descendant(
        of: _tile(VpnProtocolPreference.automatic),
        matching: find.text(_automaticWithoutStealth),
      ),
      findsOneWidget,
    );
    expect(find.text(_automaticWithStealth), findsNothing);

    await tester.ensureVisible(_tile(VpnProtocolPreference.openVpn));
    await tester.tap(_tile(VpnProtocolPreference.openVpn));
    await tester.pumpAndSettle();
    expect(app.preferences, [VpnProtocolPreference.openVpn]);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('the protocol cannot change while the VPN is connected', (
    tester,
  ) async {
    final app = _StealthUiController()
      ..offered = true
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = VpnProtocol.wireGuard;
    await mount(tester, app);
    await openConnectionSettings(tester);
    final tiles = tester.widgetList<RadioListTile<VpnProtocolPreference>>(
      find.byType(RadioListTile<VpnProtocolPreference>),
    );
    expect(tiles, hasLength(4));
    for (final tile in tiles) {
      expect(tile.enabled, isFalse, reason: tile.value.name);
    }
    await tester.ensureVisible(_tile(VpnProtocolPreference.stealth));
    await tester.tap(_tile(VpnProtocolPreference.stealth));
    await tester.pumpAndSettle();
    expect(app.preferences, isEmpty);
    expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('the chosen Stealth mode says why it cannot be used', (
    tester,
  ) async {
    final app = _StealthUiController()
      ..offered = true
      ..protocolPreference = VpnProtocolPreference.stealth
      ..status = StealthStatus.engineOutdated;
    await mount(tester, app);
    await openConnectionSettings(tester);
    expect(find.text(_engineOutdatedNote), findsOneWidget);
    expect(find.text(_unavailableNote), findsNothing);

    app
      ..status = StealthStatus.unavailable
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(_unavailableNote), findsOneWidget);
    expect(find.text(_engineOutdatedNote), findsNothing);

    app
      ..status = StealthStatus.available
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(_unavailableNote), findsNothing);
    expect(find.text(_engineOutdatedNote), findsNothing);

    // Another preference shows no note about a mode it does not use.
    app
      ..status = StealthStatus.unavailable
      ..protocolPreference = VpnProtocolPreference.wireGuard
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(_unavailableNote), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('a saved Stealth preference always shows a selected choice', (
    tester,
  ) async {
    // No engine known (the service did not answer, or has none): the
    // controller does not offer the mode, but the preference stays.
    final app = _StealthUiController()
      ..protocolPreference = VpnProtocolPreference.stealth;
    await mount(tester, app);
    await openConnectionSettings(tester);
    expect(find.byType(RadioListTile<VpnProtocolPreference>), findsNWidgets(4));
    expect(_tile(VpnProtocolPreference.stealth), findsOneWidget);
    expect(
      tester
          .widget<RadioGroup<VpnProtocolPreference>>(
            find.byType(RadioGroup<VpnProtocolPreference>),
          )
          .groupValue,
      VpnProtocolPreference.stealth,
    );
    expect(find.text(_unavailableNote), findsOneWidget);
    // Without an engine the automatic choice keeps its former hint.
    expect(find.text(_automaticWithoutStealth), findsOneWidget);

    // An API older than the mode (404) says it cannot be used either.
    app
      ..offered = true
      ..status = StealthStatus.unsupportedService
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(_unavailableNote), findsOneWidget);

    // An engine known while availability is still loading: no note yet.
    app
      ..status = StealthStatus.unknown
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(_unavailableNote), findsNothing);
    expect(find.text(_engineOutdatedNote), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final linux in [false, true]) {
    testWidgets(
      'protocols and note fit narrow and desktop windows in every language, Linux=$linux',
      (tester) async {
        PlatformFeatures.debugLinuxOverride = linux;
        addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
        final app = _StealthUiController()
          ..offered = true
          ..protocolPreference = VpnProtocolPreference.stealth
          ..status = StealthStatus.engineOutdated;
        await mount(tester, app);
        for (final size in [const Size(640, 360), const Size(1440, 900)]) {
          tester.view.physicalSize = size;
          for (final language in AppLanguage.values.where(
            (value) => value != AppLanguage.system,
          )) {
            app.language = language;
            app.rebuild();
            await tester.pumpAndSettle();
            // A new language rebuilds the page on its first category.
            await openConnectionSettings(tester);
            expect(
              find.byType(RadioListTile<VpnProtocolPreference>),
              findsNWidgets(linux ? 5 : 4),
            );
            expect(tester.takeException(), isNull, reason: '$size / $language');
          }
        }
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );
  }

  testWidgets('the connection page names a Stealth tunnel', (tester) async {
    final app = _StealthUiController(section: AppSection.connection)
      ..locations = const [fixtures.source]
      ..selectedLocation = fixtures.source
      ..tunnelLocationId = fixtures.source.id
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = VpnProtocol.wireGuard;
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 720);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
    expect(find.text('Protocole VPN : WireGuard'), findsOneWidget);
    expect(find.text('Protocole VPN : Stealth'), findsNothing);

    app
      ..active = true
      ..rebuild();
    await tester.pump();
    expect(find.text('Protocole VPN : Stealth'), findsOneWidget);
    expect(find.text('Protocole VPN : WireGuard'), findsNothing);
    app
      ..active = false
      ..unknownTransport = true
      ..rebuild();
    await tester.pump();
    expect(find.text('Protocole VPN : Indéterminé'), findsOneWidget);
    expect(find.text('Protocole VPN : Stealth'), findsNothing);
    expect(find.text('Protocole VPN : WireGuard'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('an offline computer gets its own card on the locations page', (
    tester,
  ) async {
    final app = _StealthUiController(section: AppSection.locations)
      ..apiReachable = false
      ..apiReachability = ApiReachability.offline;
    await mount(tester, app);
    expect(find.text('Hors ligne'), findsOneWidget);
    expect(find.text(_locationsOffline), findsOneWidget);
    expect(find.text('Service indisponible'), findsNothing);
    expect(find.text('Réessayer'), findsOneWidget);

    // An API that cannot be reached while the Internet works keeps the
    // service card.
    app
      ..apiReachability = ApiReachability.unreachable
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text('Hors ligne'), findsNothing);
    expect(find.text('Service indisponible'), findsOneWidget);
    expect(
      find.text(
        'La liste des emplacements ne peut pas être chargée pour le moment.',
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('an offline computer gets its own card on the devices page', (
    tester,
  ) async {
    final app = _StealthUiController(section: AppSection.devices)
      ..devicesReachable = false
      ..deviceErrorMessage = _devicesOffline
      ..devicesReachability = ApiReachability.offline;
    await mount(tester, app);
    expect(find.text('Hors ligne'), findsOneWidget);
    expect(find.text(_devicesOffline), findsOneWidget);
    expect(find.text('Service indisponible'), findsNothing);

    // The catalogue loading again says nothing of the device list: its
    // card keeps its own cause.
    app
      ..apiReachable = true
      ..apiReachability = ApiReachability.reachable
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text('Hors ligne'), findsOneWidget);
    expect(find.text(_devicesOffline), findsOneWidget);

    app
      ..devicesReachability = ApiReachability.unknown
      ..deviceErrorMessage = null
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text('Hors ligne'), findsNothing);
    expect(find.text('Service indisponible'), findsOneWidget);

    // Nor does an offline catalogue turn the devices card offline.
    app
      ..apiReachable = false
      ..apiReachability = ApiReachability.offline
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text('Hors ligne'), findsNothing);
    expect(find.text('Service indisponible'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('the Stealth preference only offers the Stealth locations', (
    tester,
  ) async {
    final app = _StealthUiController(section: AppSection.locations)
      ..locations = const [fixtures.source, fixtures.target]
      ..protocolPreference = VpnProtocolPreference.stealth
      ..stealthLocations = {fixtures.target.id};
    await mount(tester, app);
    await tester.enterText(
      find.byKey(const ValueKey('location-search')),
      fixtures.source.displayName,
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(ValueKey('location-server-${fixtures.source.id}')),
        matching: find.text(
          'Aucun serveur compatible avec le protocole choisi.',
        ),
      ),
      findsOneWidget,
    );

    await tester.enterText(
      find.byKey(const ValueKey('location-search')),
      fixtures.target.displayName,
    );
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(ValueKey('location-server-${fixtures.target.id}')),
        matching: find.text(
          'Aucun serveur compatible avec le protocole choisi.',
        ),
      ),
      findsNothing,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
