// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/openvpn_bridge.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'native_protection_status_fixture.dart';
import 'support/stealth_fakes.dart';

const _location1 = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _location2 = Location(
  id: 'frankfurt-02',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 2',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _profile = UserProfile(
  userId: 'user-1',
  email: 'client@example.invalid',
  firstName: 'Client',
  emailVerified: true,
);

void main() {
  for (final setting in ['auto', 'notifications']) {
    test('lecture de $setting indisponible, puis rétablie', () async {
      final store = _LaunchStore(unavailable: setting, autoConnect: true);
      final wg = _ExperienceWireGuard();
      final app = _controller(store: store, wireGuard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.autoConnectKnown, setting != 'auto');
      expect(app.notificationsEnabledKnown, setting != 'notifications');
      expect(app.windowsNotificationsEnabled, isFalse);
      expect(app.experienceSettingsError, isNotNull);
      expect(wg.connectCalls, setting == 'auto' ? 0 : 1);
      store.unavailable = '';
      await app.retryLaunchPreferences();
      expect(app.experienceSettingsError, isNull);
      expect(app.autoConnectOnLaunch, isTrue);
      expect(app.windowsNotificationsEnabled, isFalse);
      expect(wg.connectCalls, 1);
      await app.retryLaunchPreferences();
      expect(wg.connectCalls, 1);
    });
  }

  test(
    'relire les notifications ne peut pas déclencher une connexion',
    () async {
      final store = _LaunchStore(unavailable: 'both', autoConnect: true);
      final wg = _ExperienceWireGuard();
      final app = _controller(store: store, wireGuard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      store.unavailable = '';
      await app.retryLaunchPreferences(notificationsOnly: true);
      expect(app.notificationsEnabledKnown, isTrue);
      expect(app.autoConnectKnown, isFalse);
      expect(wg.connectCalls, 0);
    },
  );

  test('une lecture rétablie respecte une préférence désactivée', () async {
    final store = _LaunchStore(unavailable: 'auto');
    final wg = _ExperienceWireGuard();
    final app = _controller(store: store, wireGuard: wg);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.autoConnectKnown, isFalse);
    store.unavailable = '';
    await app.retryLaunchPreferences();
    expect(app.autoConnectKnown, isTrue);
    expect(app.autoConnectOnLaunch, isFalse);
    expect(app.experienceSettingsError, isNull);
    expect(wg.connectCalls, 0);
  });

  test(
    'un arrêt pendant la relecture annule la demande de lancement',
    () async {
      final store = _LaunchStore(unavailable: 'auto', autoConnect: true);
      final wg = _ExperienceWireGuard();
      final app = _controller(store: store, wireGuard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      final gate = _WriteGate();
      store.unavailable = '';
      store.autoRead = gate;
      final retry = app.retryLaunchPreferences();
      await gate.started.future;
      await app.setAutoConnectOnLaunch(false);
      gate.release.complete();
      await retry;
      expect(app.autoConnectKnown, isTrue);
      expect(app.autoConnectOnLaunch, isFalse);
      expect(wg.connectCalls, 0);
    },
  );

  for (final refused in [false, true]) {
    test('lecture tardive du thème, écriture refusée = $refused', () async {
      final gate = _WriteGate();
      final store = _LaunchStore()
        ..themeRead = gate
        ..refuseTheme = refused;
      final app = _controller(store: store);
      addTearDown(app.dispose);
      final start = app.initialize();
      await gate.started.future;
      await app.setTheme(ThemeMode.dark);
      gate.release.complete();
      await start;
      expect(app.themeMode, refused ? ThemeMode.system : ThemeMode.dark);
      expect(app.themeMode.name, store.theme);
    });
  }

  for (final fails in [false, true]) {
    test('lecture tardive de la langue, en échec = $fails', () async {
      final gate = _WriteGate();
      final store = _LaunchStore()
        ..languageRead = gate
        ..languageFails = fails;
      final app = _controller(store: store);
      addTearDown(app.dispose);
      final start = app.initialize();
      await gate.started.future;
      await app.setLanguage(AppLanguage.german);
      gate.release.complete();
      await start;
      expect(app.language, AppLanguage.german);
      expect(store.language, 'de');
    });
  }

  for (final initial in [false, true]) {
    test(
      'préférence modifiée pendant le chargement, initiale = $initial',
      () async {
        final api = _PendingLocations();
        final store = _ExperienceStore(autoConnect: initial);
        final wg = _ExperienceWireGuard();
        final app = AppController(
          api: api,
          store: store,
          window: _ExperienceWindow(),
          wireguard: wg,
          openVpn: _ExperienceOpenVpn(),
        );
        addTearDown(app.dispose);
        final start = app.initialize();
        await api.gate.started.future;
        await app.setAutoConnectOnLaunch(!initial);
        api.gate.release.complete();
        await start;
        expect(store.savedAutoConnect, !initial);
        expect(wg.connectCalls, 0);
      },
    );
  }

  for (final setting in ['startup', 'autoConnect', 'notifications']) {
    test('deux écritures rapides de $setting restent ordonnées', () async {
      final gate = _WriteGate();
      final store = _ExperienceStore()..writeGate = gate;
      final window = _ExperienceWindow()..writeGate = gate;
      final app = _controller(store: store, window: window);
      addTearDown(app.dispose);
      final save = switch (setting) {
        'startup' => app.setLaunchWithWindows,
        'autoConnect' => app.setAutoConnectOnLaunch,
        _ => app.setWindowsNotifications,
      };
      final first = save(true);
      final second = save(false);
      await gate.started.future;
      expect(gate.calls, 1);
      gate.release.complete();
      await Future.wait([first, second]);
      expect(gate.calls, 2);
      final reloaded = _controller(store: store, window: window);
      addTearDown(reloaded.dispose);
      await reloaded.initialize();
      for (final controller in [app, reloaded]) {
        expect(switch (setting) {
          'startup' => controller.launchWithWindows,
          'autoConnect' => controller.autoConnectOnLaunch,
          _ => controller.windowsNotificationsEnabled,
        }, isFalse);
      }
    });
  }

  test('un favori refusé ne supprime pas le suivant', () async {
    final gate = _WriteGate();
    final store = _ExperienceStore()..writeGate = gate;
    final app = _controller(store: store);
    addTearDown(app.dispose);
    final first = app.toggleFavoriteLocation(_location1);
    final second = app.toggleFavoriteLocation(_location2);
    await gate.started.future;
    expect(gate.calls, 1);
    gate.release.completeError(StateError('first write failed'));
    await Future.wait([first, second]);
    expect(app.favoriteLocationIds, {_location2.id});
    expect(store.savedFavorites, [_location2.id]);
  });

  testWidgets(
    'la recherche ne construit que les lignes proches de la fenêtre',
    (tester) async {
      final app = _LocationPageController(_ExperienceApi(), _ExperienceStore())
        ..protocolPreference = VpnProtocolPreference.amneziaWg
        ..locations = [
          for (var i = 0; i < 200; i++)
            Location(
              id: 'frankfurt-$i',
              city: 'Frankfurt',
              countryCode: 'DE',
              displayName: 'Frankfurt ${i.toString().padLeft(3, '0')}',
            ),
        ];
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('location-search')),
        'Frankfurt',
      );
      app.capacityReads = 0;
      await tester.pump();
      expect(app.capacityReads, 1);
      final first = find.byKey(
        const ValueKey('location-server-frankfurt-0'),
        skipOffstage: false,
      );
      final last = find.byKey(
        const ValueKey('location-server-frankfurt-199'),
        skipOffstage: false,
      );
      expect(first, findsOneWidget);
      expect(last, findsNothing);
      final scroll = Scrollable.of(tester.element(first));
      scroll.position.jumpTo(scroll.position.maxScrollExtent);
      await tester.pumpAndSettle();
      expect(last, findsOneWidget);
      expect(first, findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  for (final preference in [
    VpnProtocolPreference.amneziaWg,
    VpnProtocolPreference.wireGuard,
  ]) {
    testWidgets('serveur exclusivement AmneziaWG avec $preference', (
      tester,
    ) async {
      const only = Location(
        id: 'frankfurt-awg',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt AWG',
        supportedProtocols: {},
        amneziaWg: AmneziaWgCapability(
          protocolVersions: ['3.1'],
          ipFamilies: {IpFamily.ipv4},
        ),
      );
      final app = _LocationPageController(_ExperienceApi(), _ExperienceStore())
        ..protocolPreference = preference
        ..locations = const [_location1, only];
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('location-search')),
        only.displayName,
      );
      await tester.pumpAndSettle();
      final allowed = preference == VpnProtocolPreference.amneziaWg;
      expect(
        find.text('Aucun serveur compatible avec le protocole choisi.'),
        allowed ? findsNothing : findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('location-server-frankfurt-awg')),
      );
      await tester.pumpAndSettle();
      expect(app.selectedLocation, allowed ? only : _location1);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  for (final favorite in [false, true]) {
    testWidgets('erreur locale sur la page Emplacements, favori = $favorite', (
      tester,
    ) async {
      final api = _ExperienceApi();
      final app = _LocationPageController(api, _FailingStore());
      addTearDown(app.dispose);
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1100, 900);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('location-search')),
        _location2.displayName,
      );
      await tester.pumpAndSettle();
      await tester.tap(
        favorite
            ? find.byTooltip('Ajouter aux favoris')
            : find.byKey(const ValueKey('location-server-frankfurt-02')),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(
          favorite
              ? 'Ce favori n’a pas pu être enregistré sur cet ordinateur.'
              : 'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
        ),
        findsOneWidget,
      );
      expect(
        find.text('Impossible de vérifier cet appareil pour le moment.'),
        findsNothing,
      );
      expect(app.selectedLocation, _location1);
      expect(app.favoriteLocationIds, isEmpty);
      expect(api.deviceReads, 0);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  for (final saved in [true, false]) {
    testWidgets('un favori n’annonce que son propre échec, écrit = $saved', (
      tester,
    ) async {
      final app = _LocationPageController(
        _ExperienceApi(),
        saved ? _ExperienceStore() : _FailingStore(),
      );
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      // Une préférence sans rapport n’a pas pu être lue au lancement.
      app.autoConnectKnown = false;
      expect(app.experienceSettingsError, isNotNull);
      await tester.enterText(
        find.byKey(const ValueKey('location-search')),
        _location2.displayName,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Ajouter aux favoris'));
      await tester.pumpAndSettle();
      expect(app.favoriteLocationIds, saved ? {_location2.id} : isEmpty);
      expect(find.byType(SnackBar), saved ? findsNothing : findsOneWidget);
      expect(
        find.text('Ce favori n’a pas pu être enregistré sur cet ordinateur.'),
        saved ? findsNothing : findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  test('restaure et ordonne favoris puis emplacements récents', () async {
    final store = _ExperienceStore(
      favorites: const ['frankfurt-02'],
      recents: const ['frankfurt-01'],
    );
    final controller = _controller(store: store);
    addTearDown(controller.dispose);

    await controller.initialize();

    expect(controller.isFavoriteLocation(_location2), isTrue);
    expect(controller.isRecentLocation(_location1), isTrue);
    expect(controller.orderedLocations.map((location) => location.id), [
      'frankfurt-02',
      'frankfurt-01',
    ]);
  });

  test('mémorise un favori sans changer le serveur sélectionné', () async {
    final store = _ExperienceStore();
    final controller = _controller(store: store);
    addTearDown(controller.dispose);
    await controller.initialize();

    await controller.toggleFavoriteLocation(_location2);

    expect(controller.selectedLocation, _location1);
    expect(controller.isFavoriteLocation(_location2), isTrue);
    expect(store.savedFavorites, contains('frankfurt-02'));
  });

  test(
    'connexion optionnelle au démarrage utilise le dernier serveur',
    () async {
      final store = _ExperienceStore(autoConnect: true);
      final wireGuard = _ExperienceWireGuard();
      final controller = _controller(store: store, wireGuard: wireGuard);
      addTearDown(controller.dispose);

      await controller.initialize();

      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.selectedLocation, _location1);
      expect(controller.connectedAt, isNotNull);
      expect(store.savedRecents.first, 'frankfurt-01');
    },
  );

  test('enregistre les préférences Windows et de notification', () async {
    final store = _ExperienceStore();
    final window = _ExperienceWindow();
    final controller = _controller(store: store, window: window);
    addTearDown(controller.dispose);
    await controller.initialize();

    await controller.setLaunchWithWindows(true);
    await controller.setAutoConnectOnLaunch(true);
    await controller.setWindowsNotifications(false);

    expect(window.launchAtStartup, isTrue);
    expect(store.savedAutoConnect, isTrue);
    expect(store.savedNotifications, isFalse);
  });
}

AppController _controller({
  required _ExperienceStore store,
  _ExperienceWireGuard? wireGuard,
  _ExperienceWindow? window,
}) => AppController(
  api: _ExperienceApi(),
  store: store,
  wireguard: wireGuard ?? _ExperienceWireGuard(),
  openVpn: _ExperienceOpenVpn(),
  window: window ?? _ExperienceWindow(),
);

class _WriteGate {
  final started = Completer<void>();
  final release = Completer<void>();
  int calls = 0;
  Future<void> wait() async {
    if (++calls != 1) return;
    started.complete();
    await release.future;
  }
}

class _LocationPageController extends AppController {
  _LocationPageController(_ExperienceApi api, _ExperienceStore store)
    : super(
        api: api,
        store: store,
        window: _ExperienceWindow(),
        wireguard: _ExperienceWireGuard(),
        openVpn: _ExperienceOpenVpn(),
      ) {
    language = AppLanguage.french;
    section = AppSection.locations;
    isInitialized = true;
    isLoadingLocations = false;
    locations = const [_location1, _location2];
    selectedLocation = _location1;
    profile = _profile;
  }

  @override
  Future<void> initialize() async {}

  int capacityReads = 0;

  @override
  Set<String> get amneziaWgLocationIds {
    capacityReads++;
    return {for (final item in locations) item.id};
  }
}

class _FailingStore extends _ExperienceStore {
  @override
  Future<void> saveSelectedLocation(String value) async =>
      throw StateError('write failed');
  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async =>
      throw StateError('write failed');
}

class _ExperienceStore extends SecureStore with NoStealthStore {
  _WriteGate? writeGate;
  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  _ExperienceStore({
    this.autoConnect = false,
    this.favorites = const [],
    this.recents = const [],
  });

  final bool autoConnect;
  final List<String> favorites;
  final List<String> recents;
  List<String> savedFavorites = [];
  List<String> savedRecents = [];
  bool? savedAutoConnect;
  bool? savedNotifications;

  @override
  Future<String?> token() async => 'session-not-logged';
  @override
  Future<String?> selectedLocation() async => _location1.id;
  @override
  Future<String?> currentDeviceId() async => null;
  @override
  Future<String?> themeMode() async => 'light';
  @override
  Future<String?> vpnProtocol() async => 'wireguard';
  @override
  Future<String?> appLanguage() async => 'fr';
  @override
  Future<SecuritySettings> securitySettings() async =>
      SecuritySettings.secureDefaults;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.disabled;
  @override
  Future<StoredLocationMigration?> locationMigration() async => null;
  @override
  Future<String?> autoConnectOnLaunch() async =>
      (savedAutoConnect ?? autoConnect).toString();
  @override
  Future<String?> windowsNotifications() async =>
      (savedNotifications ?? true).toString();
  @override
  Future<List<String>> favoriteLocationIds() async => favorites;
  @override
  Future<List<String>> recentLocationIds() async => recents;
  @override
  Future<void> saveSelectedLocation(String value) async {}
  @override
  Future<void> saveCurrentDeviceId(String value) async {}
  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async {
    await writeGate?.wait();
    savedFavorites = values.toList(growable: false);
  }

  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async =>
      savedRecents = values.toList(growable: false);
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async {
    await writeGate?.wait();
    savedAutoConnect = value;
  }

  @override
  Future<void> saveWindowsNotifications(bool value) async {
    await writeGate?.wait();
    savedNotifications = value;
  }
}

class _ExperienceWindow extends WindowBridge {
  bool launchAtStartup = false;
  _WriteGate? writeGate;

  @override
  Future<String> deviceName() async => 'FuzeVPN 0.1.0 -- Windows';

  @override
  Future<bool> isLaunchAtStartupEnabled() async => launchAtStartup;
  @override
  Future<void> setLaunchAtStartup(bool enabled) async {
    await writeGate?.wait();
    launchAtStartup = enabled;
  }

  @override
  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {}
  @override
  void stopConnectivityListener() {}
}

class _LaunchStore extends _ExperienceStore {
  _LaunchStore({this.unavailable = '', super.autoConnect});
  String unavailable;
  _WriteGate? autoRead;
  _WriteGate? themeRead;
  bool refuseTheme = false;
  String theme = 'system';
  _WriteGate? languageRead;
  bool languageFails = false;
  String language = 'fr';

  @override
  Future<String?> appLanguage() async {
    final old = language;
    await languageRead?.wait();
    if (languageFails) throw StateError('unavailable');
    return old;
  }

  @override
  Future<void> saveAppLanguage(String value) async => language = value;

  @override
  Future<String?> autoConnectOnLaunch() async {
    if (unavailable == 'auto' || unavailable == 'both') {
      throw StateError('unavailable');
    }
    final old = await super.autoConnectOnLaunch();
    await autoRead?.wait();
    return old;
  }

  @override
  Future<String?> windowsNotifications() async {
    if (unavailable == 'notifications' || unavailable == 'both') {
      throw StateError('unavailable');
    }
    return 'false';
  }

  @override
  Future<String?> themeMode() async {
    final old = theme;
    await themeRead?.wait();
    return old;
  }

  @override
  Future<void> saveThemeMode(String value) async {
    if (refuseTheme) throw StateError('refused');
    theme = value;
  }
}

class _PendingLocations extends _ExperienceApi {
  final gate = _WriteGate();
  @override
  Future<List<Location>> locations() async {
    await gate.wait();
    return super.locations();
  }
}

class _ExperienceApi extends ApiClient with NoStealthApi {
  int deviceReads = 0;
  @override
  Future<Subscription> subscription(String token) async => const Subscription(
    status: SubscriptionStatus.active,
    hasAccess: true,
    renewsAutomatically: false,
    cancelAtPeriodEnd: false,
  );

  @override
  Future<List<Location>> locations() async => const [_location1, _location2];
  @override
  Future<UserProfile> me(String token) async => _profile;
  @override
  Future<DeviceList> devices(String token) async {
    deviceReads++;
    return const DeviceList(limit: 2, devices: []);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async => const DeviceConfiguration(
    deviceId: 'device-1',
    address: '10.10.0.2/24',
    dns: ['10.10.0.1'],
    serverPublicKey: 'public-key-not-logged',
    endpoint: '198.51.100.10:51820',
    allowedIps: ['0.0.0.0/0'],
  );
}

class _ExperienceWireGuard extends WireGuardBridge
    with NativeProtectionStatusFixture, NoStealthWireGuard {
  bool connected = false;
  int connectCalls = 0;

  @override
  Future<void> prepareNetworkProtection() async {}

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => connected;
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'public-key-not-logged';
  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    connected = true;
  }

  @override
  Future<void> disconnect() async => connected = false;
}

class _ExperienceOpenVpn extends OpenVpnBridge
    with NativeProtectionStatusFixture {
  @override
  Future<void> prepareNetworkProtection() async {}

  @override
  Future<bool> isAvailable() async => false;
  @override
  Future<bool> isConnected() async => false;
  @override
  Future<bool> isNetworkProtectionActive() async => false;
}
