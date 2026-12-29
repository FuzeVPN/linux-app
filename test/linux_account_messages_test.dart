// SPDX-License-Identifier: MPL-2.0
// Linux account, message, API client and log fixes (audit F021, F039, F040,
// F044, F056, F065, F097, F098, F100, F101, F102, F104, F124; contract C10).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/browser_auth.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/generated_catalogs.dart';

import 'automatic_protocol_test.dart' as fixtures;
import 'support/audit_fixtures.dart' as f;

const _accountB = UserProfile(
  userId: 'synthetic-linux-b',
  email: 'b@example.invalid',
  firstName: 'B',
  emailVerified: true,
);

class _Api extends f.ProbeApi {
  final meTokens = <String>[];

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-token-a');

  @override
  Future<UserProfile> me(String token) async {
    meTokens.add(token);
    return token == 'synthetic-token-b' ? _accountB : f.account;
  }
}

class _Store extends f.ProbeStore {
  String? storedToken;
  bool failClear = false;

  @override
  Future<String?> token() async => storedToken;
  @override
  Future<void> saveToken(String value) async => storedToken = value;
  @override
  Future<void> clearToken() async {
    if (failClear) throw PlatformException(code: 'storage_error');
    storedToken = null;
  }
}

class _WireGuard extends f.ProbeWireGuard {
  final identities = <String>[];
  String? identityFailure;

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    final failure = identityFailure;
    if (failure != null) throw PlatformException(code: failure);
    identities.add(accountId);
  }
}

/// The device registration cannot reach the API: [failure] is what dart:io
/// raises on the way (an unreachable network, a refused certificate).
class _UnreachableEnrollmentApi extends fixtures.AutomaticApi {
  _UnreachableEnrollmentApi(this.failure);

  final Exception failure;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async => throw failure;
}

/// fuzevpnd's API resolver suspects a captive portal while the protection
/// prepared for this connection is retained.
class _CaptivePortalEnrollmentApi extends fixtures.AutomaticApi {
  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async => throw const ApiException(
    statusCode: 503,
    errorCode: 'api_resolution_unavailable',
    localErrorCode: 'captive_portal_suspected',
  );
}

/// Preparing the connection arms the kill switch, as the service does.
class _ProtectingWireGuard extends fixtures.AutomaticWireGuard {
  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
}

/// fuzevpnd refuses the WireGuard connection with [code]: for
/// clock_unsynchronized, the handshake timed out and the clock is suspect.
class _RefusingWireGuard extends _ProtectingWireGuard {
  _RefusingWireGuard(this.code, {required this.protecting});

  final String code;
  final bool protecting;

  @override
  Future<void> prepareNetworkProtection() async {
    if (protecting) await super.prepareNetworkProtection();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    throw PlatformException(code: code);
  }
}

/// OpenVPN saw the server certificate outside its validity.
class _ClockRefusingOpenVpn extends fixtures.AutomaticOpenVpn {
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    throw PlatformException(code: 'clock_unsynchronized');
  }
}

/// The automatic resume after a restart of the service under the kill
/// switch is refused for the clock.
class _ClockRefusingResumeWireGuard extends f.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    throw PlatformException(code: 'clock_unsynchronized');
  }
}

/// fuzevpnd claims and prepares the protection for every WireGuard
/// connection, whatever the kill switch setting, and keeps it prepared
/// when the handshake times out.
class _HandshakeTimeoutWireGuard extends fixtures.AutomaticWireGuard {
  _HandshakeTimeoutWireGuard({required this.killSwitch});

  final bool killSwitch;

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}

  @override
  Future<void> prepareNetworkProtection() async {
    protectionActive = true;
    appliedKillSwitch = killSwitch;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    protectionActive = true;
    appliedKillSwitch = killSwitch;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

/// fuzevpnd, stopped or failed mid-session: every call is refused.
class _Fuzevpnd {
  bool down = false;

  void check() {
    if (down) throw PlatformException(code: 'broker_unavailable');
  }
}

class _StoppingWireGuard extends f.ProbeWireGuard {
  _StoppingWireGuard(this.service);

  final _Fuzevpnd service;

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    service.check();
    return super.networkProtectionStatus();
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    service.check();
    connected = false;
    protectionActive = false;
  }
}

class _StoppingOpenVpn extends f.ProbeOpenVpn {
  _StoppingOpenVpn(this.service);

  final _Fuzevpnd service;

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    service.check();
    return super.networkProtectionStatus();
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    service.check();
    connected = false;
    protectionActive = false;
  }
}

/// Answers the portal probe of contract C10 (resolveApiAddresses with
/// apiUnreachable) as fuzevpnd would, under the protection it prepared.
class _ProbingWireGuard extends _ProtectingWireGuard {
  _ProbingWireGuard({required this.portal});

  final bool portal;
  int probes = 0;

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}

  @override
  Future<bool> apiUnreachableSuggestsCaptivePortal() async {
    probes++;
    return portal;
  }
}

/// Preparing an OpenVPN connection arms the kill switch.
class _ProtectingOpenVpn extends fixtures.AutomaticOpenVpn {
  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
}

const _dualLocation = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _RecordingClient implements HttpClient {
  String Function(Uri url)? proxy;

  @override
  set findProxy(String Function(Uri url)? value) => proxy = value;

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

String _secret(int value) =>
    base64Url.encode(List<int>.filled(32, value)).replaceAll('=', '');

Future<int> _get(Uri uri) async {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 2)
    ..findProxy = (_) => 'DIRECT';
  try {
    final request = await client.getUrl(uri);
    final response = await request.close();
    await response.drain<void>();
    return response.statusCode;
  } finally {
    client.close(force: true);
  }
}

// Nothing is left to disconnect first.
const _clockWithoutProtection =
    'Le serveur VPN n’a pas confirmé la connexion, et l’horloge de cet ordinateur ne semble pas à l’heure. Corrigez la date et l’heure, puis réessayez.';

const _linuxTexts = [
  'Le VPN est utilisé par un autre compte de cet ordinateur. Ce compte peut l’arrêter depuis sa session, ou un administrateur peut exécuter « sudo fuzevpn disconnect ».',
  'Ce compte Linux n’est pas autorisé à piloter le VPN. Ouvrez une session locale sur l’ordinateur, ou demandez à un administrateur de vous ajouter au groupe fuzevpn.',
  'Le service FuzeVPN ne répond pas. Démarrez-le avec « sudo systemctl enable --now fuzevpnd ». S’il ne démarre pas et que le réseau reste bloqué, exécutez « sudo systemctl stop fuzevpnd », puis « sudo fuzevpnd --recover-network ».',
  'OpenVPN n’est pas installé sur cet ordinateur. Installez le paquet openvpn (version 2.5 ou plus récente), puis réessayez.',
  'Le serveur VPN n’a pas confirmé la connexion. Le réseau bloque peut-être WireGuard : choisissez un autre emplacement ou le protocole OpenVPN.',
  'Ce réseau semble exiger une page de connexion. Déconnectez le VPN pour lever la protection, connectez-vous sur cette page, puis reconnectez le VPN.',
  'La date ou l’heure de cet ordinateur semble incorrecte, et la connexion sécurisée au service a été refusée. Corrigez l’horloge, puis réessayez.',
  'Le serveur VPN n’a pas confirmé la connexion, et l’horloge de cet ordinateur ne semble pas à l’heure. Déconnectez le VPN pour laisser l’horloge se synchroniser, ou corrigez la date et l’heure, puis reconnectez-vous.',
  'La protection n’a pas pu être retirée : le réseau reste bloqué. Le service réessaie ; si le blocage dure, arrêtez le service avec « sudo systemctl stop fuzevpnd », puis exécutez « sudo fuzevpnd --recover-network ».',
  'Le VPN est arrêté, mais les réglages DNS de cet ordinateur ne sont pas encore rétablis : certains sites peuvent ne pas s’ouvrir. Le service réessaie ; si cela dure, redémarrez-le avec « sudo systemctl restart fuzevpnd ».',
  'Ce réseau semble exiger une page de connexion. Connectez-vous sur cette page, puis réessayez.',
  _clockWithoutProtection,
  'L’adresse du VPN fait partie d’une plage exclue par le tunnel fractionné. Retirez cette plage, puis réessayez.',
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const system = MethodChannel('com.fuzevpn/linux_system');

  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(system, null);
  });

  AppController make(_Api api, _Store store, _WireGuard wireguard) {
    final app = AppController(
      api: api,
      store: store,
      wireguard: wireguard,
      openVpn: f.ProbeOpenVpn(),
      window: f.ProbeWindow(),
      updates: _NoUpdates(),
    );
    addTearDown(app.dispose);
    return app;
  }

  group('messages', () {
    test('the Linux service texts are rendered in all 70 catalogs', () {
      expect(translationCatalogs, hasLength(70));
      for (final key in _linuxTexts) {
        expect(sourceCatalog, contains(key), reason: key);
      }
      for (final language in AppLanguage.values.where(
        (value) => value != AppLanguage.system,
      )) {
        final catalog = translationCatalogs[language.storageValue]!;
        for (final key in _linuxTexts) {
          expect(catalog[key]?.trim(), isNotEmpty, reason: key);
          expect(AppStrings.forLanguage(language).text(key), catalog[key]);
        }
        expect(
          _linuxTexts.map((key) => catalog[key]).toSet(),
          hasLength(_linuxTexts.length),
          reason: language.name,
        );
      }
    });

    test('the commands of the remedies are never translated', () {
      for (final catalog in translationCatalogs.values) {
        expect(catalog[_linuxTexts[0]], contains('sudo fuzevpn disconnect'));
        expect(catalog[_linuxTexts[1]], contains('fuzevpn'));
        expect(
          catalog[_linuxTexts[2]],
          allOf(
            contains('sudo systemctl enable --now fuzevpnd'),
            contains('sudo systemctl stop fuzevpnd'),
            contains('sudo fuzevpnd --recover-network'),
          ),
        );
        expect(catalog[_linuxTexts[3]], contains('openvpn'));
        // The recovery refuses to run while the service holds its instance
        // lock: the release-pending advice stops the service first.
        final releasePending = catalog[_linuxTexts[8]]!;
        expect(
          releasePending,
          allOf(
            contains('sudo systemctl stop fuzevpnd'),
            contains('sudo fuzevpnd --recover-network'),
          ),
        );
        expect(
          releasePending.indexOf('sudo systemctl stop fuzevpnd'),
          lessThan(releasePending.indexOf('sudo fuzevpnd --recover-network')),
        );
        expect(
          catalog[_linuxTexts[9]],
          contains('sudo systemctl restart fuzevpnd'),
        );
      }
    });

    test('a Linux permission refusal names the fuzevpn group', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final wireguard = _WireGuard()..identityFailure = 'permission_denied';
      final app = make(_Api(), _Store(), wireguard)..isInitialized = true;
      expect(
        await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(app.errorMessage, _linuxTexts[1]);
    });

    test('Windows keeps its identity preparation text', () async {
      final wireguard = _WireGuard()..identityFailure = 'permission_denied';
      final app = make(_Api(), _Store(), wireguard)..isInitialized = true;
      expect(
        await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(
        app.errorMessage,
        'Impossible de préparer l’identité VPN sécurisée de cet appareil.',
      );
    });
  });

  group('account', () {
    test(
      'signing out on Linux asks the service to forget the account',
      () async {
        PlatformFeatures.debugLinuxOverride = true;
        final calls = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(system, (call) async {
              calls.add(call.method);
              return null;
            });
        final store = _Store();
        final app = make(_Api(), store, _WireGuard())..isInitialized = true;
        expect(
          await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
          isTrue,
        );
        await app.signOut();
        expect(calls, ['forgetAccount']);
        expect(app.profile, isNull);
        expect(store.storedToken, isNull);
      },
    );

    test(
      'an older service without forgetAccount does not stop the sign-out',
      () async {
        PlatformFeatures.debugLinuxOverride = true;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              system,
              (call) async => throw PlatformException(code: 'not_implemented'),
            );
        final store = _Store();
        final app = make(_Api(), store, _WireGuard())..isInitialized = true;
        expect(
          await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
          isTrue,
        );
        await app.signOut();
        expect(app.profile, isNull);
        expect(app.errorMessage, isNull);
        expect(store.storedToken, isNull);
      },
    );

    test(
      'an aborted sign-out leaves the service state of the account',
      () async {
        PlatformFeatures.debugLinuxOverride = true;
        final calls = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(system, (call) async {
              calls.add(call.method);
              return null;
            });
        final store = _Store();
        final app = make(_Api(), store, _WireGuard())..isInitialized = true;
        expect(
          await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
          isTrue,
        );
        store.failClear = true;
        await app.signOut();
        // Still signed in: its boot connection and reconnect data stay.
        expect(app.profile, isNotNull);
        expect(store.storedToken, isNotNull);
        expect(calls, isEmpty);
      },
    );

    test('Windows sign-out does not call the Linux service', () async {
      final calls = <String>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(system, (call) async {
            calls.add(call.method);
            return null;
          });
      final app = make(_Api(), _Store(), _WireGuard())..isInitialized = true;
      expect(
        await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
        isTrue,
      );
      await app.signOut();
      expect(calls, isEmpty);
    });

    test('a session stored by fuzevpn login for another account replaces the '
        'profile without erasing that session', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final api = _Api();
      final store = _Store();
      final app = make(api, store, _WireGuard())..isInitialized = true;
      expect(
        await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
        isTrue,
      );
      expect(app.profile?.userId, f.account.userId);

      // `fuzevpn login` stores account B in the same per-account storage.
      store.storedToken = 'synthetic-token-b';
      await app.refreshDevices();
      for (var i = 0; i < 200 && app.profile?.userId != _accountB.userId; i++) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(app.profile?.userId, _accountB.userId);
      expect(store.storedToken, 'synthetic-token-b');
      expect(api.meTokens, contains('synthetic-token-b'));

      // The confirmed token is not checked again.
      final checks = api.meTokens.length;
      await app.refreshDevices();
      expect(api.meTokens, hasLength(checks));
    });

    test('a renewed token of the same account keeps the profile', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final api = _Api();
      final store = _Store();
      final app = make(api, store, _WireGuard())..isInitialized = true;
      expect(
        await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
        isTrue,
      );
      final profile = app.profile;
      store.storedToken = 'synthetic-token-a2';
      await app.refreshDevices();
      expect(api.meTokens.last, 'synthetic-token-a2');
      expect(app.profile, same(profile));
      expect(app.devices, isNotEmpty);
    });

    test(
      'Windows does not check the stored token against the profile',
      () async {
        final api = _Api();
        final store = _Store();
        final app = make(api, store, _WireGuard())..isInitialized = true;
        expect(
          await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
          isTrue,
        );
        final checks = api.meTokens.length;
        store.storedToken = 'synthetic-token-b';
        await app.refreshDevices();
        expect(api.meTokens, hasLength(checks));
        expect(app.profile?.userId, f.account.userId);
      },
    );
  });

  group('browser callback owner', () {
    // The test binding answers every HttpClient request with 400; these
    // tests talk to a real loopback callback server.
    final overrides = HttpOverrides.current;
    setUp(() => HttpOverrides.global = null);
    tearDown(() => HttpOverrides.global = overrides);
    const table =
        '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when '
        'retrnsmt   uid  timeout inode\n'
        '   0: 0100007F:A1B2 00000000:0000 0A 00000000:00000000 00:00000000 '
        '00000000  1000        0 11 1 0000000000000000 100 0 0 10 0\n'
        '   1: 0100007F:C350 0100007F:A1B2 01 00000000:00000000 00:00000000 '
        '00000000  1001        0 12 1 0000000000000000 20 4 30 10 -1\n'
        '   2: 0100007F:A1B2 0100007F:C350 01 00000000:00000000 00:00000000 '
        '00000000  1000        0 13 1 0000000000000000 20 4 30 10 -1\n'
        '   3: 0101A8C0:C352 0100007F:A1B2 01 00000000:00000000 00:00000000 '
        '00000000  1000        0 14 1 0000000000000000 20 4 30 10 -1\n';
    const table6 =
        '  sl  local_address                         remote_address'
        '                        st tx_queue rx_queue tr tm->when retrnsmt'
        '   uid  timeout inode\n'
        '   0: 0000000000000000FFFF00000100007F:C351 '
        '0000000000000000FFFF00000100007F:A1B2 01 00000000:00000000 '
        '00:00000000 00000000  1000        0 15 1 0000000000000000 20 4 30 10 -1\n';

    test('the client socket of the callback names its owner', () {
      // 0xC350 = 50000 (client), 0xA1B2 = 41394 (callback server).
      expect(BrowserAuthAttempt.loopbackSocketOwner(table, 50000, 41394), 1001);
      expect(
        BrowserAuthAttempt.loopbackSocketOwner(table, 50001, 41394),
        isNull,
      );
      // The server side of the same connection is not the client.
      expect(BrowserAuthAttempt.loopbackSocketOwner(table, 41394, 50000), 1000);
      // Only loopback endpoints count.
      expect(
        BrowserAuthAttempt.loopbackSocketOwner(table, 50002, 41394),
        isNull,
      );
      expect(
        BrowserAuthAttempt.loopbackSocketOwner(table6, 50001, 41394),
        1000,
      );
      expect(BrowserAuthAttempt.loopbackSocketOwner('', 50000, 41394), isNull);
    });

    test('a socket its program has closed names nobody', () {
      // FIN_WAIT1, FIN_WAIT2, TIME_WAIT, CLOSE, CLOSE_WAIT, CLOSING.
      for (final state in ['04', '05', '06', '07', '08', '0B']) {
        String closed(String text) => text
            .replaceAll('A1B2 01 ', 'A1B2 $state ')
            .replaceAll(RegExp(r'  100[01]  '), '     0  ');
        final (four, six) = (closed(table), closed(table6));
        expect(four, contains('A1B2 $state '));
        expect(
          BrowserAuthAttempt.loopbackSocketOwner(four, 50000, 41394),
          isNull,
          reason: state,
        );
        expect(
          BrowserAuthAttempt.loopbackSocketOwner(six, 50001, 41394),
          isNull,
          reason: state,
        );
        // The open connection behind it is still found.
        expect(
          BrowserAuthAttempt.loopbackSocketOwner(
            '$four${table.split('\n').skip(1).join('\n')}',
            50000,
            41394,
          ),
          1001,
          reason: state,
        );
      }
    });

    test('the real uid is read from /proc/self/status', () {
      expect(
        BrowserAuthAttempt.currentUid(
          'Name:\tfuzevpn\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\n'
          'Gid:\t1000\t1000\t1000\t1000\n',
        ),
        1000,
      );
      expect(BrowserAuthAttempt.currentUid('Name:\tfuzevpn\n'), isNull);
    });

    test(
      'on Linux another account cannot deliver or consume the callback',
      () async {
        PlatformFeatures.debugLinuxOverride = true;
        final previous = BrowserAuthAttempt.peerOwnedByCurrentUser;
        addTearDown(() => BrowserAuthAttempt.peerOwnedByCurrentUser = previous);
        var owned = false;
        final peers = <int?>[];
        BrowserAuthAttempt.peerOwnedByCurrentUser = (peer, server) async {
          peers.add(peer);
          return owned;
        };
        final attempt = await BrowserAuth().start();
        addTearDown(attempt.dispose);
        final callback = attempt.redirectUri.replace(
          queryParameters: {'code': _secret(7), 'state': attempt.state},
        );
        final denied = attempt.redirectUri.replace(
          queryParameters: {'error': 'access_denied', 'state': attempt.state},
        );
        expect(await _get(callback), HttpStatus.forbidden);
        expect(await _get(denied), HttpStatus.forbidden);
        owned = true;
        expect(await _get(callback), HttpStatus.ok);
        expect(await attempt.callback, _secret(7));
        expect(peers, hasLength(3));
        expect(peers, everyElement(isNotNull));
      },
    );

    test(
      'the socket tables accept this account’s own callback',
      () async {
        PlatformFeatures.debugLinuxOverride = true;
        final attempt = await BrowserAuth().start();
        addTearDown(attempt.dispose);
        final callback = attempt.redirectUri.replace(
          queryParameters: {'code': _secret(9), 'state': attempt.state},
        );
        expect(await _get(callback), HttpStatus.ok);
        expect(await attempt.callback, _secret(9));
      },
      skip: !Platform.isLinux,
    );
  });

  group('enrollment transport failures', () {
    Future<AppController> connect(
      Exception failure, {
      bool killSwitch = false,
    }) async {
      final wireGuard = _ProtectingWireGuard();
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller =
          AppController(
              api: _UnreachableEnrollmentApi(failure),
              store: fixtures.AutomaticStore(),
              wireguard: wireGuard,
              openVpn: openVpn,
            )
            ..profile = f.account
            ..locations = const [_dualLocation]
            ..selectedLocation = _dualLocation
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.automatic
            ..killSwitchEnabled = killSwitch;
      addTearDown(controller.dispose);
      await controller.quickConnect();
      // The API was never reached: no tunnel, and no OpenVPN fallback.
      expect(wireGuard.connectCalls, 0);
      expect(openVpn.importCalls, 0);
      expect(
        controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      expect(wireGuard.protectionActive, killSwitch);
      return controller;
    }

    test('an unreachable API is reported as such', () async {
      final controller = await connect(
        const SocketException('synthetic unreachable API'),
      );
      expect(
        controller.errorMessage,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      );
    });

    test(
      'a certificate refused as not yet valid points to the clock',
      () async {
        final controller = await connect(
          const HandshakeException(
            'Handshake error in client',
            OSError(
              'CERTIFICATE_VERIFY_FAILED: certificate is not yet valid',
              -1,
            ),
          ),
        );
        expect(controller.errorMessage, _linuxTexts[6]);
      },
    );

    test('the retained kill switch keeps the clock cause visible', () async {
      final controller = await connect(
        const HandshakeException(
          'Handshake error in client',
          OSError(
            'CERTIFICATE_VERIFY_FAILED: certificate is not yet valid',
            -1,
          ),
        ),
        killSwitch: true,
      );
      expect(controller.errorMessage, _linuxTexts[6]);
    });

    test('the retained kill switch keeps the network cause visible', () async {
      final controller = await connect(
        const SocketException('synthetic unreachable API'),
        killSwitch: true,
      );
      expect(
        controller.errorMessage,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      );
    });
  });

  test('a captive portal found by the API resolver keeps its advice under '
      'the retained kill switch', () async {
    final wireGuard = _ProtectingWireGuard();
    final openVpn = fixtures.AutomaticOpenVpn();
    final controller =
        AppController(
            api: _CaptivePortalEnrollmentApi(),
            store: fixtures.AutomaticStore(),
            wireguard: wireGuard,
            openVpn: openVpn,
          )
          ..profile = f.account
          ..locations = const [_dualLocation]
          ..selectedLocation = _dualLocation
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.automatic
          ..killSwitchEnabled = true;
    addTearDown(controller.dispose);
    await controller.quickConnect();
    expect(wireGuard.connectCalls, 0);
    expect(openVpn.importCalls, 0);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(wireGuard.protectionActive, isTrue);
    expect(controller.errorMessage, _linuxTexts[5]);
  });

  group('clock refused by the service', () {
    AppController make(
      fixtures.AutomaticWireGuard wireGuard,
      fixtures.AutomaticOpenVpn openVpn, {
      required bool killSwitch,
    }) {
      final controller =
          AppController(
              api: fixtures.AutomaticApi(),
              store: fixtures.AutomaticStore(),
              wireguard: wireGuard,
              openVpn: openVpn,
            )
            ..profile = f.account
            ..locations = const [_dualLocation]
            ..selectedLocation = _dualLocation
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.automatic
            ..killSwitchEnabled = killSwitch;
      addTearDown(controller.dispose);
      return controller;
    }

    test('the advice survives the retained kill switch, and OpenVPN is '
        'not tried', () async {
      final wireGuard = _RefusingWireGuard(
        'clock_unsynchronized',
        protecting: true,
      );
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = make(wireGuard, openVpn, killSwitch: true);
      await controller.quickConnect();
      expect(wireGuard.connectCalls, 1);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(wireGuard.protectionActive, isTrue);
      expect(controller.errorMessage, _linuxTexts[7]);
    });

    test('only a plain handshake timeout falls back to OpenVPN', () async {
      final clock = _RefusingWireGuard(
        'clock_unsynchronized',
        protecting: false,
      );
      final noFallback = fixtures.AutomaticOpenVpn();
      final refused = make(clock, noFallback, killSwitch: false);
      await refused.quickConnect();
      expect(noFallback.importCalls, 0);
      expect(refused.vpnStatus, VpnStatus.error);
      expect(refused.errorMessage, _clockWithoutProtection);

      final timeout = _RefusingWireGuard(
        'tunnel_handshake_timeout',
        protecting: false,
      );
      final fallback = fixtures.AutomaticOpenVpn();
      final connected = make(timeout, fallback, killSwitch: false);
      await connected.quickConnect();
      expect(fallback.importCalls, 1);
      expect(connected.vpnStatus, VpnStatus.connected);
      expect(connected.activeProtocol, VpnProtocol.openVpn);
    });

    test('OpenVPN refused for the clock gives the same advice', () async {
      final openVpn = _ClockRefusingOpenVpn();
      final controller =
          make(fixtures.AutomaticWireGuard(), openVpn, killSwitch: false)
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      await controller.quickConnect();
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.error);
      expect(controller.errorMessage, _clockWithoutProtection);
    });

    testWidgets('a resume refused for the clock under the kill switch gives '
        'its advice, not the generic failure', (tester) async {
      final wireGuard = _ClockRefusingResumeWireGuard()
        ..protectionActive = true;
      final controller = f.makeController(wg: wireGuard);
      await controller.initialize();
      expect(wireGuard.reconnectCalls, 1);
      expect(wireGuard.connectCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.errorMessage, _linuxTexts[7]);
      controller.dispose();
    });
  });

  group('handshake timeout under the protection fuzevpnd keeps (F065)', () {
    AppController make(_HandshakeTimeoutWireGuard wireGuard) {
      PlatformFeatures.debugLinuxOverride = true;
      final controller =
          AppController(
              api: fixtures.AutomaticApi(),
              store: fixtures.AutomaticStore(),
              window: f.ProbeWindow(),
              wireguard: wireGuard,
              openVpn: fixtures.AutomaticOpenVpn(),
            )
            ..profile = f.account
            ..locations = const [_dualLocation]
            ..selectedLocation = _dualLocation
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.wireGuard
            ..vpnProtocol = VpnProtocol.wireGuard
            ..killSwitchEnabled = wireGuard.killSwitch;
      addTearDown(controller.dispose);
      return controller;
    }

    test('the kill switch keeps the handshake cause visible', () async {
      final wireGuard = _HandshakeTimeoutWireGuard(killSwitch: true);
      final controller = make(wireGuard);
      await controller.quickConnect();
      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(wireGuard.protectionActive, isTrue);
      expect(controller.errorMessage, _linuxTexts[4]);
    });

    test('a partial protection says the cause, then what is not '
        'blocked', () async {
      final wireGuard = _HandshakeTimeoutWireGuard(killSwitch: false);
      final controller = make(wireGuard);
      await controller.quickConnect();
      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.error);
      expect(
        controller.errorMessage,
        '${_linuxTexts[4]}\n'
        'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
      );
    });
  });

  group('fuzevpnd stopped during a session (F098)', () {
    late _Fuzevpnd service;
    late _StoppingWireGuard wireGuard;

    Future<AppController> connected() async {
      service = _Fuzevpnd();
      wireGuard = _StoppingWireGuard(service)
        ..connected = true
        ..protectionActive = true;
      final controller = AppController(
        api: f.ProbeApi(),
        store: f.ProbeStore(),
        window: f.ProbeWindow(),
        wireguard: wireGuard,
        openVpn: _StoppingOpenVpn(service),
        updates: _NoUpdates(),
      );
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      return controller;
    }

    test('a disconnect it cannot answer names the service and its '
        'remedy', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final controller = await connected();
      service.down = true;
      await controller.disconnectVpn();
      expect(wireGuard.disconnectCalls, greaterThanOrEqualTo(1));
      expect(controller.vpnStatus, VpnStatus.error);
      expect(controller.errorMessage, _linuxTexts[2]);
      // Still something to stop once it answers again.
      expect(controller.requiresExplicitDisconnect, isTrue);
    });

    test('a retained kill switch it cannot report is not taken for '
        'gone', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final controller = await connected();
      // The tunnel drops; the kill switch holds.
      wireGuard.connected = false;
      await controller.checkTunnelHealthNow();
      await controller.checkTunnelHealthNow();
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.retainsBlockingProtection, isTrue);

      service.down = true;
      await controller.disconnectVpn();
      expect(controller.vpnStatus, VpnStatus.error);
      expect(controller.errorMessage, _linuxTexts[2]);
      // Nothing proved it released: the Quit dialog still warns of it.
      expect(controller.retainsBlockingProtection, isTrue);
      expect(controller.requiresExplicitDisconnect, isTrue);
    });

    test('the tunnel monitor names it after three unanswered '
        'checks', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final controller = await connected();
      service.down = true;
      await controller.checkTunnelHealthNow();
      await controller.checkTunnelHealthNow();
      expect(controller.vpnStatus, VpnStatus.connected);
      await controller.checkTunnelHealthNow();
      expect(controller.vpnStatus, VpnStatus.error);
      expect(controller.errorMessage, _linuxTexts[2]);
    });

    test('Windows keeps its unconfirmed tunnel text', () async {
      final controller = await connected();
      service.down = true;
      for (var check = 0; check < 3; check++) {
        await controller.checkTunnelHealthNow();
      }
      expect(controller.vpnStatus, VpnStatus.error);
      expect(
        controller.errorMessage,
        'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.',
      );
    });
  });

  group('API unreachable under the retained protection (contract C10)', () {
    AppController make(
      _ProbingWireGuard wireGuard,
      fixtures.AutomaticOpenVpn openVpn, {
      bool killSwitch = true,
      VpnProtocolPreference preference = VpnProtocolPreference.automatic,
    }) {
      PlatformFeatures.debugLinuxOverride = true;
      final controller =
          AppController(
              api: _UnreachableEnrollmentApi(
                const SocketException('synthetic intercepted API'),
              ),
              store: fixtures.AutomaticStore(),
              window: f.ProbeWindow(),
              wireguard: wireGuard,
              openVpn: openVpn,
            )
            ..profile = f.account
            ..locations = const [_dualLocation]
            ..selectedLocation = _dualLocation
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = preference
            ..vpnProtocol = preference == VpnProtocolPreference.openVpn
                ? VpnProtocol.openVpn
                : VpnProtocol.wireGuard
            ..killSwitchEnabled = killSwitch;
      addTearDown(controller.dispose);
      return controller;
    }

    test('a captive portal found by the probe gives its advice, and OpenVPN '
        'is not tried', () async {
      final wireGuard = _ProbingWireGuard(portal: true);
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = make(wireGuard, openVpn);
      await controller.quickConnect();
      expect(wireGuard.probes, 1);
      expect(wireGuard.connectCalls, 0);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(wireGuard.protectionActive, isTrue);
      expect(controller.errorMessage, _linuxTexts[5]);
    });

    test('without a portal the network cause stays', () async {
      final wireGuard = _ProbingWireGuard(portal: false);
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = make(wireGuard, openVpn);
      await controller.quickConnect();
      expect(wireGuard.probes, 1);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(
        controller.errorMessage,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      );
    });

    test('nothing is probed without a retained protection', () async {
      final wireGuard = _ProbingWireGuard(portal: true);
      final controller = make(
        wireGuard,
        fixtures.AutomaticOpenVpn(),
        killSwitch: false,
      );
      await controller.quickConnect();
      expect(wireGuard.probes, 0);
      expect(controller.vpnStatus, VpnStatus.error);
      expect(
        controller.errorMessage,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      );
    });

    test('an OpenVPN enrollment asks the same probe', () async {
      final wireGuard = _ProbingWireGuard(portal: true);
      final openVpn = _ProtectingOpenVpn();
      final controller = make(
        wireGuard,
        openVpn,
        preference: VpnProtocolPreference.openVpn,
      );
      await controller.quickConnect();
      expect(wireGuard.probes, 1);
      expect(openVpn.importCalls, 0);
      expect(openVpn.protectionActive, isTrue);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.errorMessage, _linuxTexts[5]);
    });

    test('Windows never probes', () async {
      final wireGuard = _ProbingWireGuard(portal: true);
      final controller = make(wireGuard, fixtures.AutomaticOpenVpn());
      PlatformFeatures.debugLinuxOverride = false;
      await controller.quickConnect();
      expect(wireGuard.probes, 0);
      expect(
        controller.errorMessage,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      );
    });
  });

  test('the API client ignores proxies from the environment', () {
    final client = _RecordingClient();
    ApiClient(
      client: client,
      resolveApiAddresses: () async => const ['192.0.2.1'],
    );
    expect(client.proxy, isNotNull);
    expect(client.proxy!(Uri.parse(ApiClient.baseUrl)), 'DIRECT');
  });

  group('diagnostic log', () {
    late Directory directory;

    setUp(() {
      directory = Directory.systemTemp.createTempSync('fuzevpn-log-');
    });

    tearDown(() => directory.deleteSync(recursive: true));

    int mode(String path) => FileStat.statSync(path).mode & 0x1ff;

    test('a new Linux log is private to the account', () async {
      final path = '${directory.path}/state/fuzevpn/diagnostic.log';
      await DiagnosticLog.appendToFile(path, 'first', private: true);
      expect(mode('${directory.path}/state/fuzevpn'), 0x1c0);
      expect(mode(path), 0x180);
      expect(File(path).readAsStringSync(), 'first\r\n');
    }, skip: !Platform.isLinux);

    test(
      'an existing readable log is made private before writing',
      () async {
        final folder = '${directory.path}/fuzevpn';
        final path = '$folder/diagnostic.log';
        Directory(folder).createSync();
        File(path).writeAsStringSync('old\r\n');
        File('$path.previous').writeAsStringSync('older\r\n');
        for (final entry in [folder, path, '$path.previous']) {
          final result = await Process.run('chmod', [
            entry == folder ? '755' : '644',
            entry,
          ]);
          expect(result.exitCode, 0);
        }
        await DiagnosticLog.appendToFile(path, 'new', private: true);
        expect(mode(folder), 0x1c0);
        expect(mode(path), 0x180);
        expect(mode('$path.previous'), 0x180);
        expect(File(path).readAsStringSync(), 'old\r\nnew\r\n');
      },
      skip: !Platform.isLinux,
    );
  });
}
