// SPDX-License-Identifier: MPL-2.0
// The account session of the window, when the `fuzevpn` command, the browser
// or the service change something beside it.
import 'dart:convert';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/dns_filter.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _first = 'synthetic-session';
const _second = 'synthetic-second';
const _other = UserProfile(
  userId: 'other-user',
  email: 'other@example.invalid',
  firstName: 'Other',
  emailVerified: true,
);
const _unverified = UserProfile(
  userId: 'audit-user',
  email: 'audit@example.invalid',
  firstName: 'Audit',
  emailVerified: false,
);

/// The account server, that notes the session of each request.
class _Account extends AccountServer {
  _Account(super.events);

  final owners = <String, UserProfile>{};

  /// The answer to /me for a session, instead of its owner.
  final failures = <String, Object>{};
  final carried = <(String, String)>[];
  int checks = 0;
  Object? loginFailure;

  Iterable<String> calls(String token) => [
    for (final (request, carrier) in [...carried, ...carriers])
      if (carrier == token) request,
  ];

  @override
  Future<UserProfile> me(String token) async {
    checks++;
    if (failures[token] case final failure?) throw failure;
    return owners[token] ?? f.account;
  }

  /// The end of the first renewed session.
  DateTime renewedUntil = DateTime.utc(2099);
  int renewals = 0;

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async => AccountServer.session(
    'CDE'[renewals++],
    renewals == 1 ? renewedUntil : DateTime.utc(2099),
  );

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => loginFailure == null
      ? AuthSession(accessToken: 'A' * 43)
      : throw loginFailure!;

  @override
  Future<Subscription> subscription(String token) {
    carried.add(('subscription', token));
    return super.subscription(token);
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async {
    carried.add(('dns filter', token));
    return const DnsFilterSettings(adBlocking: false, available: true);
  }

  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) async {
    carried.add(('ad blocking', token));
    return DnsFilterSettings(adBlocking: enabled, available: true);
  }

  @override
  Future<StealthAvailability> stealthAvailability(String token) {
    carried.add(('stealth', token));
    return super.stealthAvailability(token);
  }

  @override
  Future<DeviceList> devices(String token) {
    carried.add(('devices', token));
    return super.devices(token);
  }

  @override
  Future<void> resendVerificationEmail(String token) async {
    carried.add(('e-mail', token));
  }
}

void main() {
  late LinuxComputer c;
  late _Account api;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    c = LinuxComputer()..enrolled('dev_1');
    api = _Account(c.events)..enrolled('dev_1');
  });
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  Future<AppController> open() => c.openWindow(api: api);
  void login(String token) => c.service.records['access_token'] = token;

  group('a session nobody has confirmed yet carries no account call:', () {
    for (final (name, failure, text) in [
      ('503', refusal(503, 'service_unavailable'), isNotNull),
      ('429', refusal(429, 'rate_limited', 30), isNotNull),
      ('without an answer', unanswered, isNotNull),
    ]) {
      test(name, () async {
        c.service.stealthEngine = true;
        final app = await open();
        await app.refreshDnsFilter();
        await app.refreshSubscription();
        final shown = app.subscription;
        api
          ..owners[_second] = _other
          ..failures[_second] = failure
          ..subscribed = false;
        login(_second);

        await app.setAdBlocking(true);
        expect(app.dnsFilterErrorMessage, text);
        expect(app.adBlockingShown, isFalse);
        await app.refreshSubscription();
        expect(app.subscriptionErrorMessage, text);
        expect(app.subscription, same(shown));
        await app.refreshStealthAvailability();
        await app.quickConnect();
        await settle();
        expect(api.calls(_second), isEmpty);
        expect(app.profile, f.account);
        expect(app.isConnectionBusy, isFalse);
        expect(c.service.records['access_token'], _second);

        // Its owner is known: everything follows it.
        api.failures.clear();
        await app.refreshSubscription();
        await settle();
        expect(app.profile, _other);
        await app.refreshSubscription();
        expect(app.subscription!.hasAccess, isFalse);
        expect(api.calls(_second), contains('subscription'));
      });
    }

    test('the server refuses it: the window asks for a sign-in', () async {
      final app = await open();
      login(_second);
      api.failures[_second] = refusal(401, 'unauthorized');
      await app.refreshSubscription();
      await settle();
      expect(app.profile, isNull);
      expect(c.service.records['access_token'], isNull);
      expect(api.calls(_second), isEmpty);
    });

    test('refused, but replaced meanwhile: the new one is followed', () async {
      final app = await open();
      login(_second);
      api
        ..owners['synthetic-third'] = _other
        ..failures[_second] = refusal(401, 'unauthorized');
      c.service.onStore = (call) {
        if (api.checks > 1) login('synthetic-third');
      };
      await app.refreshSubscription();
      c.service.onStore = null;
      await settle();
      expect(c.service.records['access_token'], 'synthetic-third');
      expect(app.profile, isNotNull);
      app.renewSessionIfDue();
      await settle();
      expect(app.profile, _other);
    });
  });

  group('nor does it make one of this computer a device of the account:', () {
    for (final protocol in [
      'wireguard',
      'auto',
      'amneziawg',
      'stealth',
      'openvpn',
    ]) {
      for (final enrolled in [false, true]) {
        for (final (name, failure) in [
          ('503', refusal(503, 'service_unavailable')),
          ('429', refusal(429, 'rate_limited', 30)),
          ('without an answer', unanswered),
        ]) {
          test('a connection, $protocol, enrolled=$enrolled, $name', () async {
            c = LinuxComputer(protocol: protocol);
            c.service.stealthEngine = c.service.amneziaWgEngine = true;
            api = _Account(c.events)
              ..stealthOffered = true
              ..amneziaWgOffered = true;
            if (enrolled) {
              c.enrolled('dev_1');
              api.enrolled('dev_1');
            }
            // Nothing is prepared at the opening for such an account.
            api.owners[_first] = _unverified;
            final app = await open();
            api
              ..owners[_second] = _other
              ..failures[_second] = failure;
            login(_second);

            await app.quickConnect();
            await settle();
            expect(api.calls(_second), isEmpty);
            expect(c.service.tunnel, isNull);
            expect(app.profile, _unverified);
            expect(app.isConnectionBusy, isFalse);
            expect(
              app.errorMessage ?? app.deviceEnrollmentIssue?.message,
              isNotNull,
            );
          });
        }
      }
    }

    for (final (name, command)
        in <(String, Future<void> Function(AppController))>[
          (
            'a change of server',
            (app) async {
              await app.prepareLocationChange(beta);
              await app.confirmPreparedLocationChange();
            },
          ),
          ('a renewal', (app) => app.renewOpenVpnProfile()),
        ]) {
      test('$name, which leaves the tunnel in place', () async {
        c = LinuxComputer(protocol: 'openvpn')
          ..enrolled('dev_1', openVpn: true);
        api = _Account(c.events)..enrolled('dev_1', openVpn: true);
        final app = await open();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        api
          ..owners[_second] = _other
          ..failures[_second] = refusal(503, 'service_unavailable');
        login(_second);
        c.events.clear();
        await command(app);
        await settle();
        expect(api.calls(_second), isEmpty);
        expect(c.events, isNot(contains('openvpn.suspendForMigration')));
        expect(c.events, isNot(contains('openvpn.disconnect')));
        expect(c.service.tunnel, 'openvpn');
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.errorMessage, isNotNull);
        expect(app.locationMigrationError, isNull);
      });
    }

    test('the follow-up of a change of server', () async {
      c = LinuxComputer(protocol: 'openvpn')..enrolled('dev_1', openVpn: true);
      api = _Account(c.events)
        ..enrolled('dev_1', openVpn: true)
        ..moveStatus = LocationMigrationStatus.activating;
      final app = await open();
      await app.quickConnect();
      await app.prepareLocationChange(beta);
      await app.confirmPreparedLocationChange();
      expect(app.isLocationMigrationActive, isTrue);
      api
        ..owners[_second] = _other
        ..failures[_second] = refusal(503, 'service_unavailable');
      login(_second);
      await app.pollLocationMigrationNow();
      await settle();
      expect(api.calls(_second), isEmpty);
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.locationMigrationError, isNotNull);
    });
  });

  group('the session this window renewed is its own:', () {
    /// A sign-in here, whose session was then converted. The account can no
    /// longer be read.
    Future<AppController> converted() async {
      c.service.records.remove('access_token');
      final app = await open();
      api.failures['C' * 43] = refusal(503, 'service_unavailable');
      final signedIn = await app.signIn(
        email: 'a@example.invalid',
        password: '',
      );
      expect(signedIn, isTrue);
      await settle();
      expect(c.service.records['renewable_session'], isNotNull);
      return app;
    }

    test('it needs no confirmation', () async {
      final app = await converted();
      final checks = api.checks;
      await app.refreshSubscription();
      expect(app.subscriptionErrorMessage, isNull);
      expect(api.calls('C' * 43), contains('subscription'));
      expect(api.checks, checks);
    });

    test('a connection goes on with the one it started with', () async {
      api
        ..removed('dev_1')
        ..renewedUntil = c.now.add(const Duration(minutes: 10));
      final app = await converted();
      // The session is renewed while the service prepares the protection.
      c.service.onPrepared = () async {
        c.service.onPrepared = null;
        c.now = c.now.add(const Duration(minutes: 8));
        await app.refreshSubscription();
      };
      await app.quickConnect();
      expect(api.renewals, 2);
      expect(api.calls('D' * 43), contains('subscription'));
      expect(api.calls('C' * 43), contains('register'));
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('signing out works while the account cannot be read', () async {
      final app = await converted();
      expect(await app.signOutAccount(f.account.userId), isNull);
      expect(app.profile, isNull);
      expect(c.service.records['access_token'], isNull);
    });

    test('one of an unknown origin is still refused', () async {
      final app = await open();
      login(_second);
      api.failures[_second] = refusal(503, 'service_unavailable');
      expect(
        await app.signOutAccount(f.account.userId),
        contains('Réessayez la déconnexion'),
      );
      expect(app.profile, f.account);
      expect(c.service.records['access_token'], _second);
    });
  });

  for (final renewed in [false, true]) {
    test('an address confirmed in the browser, session renewed=$renewed, '
        'is followed when the window comes back', () async {
      api.owners[_first] = _unverified;
      final keys = <String>[];
      c.service.onCall = (method) {
        if (method == 'getPublicKeyForPreparation') keys.add(method);
      };
      final app = await open();
      expect(app.profile!.emailVerified, isFalse);
      app.renewSessionIfDue();
      await settle();
      expect(app.profile!.emailVerified, isFalse);
      expect(keys, isEmpty);
      if (renewed) login(_second);
      api.owners.clear();
      app.renewSessionIfDue();
      await settle();
      expect(app.profile!.emailVerified, isTrue);
      expect(keys, isNotEmpty);
      final checks = api.checks;
      app.renewSessionIfDue();
      await settle();
      expect(api.checks, checks);
    });
  }

  group('a window without an account:', () {
    Future<AppController> signedOut() async {
      c.service.records.remove('access_token');
      final app = await open();
      expect(app.profile, isNull);
      return app;
    }

    test('takes the session of the command', () async {
      final app = await signedOut();
      login(_first);
      app.renewSessionIfDue();
      await settle();
      expect(app.profile, f.account);
      expect(app.devices, hasLength(1));
      expect(app.savedSessionVerificationPending, isFalse);
      expect(app.vpnStatus, VpnStatus.disconnected);
    });

    test('verifies it again when the account cannot be read', () async {
      final app = await signedOut();
      login(_first);
      api.failures[_first] = refusal(503, 'service_unavailable');
      app.renewSessionIfDue();
      await settle();
      expect(app.profile, isNull);
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.savedSessionVerificationErrorMessage, isNotNull);
      api.failures.clear();
      await c.networkReturns(app);
      expect(app.profile, f.account);
    });

    test('asks nothing without a session', () async {
      final app = await signedOut();
      final checks = api.checks;
      app.renewSessionIfDue();
      await settle();
      expect(app.savedSessionVerificationPending, isFalse);
      expect(api.checks, checks);
    });

    testWidgets('its sign-in dialog closes', (tester) async {
      final o = LinuxOpening(tester, launch: false);
      o.service.records.remove('access_token');
      await o.show();
      expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
      o.service.records['access_token'] = _first;
      tester.binding
        ..handleAppLifecycleStateChanged(AppLifecycleState.inactive)
        ..handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await o.pass(const Duration(seconds: 2));
      expect(o.app.profile, f.account);
      expect(find.byKey(const ValueKey('sign-in-browser')), findsNothing);
      expect(find.byType(FuzeVpnApp), findsOneWidget);
      await o.hide();
    });
  });

  group('a sign-in under the kill switch:', () {
    /// A protection without a tunnel, whose account has to sign in again.
    void expired() {
      c.service
        ..protection = 'wireguard'
        ..phase = 'prepared';
      api.failures[_first] = refusal(401, 'unauthorized');
    }

    void expectStillBlocked(AppController app) {
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(c.service.protection, 'wireguard');
      expect(c.service.stops, isEmpty);
      expect(app.isConnectionBusy, isFalse);
    }

    test('the e-mail opens the session, and nothing else', () async {
      expired();
      c.service.records['location_migration_state'] = jsonEncode({
        'version': 1,
        'migration': {
          'id': 'mig_1',
          'device': 'dev_1',
          'target': beta.id,
          'user': f.account.userId,
        },
      });
      final app = await open();
      expect(app.profile, isNull);
      expectStillBlocked(app);
      expect(app.canRetryConnection, isFalse);
      c.events.clear();
      expect(
        await app.signIn(email: 'a@example.invalid', password: ''),
        isTrue,
      );
      await settle();
      expect(app.profile, f.account);
      expectStillBlocked(app);
      expect(app.canRetryConnection, isTrue);
      expect(app.errorMessage, contains('kill switch bloque toujours'));
      expect(c.events.where((event) => event.contains('.')), isEmpty);
      expect(app.isLocationMigrationActive, isFalse);
      expect(c.events, isNot(contains('follow')));

      await app.retryConnection();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(c.service.stops, isEmpty);
    });

    test('a wrong password, then the right one', () async {
      expired();
      final app = await open();
      api.loginFailure = refusal(401, 'invalid_credentials');
      expect(
        await app.signIn(email: 'a@example.invalid', password: ''),
        isFalse,
      );
      expect(app.errorMessage, contains('Vérifiez votre adresse e-mail'));
      api.loginFailure = null;
      expect(
        await app.signIn(email: 'a@example.invalid', password: ''),
        isTrue,
      );
      expect(app.errorMessage, contains('kill switch bloque toujours'));
      expectStillBlocked(app);
    });

    test('the browser cannot open: its message leads to the e-mail', () async {
      expired();
      final app = await open();
      expect(await app.signInWithBrowser(), isFalse);
      expect(app.browserSignInErrorMessage, contains('votre adresse e-mail'));
      expectStillBlocked(app);
    });

    testWidgets('the page offers the connection again', (tester) async {
      final o = LinuxOpening(tester, launch: false)..blocked();
      o.service.records.remove('access_token');
      await o.show();
      const retry = ValueKey('retry-under-kill-switch');
      expect(find.byKey(retry), findsNothing);
      final signingIn = o.app.signIn(email: 'a@example.invalid', password: '');
      await o.run(signingIn);
      await o.pass(const Duration(seconds: 1));
      expect(await signingIn, isTrue);
      expect(find.byKey(retry), findsOneWidget);
      await o.hide();
    });
  });

  group('a service that starts after the window:', () {
    Future<AppController> late({String? tunnel}) async {
      c.service.down = true;
      final app = await open();
      expect(app.runtimeVerificationPending, isTrue);
      c.service.down = false;
      if (tunnel != null) c.service.connected(tunnel);
      await c.announce(app, ServiceTunnelEvent.subscribed);
      expect(app.runtimeVerificationPending, isFalse);
      return app;
    }

    test('the city of the next connection is known', () async {
      final app = await late();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, alpha.id);
      expect(app.recentLocationIds, contains(alpha.id));
    });

    test('that of a tunnel found there is not', () async {
      final app = await late(tunnel: 'wireguard');
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, isNull);
    });

    test('nor when the first answer tells nothing', () async {
      c.service.down = true;
      final app = await open();
      await c.announce(app, ServiceTunnelEvent.subscribed);
      expect(app.runtimeVerificationPending, isTrue);
      c.service
        ..down = false
        ..connected('wireguard');
      await app.retryRuntimeVerification(automatic: true);
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, isNull);
    });
  });

  group('a window that only watches writes and announces changes:', () {
    late List<String> told;
    late List<String> notes;
    void Function()? stop;

    Future<AppController> watching() async {
      final app = await open();
      // The first look may still find something to write.
      for (var i = 0; i < 5; i++) {
        await app.checkTunnelHealthNow();
      }
      told = [];
      notes = [];
      app.addListener(() => told.add('${app.vpnStatus}'));
      void note(String area, String event, String? code) {
        if (area == 'runtime_state') notes.add('$event $code');
      }

      stop = DiagnosticLog.observe(note);
      return app;
    }

    tearDown(() => stop?.call());

    for (final (name, arrange) in <(String, void Function(LinuxService))>[
      ('idle', (service) {}),
      (
        'another account holds the VPN',
        (service) => service
          ..connected('wireguard')
          ..ownedByAnother = true,
      ),
    ]) {
      test('$name for a day', () async {
        arrange(c.service);
        final app = await watching();
        await DiagnosticLog.record(area: 'account', event: 'marker');
        for (var i = 0; i < 1000; i++) {
          await app.checkTunnelHealthNow();
        }
        expect(notes, isEmpty);
        expect(told, isEmpty);
        expect(
          DiagnosticLog.recentLines.where((line) => line.contains('marker')),
          isNotEmpty,
        );
      });
    }

    test('a change is written and announced once', () async {
      final app = await watching();
      c.service.connected('openvpn');
      for (var i = 0; i < 10; i++) {
        await app.checkTunnelHealthNow();
      }
      expect(app.vpnStatus, VpnStatus.connected);
      expect(told, isNotEmpty);
      expect(
        notes.where((note) => note == 'startup_openvpn_connected true'),
        hasLength(1),
      );
      expect(notes, isNot(contains('startup_wireguard_connected false')));
    });

    test('a reading that fails is written', () async {
      final app = await watching();
      c.service.failures['networkProtectionStatus'] = 'internal_error';
      for (var i = 0; i < 5; i++) {
        await app.checkTunnelHealthNow();
      }
      expect(
        notes.where((note) => note.contains('snapshot_failed')),
        isNotEmpty,
      );
    });
  });

  for (final (code, text) in [
    ('broker_unavailable', 'systemctl'),
    ('storage_error', 'L’e-mail n’a pas pu être envoyé.'),
  ]) {
    test('a confirmation e-mail while the service answers $code', () async {
      final app = await open();
      c.service.storeFailures['access_token'] = code;
      await app.resendVerificationEmail();
      expect(app.verificationEmailNotice, contains(text));
      expect(api.calls(_first), isNot(contains('e-mail')));
      expect(app.profile, f.account);
    });
  }

  for (final automatic in [true, false]) {
    test('the time asleep belongs to the connection, automatic '
        'reconnection=$automatic', () async {
      c.service.records['security_settings'] = 'v3|1|1|1|${automatic ? 1 : 0}';
      final app = await open();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      final since = app.connectedAt;
      var told = 0;
      app.addListener(() => told++);
      c.now = c.now.add(const Duration(hours: 8));
      expect(app.connectedDuration.inHours, 0);
      await c.hint(app, WindowsConnectivityEvent.systemResumed);
      expect(app.connectedDuration.inHours, 8);
      expect(app.connectedAt, since);
      expect(told, greaterThan(0));
    });
  }
}
