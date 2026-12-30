// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/dns_filter.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as f;

const _other = UserProfile(
  userId: 'other-user',
  email: 'other@example.invalid',
  firstName: 'Other',
  emailVerified: true,
);

const _otherComputer = VpnDevice(
  deviceId: 'other-id',
  name: 'Audit',
  location: f.source,
  createdAt: null,
);

const _location = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

class _Store extends f.ProbeStore {
  String? binding;
  String? session = 'synthetic-A';
  bool failRead = false;
  bool failWrite = false;
  bool failSessionRead = false;
  bool replaceOnDelete = false;
  bool switchAfterRead = false;
  Completer<void>? holdTokenRead;
  Completer<void>? readGate;

  @override
  Future<String?> token() async {
    if (failSessionRead) throw StateError('unavailable');
    final value = session;
    final gate = holdTokenRead;
    holdTokenRead = null;
    if (gate != null) await gate.future;
    if (switchAfterRead) {
      switchAfterRead = false;
      session = 'synthetic-B';
    }
    return value;
  }

  @override
  Future<void> clearToken() async {
    session = null;
  }

  @override
  Future<String?> currentDeviceId() async {
    await readGate?.future;
    if (failRead) throw StateError('unavailable');
    return binding;
  }

  @override
  Future<void> saveCurrentDeviceId(String value) async {
    if (failWrite) throw StateError('unavailable');
    binding = value;
  }

  @override
  Future<void> clearCurrentDeviceId() async {
    binding = null;
  }

  @override
  Future<bool> compareAndSetCurrentDeviceId(
    String? expected,
    String? value,
  ) async {
    if (replaceOnDelete && value == null) binding = _otherComputer.deviceId;
    return super.compareAndSetCurrentDeviceId(expected, value);
  }
}

class _Api extends f.ProbeApi {
  List<VpnDevice> server = [];
  int reads = 0;
  bool reject = false;
  bool fail = false;
  int limit = 2;
  final registered = Completer<void>();
  final returnRegistration = Completer<void>();
  Completer<void>? resumeDevices;
  Completer<void>? readStarted;
  final pendingOwners = <String, Completer<UserProfile>>{};
  final checked = <String>[];

  /// Called by the request of this name, whose first session is refused.
  String? refused;
  void Function()? onRefused;

  void _refuseFirstSession(String request, String token) {
    if (request != refused || token != 'synthetic-A') return;
    onRefused?.call();
    throw const ApiException(
      statusCode: 401,
      observedHttpStatus: 401,
      errorCode: 'unauthorized',
    );
  }

  @override
  Future<UserProfile> me(String token) async {
    checked.add(token);
    if (pendingOwners[token] case final owner?) return owner.future;
    _refuseFirstSession('me', token);
    return token == 'synthetic-B' ? _other : f.account;
  }

  @override
  Future<Subscription> subscription(String token) async {
    _refuseFirstSession('subscription', token);
    return const Subscription(
      hasAccess: true,
      status: SubscriptionStatus.active,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    );
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async {
    _refuseFirstSession('dns filter', token);
    throw StateError('unavailable');
  }

  @override
  Future<DeviceList> devices(String token) async {
    reads++;
    final answer = DeviceList(limit: limit, devices: [...server]);
    if (token == 'synthetic-A') {
      if (readStarted?.isCompleted == false) readStarted!.complete();
      await resumeDevices?.future;
      if (reject) {
        throw const ApiException(
          statusCode: 401,
          observedHttpStatus: 401,
          errorCode: 'unauthorized',
        );
      }
    }
    if (fail) throw StateError('unavailable');
    return answer;
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    _refuseFirstSession('register', token);
    final config = await super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
    server.add(f.device);
    registered.complete();
    await returnRegistration.future;
    return config;
  }
}

class _WG extends f.ProbeWireGuard {
  int resets = 0;

  @override
  Future<void> resetIdentity() async {
    resets++;
    await super.resetIdentity();
  }

  @override
  Future<void> resetAmneziaWgIdentity() async {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Store store;
  late _Api api;
  late _WG wg;
  late AppController app;
  var closed = false;
  setUp(() {
    closed = false;
    PlatformFeatures.debugLinuxOverride = true;
    store = _Store();
    api = _Api();
    wg = _WG();
    app = f.makeController(api: api, store: store, wg: wg);
  });
  tearDown(() {
    if (!closed) app.dispose();
    PlatformFeatures.debugLinuxOverride = false;
  });

  Future<void> mount(WidgetTester t) async {
    t.view.physicalSize = const Size(1280, 900);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.resetPhysicalSize);
    addTearDown(t.view.resetDevicePixelRatio);
    await t.pumpWidget(FuzeVpnApp(controller: app));
    await t.pumpAndSettle();
    expect(app.profile, f.account);
  }

  Future<void> unmount(WidgetTester t) async {
    await t.pumpWidget(const SizedBox.shrink());
    app.dispose();
    closed = true;
  }

  test(
    'C01 conditional deletion never falls back to an unconditional write',
    () async {
      const channel = MethodChannel('com.fuzevpn/windows_secure_store');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return false;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final saved = await SecureStore().compareAndSetCurrentDeviceId(
        f.device.deviceId,
        null,
      );
      expect(saved, false);
      expect(calls.single.method, 'compareAndSet');
      expect(calls.single.arguments, {
        'key': 'current_device_id',
        'expected': f.device.deviceId,
        'value': null,
      });
    },
  );

  for (final mode in ['initial', 'failed read', 'new', 'replaced']) {
    test('C01 removal reconciles the shared binding ($mode)', () async {
      if (mode == 'initial' || mode == 'failed read') {
        store.binding = f.device.deviceId;
        store.failRead = mode == 'failed read';
        api.server = [f.device];
      } else if (mode == 'replaced') {
        store.binding = _otherComputer.deviceId;
        api.server = [_otherComputer];
      }
      await app.initialize();
      store.failRead = false;
      store.binding = f.device.deviceId;
      api.server = mode == 'replaced' ? [f.device] : [f.device, _otherComputer];
      await app.refreshDevices();
      expect(app.devicesReachable, true);
      expect(app.isCurrentDevice(f.device), true);
      expect(app.isCurrentDevice(_otherComputer), false);
      expect(store.binding, f.device.deviceId);
      expect(await app.revokeDevice(f.device), DeviceRevocationResult.revoked);
      expect(api.revoked, true);
      expect(wg.resets, 1);
      expect(store.binding, isNull);
    });
  }

  test('C01 a stale GET cannot clear a concurrent CLI binding', () async {
    store.binding = f.device.deviceId;
    api.server = [f.device];
    await app.initialize();
    store.replaceOnDelete = true;
    api.server = [];
    await app.refreshDevices();
    expect(store.binding, _otherComputer.deviceId);
    expect(app.devicesReachable, false);
  });

  test('C01 unreadable bindings block removal', () async {
    api.server = [f.device];
    await app.initialize();
    store.failRead = true;
    expect(await app.revokeDevice(f.device), DeviceRevocationResult.failed);
    expect(api.revoked, false);
    expect(wg.resets, 0);
  });

  test(
    'C01 a binding replaced during the GET keeps the last list read-only',
    () async {
      store.binding = f.device.deviceId;
      api.server = [f.device];
      await app.initialize();
      api.readStarted = Completer<void>();
      api.resumeDevices = Completer<void>();
      api.server = [];
      final refreshing = app.refreshDevices();
      await api.readStarted!.future;
      store.binding = _otherComputer.deviceId;
      api.resumeDevices!.complete();
      await refreshing;
      expect(store.binding, _otherComputer.deviceId);
      expect(app.devicesReachable, false);
      expect(app.devices, [f.device]);
      api.server = [_otherComputer];
      await app.refreshDevices();
      expect(app.isCurrentDevice(_otherComputer), true);
      expect(app.devicesReachable, true);
    },
  );

  testWidgets('C01 local removal requires a new warning after CLI binding', (
    t,
  ) async {
    api.server = [f.device];
    await mount(t);
    await t.tap(find.text('Appareils').first);
    await t.pumpAndSettle();
    await t.tap(find.byKey(ValueKey('device-remove-${f.device.deviceId}')));
    await t.pumpAndSettle();
    expect(find.textContaining('L’accès VPN de «'), findsOneWidget);
    store.binding = f.device.deviceId;
    await t.tap(find.text('Retirer'));
    await t.pumpAndSettle();
    expect(api.revoked, false);
    expect(
      find.textContaining('Cet appareil est utilisé ici.'),
      findsOneWidget,
    );
    await t.tap(find.text('Retirer'));
    await t.pumpAndSettle();
    expect(api.revoked, true);
    expect(wg.resets, 1);
    expect(store.binding, isNull);
    await unmount(t);
  });

  for (final protocol in VpnProtocol.values) {
    for (final mode in ['after', 'open', 'write failure', 'switch', 'rebind']) {
      test(
        'C02 accepted registration survives stop ($protocol, $mode)',
        () async {
          await app.initialize();
          app
            ..locations = [_location]
            ..selectedLocation = _location
            ..vpnProtocol = protocol
            ..protocolPreference = protocol == VpnProtocol.wireGuard
                ? VpnProtocolPreference.wireGuard
                : VpnProtocolPreference.openVpn
            ..openVpnRuntimeAvailable = true;
          final command = app.quickConnect();
          await api.registered.future.timeout(const Duration(seconds: 5));
          if (mode == 'open') app.selectSection(AppSection.devices);
          final stop = app.disconnectVpn();
          if (mode == 'switch') store.session = 'synthetic-B';
          if (mode == 'rebind') {
            store.binding = _otherComputer.deviceId;
            api.server.add(_otherComputer);
          }
          store.failWrite = mode == 'write failure';
          api.returnRegistration.complete();
          await Future.wait([command, stop]);
          if (mode != 'open') app.selectSection(AppSection.devices);
          await Future<void>.delayed(Duration.zero);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(wg.connectCalls, 0);
          if (mode == 'switch') {
            expect(app.profile, _other);
            expect(store.binding, isNull);
            expect(app.currentDeviceId, isNull);
          } else if (mode == 'rebind') {
            expect(store.binding, _otherComputer.deviceId);
            expect(app.currentDeviceId, _otherComputer.deviceId);
            expect(app.devices, [f.device, _otherComputer]);
          } else {
            expect(api.server, [f.device]);
            expect(app.devices, [f.device]);
            expect(app.devicesReachable, true);
            expect(app.isCurrentDevice(f.device), true);
            expect(
              store.binding,
              mode == 'write failure' ? null : f.device.deviceId,
            );
            if (mode == 'write failure') {
              expect(
                await app.revokeDevice(f.device),
                DeviceRevocationResult.revoked,
              );
              expect(app.currentDeviceId, isNull);
              expect(wg.resets, 1);
            }
          }
        },
      );
    }
  }

  for (final fail in [true, false]) {
    testWidgets('C04 account change hides previous quota (fail=$fail)', (
      t,
    ) async {
      api.limit = 7;
      await mount(t);
      await t.tap(find.text('Appareils').first);
      await t.pumpAndSettle();
      store.session = 'synthetic-B';
      store.readGate = Completer<void>();
      api.limit = 1;
      api.server = [f.device];
      api.fail = fail;
      await t.tap(find.byTooltip('Actualiser les appareils'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 500));
      expect(app.profile, _other);
      expect(find.textContaining('Places disponibles'), findsNothing);
      expect(find.text('Aucun appareil VPN'), findsNothing);
      store.readGate!.complete();
      await t.pumpAndSettle();
      expect(find.textContaining('Places disponibles'), findsNothing);
      expect(
        find.textContaining('Limite atteinte.'),
        fail ? findsNothing : findsOneWidget,
      );
      await unmount(t);
    });
  }

  for (final staleFailure in [true, false]) {
    test('a second CLI login supersedes a pending owner check, '
        'stale failure=$staleFailure', () async {
      await app.initialize();
      final first = Completer<UserProfile>();
      final second = Completer<UserProfile>();
      api.pendingOwners.addAll({'synthetic-B': first, 'synthetic-C': second});
      store.session = 'synthetic-B';
      final loading = app.refreshDevices();
      await pumpEventQueue();
      store.session = 'synthetic-C';
      final checking = app.refreshSubscription();
      await pumpEventQueue();
      if (staleFailure) {
        first.completeError(StateError('superseded'));
      } else {
        first.complete(_other);
      }
      await loading;
      final sameCheck = app.refreshDevices();
      await pumpEventQueue();
      second.complete(f.account);
      await Future.wait([checking, sameCheck]);
      expect(api.checked.where((s) => s == 'synthetic-C'), hasLength(1));
      expect(app.profile, f.account);
      expect(app.subscription, isNotNull);
      expect(store.session, 'synthetic-C');
    });
  }

  test(
    'a delayed refusal cannot expire a newer lookup during its reread',
    () async {
      await app.initialize();
      final first = Completer<UserProfile>();
      final second = Completer<UserProfile>();
      final reread = Completer<void>();
      api.pendingOwners.addAll({'synthetic-B': first, 'synthetic-C': second});
      store.session = 'synthetic-B';
      final loading = app.refreshDevices();
      await pumpEventQueue();
      store.holdTokenRead = reread;
      first.completeError(
        const ApiException(
          statusCode: 401,
          observedHttpStatus: 401,
          errorCode: 'unauthorized',
        ),
      );
      await pumpEventQueue();
      expect(store.holdTokenRead, isNull);
      store.session = 'synthetic-C';
      final checking = app.refreshSubscription();
      await pumpEventQueue();
      reread.complete();
      await loading;
      second.complete(f.account);
      await checking;
      expect(app.profile, f.account);
      expect(app.subscription, isNotNull);
      expect(app.takeSignInPrompt(), isFalse);
      expect(store.session, 'synthetic-C');
    },
  );

  test('returning to the original login invalidates a delayed owner', () async {
    await app.initialize();
    final pending = Completer<UserProfile>();
    api.pendingOwners['synthetic-B'] = pending;
    store.session = 'synthetic-B';
    final loading = app.refreshDevices();
    await pumpEventQueue();
    store.session = 'synthetic-A';
    await app.refreshSubscription();
    pending.complete(_other);
    await loading;
    expect(app.profile, f.account);
    expect(app.subscription, isNotNull);
  });

  test('a valid device response cannot cross a CLI account change', () async {
    api.server = [f.device];
    await app.initialize();
    api.readStarted = Completer<void>();
    api.resumeDevices = Completer<void>();
    final oldRead = app.refreshDevices();
    await api.readStarted!.future;
    store.session = 'synthetic-B';
    api.server = [_otherComputer];
    await app.refreshSubscription();
    await pumpEventQueue();
    expect(app.profile, _other);
    expect(app.devices.single, _otherComputer);
    api.resumeDevices!.complete();
    await oldRead;
    expect(app.profile, _other);
    expect(app.devices.single, _otherComputer);
    expect(app.isLoadingDevices, isFalse);
  });

  test('C05 a final 401 for this account requests sign-in', () async {
    await app.initialize();
    final reads = api.reads;
    api.reject = true;
    await app.refreshDevices();
    await app.refreshDevices();
    expect(api.reads - reads, 1);
    expect(app.profile, isNull);
    expect(store.session, isNull);
  });

  test('C05 an old 401 cannot discard a new account', () async {
    await app.initialize();
    api.reject = true;
    api.readStarted = Completer<void>();
    api.resumeDevices = Completer<void>();
    final loading = app.refreshDevices();
    await api.readStarted!.future;
    store.session = 'synthetic-B';
    api.resumeDevices!.complete();
    await loading;
    await Future<void>.delayed(Duration.zero);
    expect(app.profile, _other);
    expect(store.session, 'synthetic-B');
  });

  for (final (request, act) in <(String, Future<void> Function())>[
    ('subscription', () => app.refreshSubscription()),
    ('dns filter', () => app.refreshDnsFilter()),
    ('subscription', () => app.quickConnect()),
    ('register', () => app.quickConnect()),
    ('me', () => app.initialize()),
  ]) {
    for (final replaced in [true, false]) {
      test('C05 the 401 of a former session, $request, '
          'replaced=$replaced', () async {
        if (request != 'me') await app.initialize();
        api
          ..refused = request
          ..onRefused = () {
            if (replaced) store.session = 'synthetic-B';
          };
        await act();
        await pumpEventQueue();
        expect(store.session, replaced ? 'synthetic-B' : isNull);
        expect(app.profile, replaced ? _other : isNull);
      });
    }
  }

  testWidgets('C07 external sign-out offers sign-in instead of sign-out', (
    t,
  ) async {
    await mount(t);
    store.session = null;
    app.renewSessionIfDue();
    await t.pumpAndSettle();
    expect(app.profile, isNull);
    expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
    expect(find.text('Se déconnecter du compte'), findsNothing);
    await unmount(t);
  });

  test('C07 a failed read or a login in progress is not a sign-out', () async {
    await app.initialize();
    store.failSessionRead = true;
    await app.refreshDevices();
    expect(app.profile, f.account);
    store.failSessionRead = false;
    store.session = null;
    store.switchAfterRead = true;
    await app.refreshDevices();
    await Future<void>.delayed(Duration.zero);
    expect(app.profile, _other);
    expect(store.session, 'synthetic-B');
  });

  test('C09 a new free slot invalidates only the device limit issue', () async {
    api.server = [f.device, _otherComputer];
    api.registerError = const ApiException(
      statusCode: 409,
      observedHttpStatus: 409,
      errorCode: 'device_limit',
    );
    await app.initialize();
    await app.quickConnect();
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceLimit,
    );
    await app.refreshDevices();
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceLimit,
    );
    api.server = [f.device];
    await app.refreshDevices();
    expect(app.deviceEnrollmentIssue, isNull);
    expect(app.vpnStatus, isNot(VpnStatus.error));
    expect(api.revoked, false);
    expect(wg.connectCalls, 0);
    app.deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
      title: 'Vérification',
      message: 'Vérifiez votre e-mail',
    );
    await app.refreshDevices();
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.emailVerificationRequired,
    );
  });
}
