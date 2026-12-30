// SPDX-License-Identifier: MPL-2.0
// The diagnostic reports of the Linux window, from its buttons and from its
// failures to what the API receives: the real controller, bridges and queue
// against a synthetic service and account.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/brand_config.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/linux_diagnostics.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/linux_report_contract.dart';
import 'support/linux_service.dart';

/// The queue is a real file: its answers take real time.
Future<void> eventually(bool Function() ready) async {
  final clock = Stopwatch()..start();
  while (!ready() && clock.elapsed < const Duration(seconds: 15)) {
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
  expect(ready(), isTrue);
}

Map<String, Object?> _accepted(String body) {
  final report = jsonDecode(body) as Map<String, Object?>;
  expect(contractRefusals(report), isEmpty, reason: body);
  expect(report['platform'], 'linux');
  expect(report['app_version'], BrandConfig.appVersion);
  return report;
}

Map<String, String> _checks(Map<String, Object?> report) => {
  for (final check in (report['checks'] as List).cast<Map<String, Object?>>())
    check['id'] as String: check['result'] as String,
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late Directory state;
  final formerDirectory = DiagnosticLog.debugDirectoryOverride;
  File queue() => File('${state.path}/diagnostic-reports.json');
  // The budget of the hour outlives the reports it counted.
  bool keepsReports() =>
      queue().existsSync() &&
      (jsonDecode(queue().readAsStringSync()) as Map)['reports'].isNotEmpty
          as bool;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    state = Directory.systemTemp.createTempSync('fuzevpn-test-reports-');
    DiagnosticLog.debugDirectoryOverride = state.path;
  });
  tearDown(() async {
    PlatformFeatures.debugLinuxOverride = false;
    PlatformFeatures.debugLinuxDiagnosticReportsOverride = null;
    DiagnosticLog.debugDirectoryOverride = formerDirectory;
    // The last line of the log may still hold the directory on Windows.
    for (var i = 0; i < 20 && state.existsSync(); i++) {
      try {
        state.deleteSync(recursive: true);
      } on FileSystemException {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    }
  });

  // A window that closes ends its program. Both live in this one: the last
  // write of the first must be over before the next one opens.
  Future<void> close(LinuxComputer c, AppController app) async {
    await app.diagnostics.suspendSession();
    c.closeWindow(app);
  }

  Future<AppController> connected(LinuxComputer c) async {
    final app = await c.openWindow();
    await app.quickConnect();
    await until(() => app.vpnStatus == VpnStatus.connected);
    return app;
  }

  for (final (preference, named) in [
    ('wireguard', 'wireguard'),
    ('openvpn', 'openvpn'),
    // Stealth carries WireGuard; nothing in a report can name AmneziaWG.
    ('stealth', 'wireguard'),
    ('amneziawg', 'unknown'),
  ]) {
    test('a complete report over $preference is accepted', () async {
      final c = LinuxComputer(protocol: preference)
        ..enrolled(
          'dev_1',
          openVpn: preference == 'openvpn',
          amneziaWg: preference == 'amneziawg',
        );
      final app = await connected(c);
      await app.runCompleteDiagnostic();
      // Without automatic sending, only the user sends it.
      expect(c.server.reports, isEmpty);
      expect(app.canSendCompleteDiagnostic, isTrue);
      await app.sendCompleteDiagnostic();
      expect(app.diagnosticDeliveryCode, isNull);
      expect(c.server.reports, hasLength(1));

      final body = c.server.reports.single;
      final report = _accepted(body);
      expect(report['report_type'], 'full');
      expect(report['protocol'], named);
      expect(report['state'], 'connected');
      expect(report['environment'], {
        'architecture': 'x64',
        'os_family': 'linux',
        'os_major': 13,
      });
      expect(
        _checks(report),
        allOf(
          containsPair('service_availability', 'passed'),
          containsPair('tunnel_connection', 'passed'),
          containsPair('kill_switch', 'passed'),
          containsPair('api_reachability', 'passed'),
        ),
      );
      expect(report['snapshot'], containsPair('kill_switch_verified', true));
      for (final private in [
        'amneziawg',
        'stealth',
        'debian',
        'synthetic',
        'dev_1',
        'alpha',
        '192.0.2',
        '6.12.0',
        state.path.replaceAll(r'\', '/'),
      ]) {
        expect(body.toLowerCase(), isNot(contains(private)));
      }
      // Received: it does not stay on this computer.
      expect(keepsReports(), isFalse);
    });
  }

  test('a service that does not run still gives a report', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    c.service.down = true;
    await app.runCompleteDiagnostic();
    c.service.down = false;
    await app.sendCompleteDiagnostic();
    final report = _accepted(c.server.reports.single);
    expect(
      report['checks'],
      anyElement(
        equals({
          'id': 'service_availability',
          'result': 'unknown',
          'code': 'broker_unavailable',
        }),
      ),
    );
  });

  test('failures are sent alone, under their own code, once allowed', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.service.withoutPreparation = true;
    final app = await c.openWindow();

    Future<void> fail(String code) async {
      c.service.failures['connect'] = code;
      await app.quickConnect();
      await settle();
      await app.disconnectVpn();
      await settle();
    }

    await fail('clock_unsynchronized');
    await Future<void>.delayed(const Duration(milliseconds: 2300));
    expect(c.server.reports, isEmpty, reason: 'not allowed yet');

    expect(await app.setDiagnosticAutomaticConsent(true), isTrue);
    const reported = [
      'connection_misplaced',
      'internal_error',
      'openvpn_client_certificate_rejected',
      'wireguard_dns_configuration_failed',
    ];
    // Another client or another account decided otherwise: no fault.
    const ordinary = [
      'boot_connection_superseded',
      'device_changed',
      'nothing_to_resume',
      'operation_cancelled',
      'runtime_owned_by_another_user',
      'service_stopping',
    ];
    for (final code in [...reported, ...ordinary]) {
      await fail(code);
    }
    await eventually(() => c.server.reports.length >= reported.length);
    await settle();
    final codes = <Object?>{};
    for (final body in c.server.reports) {
      final report = _accepted(body);
      expect(report['report_type'], 'simple');
      expect(report['consent'], {
        'mode': 'automatic_opt_in',
        'notice_version': 1,
      });
      expect(report['environment'], {
        'architecture': 'x64',
        'os_family': 'linux',
      });
      codes.add((report['error'] as Map)['code']);
    }
    expect(codes, reported.toSet());
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a report the API could not take waits on this computer', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.server.refusesReports = const ApiException(
      statusCode: 429,
      observedHttpStatus: 429,
      errorCode: 'diagnostic_quota_exceeded',
      retryAfterSeconds: 3600,
    );
    final app = await c.openWindow();
    await app.runCompleteDiagnostic();
    await app.sendCompleteDiagnostic();
    expect(c.server.reports, hasLength(1));
    expect(app.diagnosticDeliveries.single.pending, isTrue);
    expect(queue().readAsStringSync(), isNot(contains('synthetic-session')));
    await close(c, app);

    // The next window sends the same one, once the delay is over.
    c.server.refusesReports = null;
    c.now = c.now.add(const Duration(minutes: 59));
    final next = await c.openWindow();
    await eventually(() => next.diagnosticDeliveries.isNotEmpty);
    expect(c.server.reports, hasLength(1));
    await close(c, next);
    c.now = c.now.add(const Duration(minutes: 2));
    final last = await c.openWindow();
    await eventually(() => c.server.reports.length == 2);
    expect(c.server.reports.toSet(), hasLength(1));
    await eventually(() => !last.diagnostics.isSending);
    expect(last.diagnosticDeliveries.single.pending, isFalse);
    await close(c, last);
    expect(keepsReports(), isFalse);
  });

  test('signing out leaves no report behind', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    c.server.refusesReports = unanswered;
    final app = await c.openWindow();
    expect(await app.setDiagnosticAutomaticConsent(true), isTrue);
    await app.runCompleteDiagnostic();
    expect(keepsReports(), isTrue);
    await app.signOut();
    await eventually(() => !queue().existsSync());
  });

  test('a report never leaves with the session of another account', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    await app.runCompleteDiagnostic();
    // `fuzevpn login` stored another session, and /me does not say whose.
    c.service.records['access_token'] = 'session-of-someone';
    c.server.accountUnavailable = true;
    await app.sendCompleteDiagnostic();
    await settle();
    expect(c.server.reports, isEmpty);
    expect(app.diagnosticDeliveries.single.pending, isTrue);
    expect(app.diagnosticDeliveryCode, 'diagnostic_account_changed');

    // It was this account: the report still goes.
    c.server.accountUnavailable = false;
    c.now = c.now.add(const Duration(minutes: 1));
    await app.retryDiagnostic(app.diagnosticDeliveries.single.id);
    await eventually(() => c.server.reports.length == 1);
  });

  for (final open in [true, false]) {
    test('`fuzevpn logout` erases the queue, window open=$open', () async {
      final c = LinuxComputer()..enrolled('dev_1');
      c.server.refusesReports = unanswered;
      var app = await c.openWindow();
      expect(await app.setDiagnosticAutomaticConsent(true), isTrue);
      await app.runCompleteDiagnostic();
      await eventually(() => !app.diagnostics.isSending);
      expect(keepsReports(), isTrue);
      if (!open) await close(c, app);
      c.service.records.remove('access_token');
      if (open) {
        // Its next use of the session finds none.
        c.now = c.now.add(const Duration(minutes: 1));
        await app.retryDiagnostic(app.diagnosticDeliveries.single.id);
      } else {
        app = await c.openWindow();
      }
      await eventually(() => app.profile == null && !queue().existsSync());
    });
  }

  test('a saved session that cannot be read erases nothing', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    expect(await app.setDiagnosticAutomaticConsent(true), isTrue);
    await close(c, app);
    c.service.storeFailures['access_token'] = 'storage_unavailable';
    final next = await c.openWindow();
    await close(c, next);
    expect(queue().existsSync(), isTrue);
  });

  test('a sign-out that fails leaves the reports usable', () async {
    final c = LinuxComputer()..enrolled('dev_1');
    final app = await c.openWindow();
    for (final action in ['delete', 'write', 'compareAndSet']) {
      c.service.storeFailures['$action access_token'] = 'storage_unavailable';
    }
    await app.signOut();
    expect(app.profile, isNotNull);
    c.service.storeFailures.clear();
    expect(app.diagnostics.hasSession, isTrue);
    expect(await app.setDiagnosticAutomaticConsent(true), isTrue);
  });

  test('with the switch off, nothing is kept nor sent', () async {
    PlatformFeatures.debugLinuxDiagnosticReportsOverride = false;
    expect(PlatformFeatures.diagnosticReports, isFalse);
    final c = LinuxComputer()..enrolled('dev_1');
    c.service
      ..withoutPreparation = true
      ..failures['connect'] = 'internal_error';
    final app = await c.openWindow();
    expect(app.diagnostics.hasSession, isFalse);
    expect(await app.setDiagnosticAutomaticConsent(true), isFalse);
    await app.quickConnect();
    await settle();
    await app.runCompleteDiagnostic();
    await app.sendCompleteDiagnostic();
    await Future<void>.delayed(const Duration(milliseconds: 2300));
    expect(c.server.reports, isEmpty);
    expect(queue().existsSync(), isFalse);
  });

  group('the state of the service', () {
    final now = DateTime.utc(2026, 12, 29, 12);
    Map<String, Object?> read(
      Map<String, Object?> status, {
      Map<String, Object?> facts = const {},
    }) {
      final snapshot = linuxDiagnosticSnapshot({
        ...facts,
        'status': {'protection': null, 'tunnel': null, ...status},
      }, now: now);
      // Everything but what stays in the window must be a report.
      final report = {
        'schema_version': 1,
        'report_id': 'a1000000-0000-4000-8000-000000000001',
        'report_type': 'full',
        'platform': 'linux',
        'app_version': '1.0.7',
        'created_at': '2026-12-29T12:00:00.000Z',
        'consent': {'mode': 'manual', 'notice_version': 1},
        'state': 'unknown',
        'occurrences': 1,
        'truncated': false,
        'dropped_events': 0,
        ...snapshot,
      }..remove('runtime');
      expect(contractRefusals(report), isEmpty);
      return snapshot;
    }

    const protection = {
      'protocol': 'wireguard',
      'phase': 'tunnel',
      'enforced': true,
      'killSwitch': true,
      'ownedByAnotherUser': false,
    };

    test('without a VPN, nothing is wrong and nothing is to clean', () {
      final snapshot = read(
        {'stopped': true},
        facts: {'firewallTablePresent': false},
      );
      expect(_checks(snapshot), {
        'service_availability': 'passed',
        'kill_switch': 'skipped',
        'tunnel_connection': 'skipped',
        'cleanup': 'passed',
      });
      expect(snapshot['runtime'], {
        'presence': 'present',
        'owned_by_another_user': false,
        'cleanup_eligible': false,
      });
    });

    test('a connected tunnel gives its counters and its age', () {
      final snapshot = read(
        {
          'protection': {...protection, 'protocol': 'openvpn'},
          'tunnel': {
            'protocol': 'openvpn',
            'connected': true,
            'traffic': {'received': 2048, 'sent': 1024},
            'connectedSince': '2026-12-29T11:59:00Z',
          },
        },
        facts: {'dnsMode': 'resolved'},
      );
      expect(
        snapshot['snapshot'],
        allOf(
          containsPair('bytes_received', 2048),
          containsPair('bytes_sent', 1024),
          containsPair('connection_duration_ms', 60000),
          containsPair('traffic_blocked', false),
          containsPair('phase', 'completed'),
        ),
      );
      expect(_checks(snapshot).values.toSet(), {'passed', 'skipped'});
      expect(snapshot['runtime'], containsPair('protocol', 'openvpn'));
    });

    test('each fault is a failed check', () {
      for (final (tunnel, failed, phase) in [
        ({'reason': 'serverSilent'}, {'handshake'}, 'handshake'),
        (
          {'reason': 'interfaceLost'},
          {'tunnel_configuration'},
          'postconditions',
        ),
        (
          {'reason': 'interfaceLost', 'detoured': true},
          {'routing'},
          'postconditions',
        ),
        ({'reason': 'connecting'}, <String>{}, 'tunnel_start'),
        ({'reason': 'replaced'}, <String>{}, 'unknown'),
      ]) {
        final snapshot = read({
          'protection': protection,
          'tunnel': {
            'protocol': 'wireguard',
            'transport': 'direct',
            'connected': false,
            ...tunnel,
          },
        });
        final checks = _checks(snapshot);
        expect(
          {
            for (final check in checks.entries)
              if (check.value == 'failed') check.key,
          },
          {'tunnel_connection', ...failed},
        );
        expect(
          snapshot['snapshot'],
          allOf(
            containsPair('phase', phase),
            containsPair('traffic_blocked', true),
          ),
        );
      }
    });

    test('what a failed attempt left can be cleaned', () {
      for (final status in [
        {'protection': protection},
        {'releasePending': true},
        {'resolverPending': true},
      ]) {
        final snapshot = read(status);
        expect(snapshot['runtime'], containsPair('cleanup_eligible', true));
        expect(_checks(snapshot), containsPair('cleanup', 'failed'));
        expect(snapshot['snapshot'], containsPair('cleanup_state', 'pending'));
      }
      // The Kill Switch holds the traffic of a tunnel that was lost, whether
      // the service brings it back by itself or not.
      for (final reconnecting in [true, false]) {
        final snapshot = read({
          'protection': protection,
          'reconnecting': reconnecting,
          'connectionLost': true,
        });
        expect(snapshot['runtime'], containsPair('cleanup_eligible', false));
        expect(_checks(snapshot), containsPair('cleanup', 'skipped'));
        expect(_checks(snapshot), containsPair('tunnel_connection', 'failed'));
      }
    });

    test('a firewall that is not in place is a failure', () {
      expect(
        read({
          'protection': {...protection, 'killSwitch': false, 'enforced': false},
        })['checks'],
        anyElement(
          equals({
            'id': 'kill_switch',
            'result': 'failed',
            'code': 'network_protection_failed',
          }),
        ),
      );
      expect(
        _checks(
          read({
            'protection': {...protection, 'killSwitch': false},
          }),
        ),
        containsPair('kill_switch', 'skipped'),
      );
    });

    test('the VPN of another account stays its own', () {
      final snapshot = read({
        'protection': {...protection, 'ownedByAnotherUser': true},
        'tunnel': {
          'protocol': 'wireguard',
          'connected': true,
          'transport': 'direct',
        },
      });
      expect(_checks(snapshot), {
        'service_availability': 'passed',
        'kill_switch': 'passed',
        'tunnel_connection': 'skipped',
        'permissions': 'failed',
      });
      expect(snapshot['runtime'], {
        'presence': 'present',
        'owned_by_another_user': true,
        'cleanup_eligible': false,
      });
    });

    test('a version a report cannot hold is left out', () {
      for (final (version, environment) in [
        ('24.04', {'os_major': 24}),
        ('15.6', {'os_major': 15}),
        ('20261228', null),
        ('rolling', null),
        ('', null),
      ]) {
        expect(
          read(
            const {},
            facts: {
              'os': {'version_id': version},
            },
          )['environment'],
          environment,
        );
      }
      expect(
        () => linuxDiagnosticSnapshot(const {}, now: now),
        throwsFormatException,
      );
    });
  });
}
