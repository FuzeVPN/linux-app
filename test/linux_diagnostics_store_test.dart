// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/diagnostics_file_store.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

Matcher _fails(String code) =>
    throwsA(isA<DiagnosticsFailure>().having((it) => it.code, 'code', code));

void main() {
  late Directory folder;
  late File file;
  late DateTime now;
  late DiagnosticsFileStore store;
  var generation = 0;

  DiagnosticsFileStore open() =>
      DiagnosticsFileStore(path: file.path, now: () => now);

  setUp(() async {
    PlatformFeatures.debugLinuxOverride = true;
    folder = Directory.systemTemp.createTempSync('fuzevpn-test-queue-');
    file = File('${folder.path}/state/diagnostic-reports.json');
    now = DateTime.utc(2026, 12, 29, 12);
    generation = 1;
    store = open();
    await store.bindSession(accountId: 'usr_a', generation: generation);
  });
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
    folder.deleteSync(recursive: true);
  });

  FrozenDiagnosticReport report({bool manual = true, int padding = 0}) =>
      FrozenDiagnosticReport.create(
        appVersion: '1.0.7',
        createdAt: now,
        manual: manual,
        full: manual,
        state: 'error',
        error: DiagnosticError(code: 'tunnel_failure'),
        events: [
          for (var i = 0; i < padding; i++)
            DiagnosticEvent(
              stage: 'startup',
              event: 'begin',
            ).toJson(offsetMs: i),
        ],
      );
  Future<void> add(FrozenDiagnosticReport it) =>
      store.enqueue(generation: generation, report: it);
  Future<List<String>> kept() async => [
    for (final it in (await store.readState(generation)).reports) it.reportId,
  ];
  Future<void> attempt(FrozenDiagnosticReport it, {bool automatic = false}) =>
      store.markAttempt(
        generation: generation,
        reportId: it.reportId,
        at: now,
        automatic: automatic,
      );

  test('a report and the choice survive the window, exactly', () async {
    final sent = report();
    await store.setConsent(generation: generation, enabled: true);
    await add(sent);
    await attempt(sent);
    store = open();
    await store.bindSession(accountId: 'usr_a', generation: ++generation);
    final state = await store.readState(generation);
    expect(state.automaticConsent, isTrue);
    expect(state.reports.single.report.bytes, sent.bytes);
    expect(state.reports.single.attempts, 1);
    expect(state.rateAttempts.single.at, now);
  });

  test('nothing to remember, no file', () async {
    expect((await store.readState(generation)).reports, isEmpty);
    expect(file.parent.existsSync(), isFalse);
    final sent = report();
    await add(sent);
    expect(file.existsSync(), isTrue);
    await store.remove(generation: generation, reportId: sent.reportId);
    expect(file.parent.listSync(), isEmpty);
  });

  test('the file and its folder belong to this account alone', () async {
    await add(report());
    expect(file.statSync().modeString(), 'rw-------');
    expect(file.parent.statSync().modeString(), 'rwx------');
  }, skip: !Platform.isLinux);

  test('a link in place of the file is refused', () async {
    file.parent.createSync(recursive: true);
    final target = File('${folder.path}/elsewhere')..writeAsStringSync('{}');
    Link(file.path).createSync(target.path);
    await expectLater(
      store.readState(generation),
      _fails('diagnostics_storage_failed'),
    );
    await expectLater(add(report()), _fails('diagnostics_storage_failed'));
    expect(target.readAsStringSync(), '{}');
  }, skip: !Platform.isLinux);

  test('another account finds nothing of the former one', () async {
    await store.setConsent(generation: generation, enabled: true);
    await add(report());
    await store.bindSession(accountId: 'usr_b', generation: ++generation);
    final state = await store.readState(generation);
    expect(state.automaticConsent, isFalse);
    expect(state.reports, isEmpty);
    expect(file.existsSync(), isFalse);
  });

  test(
    'a session that ended keeps the reports, a sign-out erases them',
    () async {
      final sent = report();
      await add(sent);
      await store.bindSession(accountId: null, generation: ++generation);
      await expectLater(kept(), _fails('diagnostics_stale_session'));
      await store.bindSession(accountId: 'usr_a', generation: ++generation);
      expect(await kept(), [sent.reportId]);
      await store.bindSession(
        accountId: null,
        generation: ++generation,
        purgePrevious: true,
      );
      expect(file.existsSync(), isFalse);
    },
  );

  test('an erasure takes the draft of an interrupted write too', () async {
    final draft = File('${file.path}.new');
    for (final kept in [true, false]) {
      if (kept) await add(report());
      draft.parent.createSync(recursive: true);
      draft.writeAsStringSync('interrupted');
      await store.bindSession(
        accountId: null,
        generation: ++generation,
        purgePrevious: true,
      );
      expect(file.parent.listSync(), isEmpty, reason: 'kept=$kept');
      await store.bindSession(accountId: 'usr_a', generation: ++generation);
    }
  });

  test('a former session can neither write nor read', () async {
    final former = generation;
    final late = store.setConsent(generation: former, enabled: true);
    final bound = store.bindSession(
      accountId: 'usr_b',
      generation: ++generation,
    );
    await expectLater(late, _fails('diagnostics_stale_session'));
    await bound;
    await expectLater(
      store.readState(former),
      _fails('diagnostics_stale_session'),
    );
    await expectLater(
      store.bindSession(accountId: 'usr_a', generation: former),
      _fails('diagnostics_stale_session'),
    );
    expect((await store.readState(generation)).automaticConsent, isFalse);
  });

  test('an automatic report needs the choice, and goes with it', () async {
    final automatic = report(manual: false), manual = report();
    await expectLater(add(automatic), _fails('diagnostic_consent_required'));
    await store.setConsent(generation: generation, enabled: true);
    await add(automatic);
    await add(manual);
    await store.setConsent(generation: generation, enabled: false);
    expect(await kept(), [manual.reportId]);
  });

  test('the same report twice is one, another content is refused', () async {
    final sent = report();
    await add(sent);
    await add(sent);
    expect(await kept(), hasLength(1));
    final other = FrozenDiagnosticReport.create(
      appVersion: '1.0.8',
      createdAt: now,
      manual: true,
      full: true,
      state: 'error',
      reportId: sent.reportId,
    );
    await expectLater(add(other), _fails('diagnostic_conflict'));
  });

  test(
    'ten reports at most, and a manual one takes an automatic place',
    () async {
      await store.setConsent(generation: generation, enabled: true);
      final oldest = report(manual: false);
      await add(oldest);
      for (var i = 0; i < 9; i++) {
        now = now.add(const Duration(seconds: 1));
        await add(report());
      }
      await expectLater(
        add(report(manual: false)),
        _fails('diagnostic_queue_full'),
      );
      expect(await kept(), contains(oldest.reportId));
      final last = report();
      await add(last);
      final reports = await kept();
      expect(reports, hasLength(10));
      expect(reports, isNot(contains(oldest.reportId)));
      await expectLater(add(report()), _fails('diagnostic_queue_full'));
      expect(await kept(), reports);
    },
  );

  test('a report leaves after a day, with or without a session', () async {
    await add(report());
    now = now.add(const Duration(hours: 23, minutes: 59));
    expect(await kept(), hasLength(1));
    now = now.add(const Duration(minutes: 1));
    expect(await kept(), isEmpty);
    expect(file.existsSync(), isFalse);

    await add(report());
    now = now.add(const Duration(hours: 24));
    await open().purgeExpired();
    expect(file.existsSync(), isFalse);
  });

  test('a new window does not get a new budget', () async {
    final sent = report();
    await add(sent);
    for (var i = 0; i < 20; i++) {
      await attempt(sent);
    }
    store = open();
    await store.bindSession(accountId: 'usr_a', generation: ++generation);
    await expectLater(attempt(sent), _fails('diagnostic_rate_limited'));
    now = now.add(const Duration(hours: 1));
    await attempt(sent);
  });

  test('automatic sends stop at five for a report, ten in an hour', () async {
    await store.setConsent(generation: generation, enabled: true);
    final reports = [for (var i = 0; i < 3; i++) report(manual: false)];
    for (final it in reports) {
      await add(it);
    }
    for (final it in reports.take(2)) {
      for (var i = 0; i < 5; i++) {
        await attempt(it, automatic: true);
      }
      await expectLater(
        attempt(it, automatic: true),
        _fails('diagnostic_consent_required'),
      );
    }
    await expectLater(
      attempt(reports.last, automatic: true),
      _fails('diagnostic_rate_limited'),
    );
    // An explicit request still goes.
    await attempt(reports.last);
  });

  test('the delay asked by the API holds every report', () async {
    final first = report(), second = report();
    await add(first);
    await add(second);
    await store.updateReport(
      generation: generation,
      reportId: first.reportId,
      nextAttemptAt: now.add(const Duration(hours: 1)),
      accountRetryAfter: now.add(const Duration(hours: 1)),
    );
    await expectLater(attempt(second), _fails('diagnostic_rate_limited'));
    now = now.add(const Duration(hours: 1));
    await attempt(second);
  });

  test('a paused or refused report is not sent again', () async {
    final sent = report();
    await add(sent);
    for (final (paused, code) in [
      (true, null),
      (false, 'invalid_diagnostic'),
    ]) {
      await store.updateReport(
        generation: generation,
        reportId: sent.reportId,
        pausedForAuth: paused,
        terminalCode: code,
      );
      await expectLater(attempt(sent), _fails('diagnostic_not_ready'));
    }
    await expectLater(attempt(report()), _fails('diagnostic_not_found'));
  });

  test('a clock that goes back withdraws the reports and the choice', () async {
    await store.setConsent(generation: generation, enabled: true);
    final sent = report();
    await add(sent);
    await attempt(sent);
    now = now.subtract(const Duration(minutes: 4));
    expect(await kept(), hasLength(1), reason: 'an ordinary correction');
    now = now.subtract(const Duration(days: 30));
    final state = await store.readState(generation);
    expect(state.reports, isEmpty);
    expect(state.automaticConsent, isFalse);
    // The budget is not given back.
    expect(state.rateAttempts, hasLength(1));
    await add(report());
    expect(await kept(), hasLength(1));
  });

  test('a damaged file is not read as an empty one', () async {
    file.parent.createSync(recursive: true);
    for (final damaged in ['', '{', '[]', '{"version":2}']) {
      file.writeAsStringSync(damaged);
      await expectLater(kept(), _fails('diagnostics_storage_failed'));
      expect(file.readAsStringSync(), damaged);
      await store.clear(generation: generation);
      expect(file.existsSync(), isFalse, reason: damaged);
      expect(await kept(), isEmpty);
    }
    file.writeAsBytesSync([0xff, 0xfe, 0x00]);
    await expectLater(kept(), _fails('diagnostics_storage_failed'));
    await store.clear(generation: generation);
    expect(await kept(), isEmpty);
  });

  test('large reports stay within the queue', () async {
    final large = report(padding: 2000);
    expect(large.bytes.length, greaterThan(100 * 1024));
    for (var i = 0; i < 10; i++) {
      await add(report(padding: 2000));
    }
    expect(await kept(), hasLength(10));
  });
}
