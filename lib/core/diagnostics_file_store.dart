// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'diagnostic_log.dart';
import 'diagnostics_models.dart';
import 'diagnostics_store.dart';

/// The queue of diagnostic reports on Linux: one JSON file beside the
/// diagnostic log, private to the Unix account (folder 0700, file 0600).
///
/// It follows the rules of the Windows store: at most ten reports kept 24
/// hours, an hourly budget of sends that a restart does not reset, one
/// FuzeVPN account at a time. It never holds the session token, and the file
/// goes away with the last thing it has to remember.
///
/// The window has a single instance per session, and each operation reads the
/// file again: there is no lock between two sessions of the same account. The
/// API answers a report sent twice as already received.
class DiagnosticsFileStore implements DiagnosticsStore {
  DiagnosticsFileStore({String? path, DateTime Function()? now})
    : _givenPath = path,
      _now = now ?? DateTime.now;

  static const _maximumReports = 10;
  static const _maximumReportBytes = 2 * 1024 * 1024;
  static const _maximumQueueBytes = 20 * 1024 * 1024;
  // The bodies are JSON text inside JSON: at worst each byte is escaped.
  static const _maximumFileBytes = 2 * _maximumQueueBytes + 1024 * 1024;

  final String? _givenPath;
  final DateTime Function() _now;

  String? _account;
  int _generation = 0;
  // Changes with each session and each erasure: what was asked before is
  // then worth nothing.
  int _revision = 0;
  Future<void> _last = Future.value();

  static const _stale = DiagnosticsFailure('diagnostics_stale_session');
  static const _storageFailed = DiagnosticsFailure(
    'diagnostics_storage_failed',
  );
  static const _invalid = DiagnosticsFailure('invalid_argument');

  @override
  Future<void> bindSession({
    required String? accountId,
    required int generation,
    bool purgePrevious = false,
  }) async {
    if (generation <= _generation) throw _stale;
    if (accountId != null &&
        (accountId.isEmpty || utf8.encode(accountId).length > 128)) {
      throw _invalid;
    }
    _generation = generation;
    _account = accountId;
    final revision = ++_revision;
    await _serially((path) async {
      var queue = await _load(path, erasing: purgePrevious);
      final now = _milliseconds;
      var changed = queue.purge(now);
      if (purgePrevious) {
        // Carried out even if another session was bound meanwhile.
        queue = _Queue();
        await _save(path, queue);
        changed = false;
      }
      if (revision != _revision) throw _stale;
      if (accountId != null && queue.account != accountId) {
        // Nothing of the former account is left to the next one.
        changed = queue.account != null;
        queue = _Queue(account: accountId, lastSeen: now);
      }
      if (changed) await _save(path, queue);
    });
  }

  @override
  Future<DiagnosticsStoreState> readState(int generation) => _operation(
    generation,
    (queue, _) => DiagnosticsStoreState.fromMap(queue.toState()),
    writes: false,
  );

  @override
  Future<void> setConsent({required int generation, required bool enabled}) =>
      _operation(generation, (queue, _) {
        queue.automaticConsent = enabled;
        if (!enabled) queue.reports.removeWhere((report) => !report.manual);
      });

  @override
  Future<void> enqueue({
    required int generation,
    required FrozenDiagnosticReport report,
  }) => _operation(generation, (queue, now) {
    if (report.bytes.isEmpty || report.bytes.length > _maximumReportBytes) {
      throw _invalid;
    }
    final createdAt = report.createdAt.millisecondsSinceEpoch;
    final entry = _Entry(
      id: report.reportId,
      body: utf8.decode(report.bytes),
      size: report.bytes.length,
      createdAt: createdAt,
      expiresAt: createdAt + _Queue.retention,
      manual: report.manual,
    );
    queue.checkClock(now);
    if (entry.expiresAt <= now || createdAt > now + _Queue.clockTolerance) {
      throw const DiagnosticsFailure('diagnostics_expired');
    }
    if (!entry.manual && !queue.automaticConsent) {
      throw const DiagnosticsFailure('diagnostic_consent_required');
    }
    final known = queue.reports.where((it) => it.id == entry.id).firstOrNull;
    if (known != null) {
      if (known.body == entry.body && known.manual == entry.manual) return;
      throw const DiagnosticsFailure('diagnostic_conflict');
    }
    // The evictions go with the admission: a queue full of manual reports
    // keeps all it has.
    final kept = [...queue.reports, entry];
    while (kept.length > _maximumReports ||
        kept.fold(0, (size, it) => size + it.size) > _maximumQueueBytes) {
      final oldest = kept
          .where((it) => !it.manual && !identical(it, entry))
          .fold<_Entry?>(
            null,
            (a, b) => a == null || b.createdAt < a.createdAt ? b : a,
          );
      if (!entry.manual || oldest == null) {
        throw const DiagnosticsFailure('diagnostic_queue_full');
      }
      kept.remove(oldest);
    }
    queue.reports = kept;
  });

  @override
  Future<void> markAttempt({
    required int generation,
    required String reportId,
    required DateTime at,
    required bool automatic,
  }) => _operation(generation, (queue, now) {
    queue.checkClock(now);
    const limited = DiagnosticsFailure('diagnostic_rate_limited');
    if (queue.retryAfterUntil > now) throw limited;
    final report = queue.find(reportId);
    // The delay of the report itself paces automatic sends only. Those of
    // the account also bind an explicit request.
    if (report.pausedForAuth ||
        report.terminalCode != null ||
        automatic && (report.nextAttemptAt ?? 0) > now) {
      throw const DiagnosticsFailure('diagnostic_not_ready');
    }
    if (automatic &&
        (!report.manual && !queue.automaticConsent ||
            report.automaticAttempts >= 5)) {
      throw const DiagnosticsFailure('diagnostic_consent_required');
    }
    if (queue.attempts.length >= 20 ||
        automatic && queue.attempts.where((it) => it.automatic).length >= 10 ||
        report.attempts >= 100) {
      throw limited;
    }
    report.attempts++;
    if (automatic) report.automaticAttempts++;
    queue.attempts.add((at: now, automatic: automatic));
  });

  @override
  Future<void> updateReport({
    required int generation,
    required String reportId,
    DateTime? nextAttemptAt,
    DateTime? accountRetryAfter,
    bool pausedForAuth = false,
    String? terminalCode,
  }) => _operation(generation, (queue, _) {
    if (terminalCode != null && !_Queue.isCode(terminalCode)) throw _invalid;
    final report = queue.find(reportId);
    final retryAfter = accountRetryAfter?.millisecondsSinceEpoch ?? 0;
    if (retryAfter > queue.retryAfterUntil) queue.retryAfterUntil = retryAfter;
    report
      ..nextAttemptAt = nextAttemptAt?.millisecondsSinceEpoch
      ..pausedForAuth = pausedForAuth
      ..terminalCode = terminalCode;
  });

  @override
  Future<void> remove({required int generation, required String reportId}) =>
      _operation(
        generation,
        (queue, _) => queue.reports.removeWhere((it) => it.id == reportId),
      );

  @override
  Future<void> clear({
    required int generation,
    bool revokeConsent = true,
  }) async {
    final account = _account;
    if (account == null || generation != _generation) throw _stale;
    _revision++;
    await _serially((path) async {
      final queue = await _load(path, erasing: true);
      queue.purge(_milliseconds);
      if (queue.account == account) {
        queue.reports.clear();
        if (revokeConsent) queue.automaticConsent = false;
      }
      await _save(path, queue);
    });
  }

  /// Removes the reports past their retention, without any session: the last
  /// one may have ended with the account signed out.
  Future<void> purgeExpired() => _serially((path) async {
    final queue = await _load(path, erasing: true);
    if (queue.purge(_milliseconds)) await _save(path, queue);
  });

  Future<T> _operation<T>(
    int generation,
    T Function(_Queue queue, int now) change, {
    bool writes = true,
  }) async {
    final account = _account;
    final revision = _revision;
    if (account == null || generation != _generation) throw _stale;
    return _serially((path) async {
      void check() {
        if (revision != _revision) throw _stale;
      }

      check();
      var queue = await _load(path);
      final now = _milliseconds;
      final purged = queue.purge(now);
      if (queue.account == null) {
        queue = _Queue(account: account, lastSeen: now);
      }
      if (queue.account != account) throw _stale;
      final T result;
      try {
        result = change(queue, now);
      } on DiagnosticsFailure {
        // The refusal changed nothing, but what expired must still go.
        if (purged) await _save(path, queue);
        rethrow;
      }
      check();
      if (writes || purged) await _save(path, queue);
      return result;
    });
  }

  int get _milliseconds => _now().toUtc().millisecondsSinceEpoch;

  /// Runs [work] after everything asked before it.
  Future<T> _serially<T>(Future<T> Function(String path) work) {
    final result = _last.then((_) async {
      final log = DiagnosticLog.filePath;
      final path =
          _givenPath ??
          (log == null
              ? throw _storageFailed
              : '${File(log).parent.path}/diagnostic-reports.json');
      try {
        return await work(path);
      } on FileSystemException {
        throw _storageFailed;
      } on FormatException {
        throw _storageFailed;
      }
    });
    _last = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  /// An unreadable file is only given up by an erasure: anything else would
  /// read a lost refusal to send reports as if none had been given.
  Future<_Queue> _load(String path, {bool erasing = false}) async {
    switch (await FileSystemEntity.type(path, followLinks: false)) {
      case FileSystemEntityType.notFound:
        return _Queue();
      case FileSystemEntityType.file:
        break;
      default:
        throw _storageFailed;
    }
    final file = File(path);
    try {
      if (await file.length() > _maximumFileBytes) {
        throw const FormatException('Invalid diagnostic queue size.');
      }
      return _Queue.fromJson(jsonDecode(await file.readAsString()));
    } on FormatException {
      if (!erasing) rethrow;
      await file.delete();
      return _Queue();
    } on FileSystemException catch (error) {
      // readAsString reports bytes that are not UTF-8 this way.
      if (!erasing || error.osError != null) rethrow;
      await file.delete();
      return _Queue();
    }
  }

  Future<void> _save(String path, _Queue queue) async {
    final file = File(path);
    // Left by a write that a full disk or a kill interrupted.
    final draft = File('$path.new');
    if (await draft.exists()) await draft.delete();
    if (queue.isEmpty) {
      if (await file.exists()) await file.delete();
      return;
    }
    await file.parent.create(recursive: true);
    await draft.create(exclusive: true);
    if (Platform.isLinux) {
      await DiagnosticLog.restrictMode(file.parent.path, '700');
      await DiagnosticLog.restrictMode(draft.path, '600');
    }
    await draft.writeAsString(jsonEncode(queue.toJson()), flush: true);
    await draft.rename(path);
  }
}

class _Entry {
  _Entry({
    required this.id,
    required this.body,
    this._size,
    required this.createdAt,
    required this.expiresAt,
    required this.manual,
    this.attempts = 0,
    this.automaticAttempts = 0,
    this.nextAttemptAt,
    this.pausedForAuth = false,
    this.terminalCode,
  });

  final String id;

  /// The exact JSON the report was frozen as.
  final String body;

  // Only admission needs the byte count. Reads validate the body through
  // toState(), and metadata changes need no UTF-8 conversion at all.
  int? _size;
  int get size => _size ??= utf8.encode(body).length;

  final int createdAt;
  final int expiresAt;
  final bool manual;
  int attempts;
  int automaticAttempts;
  int? nextAttemptAt;
  bool pausedForAuth;
  String? terminalCode;

  Map<String, Object?> toMap() => {
    'report_id': id,
    'created_at': createdAt,
    'expires_at': expiresAt,
    'manual': manual,
    'attempts': attempts,
    'automatic_attempts': automaticAttempts,
    'next_attempt_at': nextAttemptAt,
    'paused_for_auth': pausedForAuth,
    'terminal_code': terminalCode,
  };
}

/// Times are milliseconds since the epoch, 0 when there is none.
class _Queue {
  _Queue({this.account, this.lastSeen = 0});

  static const retention = 24 * hour;
  static const clockTolerance = 5 * 60 * 1000;
  static const hour = 60 * 60 * 1000;

  String? account;
  bool automaticConsent = false;
  int lastSeen;
  int retryAfterUntil = 0;
  List<_Entry> reports = [];
  final attempts = <({int at, bool automatic})>[];

  bool get isEmpty =>
      !automaticConsent &&
      reports.isEmpty &&
      attempts.isEmpty &&
      retryAfterUntil == 0;

  static bool isCode(String value) =>
      RegExp(r'^[a-z0-9_]{1,128}$').hasMatch(value);

  _Entry find(String id) =>
      reports.where((it) => it.id == id).firstOrNull ??
      (throw const DiagnosticsFailure('diagnostic_not_found'));

  void checkClock(int now) {
    if (now + clockTolerance < lastSeen) {
      throw const DiagnosticsFailure('diagnostics_storage_failed');
    }
  }

  /// Removes what expired; whether anything must be written.
  bool purge(int now) {
    var changed = false;
    if (now + clockTolerance < lastSeen) {
      // The clock went back: the age of the reports is not known any more,
      // nor that of the consent. The delay left by the server and the hourly
      // budget apply from now on.
      changed = true;
      reports.clear();
      automaticConsent = false;
      if (retryAfterUntil != 0) {
        final left = retryAfterUntil - lastSeen;
        retryAfterUntil = now + (left < 0 ? 0 : left);
      }
      for (var i = 0; i < attempts.length; i++) {
        final attempt = attempts[i];
        if (attempt.at > now) {
          attempts[i] = (at: now, automatic: attempt.automatic);
        }
      }
      lastSeen = now;
    } else {
      final before = reports.length;
      reports.removeWhere((report) => now >= report.expiresAt);
      changed = reports.length != before;
    }
    if (retryAfterUntil != 0 && now >= retryAfterUntil) {
      retryAfterUntil = 0;
      changed = true;
    }
    final before = attempts.length;
    attempts.removeWhere((attempt) => attempt.at <= now - hour);
    changed |= attempts.length != before;
    if (now > lastSeen) {
      // Written once an hour even when nothing expired, or a later clock
      // going back would be compared with the last write only.
      changed |= now - lastSeen >= hour && !isEmpty;
      lastSeen = now;
    }
    return changed;
  }

  Map<Object?, Object?> toState() => {
    'automatic_consent': automaticConsent,
    'notice_version': 1,
    'retry_after_until': retryAfterUntil == 0 ? null : retryAfterUntil,
    'reports': [
      for (final report in reports)
        {...report.toMap(), 'body': utf8.encode(report.body)},
    ],
    'rate_attempts': _attemptMaps,
  };

  List<Map<String, Object?>> get _attemptMaps => [
    for (final attempt in attempts)
      {'at': attempt.at, 'automatic': attempt.automatic},
  ];

  Map<String, Object?> toJson() => {
    'version': 1,
    'notice_version': 1,
    'account': account,
    'automatic_consent': automaticConsent,
    'last_seen': lastSeen,
    'retry_after_until': retryAfterUntil,
    'reports': [
      for (final report in reports) {...report.toMap(), 'body': report.body},
    ],
    'rate_attempts': _attemptMaps,
  };

  factory _Queue.fromJson(Object? json) {
    if (json case {
      'version': 1,
      'notice_version': 1,
      'account': final String account,
      'automatic_consent': final bool automaticConsent,
      'last_seen': final int lastSeen,
      'retry_after_until': final int retryAfterUntil,
      'reports': final List<Object?> reports,
      'rate_attempts': final List<Object?> attempts,
    } when account.isNotEmpty) {
      final queue = _Queue(account: account, lastSeen: lastSeen)
        ..automaticConsent = automaticConsent
        ..retryAfterUntil = retryAfterUntil;
      for (final item in reports) {
        if (item case {
          'report_id': final String id,
          'body': final String body,
          'created_at': final int createdAt,
          'expires_at': final int expiresAt,
          'manual': final bool manual,
          'attempts': final int attempts,
          'automatic_attempts': final int automaticAttempts,
          'next_attempt_at': final int? nextAttemptAt,
          'paused_for_auth': final bool pausedForAuth,
          'terminal_code': final String? terminalCode,
        }) {
          queue.reports.add(
            _Entry(
              id: id,
              body: body,
              createdAt: createdAt,
              expiresAt: expiresAt,
              manual: manual,
              attempts: attempts,
              automaticAttempts: automaticAttempts,
              nextAttemptAt: nextAttemptAt,
              pausedForAuth: pausedForAuth,
              terminalCode: terminalCode,
            ),
          );
        } else {
          throw const FormatException('Invalid diagnostic queue entry.');
        }
      }
      for (final item in attempts) {
        if (item case {'at': final int at, 'automatic': final bool automatic}) {
          queue.attempts.add((at: at, automatic: automatic));
        } else {
          throw const FormatException('Invalid diagnostic queue attempt.');
        }
      }
      return queue;
    }
    throw const FormatException('Invalid diagnostic queue.');
  }
}
