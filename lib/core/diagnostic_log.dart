// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:collection';
import 'dart:io';

import 'package:flutter/services.dart';

import 'diagnostics_models.dart';
import 'platform_features.dart';
import 'runtime_storage_diagnostics.dart';

/// Structured failure metadata only; implementations must never expose bodies,
/// credentials, addresses or arbitrary exception text through these fields.
abstract interface class DiagnosticFailureDetails {
  String get diagnosticFailureCode;
  int? get diagnosticWindowsError;
  int? get diagnosticHttpStatus;
}

/// Writes a small, local, secret-free execution trace for VPN operations.
///
/// Callers may provide only stable identifiers. Messages, API bodies, tunnel
/// configurations, addresses, keys, tokens and exception details are never
/// accepted by this API.
class DiagnosticLog {
  DiagnosticLog._();

  static const _maxBytes = 1024 * 1024;
  static final RegExp _safeIdentifier = RegExp(r'^[a-z0-9_.-]{1,80}$');
  static const _maxPendingLines = 256;
  static final _pending = Queue<String>();
  static final _recent = Queue<String>();
  static int _nextRequestId = 0;
  static Future<void>? _writer;
  static final _observers = <void Function(String, String, String?)>{};
  static const _networkProtectionStages = {
    'wfp_engine_open',
    'wfp_transaction_begin',
    'wfp_provider_add',
    'wfp_filter_enum_create',
    'wfp_filter_enum',
    'wfp_filter_enum_destroy',
    'wfp_filter_delete',
    'wfp_sublayer_delete',
    'wfp_provider_delete',
    'wfp_sublayer_add',
    'wfp_app_id',
    'wfp_filter_add',
    'wfp_transaction_commit',
  };

  static List<String> get recentLines => List.unmodifiable(_recent);

  static const tlsFailureReasons = <String>{
    'certificate_expired',
    'certificate_not_yet_valid',
    'certificate_hostname_mismatch',
    'certificate_issuer_missing',
    'certificate_self_signed',
    'certificate_revoked',
    'certificate_verify_failed',
    'protocol_rejected',
    'handshake_rejected',
    'peer_closed',
  };

  /// Dart puts BoringSSL's verification detail in OSError.message, separate
  /// from the generic HandshakeException.message. Inspect both in memory,
  /// returning only fixed references; neither source message is exported.
  static String? tlsFailureReason(TlsException error) {
    final detail = '${error.message} ${error.osError?.message ?? ''}'
        .toUpperCase();
    if (detail.contains('CERTIFICATE_VERIFY_FAILED')) {
      if (detail.contains('CERTIFICATE HAS EXPIRED')) {
        return 'certificate_expired';
      }
      if (detail.contains('CERTIFICATE IS NOT YET VALID')) {
        return 'certificate_not_yet_valid';
      }
      if (detail.contains('HOSTNAME MISMATCH') ||
          detail.contains('IP ADDRESS MISMATCH')) {
        return 'certificate_hostname_mismatch';
      }
      if (detail.contains('UNABLE TO GET LOCAL ISSUER CERTIFICATE') ||
          detail.contains('UNABLE TO GET ISSUER CERTIFICATE') ||
          detail.contains('UNABLE TO VERIFY THE FIRST CERTIFICATE')) {
        return 'certificate_issuer_missing';
      }
      if (detail.contains('SELF-SIGNED CERTIFICATE') ||
          detail.contains('SELF SIGNED CERTIFICATE')) {
        return 'certificate_self_signed';
      }
      if (detail.contains('CERTIFICATE REVOKED')) {
        return 'certificate_revoked';
      }
      return 'certificate_verify_failed';
    }
    if (detail.contains('WRONG_VERSION_NUMBER') ||
        detail.contains('UNSUPPORTED_PROTOCOL') ||
        detail.contains('ALERT_PROTOCOL_VERSION')) {
      return 'protocol_rejected';
    }
    if (detail.contains('HANDSHAKE_FAILURE')) return 'handshake_rejected';
    if (detail.contains('CONNECTION TERMINATED DURING HANDSHAKE')) {
      return 'peer_closed';
    }
    return null;
  }

  static int nextRequestId() {
    _nextRequestId = (_nextRequestId % 0x7ffffffe) + 1;
    return _nextRequestId;
  }

  /// Observers receive identifiers only. They must not perform synchronous I/O;
  /// a collector failure must never affect a VPN operation.
  static void Function() observe(
    void Function(String area, String event, String? code) observer,
  ) {
    _observers.add(observer);
    return () => _observers.remove(observer);
  }

  /// Where the tests write, instead of the log of the account running them.
  static String? debugDirectoryOverride;

  static String? get filePath {
    if (debugDirectoryOverride case final directory?) {
      return '$directory/diagnostic.log';
    }
    if (Platform.isLinux) {
      // XDG state directory, made private to the account (appendToFile).
      final state = Platform.environment['XDG_STATE_HOME'];
      final home = Platform.environment['HOME'];
      final base = state != null && state.startsWith('/')
          ? state
          : home != null && home.startsWith('/')
          ? '$home/.local/state'
          : null;
      return base == null ? null : '$base/fuzevpn/diagnostic.log';
    }
    final localAppData = Platform.environment['LOCALAPPDATA'];
    if (localAppData == null || localAppData.isEmpty) return null;
    return '$localAppData${Platform.pathSeparator}FuzeVPN'
        '${Platform.pathSeparator}diagnostic.log';
  }

  static Future<void> record({
    required String area,
    required String event,
    String? code,
    String? stage,
    int? durationMs,
    int? windowsError,
    int? errno,
    int? tlsError,
    int? trustStatus,
    int? httpStatus,
    int? requestId,
    int? connectionId,
    int? attempt,
    String? family,
    String? errorKind,
    String? reason,
    int? count,
    int? bytes,
  }) {
    final safeArea = _sanitize(area);
    final safeEvent = _sanitize(event);
    // References a report of this platform cannot name take their reportable
    // category here, so no trace line (and no support timeline built from it)
    // ever carries them.
    final safeCode = code == null
        ? null
        : _sanitize(
            openVpnClientCertificateTraceCodes.contains(code)
                ? diagnosticReportCode(code)
                : code,
          );
    for (final observer in _observers.toList(growable: false)) {
      try {
        observer(safeArea, safeEvent, safeCode);
      } catch (_) {
        // Diagnostics are strictly best-effort and outside the VPN lifecycle.
      }
    }
    final line = <String>[
      DateTime.now().toUtc().toIso8601String(),
      'area=$safeArea',
      'event=$safeEvent',
      if (safeCode != null) 'code=$safeCode',
      if (stage != null) 'stage=${_sanitize(stage)}',
      if (_inRange(durationMs, 0, 86400000)) 'duration_ms=$durationMs',
      if (_inRange(windowsError, -0x80000000, 0xffffffff))
        'windows_error=$windowsError',
      if (_inRange(errno, 0, 4095)) 'errno=$errno',
      if (_inRange(tlsError, -0x80000000, 0x7fffffff)) 'tls_error=$tlsError',
      if (_inRange(trustStatus, 0, 0xffffffff)) 'trust_status=$trustStatus',
      if (_inRange(httpStatus, 100, 599)) 'http_status=$httpStatus',
      if (_inRange(requestId, 1, 0x7fffffff)) 'request_id=$requestId',
      if (_inRange(connectionId, 1, 0x7fffffff)) 'connection_id=$connectionId',
      if (_inRange(attempt, 1, 32)) 'attempt=$attempt',
      if (const {'ipv4', 'ipv6', 'system'}.contains(family)) 'family=$family',
      if (errorKind != null) 'error_kind=${_sanitize(errorKind)}',
      if (reason != null) 'reason=${_sanitize(reason)}',
      if (_inRange(count, 0, 1000000)) 'count=$count',
      if (_inRange(bytes, 0, 0x7fffffff)) 'bytes=$bytes',
    ].join(' ');

    if (_recent.length == 1024) _recent.removeFirst();
    _recent.addLast(line);

    // Bound memory during slow disk/antivirus operations. Keep the most
    // recent diagnostics and serialize rotation with appends.
    if (_pending.length == _maxPendingLines) _pending.removeFirst();
    _pending.addLast(line);
    unawaited(_writer ??= _drain());
    // Existing callers may await record; disk latency must never become a
    // dependency of the VPN command itself.
    return Future<void>.value();
  }

  static Future<void> recordFailure({
    required String area,
    required String event,
    required Object error,
    String? stage,
    int? durationMs,
    int? requestId,
    int? connectionId,
    int? attempt,
    String? family,
    int? count,
  }) {
    String code = 'unexpected_error';
    String kind = 'unexpected';
    String? reason;
    int? windowsError;
    int? systemError;
    int? tlsError;
    int? httpStatus;
    if (error is DiagnosticFailureDetails) {
      final reference = error.diagnosticFailureCode;
      code = _knownFailureCode(reference) ? reference : 'unexpected_error';
      kind = 'structured';
      windowsError = error.diagnosticWindowsError;
      httpStatus = error.diagnosticHttpStatus;
    } else if (error is HandshakeException || error is TlsException) {
      code = 'tls_handshake_failed';
      kind = 'tls';
      final tls = error as TlsException;
      // This is BoringSSL's status (often -1), not a Windows system code.
      tlsError = tls.osError?.errorCode;
      reason = tlsFailureReason(tls);
    } else if (error is SocketException) {
      code = 'network_error';
      kind = 'socket';
      systemError = error.osError?.errorCode;
    } else if (error is TimeoutException) {
      code = 'request_timeout';
      kind = 'timeout';
    } else if (error is HttpException) {
      code = 'network_error';
      kind = 'http_transport';
    } else if (error is MissingPluginException) {
      code = 'native_bridge_unavailable';
      kind = 'native_bridge';
    } else if (error is PlatformException) {
      // Expected native interruptions are control flow, not failed engine
      // operations. Preserve only the fixed references consumed by the
      // diagnostic observer so cancellation cannot create a false incident.
      code =
          _nativeInterruptionCodes.contains(error.code) ||
              _knownFailureCode(error.code)
          ? error.code
          : 'native_operation_failed';
      kind = 'native_bridge';
      final details = error.details;
      final value = details is Map ? details['win32_error'] : null;
      if (value is int) windowsError = value;
      final nativeStage = details is Map ? details['stage'] : null;
      if (error.code == 'openvpn_connection_failed' &&
          nativeStage == 'openvpn_native_exception') {
        stage = 'openvpn_native_exception';
      }
      if (error.code == 'network_protection_failed' &&
          _networkProtectionStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      if (error.code == 'storage_failure' &&
          runtimeStorageStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      if (error.code == 'storage_error') {
        // Only the binding write delegates its step to the native store; any
        // other caller's stage (e.g. a sign-in step) is the precise one.
        if ((stage == null || stage == 'device_binding_storage') &&
            secureStoreStages.contains(nativeStage)) {
          stage = nativeStage as String;
        }
        final attempts = details is Map ? details['attempts'] : null;
        if (attempts is int) attempt ??= attempts;
      }
      if (const {
            'broker_unavailable',
            'broker_write_failed',
            'broker_response_timeout',
            'installation_required',
          }.contains(error.code) &&
          const {
            'broker_connection',
            'broker_write',
            'broker_response',
          }.contains(nativeStage)) {
        stage = nativeStage as String;
      }
    } else if (error is FormatException || error is TypeError) {
      code = 'invalid_response';
      kind = 'format';
    } else if (error is FileSystemException || error is OSError) {
      code = 'storage_io_error';
      kind = 'storage';
      systemError = error is FileSystemException
          ? error.osError?.errorCode
          : (error as OSError).errorCode;
    }
    // The same number names another failure on each system.
    final linux = PlatformFeatures.isLinux;
    return record(
      area: area,
      event: event,
      code: code,
      stage: stage,
      durationMs: durationMs,
      windowsError: linux ? windowsError : windowsError ?? systemError,
      errno: linux ? systemError : null,
      tlsError: tlsError,
      httpStatus: httpStatus,
      requestId: requestId,
      connectionId: connectionId,
      attempt: attempt,
      family: family,
      errorKind: kind,
      reason: reason,
      count: count,
    );
  }

  static bool _inRange(int? value, int minimum, int maximum) =>
      value != null && value >= minimum && value <= maximum;

  static bool _knownFailureCode(String value) =>
      diagnosticCodes.contains(value) ||
      browserAuthTraceCodes.contains(value) ||
      deviceEnrollmentTraceCodes.contains(value) ||
      openVpnClientCertificateTraceCodes.contains(value) ||
      linuxServiceTraceCodes.contains(value) ||
      const {
        'api_resolver_invalid_response',
        'runtime_detection_failed',
        'runtime_owned_by_another_user',
        'maintenance_in_progress',
        'invalid_argument',
      }.contains(value);

  static const _nativeInterruptionCodes = {
    'operation_cancelled',
    'permission_denied',
    'runtime_owned_by_another_user',
    'maintenance_in_progress',
  };

  /// Waits for diagnostics when explicitly needed, e.g. a local export/test.
  static Future<void> flush() => _writer ?? Future<void>.value();

  static String _sanitize(String value) =>
      _safeIdentifier.hasMatch(value) ? value : 'redacted';

  static Future<void> _drain() async {
    try {
      while (_pending.isNotEmpty) {
        final batch = <String>[];
        while (_pending.isNotEmpty) {
          batch.add(_pending.removeFirst());
        }
        try {
          await _append(batch.join('\r\n'));
        } on FileSystemException {
          // Logging failure must not change the result of a VPN operation.
        }
      }
    } finally {
      _writer = null;
    }
  }

  static Future<void> _append(String line) async {
    final path = filePath;
    if (path == null) return;
    await appendToFile(path, line, private: Platform.isLinux);
  }

  // The log file whose directory and file modes were last checked.
  static String? _privateFile;

  /// Appends [line] to the log at [path], rotating it at its size limit.
  /// With [private] (Linux), the log directory is made 0700 and the files
  /// 0600 before anything is written: Dart creates them 0777 and 0666 minus
  /// the umask, readable by every account with the usual umask 022, and the
  /// timeline of sign-ins and connections belongs to this account only. A
  /// mode that cannot be restricted leaves the line unwritten. Public for
  /// tests; the application writes through [record] and [recordFailure].
  static Future<void> appendToFile(
    String path,
    String line, {
    bool private = false,
  }) async {
    final file = File(path);
    await file.parent.create(recursive: true);
    if (private && _privateFile != path) {
      await restrictMode(file.parent.path, '700');
      if (await file.exists()) await restrictMode(path, '600');
      final previous = File('$path.previous');
      if (await previous.exists()) await restrictMode(previous.path, '600');
      _privateFile = path;
    }
    if (await file.exists() && await file.length() >= _maxBytes) {
      final previous = File('$path.previous');
      if (await previous.exists()) await previous.delete();
      await file.rename(previous.path);
    }
    if (private && !await file.exists()) {
      await file.create();
      await restrictMode(path, '600');
    }
    await file.writeAsString('$line\r\n', mode: FileMode.append, flush: true);
  }

  /// Removes every group and other permission of [path] (octal [mode]).
  static Future<void> restrictMode(String path, String mode) async {
    final stat = await FileStat.stat(path);
    if (stat.type == FileSystemEntityType.notFound) return;
    if (stat.mode & 0x3f == 0) return;
    try {
      final result = await Process.run('chmod', [mode, path]);
      if (result.exitCode == 0) return;
    } on ProcessException {
      // Reported below like a refused change.
    }
    throw FileSystemException('The diagnostic file cannot be made private.');
  }
}
