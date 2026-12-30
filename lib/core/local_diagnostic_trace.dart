// SPDX-License-Identifier: MPL-2.0
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'diagnostic_log.dart';
import 'diagnostics_models.dart';
import 'platform_features.dart';
import 'windows_update_models.dart';
import 'windows_update_trace_codes.dart';
import 'runtime_storage_diagnostics.dart';

/// Reads the two fixed application trace files for a local diagnostic export.
/// File contents are untrusted: only the application's closed trace vocabulary
/// and bounded numbers become structured events. Paths and raw text never do.
/// The caller supplies the collection deadline; this reader never writes files.
class LocalDiagnosticTrace {
  LocalDiagnosticTrace._();

  static const maximumBytes = 256 * 1024;
  static const maximumEvents = 1024;

  static Future<Map<String, Object?>> collect({
    String? path,
    Iterable<String> currentLines = const [],
  }) async {
    final unique = <String, Map<String, Object?>>{};
    var status = 'absent';
    var truncated = false;
    var discarded = 0;
    var remainingBytes = maximumBytes;
    var sourcePath = path ?? DiagnosticLog.filePath;

    void acceptLine(String line) {
      if (line.isEmpty) return;
      final event = _parse(line);
      if (event == null) {
        discarded++;
        status = 'rejected';
      } else {
        unique[jsonEncode(event)] = event;
      }
    }

    if (sourcePath != null) {
      if (PlatformFeatures.isLinux) {
        sourcePath = await _throughLinkedParents(sourcePath);
      }
      // The newest file gets the byte budget first; a rotation can still supply
      // the previous incident when the current file is short or absent.
      for (final candidate in [sourcePath, '$sourcePath.previous']) {
        try {
          final type = await FileSystemEntity.type(
            candidate,
            followLinks: false,
          );
          if (type == FileSystemEntityType.notFound) continue;
          if (type != FileSystemEntityType.file ||
              !await _plainParents(File(candidate).absolute.parent)) {
            status = 'rejected';
            continue;
          }
          if (remainingBytes == 0) {
            truncated = true;
            continue;
          }
          final file = await File(candidate).open();
          try {
            final length = await file.length();
            final offset = math.max(0, length - remainingBytes);
            await file.setPosition(offset);
            final requestedBytes = math.min(length, remainingBytes);
            final bytes = await file.read(requestedBytes);
            remainingBytes -= bytes.length;
            truncated = truncated || offset != 0;
            // A file shrinking during collection is explicit, not silently a
            // complete observation. Never retain a partial UTF-8 sequence.
            if (bytes.length != requestedBytes) {
              truncated = true;
            }
            var text = utf8.decode(bytes);
            if (offset != 0) {
              final newline = text.indexOf('\n');
              text = newline < 0 ? '' : text.substring(newline + 1);
              discarded++;
            }
            if (status == 'absent') status = 'ok';
            for (final line in const LineSplitter().convert(text)) {
              acceptLine(line);
            }
          } finally {
            await file.close();
          }
        } on FormatException {
          status = 'rejected';
          discarded++;
        } on FileSystemException {
          if (status != 'rejected') status = 'read_failed';
        }
      }
    }

    // This queue is bounded independently of the injected iterable. Preserve
    // only its latest lines without constructing an unbounded intermediate list.
    final recent = Queue<String>();
    for (final line in currentLines) {
      recent.addLast(line);
      if (recent.length > maximumEvents) {
        recent.removeFirst();
        truncated = true;
        discarded++;
      }
    }
    for (final line in recent) {
      acceptLine(line);
    }

    // Reuse the canonical keys to order events with equal timestamps.
    final ordered = unique.entries.toList()
      ..sort((a, b) {
        final timestamp = (a.value['timestamp'] as String).compareTo(
          b.value['timestamp'] as String,
        );
        return timestamp != 0 ? timestamp : a.key.compareTo(b.key);
      });
    if (ordered.length > maximumEvents) {
      final dropped = ordered.length - maximumEvents;
      ordered.removeRange(0, dropped);
      discarded += dropped;
      truncated = true;
    }
    return {
      'status': status,
      'truncated': truncated,
      'discarded_lines': discarded,
      'events': [for (final entry in ordered) entry.value],
    };
  }

  /// [path] with its directory resolved. A home or state directory is often
  /// a link to another partition: the log is written through it, and must be
  /// read through it as well. A link in place of the file stays refused.
  static Future<String> _throughLinkedParents(String path) async {
    final file = File(path);
    try {
      return '${await file.parent.resolveSymbolicLinks()}'
          '${Platform.pathSeparator}${file.uri.pathSegments.last}';
    } on FileSystemException {
      // No such directory, or one that cannot be read: reported below.
      return path;
    }
  }

  static Future<bool> _plainParents(Directory directory) async {
    for (var depth = 0; depth < 64; depth++) {
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        return false;
      }
      final parent = directory.parent;
      if (parent.path == directory.path) return true;
      directory = parent;
    }
    return false;
  }

  static final _timestamp = RegExp(
    r'^20[0-9]{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$',
  );
  static final _integer = RegExp(r'^-?\d{1,11}$');
  static final _eventKeys = [..._identifiers.keys, ..._numbers.keys];

  static Map<String, Object?>? _parse(String line) {
    if (line.length > 2048) return null;
    final parts = line.split(' ');
    if (parts.length < 3 || !_timestamp.hasMatch(parts.first)) return null;
    final values = <String, Object?>{'timestamp': parts.first};
    for (final part in parts.skip(1)) {
      final separator = part.indexOf('=');
      if (separator <= 0 || separator != part.lastIndexOf('=')) return null;
      final key = part.substring(0, separator);
      final value = part.substring(separator + 1);
      if (values.containsKey(key)) return null;
      final allowed = _identifiers[key];
      if (allowed != null) {
        if (!allowed.contains(value)) return null;
        values[key] = value;
      } else {
        final range = _numbers[key];
        if (range == null || !_integer.hasMatch(value)) {
          return null;
        }
        final number = int.tryParse(value);
        if (number == null || number < range.$1 || number > range.$2) {
          return null;
        }
        values[key] = number;
      }
    }
    return sanitizeEvent(values);
  }

  /// Revalidates serialized support events, including queued reports read from
  /// disk. A schema already checked during collection is not implicitly trusted.
  static Map<String, Object?>? sanitizeEvent(Map<Object?, Object?> input) {
    final rawTimestamp = input['timestamp'];
    if (rawTimestamp is! String || !_timestamp.hasMatch(rawTimestamp)) {
      return null;
    }
    final timestamp = DateTime.tryParse(rawTimestamp);
    if (timestamp == null ||
        !timestamp.isUtc ||
        timestamp.toIso8601String().substring(0, 19) !=
            rawTimestamp.substring(0, 19)) {
      return null;
    }
    if (input['area'] == null || input['event'] == null) return null;
    // Only the Linux log has these. A report of another platform cannot name
    // them, and its log carries their reportable category instead.
    if (!PlatformFeatures.isLinux &&
        openVpnClientCertificateTraceCodes.contains(input['code'])) {
      return null;
    }
    for (final entry in input.entries) {
      final key = entry.key;
      final value = entry.value;
      if (key == 'timestamp') continue;
      final identifiers = _identifiers[key];
      if (identifiers != null) {
        if (value is! String || !identifiers.contains(value)) return null;
      } else {
        final range = _numbers[key];
        if (range == null ||
            value is! int ||
            value < range.$1 ||
            value > range.$2) {
          return null;
        }
      }
    }
    // Fixed insertion order deduplicates the same event even when an injected
    // file has reordered its fields.
    return {
      'timestamp': timestamp.toIso8601String(),
      for (final key in _eventKeys)
        if (input.containsKey(key)) key: input[key],
    };
  }

  static const _numbers = <String, (int, int)>{
    'duration_ms': (0, 86400000),
    'windows_error': (-0x80000000, 0xffffffff),
    'errno': (0, 4095),
    'tls_error': (-0x80000000, 0x7fffffff),
    'trust_status': (0, 0xffffffff),
    'http_status': (100, 599),
    'request_id': (1, 0x7fffffff),
    'connection_id': (1, 0x7fffffff),
    'attempt': (1, 32),
    'count': (0, 1000000),
    'bytes': (0, 0x7fffffff),
  };

  // Inventory of literal identifiers emitted by DiagnosticLog.record,
  // AppController's phase helpers and WindowsUpdateController's phase helpers.
  // Do not replace these sets with a character-pattern check: even a
  // syntactically valid identifier can contain a credential or account name.
  static final _identifiers = <String, Set<String>>{
    'area': {
      'account',
      'api_request',
      'api_transport',
      'devices',
      'locations',
      'network',
      'openvpn',
      'runtime_state',
      'startup',
      'storage',
      'tls_trust',
      'update',
      'wireguard',
    },
    'event': {
      'manual_installation_required',
      'api_activation_received',
      'api_configuration_received',
      'api_enrollment_failed',
      'attempt_failed',
      'begin',
      'body_completed',
      'body_failed',
      'body_started',
      'cancelled',
      'certificate_renewal_failed',
      'check_succeeded',
      'completed',
      'connection_failed',
      'connection_started',
      'deferred',
      'device_binding_failed',
      'device_enrollment_started',
      'discarded',
      'disconnect_acknowledged',
      'disconnect_failed',
      'disconnect_started',
      'disconnect_state_recovered',
      'error',
      'failed',
      'fallback',
      'finished',
      'headers_completed',
      'identity_reset_completed',
      'identity_reset_failed',
      'identity_reset_started',
      'ipv6_enrollment_fallback',
      'ipv6_profile_fallback',
      'json_completed',
      'json_failed',
      'json_started',
      'local_identity_ready',
      'migration_tunnel_suspend_started',
      'migration_tunnel_suspend_succeeded',
      'native_connect_acknowledged',
      'native_connect_failed',
      'native_connect_started',
      'native_resolution_completed',
      'native_resolution_failed',
      'native_resolution_started',
      'native_state_recovered',
      'network_protection_prepare_failed',
      'network_protection_prepare_started',
      'network_protection_prepare_succeeded',
      'open_completed',
      'open_started',
      'openvpn_profile_release_completed',
      'openvpn_profile_release_failed',
      'openvpn_profile_release_required',
      'openvpn_profile_release_started',
      'profile_enrollment_started',
      'profile_pending_exhausted',
      'profile_pending_wait',
      'rejected',
      'resolution_completed',
      'resolver_cache_hit',
      'response_received',
      'send_started',
      'session_clock_ahead',
      'skipped',
      'socket_failed',
      'started',
      'tcp_completed',
      'tcp_started',
      'tls_completed',
      'tls_retry_started',
      'tls_started',
      'trusted',
      'windows_trust_completed',
      'windows_trust_failed',
      'windows_trust_rejected',
      'windows_trust_started',
      'artifact_comparison_completed',
      'artifact_comparison_started',
      'compatibility_completed',
      'compatibility_started',
      'discard_skipped',
      'distribution_completed',
      'distribution_failed',
      'distribution_started',
      'environment_architecture',
      'environment_cached',
      'environment_distribution',
      'operation_coalesced',
      'operation_completed',
      'operation_failed',
      'operation_skipped',
      'operation_started',
      'package_comparison_completed',
      'package_comparison_failed',
      'package_comparison_started',
      'package_support_completed',
      'package_support_started',
      'preinstall_skipped',
      'prepared_environment_completed',
      'prepared_environment_started',
      'saved_session_storage_unavailable',
      'saved_session_verification_pending',
      'saved_session_verification_rejected',
      'saved_session_verification_succeeded',
      'version_comparison_completed',
      'version_comparison_started',
      for (final phase in _updatePhases)
        for (final suffix in ['started', 'completed', 'failed'])
          '${phase}_$suffix',
      ..._runtimeStages,
      for (final stage in _runtimeStages) '${stage}_failed',
    },
    'stage': {
      ...runtimeStorageStages,
      ...secureStoreStages,
      'browser_auth_listener',
      'browser_auth_open',
      'browser_auth_callback',
      'browser_auth_exchange',
      'location_migration',
      'resolution',
      'tcp_connect',
      'system_dns_and_tcp',
      'account_authentication',
      'local_identity',
      'device_catalogue',
      'native_snapshot',
      'diagnostic_environment',
      ...diagnosticStages,
      ...WindowsUpdateFailure.diagnosticStages,
      'amneziawg_cache',
      'amneziawg_engine',
      'catalogue_refresh',
      'certificate_renewal',
      'connectivity_listener',
      'decode_response',
      'device_binding_storage',
      'device_catalogue_refresh',
      'device_catalogue_session_storage',
      'enrollment',
      'initial_remote_data',
      'initialize',
      'native_preferences',
      'native_resolution',
      'network_check',
      'network_protection_prepare',
      'open_connection',
      'openvpn_availability',
      'preferences_auto_connect',
      'preferences_favorites',
      'preferences_language',
      'preferences_notifications',
      'preferences_protocol',
      'preferences_recent_locations',
      'preferences_security',
      'preferences_selected_location',
      'preferences_theme',
      'protocol_preparation',
      'read_response',
      'request',
      'response_headers',
      'runtime_observation',
      'saved_session_recovery',
      'saved_session_storage',
      'send_request',
      'session_validation',
      'socket_read',
      'socket_write',
      'startup_resume',
      'stored_device_binding',
      'stealth_availability',
      'stealth_cache',
      'stealth_engine',
      'stealth_entries',
      'stealth_refresh',
      'subscription_preflight',
      'subscription_refresh',
      'tls_handshake',
      'windows_certificate_verification',
      'windows_startup_preference',
      'wireguard_cache',
      'broker_connection',
      'broker_write',
      'broker_response',
      ..._runtimeStages,
    },
    'code': {
      ...diagnosticCodes,
      ...browserAuthTraceCodes,
      ...deviceEnrollmentTraceCodes,
      ...linuxServiceTraceCodes,
      ...openVpnClientCertificateTraceCodes,
      'browser_auth_token',
      'operation_cancelled',
      ...WindowsUpdateTraceCodes.values,
      'manual_installation',
      'ready',
      'api_resolver_invalid_response',
      'runtime_detection_failed',
      'runtime_owned_by_another_user',
      'maintenance_in_progress',
      'invalid_argument',
      'unexpected_error',
      'absent',
      'access_allowed',
      'access_denied',
      'access_unknown',
      'account',
      'already_launched',
      'arm64',
      'automatic',
      'automatic_revocation_recovery',
      'available',
      'cancelled',
      'ca_chain',
      'changed',
      'checked',
      'current_session',
      'devices',
      'device_operation',
      'diagnostic_report',
      'discarded',
      'disposed',
      'false',
      'finished',
      'initialized',
      'ipv6_unavailable',
      'locations',
      'login',
      'matched',
      'newer',
      'no_callback',
      'no_release',
      'no_saved_session',
      'no_update',
      'not_newer',
      'not_prepared',
      'observed',
      'operation_in_progress',
      'other',
      'present',
      'retained_protection',
      'revalidated',
      'runtime_not_ready',
      'runtime_verification_pending',
      'secure_defaults',
      'server_certificate',
      'session_unavailable',
      'settled',
      'stealth',
      'subscription',
      'superseded',
      'supported',
      'true',
      'unavailable',
      'unknown',
      'unsupported',
      'update_available',
      'update_manifest',
      'verification_pending',
      'x64',
    },
    'family': {'ipv4', 'ipv6', 'system'},
    'error_kind': {
      'unexpected',
      'structured',
      'tls',
      'socket',
      'timeout',
      'http_transport',
      'native_bridge',
      'format',
      'storage',
    },
    'reason': DiagnosticLog.tlsFailureReasons,
  };

  static const _updatePhases = {
    'environment',
    'manifest',
    'discard',
    'download_prepare',
    'preinstall',
    'install_launch',
  };
  static const _runtimeStages = {
    'startup_wireguard_connected',
    'startup_openvpn_connected',
    'startup_duplicate_openvpn_disconnect',
    'startup_protection_owner',
    'startup_state_commit',
    'startup_wireguard_protection_snapshot',
    'startup_openvpn_protection_snapshot',
    'startup_wireguard_protection_fallback',
    'startup_openvpn_protection_fallback',
    'recovery_wireguard_connected',
    'recovery_openvpn_connected',
    'recovery_wireguard_protection_snapshot',
    'recovery_openvpn_protection_snapshot',
    'recovery_wireguard_protection_fallback',
    'recovery_openvpn_protection_fallback',
  };
}
