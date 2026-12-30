// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import 'api_client.dart';
import 'diagnostic_log.dart';
import 'diagnostics_models.dart';

class DiagnosticCheckView {
  const DiagnosticCheckView(
    this.label,
    this.result,
    this.ageMs, {
    this.id = 'unknown',
    this.code,
    this.windowsError,
    this.httpStatus,
    this._tlsReason,
    this.note,
  });
  final String id;
  final String label;
  final String result;
  final int? ageMs;
  final String? code;
  final int? windowsError;
  final int? httpStatus;
  final String? _tlsReason;

  /// Why a skipped check did not run, as a catalogue key.
  final String? note;
  String? get tlsReason =>
      DiagnosticLog.tlsFailureReasons.contains(_tlsReason) ? _tlsReason : null;
}

// A local error reference is deliberately narrower than arbitrary exception
// text. These additional native references are not part of the API v1 schema.
const _localDiagnosticCodes = {
  'api_resolver_invalid_response',
  'maintenance_in_progress',
  'network_unreachable',
  'runtime_detection_failed',
  'runtime_owned_by_another_user',
};

String? localDiagnosticCode(String? code) => code == null
    ? null
    : diagnosticReportCodes.contains(code) ||
          _localDiagnosticCodes.contains(code)
    ? code
    : 'unknown_error';

/// One collection. The report gets only versioned check fields. The local
/// view can also show bounded details about the two probes that produced it.
class DiagnosticChecks {
  _LocalFailure? _service;
  _LocalFailure? _api;

  Map<String, Object?> serviceUnavailable(Object error) {
    final details = error is PlatformException ? error.details : null;
    final nativeCode = details is Map ? details['win32_error'] : null;
    final windowsError =
        nativeCode is int && nativeCode >= 0 && nativeCode <= 0xffffffff
        ? nativeCode
        : null;
    final code = localDiagnosticCode(
      error is PlatformException
          ? error.code
          : error is TimeoutException
          ? 'request_timeout'
          : 'native_bridge_unavailable',
    )!;
    _service = _LocalFailure(code, windowsError: windowsError);
    return {
      'runtime': <String, Object?>{'presence': 'unknown'},
      'checks': <Object?>[
        {
          'id': 'service_availability',
          'result': 'unknown',
          'code': diagnosticReportCode(code),
        },
        {'id': 'tunnel_connection', 'result': 'unknown'},
        {'id': 'kill_switch', 'result': 'unknown'},
      ],
    };
  }

  /// Any real HTTP reply proves connectivity. Local failures and traffic
  /// held by FuzeVPN's filters cannot tell us whether the Internet works.
  List<Map<String, Object?>> apiChecks({
    required Object? error,
    required int durationMs,
    required bool protectionHeld,
  }) {
    final failure = error == null ? null : _LocalFailure.api(error);
    _api = failure;
    final origin = _apiOrigin(failure?.code, failure?.httpStatus);
    final local =
        failure != null &&
        failure.httpStatus == null &&
        (error is PlatformException ||
            error is ApiException && error.localErrorCode != null ||
            origin != _ApiOrigin.network && origin != _ApiOrigin.transport);
    final connectivity = switch (failure) {
      _ when protectionHeld => 'skipped',
      null => 'passed',
      _LocalFailure(httpStatus: int()) => 'passed',
      _ when !local && origin == _ApiOrigin.network => 'failed',
      _ => 'skipped',
    };
    return [
      DiagnosticCheck(
        id: 'api_reachability',
        result: failure == null
            ? 'passed'
            : local
            ? 'unknown'
            : 'failed',
        code: failure?.code == 'runtime_detection_failed'
            ? 'runtime_status_unavailable'
            : failure?.code,
        durationMs: durationMs,
        ageMs: 0,
      ).toJson(),
      DiagnosticCheck(
        id: 'connectivity',
        result: connectivity,
        code: connectivity == 'failed' ? failure?.code : null,
      ).toJson(),
    ];
  }

  List<DiagnosticCheckView> views(
    Map<String, Object?>? diagnosticResults, {
    required bool protectionHeld,
  }) {
    final values = diagnosticResults?['checks'];
    if (values is! List) return const [];
    final checks = values
        .whereType<Map>()
        .map(
          (check) => DiagnosticCheck.fromMap(Map<String, Object?>.from(check)),
        )
        .toList(growable: false);
    final runtime = diagnosticResults?['runtime'];
    final snapshot = diagnosticResults?['snapshot'];
    final presence = runtime is Map ? runtime['presence'] : null;
    // A skipped tunnel check proves that no tunnel is active, unless the
    // runtime belongs to another Windows user.
    final tunnelSkipped =
        !protectionHeld &&
        (presence == 'present' || presence == 'absent') &&
        !(runtime is Map && runtime['owned_by_another_user'] == true) &&
        checks.any(
          (check) =>
              check.id == 'tunnel_connection' && check.result == 'skipped',
        );
    // Only a present runtime with readable filters proves that nothing else
    // is enforced; an absent one may have left a persisted policy.
    final noTunnel = tunnelSkipped && presence == 'present';
    final killSwitchOff =
        snapshot is Map && snapshot['kill_switch_requested'] == false;
    return checks
        .map((check) {
          final failure = check.id == 'api_reachability'
              ? _api
              : check.id == 'service_availability'
              ? _service
              : null;
          final code = localDiagnosticCode(failure?.code ?? check.code);
          return DiagnosticCheckView(
            switch (check.id) {
              'api_reachability' =>
                check.result == 'passed'
                    ? _ApiOrigin.services.label
                    : _apiOrigin(code, failure?.httpStatus).label,
              'service_availability' => 'Moteur VPN',
              'driver_availability' => 'Pilote VPN',
              'secure_storage' => 'Stockage protégé',
              'tunnel_configuration' => 'Configuration du tunnel',
              'tunnel_connection' => 'État du tunnel',
              'handshake' => 'Échange avec le serveur VPN',
              'routing' => 'Routes du tunnel',
              'dns' => 'Configuration DNS',
              'ipv4' => 'Configuration IPv4',
              'ipv6' => 'Configuration IPv6',
              'kill_switch' => 'Kill switch',
              'webrtc' => 'Protection WebRTC',
              'certificate' => 'Certificat VPN',
              'cleanup' => 'Nettoyage du tunnel',
              'connectivity' => 'Accès Internet',
              'permissions' => 'Autorisations',
              _ => 'Vérification technique',
            },
            check.result,
            check.ageMs,
            id: check.id,
            code: code,
            windowsError: failure?.windowsError,
            httpStatus: failure?.httpStatus,
            tlsReason: failure?.tlsReason,
            note: check.result != 'skipped'
                ? null
                : switch (check.id) {
                    'tunnel_connection' when tunnelSkipped =>
                      'Aucun tunnel VPN n’est actif.',
                    'kill_switch' || 'connectivity'
                        when protectionHeld && !killSwitchOff =>
                      'Trafic bloqué par le kill switch',
                    'kill_switch' when killSwitchOff && !protectionHeld =>
                      'Désactivé',
                    'kill_switch' ||
                    'driver_availability' ||
                    'service_availability' when noTunnel =>
                      'Nécessite une connexion VPN active.',
                    _ => null,
                  },
          );
        })
        .toList(growable: false);
  }
}

// Local exceptions never become part of the persisted report.
class _LocalFailure {
  const _LocalFailure(
    this.code, {
    this.windowsError,
    this.httpStatus,
    this.tlsReason,
  });
  final String code;
  final int? windowsError;
  final int? httpStatus;
  final String? tlsReason;

  factory _LocalFailure.api(Object error) {
    final code = localDiagnosticCode(switch (error) {
      ApiException error => error.diagnosticErrorCode,
      PlatformException error => error.code,
      TlsException _ => 'tls_handshake_failed',
      SocketException _ => 'network_unreachable',
      TimeoutException _ => 'request_timeout',
      FormatException _ => 'invalid_api_response',
      _ => 'unexpected_error',
    })!;
    final nativeCode = switch (error) {
      ApiException error => error.windowsError,
      SocketException error => error.osError?.errorCode,
      _ => null,
    };
    final windowsError =
        nativeCode != null &&
            nativeCode >= -0x80000000 &&
            nativeCode <= 0xffffffff
        ? nativeCode
        : null;
    final observedStatus = error is ApiException
        ? error.observedHttpStatus
        : null;
    final httpStatus =
        observedStatus != null && observedStatus >= 100 && observedStatus <= 599
        ? observedStatus
        : null;
    // Dart's TLS osError code belongs to the TLS implementation, not Win32.
    // Only a canonical reason from its bounded allowlist reaches the UI.
    final tlsReason = error is TlsException
        ? DiagnosticLog.tlsFailureReason(error)
        : null;
    return _LocalFailure(
      code,
      windowsError: windowsError,
      httpStatus: httpStatus,
      tlsReason: tlsReason,
    );
  }
}

// Keep the evidence for connectivity independent of translated labels.
enum _ApiOrigin {
  services,
  resolution,
  storage,
  engine,
  permissions,
  network,
  transport,
  unsupported,
  technical;

  String get label => switch (this) {
    services => 'Accès aux services FuzeVPN',
    resolution => 'Résolution réseau',
    storage => 'Stockage protégé',
    engine => 'Moteur VPN',
    permissions => 'Autorisations',
    network || transport || unsupported => 'Connexion de l’application',
    technical => 'Vérification technique',
  };
}

_ApiOrigin _apiOrigin(String? code, int? httpStatus) {
  if (httpStatus != null) return _ApiOrigin.services;
  return switch (code) {
    'api_bootstrap_unavailable' ||
    'api_resolution_unavailable' ||
    'api_resolver_invalid_response' ||
    'endpoint_resolution_failed' => _ApiOrigin.resolution,
    'storage_access_denied' ||
    'storage_corrupt' ||
    'storage_decryption_failed' ||
    'storage_error' ||
    'storage_failure' ||
    'storage_io_error' ||
    'storage_unavailable' ||
    'secure_storage_corrupt' ||
    'secure_storage_read_failed' ||
    'secure_storage_write_failed' => _ApiOrigin.storage,
    'broker_unavailable' ||
    'broker_busy' ||
    'broker_write_failed' ||
    'broker_response_timeout' ||
    'broker_protocol_error' ||
    'runtime_detection_failed' ||
    'runtime_status_unavailable' ||
    'runtime_unavailable' ||
    'runtime_owned_by_another_user' ||
    'service_configuration_mismatch' ||
    'service_unavailable' ||
    'native_bridge_unavailable' ||
    'native_operation_failed' ||
    'maintenance_in_progress' => _ApiOrigin.engine,
    'permission_denied' => _ApiOrigin.permissions,
    'network_unreachable' ||
    'network_error' ||
    'network_unavailable' ||
    'network_timeout' ||
    'request_timeout' => _ApiOrigin.network,
    'tls_handshake_failed' ||
    'invalid_api_response' ||
    'invalid_response' => _ApiOrigin.transport,
    'api_transport_unsupported' => _ApiOrigin.unsupported,
    _ => _ApiOrigin.technical,
  };
}
