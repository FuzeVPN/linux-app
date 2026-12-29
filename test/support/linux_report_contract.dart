// SPDX-License-Identifier: MPL-2.0
// The contract of the diagnostic reports of Linux, copied from the API
// (migration 073, docs/diagnostics.md and internal/diagnostics/report.go, copy
// dated 2026-12-29). The API refuses a whole report for one field or one word
// outside it, so what this application may send must stay within this copy.
// Extend it only from a published version of the contract.
import 'dart:convert';

Set<String> _words(String value) => value.split(' ').toSet();

/// The closed registry of every field called `code`.
final contractCodes = {..._common, ...contractLinuxCodes, ..._macOs};

final _common = _words(
  'api_bootstrap_unavailable api_error api_resolution_unavailable '
  'api_token_expired api_transport_unsupported broker_busy '
  'broker_protocol_error broker_response_timeout broker_unavailable '
  'broker_write_failed certificate_expired certificate_invalid '
  'certificate_validation_failed cleanup_failed csr_generation_failed '
  'device_exists device_identity_revoked device_limit device_proof_invalid '
  'device_proof_replayed driver_unavailable email_delivery_unavailable '
  'email_verification_required endpoint_resolution_failed '
  'flutter_disconnect_timeout flutter_disconnect_unexpected '
  'handshake_timeout identity_renewal_unexpected installation_required '
  'invalid_activation_response invalid_api_response invalid_configuration '
  'invalid_credentials invalid_device invalid_device_configuration '
  'invalid_location invalid_migration_response invalid_response '
  'ipv6_unavailable key_generation_failed key_unavailable '
  'location_migration_conflict location_migration_device_changed '
  'location_migration_verification_failed login_requires_disconnect '
  'native_bridge_unavailable native_operation_failed network_error '
  'network_protection_failed network_timeout network_unavailable '
  'node_unavailable not_found openvpn_activation_invalid '
  'openvpn_adapter_failed openvpn_auth_failed openvpn_certificate_expired '
  'openvpn_certificate_expiry_mismatch '
  'openvpn_certificate_identity_mismatch '
  'openvpn_certificate_validation_failed openvpn_cleanup_failed '
  'openvpn_client_config_failed openvpn_client_halted '
  'openvpn_client_setup_failed openvpn_connection_failed '
  'openvpn_connection_timeout openvpn_core_stalled '
  'openvpn_core_status_error openvpn_core_unavailable '
  'openvpn_csr_generation_failed openvpn_dco_peer_failed '
  'openvpn_dco_profile_incompatible openvpn_dns_configuration_failed '
  'openvpn_driver_restart_required openvpn_external_pki_failed '
  'openvpn_identity_cleanup_pending openvpn_identity_clear_failed '
  'openvpn_identity_store_failed openvpn_identity_unavailable '
  'openvpn_key_generation_failed openvpn_local_identity_failed '
  'openvpn_local_identity_mismatch openvpn_migration_certificate_mismatch '
  'openvpn_native_failed openvpn_network_configuration_failed '
  'openvpn_network_metadata_invalid openvpn_no_server_response '
  'openvpn_operation_pending openvpn_operation_timeout '
  'openvpn_profile_crypto_failed openvpn_profile_rejected '
  'openvpn_profile_unavailable openvpn_recovery_exhausted '
  'openvpn_renewal_not_prepared openvpn_renewal_state_invalid '
  'openvpn_service_start_failed openvpn_signer_unavailable '
  'openvpn_start_failed openvpn_stop_timeout openvpn_tls_handshake_failed '
  'openvpn_transport_failed permission_denied profile_forbidden_directive '
  'profile_invalid_ca profile_invalid_cipher profile_invalid_remote '
  'profile_invalid_tls_crypt_v2 profile_invalid_verification_name '
  'profile_missing_required_directive profile_rejected '
  'proxy_authentication_failed proxy_certificate_invalid '
  'proxy_controlled_by_extension proxy_controlled_by_policy '
  'proxy_creation_uncertain proxy_unavailable rate_limited '
  'renewal_unexpected request_timeout response_too_large revoke_unexpected '
  'runtime_status_unavailable runtime_unavailable secure_storage_corrupt '
  'secure_storage_read_failed secure_storage_write_failed server_error '
  'service_configuration_mismatch service_install_failed '
  'service_unavailable session_expired storage_access_denied '
  'storage_corrupt storage_decryption_failed storage_error storage_failure '
  'storage_io_error storage_unavailable subscription_required '
  'system_vpn_resume_corrupt system_vpn_resume_failed '
  'system_vpn_resume_identity_changed system_vpn_resume_identity_invalid '
  'system_vpn_resume_network_timeout system_vpn_resume_session_invalid '
  'system_vpn_resume_storage_failed target_unavailable '
  'tls_alert_bad_certificate tls_alert_misc tls_alert_unknown_ca '
  'tls_alert_unsupported_certificate tls_certificate_expired '
  'tls_certificate_revoked tls_client_certificate_required '
  'tls_handshake_failed tls_handshake_rejected '
  'tls_signature_algorithm_rejected tls_version_rejected '
  'traffic_guard_failed tun_establish_exception tun_establish_returned_null '
  'tun_failed tun_halted tun_interface_create_failed tun_interface_disabled '
  'tun_network_mismatch tun_setup_failed tunnel_failure '
  'tunnel_handshake_timeout tunnel_start_failed tunnel_start_unexpected '
  'tunnel_stop_failed tunnel_stop_timeout unauthorized unexpected_error '
  'unknown_error update_download_failed update_environment_invalid '
  'update_environment_unavailable update_install_failed '
  'update_installation_unprotected update_manifest_invalid '
  'update_network_failed update_not_prepared update_preinstall_failed '
  'update_request_failed update_storage_failed update_unavailable '
  'update_unsigned_application update_unsupported '
  'update_verification_failed update_version_invalid '
  'update_vpn_cleanup_failed verification_email_cooldown vpn_host_destroyed '
  'vpn_host_unavailable vpn_permission_request_failed '
  'webrtc_control_unavailable wireguard_configuration_invalid '
  'wireguard_foreground_service_unavailable wireguard_handshake_timeout '
  'wireguard_identity_invalid wireguard_identity_store_failed '
  'wireguard_identity_unavailable wireguard_start_failed '
  'wireguard_stop_timeout',
);

/// The failures of the Linux service that no common code describes.
final contractLinuxCodes = _words(
  'autoconnect_account_unavailable autoconnect_owned_by_another_user '
  'autoconnect_stealth_unavailable autoconnect_unavailable '
  'boot_connection_superseded captive_portal_suspected clock_unsynchronized '
  'connection_misplaced device_changed internal_error invalid_argument '
  'not_implemented nothing_to_resume openvpn_client_certificate_rejected '
  'openvpn_client_certificate_unconfirmed operation_cancelled '
  'runtime_owned_by_another_user service_stopping stealth_entries_expired '
  'stealth_entries_failed wireguard_dns_configuration_failed',
);

final _macOs = _words(
  'application_location_required extension_approval_required '
  'extension_blocked_by_policy extension_install_failed '
  'extension_restart_required extension_uninstall_failed '
  'stealth_transport_failed vpn_permission_denied '
  'wireguard_ipv4_unavailable',
);

final contractStages = _words(
  'unknown startup storage authentication api_request api_response enrollment '
  'profile_create profile_revoke certificate certificate_renewal driver_check '
  'service_start tunnel_start handshake adapter_create addresses_apply '
  'routes_apply dns_apply mtu_apply postconditions proxy_configuration '
  'guard_verify webrtc_check network_check disconnect cleanup recovery repair '
  'completed',
);

final contractStates = _words(
  'unknown disconnected connecting connected disconnecting error degraded '
  'recovering',
);

final _results = _words('passed failed skipped unknown');
const _longest = 604800000;

typedef _Rule = bool Function(Object? value);
_Rule _in(Set<String> words) => words.contains;
_Rule _among(String words) => _in(_words(words));
_Rule _whole(int low, int high) =>
    (value) => value is int && value >= low && value <= high;
bool _flag(Object? value) => value is bool;
final _duration = _whole(0, _longest);
_Rule _object(Map<String, _Rule> fields, {Set<String> required = const {}}) =>
    (value) =>
        value is Map &&
        value.keys.toSet().containsAll(required) &&
        value.entries.every(
          (field) => fields[field.key]?.call(field.value) ?? false,
        );
_Rule _list(int longest, _Rule item) =>
    (value) => value is List && value.length <= longest && value.every(item);

/// The fields a Linux report may hold, and nothing else: no `windows` block,
/// no build, installation mode, engine nor distribution, no protocol name for
/// AmneziaWG or Stealth, no `local_kill_switch_requested`.
final _report = <String, _Rule>{
  'schema_version': (value) => value == 1,
  'report_id': (value) =>
      value is String &&
      value != '00000000-0000-0000-0000-000000000000' &&
      RegExp(
        r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
      ).hasMatch(value),
  'report_type': _among('simple full'),
  'platform': (value) => value == 'linux',
  'app_version': (value) =>
      value is String &&
      RegExp(
        r'^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2,3}'
        r'([+-](dev|beta|rc)(\.[0-9]{1,5})?|\+[0-9]{1,10})?$',
      ).hasMatch(value),
  'app_build': _whole(0, 2147483647),
  'created_at': (value) => value is String && DateTime.tryParse(value) != null,
  'consent': _object(
    {
      'mode': _among('manual automatic_opt_in'),
      'notice_version': (value) => value == 1,
    },
    required: {'mode', 'notice_version'},
  ),
  'protocol': _among('unknown wireguard openvpn'),
  'state': _in(contractStates),
  'occurrences': _whole(1, 1000000),
  'error': _object(
    {
      'domain': _among(
        'api system tunnel storage protection proxy client unknown',
      ),
      'code': _in(contractCodes),
      'operation': _among(
        'unknown startup authenticate register connect disconnect refresh probe '
        'restore renew update repair',
      ),
      'stage': _in(contractStages),
      'http_status': _whole(100, 599),
      'native': _object(
        {
          'domain': _among('win32 hresult winsock errno unknown'),
          'code': _whole(-2147483648, 4294967295),
        },
        required: {'domain', 'code'},
      ),
    },
    required: {'domain', 'code', 'operation', 'stage'},
  ),
  'duration_ms': _duration,
  'environment': _object({
    'architecture': _among('x64 x86 arm64 armv7 unknown'),
    'os_family': _among('windows android ios macos linux chromeos unknown'),
    'os_major': _whole(1, 100),
    'network_type': _among('wifi cellular ethernet none unknown'),
  }),
  'snapshot': _object({
    'phase': _in(contractStages),
    'ip_families': (value) =>
        value is List &&
        value.toSet().length == value.length &&
        value.every(_among('ipv4 ipv6')),
    'kill_switch_requested': _flag,
    'kill_switch_verified': _flag,
    'traffic_blocked': _flag,
    'owned_by_another_user': _flag,
    'handshake_age_ms': _duration,
    'connection_duration_ms': _duration,
    'freshness_ms': _duration,
    'bytes_sent': _whole(0, 9007199254740991),
    'bytes_received': _whole(0, 9007199254740991),
    'reconnect_count': _whole(0, 1000000),
    'recovery_state': _among('none pending retrying succeeded failed unknown'),
    'certificate_state': _among(
      'missing valid expiring renewing expired revoked unknown',
    ),
    'cleanup_state': _among('not_requested pending completed failed unknown'),
  }),
  'checks': _list(
    64,
    _object(
      {
        'id': _among(
          'unknown api_reachability service_availability driver_availability '
          'secure_storage tunnel_configuration tunnel_connection handshake '
          'routing dns ipv4 ipv6 kill_switch webrtc proxy_settings certificate '
          'cleanup connectivity permissions',
        ),
        'result': _in(_results),
        'code': _in(contractCodes),
        'duration_ms': _duration,
        'age_ms': _duration,
      },
      required: {'id', 'result'},
    ),
  ),
  'events': _list(
    2000,
    _object(
      {
        'source': _among('app native flutter controller api system'),
        'stage': _in(contractStages),
        'event': _among('begin end error waiting retry cancelled info'),
        'offset_ms': _whole(0, 600000),
        'duration_ms': _duration,
        'code': _in(contractCodes),
        'http_status': _whole(100, 599),
        'span_id': _whole(0, 2000),
        'parent_span_id': _whole(0, 2000),
      },
      required: {'source', 'stage', 'event', 'offset_ms'},
    ),
  ),
  'repairs': _list(
    32,
    (value) =>
        _object(
          {
            'id': _among(
              'restart_service reset_adapter reapply_routes reapply_dns '
              'restore_protection cleanup refresh_profile unknown',
            ),
            'before': _in(_results),
            'after': _in(_results),
            'result': _in(_results),
            'code': _in(contractCodes),
            'duration_ms': _duration,
          },
          required: {'id', 'before', 'after', 'result'},
        )(value) &&
        ((value as Map)['result'] != 'passed' || value['after'] == 'passed'),
  ),
  'truncated': _flag,
  'dropped_events': _whole(0, 1000000),
};

const _required = {
  'schema_version',
  'report_id',
  'report_type',
  'platform',
  'app_version',
  'created_at',
  'consent',
  'state',
  'occurrences',
  'truncated',
  'dropped_events',
};

/// Why the API would refuse the body of [report]; empty when it accepts it.
List<String> contractRefusals(Object? report) {
  if (report is! Map) return ['not an object'];
  final size = utf8.encode(jsonEncode(report)).length;
  final full = report['report_type'] == 'full';
  return [
    for (final field in _required)
      if (!report.containsKey(field)) 'missing $field',
    for (final MapEntry(:key, :value) in report.entries)
      if (!(_report[key]?.call(value) ?? false)) '$key: ${jsonEncode(value)}',
    if (size > (full ? 2 * 1024 * 1024 : 8 * 1024)) 'too large: $size',
    if (report['dropped_events'] != 0 && report['truncated'] != true)
      'events dropped without a mention',
    if (full && (report['consent'] as Map?)?['mode'] != 'manual')
      'a full report without an explicit action',
    if (!full) ...[
      if (report['error'] == null) 'a simple report without its error',
      if (report['truncated'] != false) 'a truncated simple report',
      for (final field in ['snapshot', 'checks', 'events', 'repairs'])
        if (report.containsKey(field)) '$field in a simple report',
    ],
  ];
}
