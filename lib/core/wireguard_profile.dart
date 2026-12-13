// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// A static activation for one account, local key pair, device and node.
/// The service keeps the private key. The activation has no expiry and
/// remains independent of the lifetime of the device's Stealth entries.
class WireGuardProfileRecord {
  const WireGuardProfileRecord({
    required this.userId,
    required this.publicKey,
    required this.locationId,
    required this.configuration,
  });

  static const version = 1;
  final String userId;
  final String publicKey;
  final String locationId;
  final DeviceConfiguration configuration;

  String get deviceId => configuration.deviceId;

  bool matches({
    required String userId,
    required String deviceId,
    required String locationId,
    required String publicKey,
  }) =>
      this.userId == userId &&
      this.deviceId == deviceId &&
      this.locationId == locationId &&
      this.publicKey == publicKey;

  /// Save only the activation fields understood by this version. In
  /// particular, never persist the full response or any session material.
  String encode() => jsonEncode({
    'version': version,
    'userId': userId,
    'deviceId': deviceId,
    'locationId': locationId,
    'publicKey': publicKey,
    'configuration': {
      'device_id': deviceId,
      'address': configuration.address,
      'addresses': configuration.effectiveAddresses,
      'ip_families': [
        for (final family in configuration.ipFamilies) family.apiValue,
      ],
      'dns': configuration.dns,
      'server_public_key': configuration.serverPublicKey,
      'endpoint': configuration.endpoint,
      'allowed_ips': configuration.allowedIps,
    },
  });

  static final _identifier = RegExp(r'^[A-Za-z0-9._:-]{1,128}$');

  static bool _validKey(String value) {
    if (value.length != 44) return false;
    final bytes = base64Decode(value);
    return bytes.length == 32 && base64Encode(bytes) == value;
  }

  static bool _validEndpoint(String value) {
    // The service accepts a literal address or a hostname and checks the
    // resolved endpoint again before it installs the tunnel.
    final endpoint = Uri.tryParse('udp://$value');
    return endpoint != null &&
        endpoint.hasPort &&
        endpoint.port > 0 &&
        endpoint.port <= 65535 &&
        endpoint.port != 53 &&
        endpoint.port != 853 &&
        endpoint.host.isNotEmpty &&
        endpoint.host.length <= 253 &&
        (InternetAddress.tryParse(endpoint.host) != null ||
            RegExp(r'^[A-Za-z0-9.-]+$').hasMatch(endpoint.host)) &&
        endpoint.userInfo.isEmpty &&
        endpoint.path.isEmpty &&
        !endpoint.hasQuery &&
        !endpoint.hasFragment;
  }

  /// A different or regenerated identity must enroll again. A damaged
  /// record is just a cache miss, with no stored values in exceptions.
  static WireGuardProfileRecord? decode(
    String? value, {
    required String userId,
    required String deviceId,
    required String locationId,
    required String publicKey,
  }) {
    if (value == null) return null;
    try {
      final json = jsonDecode(value);
      if (json is! Map<String, dynamic> ||
          json['version'] != version ||
          json['userId'] != userId ||
          json['deviceId'] != deviceId ||
          json['locationId'] != locationId ||
          json['publicKey'] != publicKey ||
          !_identifier.hasMatch(userId) ||
          !_identifier.hasMatch(deviceId) ||
          !_identifier.hasMatch(locationId) ||
          !_validKey(publicKey)) {
        return null;
      }
      final stored = json['configuration'];
      if (stored is! Map<String, dynamic> ||
          stored['device_id'] != deviceId ||
          !stored.containsKey('addresses') ||
          !stored.containsKey('ip_families')) {
        return null;
      }
      final configuration = DeviceConfiguration.fromJson(stored);
      if (!_validKey(configuration.serverPublicKey) ||
          !_validEndpoint(configuration.endpoint)) {
        return null;
      }
      return WireGuardProfileRecord(
        userId: userId,
        publicKey: publicKey,
        locationId: locationId,
        configuration: configuration,
      );
    } catch (_) {
      return null;
    }
  }
}
