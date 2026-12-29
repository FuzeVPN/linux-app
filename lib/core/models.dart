// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

export 'subscription_models.dart';

enum VpnStatus {
  disconnected,
  preparing,
  connecting,
  connected,
  disconnecting,
  blocked,
  error,
}

enum VpnProtocol { wireGuard, openVpn }

/// Applied native policy, independently of the preferences in this window.
/// A WFP session can exist solely for IPv6/DNS/UDP protection and therefore
/// does not by itself prove that ordinary IPv4 traffic is blocked.
class NetworkProtectionStatus {
  const NetworkProtectionStatus({
    required this.active,
    required this.killSwitch,
    required this.phase,
    this.ownedByAnotherUser = false,
    this.ownerAway = false,
    this.runtimeAbsent = false,
    this.releasePending = false,
    this.resolverPending = false,
    this.splitTunnel = 'off',
  });

  final bool active;
  final bool killSwitch;
  final String phase;
  final bool ownedByAnotherUser;

  /// Linux: the protection belongs to another account that has no active
  /// session left (or no longer exists). fuzevpnd then lets any authorized
  /// account release it with a disconnect, but nothing else: preparing or
  /// connecting still needs it released first. False when an older service
  /// does not report it.
  final bool ownerAway;

  /// No privileged runtime process exists: the interface read this policy
  /// itself from what a previous runtime persisted in Windows. Nothing can
  /// reconnect a tunnel under it, and only an explicit Disconnect, which
  /// starts a runtime, releases it.
  final bool runtimeAbsent;

  /// Linux: no protection is armed, but fuzevpnd could not remove its
  /// firewall table yet and keeps retrying: the network is still blocked.
  /// False when an older service does not report it.
  final bool releasePending;

  /// Linux: the DNS settings of the computer are not restored yet after a
  /// tunnel, and fuzevpnd keeps retrying: names may not resolve, but nothing
  /// is blocked. False when an older service does not report it.
  final bool resolverPending;

  /// Linux: the split tunneling in force, 'off', 'exclude' or 'include'.
  /// 'off' when an older service does not report it.
  final String splitTunnel;

  /// With 'include' the kill switch blocks the DNS and the listed addresses:
  /// everything else keeps using the usual connection.
  bool get blocksTraffic => active && killSwitch && splitTunnel != 'include';

  factory NetworkProtectionStatus.fromMap(Map<Object?, Object?> value) {
    final active = value['active'];
    final killSwitch = value['killSwitch'];
    final phase = value['phase'];
    final ownedByAnotherUser = value['ownedByAnotherUser'] ?? false;
    final ownerAway = value['ownerAway'] ?? false;
    final runtimeAbsent = value['runtimeAbsent'] ?? false;
    final releasePending = value['releasePending'] ?? false;
    final resolverPending = value['resolverPending'] ?? false;
    final splitTunnel = value['splitTunnel'] ?? 'off';
    if (active is! bool ||
        killSwitch is! bool ||
        phase is! String ||
        ownedByAnotherUser is! bool ||
        ownerAway is! bool ||
        runtimeAbsent is! bool ||
        releasePending is! bool ||
        resolverPending is! bool ||
        splitTunnel is! String ||
        !{'inactive', 'prepared', 'tunnel'}.contains(phase) ||
        active != (phase != 'inactive')) {
      throw const FormatException('État de protection réseau invalide.');
    }
    return NetworkProtectionStatus(
      active: active,
      killSwitch: killSwitch,
      phase: phase,
      ownedByAnotherUser: ownedByAnotherUser,
      ownerAway: ownerAway,
      runtimeAbsent: runtimeAbsent,
      releasePending: releasePending,
      resolverPending: resolverPending,
      splitTunnel: splitTunnel,
    );
  }
}

enum IpFamily { ipv4, ipv6 }

const dualStackIpFamilies = <IpFamily>[IpFamily.ipv4, IpFamily.ipv6];

IpFamily? ipFamilyFromApi(String value) => switch (value) {
  'ipv4' => IpFamily.ipv4,
  'ipv6' => IpFamily.ipv6,
  _ => null,
};

extension IpFamilyApiValue on IpFamily {
  String get apiValue => switch (this) {
    IpFamily.ipv4 => 'ipv4',
    IpFamily.ipv6 => 'ipv6',
  };
}

/// User preference. `automatic` is resolved locally to a concrete protocol
/// before any API or native tunnel call is made. `stealth` is not a
/// [VpnProtocol]: it is WireGuard (same device, key and peer) whose packets
/// fuzevpnd wraps in its Xray engine, so the tunnel, its protection owner and
/// the server vocabulary stay `wireguard`. Persisted as `'stealth'`; an older
/// version reads that unknown value as WireGuard. `amneziaWg` is not one
/// either: it is a WireGuard tunnel run by fuzevpnd's amneziawg-go engine,
/// with its own key pair and a profile from the AmneziaWG routes. Persisted
/// as `'amneziawg'`.
enum VpnProtocolPreference { automatic, wireGuard, openVpn, stealth, amneziaWg }

enum LocationMigrationStatus { draining, activating, ready, blocked }

const _maxOpenVpnCertificatePemBytes = 64 * 1024;
const _maxOpenVpnTlsCryptV2KeyBytes = 8 * 1024;

bool _isStrictPemSequence(
  String value, {
  required String label,
  required int maxBytes,
  required bool allowMultiple,
}) {
  if (value.isEmpty ||
      utf8.encode(value).length > maxBytes ||
      value.contains('\u0000')) {
    return false;
  }

  final normalized = value.replaceAll('\r\n', '\n');
  if (normalized.contains('\r')) return false;

  final lines = normalized.split('\n');
  final begin = '-----BEGIN $label-----';
  final end = '-----END $label-----';
  var index = 0;
  var blockCount = 0;

  while (index < lines.length && lines[index].isNotEmpty) {
    if (lines[index++] != begin) return false;

    final payload = StringBuffer();
    var payloadLines = 0;
    while (index < lines.length && lines[index] != end) {
      final line = lines[index++];
      if (line.isEmpty ||
          line.length > 64 ||
          !RegExp(r'^[A-Za-z0-9+/]*={0,2}$').hasMatch(line)) {
        return false;
      }
      payload.write(line);
      payloadLines++;
    }
    if (payloadLines == 0 || index >= lines.length || lines[index++] != end) {
      return false;
    }

    try {
      if (base64Decode(payload.toString()).isEmpty) return false;
    } on FormatException {
      return false;
    }

    blockCount++;
    while (index < lines.length && lines[index].isEmpty) {
      index++;
    }
    if (!allowMultiple && index < lines.length) return false;
  }

  return blockCount > 0 && (allowMultiple || blockCount == 1);
}

LocationMigrationStatus? locationMigrationStatusFromApi(String value) =>
    switch (value) {
      'draining' => LocationMigrationStatus.draining,
      'activating' => LocationMigrationStatus.activating,
      'ready' => LocationMigrationStatus.ready,
      'blocked' => LocationMigrationStatus.blocked,
      _ => null,
    };

/// Public, non-secret state of an asynchronous device location change.
class LocationMigration {
  const LocationMigration({
    required this.migrationId,
    required this.deviceId,
    required this.sourceLocationId,
    required this.targetLocationId,
    required this.status,
    required this.retryAfterSeconds,
  });

  final String migrationId;
  final String deviceId;
  final String sourceLocationId;
  final String targetLocationId;
  final LocationMigrationStatus status;
  final int retryAfterSeconds;

  factory LocationMigration.fromJson(
    Map<String, dynamic> json, {
    required String expectedDeviceId,
    int? retryAfterSeconds,
  }) {
    String requiredIdentifier(String key) {
      final value = json[key];
      if (value is! String ||
          !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(value)) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      return value;
    }

    final deviceId = requiredIdentifier('device_id');
    final statusValue = json['status'];
    final status = statusValue is String
        ? locationMigrationStatusFromApi(statusValue)
        : null;
    if (deviceId != expectedDeviceId || status == null) {
      throw const FormatException('Migration d’emplacement invalide.');
    }
    final bodyRetryAfter = json['retry_after_seconds'];
    final bodySeconds = bodyRetryAfter is int
        ? bodyRetryAfter
        : bodyRetryAfter is num &&
              bodyRetryAfter == bodyRetryAfter.roundToDouble()
        ? bodyRetryAfter.toInt()
        : null;
    final seconds = retryAfterSeconds ?? bodySeconds ?? 2;
    if (seconds < 0) {
      throw const FormatException('Migration d’emplacement invalide.');
    }
    return LocationMigration(
      migrationId: requiredIdentifier('migration_id'),
      deviceId: deviceId,
      sourceLocationId: requiredIdentifier('source_location_id'),
      targetLocationId: requiredIdentifier('target_location_id'),
      status: status,
      // A long delay does not make an accepted move invalid.
      retryAfterSeconds: math.min(seconds, Duration.secondsPerDay),
    );
  }
}

/// Resume marker for the remote move. It never authorizes a local reconnect.
class StoredLocationMigration {
  const StoredLocationMigration({
    required this.migrationId,
    required this.deviceId,
    required this.targetLocationId,
    required this.userId,
    this.selectionAtStart,
    this.retryNotBefore,
    this.retryDelay,
  });

  final String migrationId;
  final String deviceId;
  final String targetLocationId;
  final String userId;

  /// Older markers do not identify the selection the move superseded.
  final String? selectionAtStart;
  final DateTime? retryNotBefore;

  /// The wait announced when [retryNotBefore] was written. Older markers do
  /// not carry it.
  final Duration? retryDelay;

  StoredLocationMigration withRetryNotBefore(DateTime until, Duration delay) =>
      StoredLocationMigration(
        migrationId: migrationId,
        deviceId: deviceId,
        targetLocationId: targetLocationId,
        userId: userId,
        selectionAtStart: selectionAtStart,
        retryNotBefore: until,
        retryDelay: delay,
      );
}

VpnProtocol? vpnProtocolFromApi(String value) => switch (value) {
  'wireguard' => VpnProtocol.wireGuard,
  'openvpn' => VpnProtocol.openVpn,
  _ => null,
};

final _amneziaWgVersionPattern = RegExp(r'^[0-9]{1,3}(\.[0-9]{1,3}){1,2}$');

/// `protocol_capabilities.amneziawg` of a location of `GET /v1/locations`
/// (contract `amneziawg-api.md`): the protocol versions the location's node
/// runs and the IP families its profiles carry. AmneziaWG is advertised
/// independently of WireGuard. Every supported profile includes IPv4.
class AmneziaWgCapability {
  const AmneziaWgCapability({
    required this.protocolVersions,
    required this.ipFamilies,
  });

  final List<String> protocolVersions;
  final Set<IpFamily> ipFamilies;

  bool get supportsIpv6 => ipFamilies.contains(IpFamily.ipv6);

  /// Null when [location] does not offer AmneziaWG or describes it in a way
  /// this version does not understand: the location itself stays usable.
  static AmneziaWgCapability? fromLocationJson(Map<String, dynamic> location) {
    final protocols = location['supported_protocols'];
    final capabilities = location['protocol_capabilities'];
    if (protocols is! List ||
        !protocols.contains('amneziawg') ||
        capabilities is! Map) {
      return null;
    }
    final value = capabilities['amneziawg'];
    if (value is! Map) return null;
    final versions = value['protocol_versions'];
    final families = value['supported_ip_families'];
    if (versions is! List ||
        versions.isEmpty ||
        versions.length > 8 ||
        versions.any(
          (v) => v is! String || !_amneziaWgVersionPattern.hasMatch(v),
        ) ||
        families is! List ||
        families.isEmpty ||
        families.length > 2 ||
        families.any((f) => f is! String)) {
      return null;
    }
    final known = families
        .cast<String>()
        .map(ipFamilyFromApi)
        .whereType<IpFamily>()
        .toSet();
    if (!known.contains(IpFamily.ipv4)) return null;
    return AmneziaWgCapability(
      protocolVersions: List.unmodifiable(versions.cast<String>()),
      ipFamilies: Set.unmodifiable(known),
    );
  }
}

class Location {
  const Location({
    required this.id,
    required this.city,
    required this.countryCode,
    required this.displayName,
    this.supportedProtocols = const {VpnProtocol.wireGuard},
    this.supportedIpFamilies = const {IpFamily.ipv4},
    this.p2pAllowed = false,
    this.amneziaWg,
  });
  final String id;
  final String city;
  final String countryCode;
  final String displayName;
  final Set<VpnProtocol> supportedProtocols;
  final Set<IpFamily> supportedIpFamilies;

  /// The owner allows P2P (torrent) traffic on this node. The API sends
  /// `p2p_allowed`; absent or anything but `true` means blocked.
  final bool p2pAllowed;

  /// What the location offers of AmneziaWG; null when it offers none.
  final AmneziaWgCapability? amneziaWg;

  /// A refreshed catalogue may be newer than this location. Until the
  /// engine's compatible locations are known, require the advertised
  /// capability and let connection setup check the protocol version.
  bool offersAmneziaWg(Set<String>? compatibleIds) =>
      compatibleIds?.contains(id) ?? amneziaWg != null;

  bool get supportsIpv6 => supportedIpFamilies.contains(IpFamily.ipv6);

  factory Location.fromJson(Map<String, dynamic> json) {
    final advertised = json['supported_protocols'] as List? ?? const [];
    final protocols = advertised
        .whereType<String>()
        .map(vpnProtocolFromApi)
        .whereType<VpnProtocol>()
        .toSet();
    final families = (json['supported_ip_families'] as List? ?? const [])
        .whereType<String>()
        .map(ipFamilyFromApi)
        .whereType<IpFamily>()
        .toSet();
    return Location(
      id: json['id'] as String,
      city: json['city'] as String,
      countryCode: json['country_code'] as String,
      displayName: json['display_name'] as String,
      // Only a missing or empty list means the old WireGuard-only API.
      // A newer API may list protocols this client cannot use.
      supportedProtocols: advertised.isEmpty
          ? const {VpnProtocol.wireGuard}
          : protocols,
      supportedIpFamilies: families.isEmpty ? const {IpFamily.ipv4} : families,
      p2pAllowed: json['p2p_allowed'] == true,
      amneziaWg: AmneziaWgCapability.fromLocationJson(json),
    );
  }
}

class _TunnelIpConfiguration {
  const _TunnelIpConfiguration({
    required this.addresses,
    required this.allowedIps,
    required this.ipFamilies,
  });

  final List<String> addresses;
  final List<String> allowedIps;
  final List<IpFamily> ipFamilies;
}

bool _isIpv4Cidr(String value) {
  final parts = value.split('/');
  final prefix = parts.length == 2 ? int.tryParse(parts[1]) : null;
  return parts.length == 2 &&
      prefix != null &&
      prefix >= 0 &&
      prefix <= 32 &&
      InternetAddress.tryParse(parts[0])?.type == InternetAddressType.IPv4;
}

bool _isUlaIpv6HostCidr(String value) {
  final parts = value.split('/');
  if (parts.length != 2 || parts[1] != '128') return false;
  final address = InternetAddress.tryParse(parts[0]);
  return address?.type == InternetAddressType.IPv6 &&
      address!.rawAddress.isNotEmpty &&
      (address.rawAddress.first & 0xfe) == 0xfc;
}

List<String> _stringList(Object? value) {
  if (value is! List || value.any((item) => item is! String)) {
    throw const FormatException('Configuration réseau invalide.');
  }
  return value.cast<String>().toList(growable: false);
}

_TunnelIpConfiguration _parseTunnelIpConfiguration(
  Map<String, dynamic> json, {
  required String address,
  required List<String> historicalAllowedIps,
}) {
  if (!_isIpv4Cidr(address)) {
    throw const FormatException('Configuration réseau invalide.');
  }

  final hasAddresses = json.containsKey('addresses');
  final hasFamilies = json.containsKey('ip_families');
  if (!hasAddresses && !hasFamilies) {
    return _TunnelIpConfiguration(
      addresses: List.unmodifiable([address]),
      allowedIps: List.unmodifiable(historicalAllowedIps),
      ipFamilies: const [IpFamily.ipv4],
    );
  }
  if (!hasAddresses || !hasFamilies) {
    throw const FormatException('Configuration réseau invalide.');
  }

  final addresses = _stringList(json['addresses']);
  final rawFamilies = _stringList(json['ip_families']);
  final allowedIps = json.containsKey('allowed_ips')
      ? _stringList(json['allowed_ips'])
      : historicalAllowedIps;

  if (rawFamilies.length == 1 &&
      rawFamilies[0] == 'ipv4' &&
      addresses.length == 1 &&
      addresses[0] == address &&
      allowedIps.length == 1 &&
      allowedIps[0] == '0.0.0.0/0') {
    return _TunnelIpConfiguration(
      addresses: List.unmodifiable(addresses),
      allowedIps: List.unmodifiable(allowedIps),
      ipFamilies: const [IpFamily.ipv4],
    );
  }

  if (rawFamilies.length != 2 ||
      rawFamilies[0] != 'ipv4' ||
      rawFamilies[1] != 'ipv6' ||
      addresses.length != 2 ||
      addresses[0] != address ||
      !_isIpv4Cidr(addresses[0]) ||
      !_isUlaIpv6HostCidr(addresses[1]) ||
      allowedIps.length != 2 ||
      allowedIps[0] != '0.0.0.0/0' ||
      allowedIps[1] != '::/0') {
    throw const FormatException('Configuration réseau invalide.');
  }
  return _TunnelIpConfiguration(
    addresses: List.unmodifiable(addresses),
    allowedIps: List.unmodifiable(allowedIps),
    ipFamilies: dualStackIpFamilies,
  );
}

class DeviceConfiguration {
  const DeviceConfiguration({
    required this.deviceId,
    required this.address,
    required this.dns,
    required this.serverPublicKey,
    required this.endpoint,
    required this.allowedIps,
    this.addresses = const [],
    this.ipFamilies = const [IpFamily.ipv4],
    this.locationId,
  });
  final String deviceId;
  final String address;
  final List<String> dns;
  final String serverPublicKey;
  final String endpoint;
  final List<String> allowedIps;
  final List<String> addresses;
  final List<IpFamily> ipFamilies;

  /// The location this configuration was obtained for. The API does not
  /// repeat it in its answer.
  final String? locationId;

  DeviceConfiguration at(String? locationId) => DeviceConfiguration(
    deviceId: deviceId,
    address: address,
    dns: dns,
    serverPublicKey: serverPublicKey,
    endpoint: endpoint,
    allowedIps: allowedIps,
    addresses: addresses,
    ipFamilies: ipFamilies,
    locationId: locationId,
  );

  List<String> get effectiveAddresses =>
      addresses.isEmpty ? List.unmodifiable([address]) : addresses;
  bool get supportsIpv6 =>
      ipFamilies.length == 2 &&
      ipFamilies[0] == IpFamily.ipv4 &&
      ipFamilies[1] == IpFamily.ipv6;

  factory DeviceConfiguration.fromJson(Map<String, dynamic> json) {
    final address = json['address'] as String;
    final dns = _stringList(json['dns']);
    if (dns.isEmpty ||
        dns.length > 8 ||
        dns.any(
          (server) =>
              server.contains('\u0000') ||
              server.contains('%') ||
              InternetAddress.tryParse(server) == null,
        )) {
      throw const FormatException('Configuration réseau invalide.');
    }
    final historicalAllowedIps = _stringList(json['allowed_ips']);
    final tunnel = _parseTunnelIpConfiguration(
      json,
      address: address,
      historicalAllowedIps: historicalAllowedIps,
    );
    return DeviceConfiguration(
      deviceId: json['device_id'] as String,
      address: address,
      dns: List.unmodifiable(dns),
      serverPublicKey: json['server_public_key'] as String,
      endpoint: json['endpoint'] as String,
      allowedIps: tunnel.allowedIps,
      addresses: tunnel.addresses,
      ipFamilies: tunnel.ipFamilies,
    );
  }
}

/// A device enrolled on the signed-in FuzeVPN account.
///
/// The device list contains metadata only. Tunnel activations are stored
/// separately in the protected cache for the account, device and node.
class VpnDevice {
  const VpnDevice({
    required this.deviceId,
    required this.name,
    required this.location,
    required this.createdAt,
    this.hasWireGuardProfile,
    this.hasOpenVpnProfile,
    this.hasAmneziaWgProfile,
  });

  final String deviceId;
  final String name;

  /// Some account devices, such as browser extensions, do not have a VPN
  /// location. The device list must remain usable when that metadata is null.
  final Location? location;
  final DateTime? createdAt;

  /// Older lists omit profile metadata. Only an explicit list can confirm
  /// that the device lacks a profile.
  final bool? hasWireGuardProfile;
  final bool? hasOpenVpnProfile;
  final bool? hasAmneziaWgProfile;

  factory VpnDevice.fromJson(Map<String, dynamic> json) {
    final createdAtValue = json['created_at'];
    final locationValue = json['location'];
    final profiles = json['profiles'] is List
        ? DeviceProfiles.fromJson(json)
        : null;
    return VpnDevice(
      deviceId: json['device_id'] as String,
      name: json['name'] as String? ?? 'Appareil sans nom',
      location: locationValue is Map
          ? Location.fromJson(Map<String, dynamic>.from(locationValue))
          : null,
      createdAt: createdAtValue is String
          ? DateTime.tryParse(createdAtValue)?.toLocal()
          : null,
      hasWireGuardProfile: profiles?.hasWireGuardProfile,
      hasOpenVpnProfile: profiles?.hasOpenVpnProfile,
      hasAmneziaWgProfile: profiles?.hasAmneziaWgProfile,
    );
  }
}

class DeviceList {
  const DeviceList({required this.limit, required this.devices});

  final int limit;
  final List<VpnDevice> devices;

  factory DeviceList.fromJson(Map<String, dynamic> json) {
    final items = json['devices'];
    final limit = json['limit'] ?? 2;
    if (items is! List || limit is! int || limit <= 0) {
      throw const FormatException('Liste des appareils invalide.');
    }
    final devices = items
        .map((item) {
          if (item is! Map<String, dynamic> ||
              item['device_id'] is! String ||
              (item['device_id'] as String).isEmpty) {
            throw const FormatException('Appareil invalide.');
          }
          return VpnDevice.fromJson(item);
        })
        .toList(growable: false);
    if (devices.map((device) => device.deviceId).toSet().length !=
        devices.length) {
      throw const FormatException('Identifiants d’appareil dupliqués.');
    }
    return DeviceList(limit: limit, devices: devices);
  }
}

/// Profile identities are distinct even when they share a tunnel type.
enum DeviceProfileProtocol { wireGuard, openVpn, amneziaWg }

class VpnProfile {
  const VpnProfile({required this.protocol, required this.status});

  final DeviceProfileProtocol protocol;
  final String status;

  factory VpnProfile.fromJson(Map<String, dynamic> json) =>
      tryFromJson(json) ??
      (throw const FormatException('Profil VPN invalide.'));

  static VpnProfile? tryFromJson(Map<String, dynamic> json) {
    final protocol = switch (json['protocol']) {
      'wireguard' => DeviceProfileProtocol.wireGuard,
      'openvpn' => DeviceProfileProtocol.openVpn,
      'amneziawg' => DeviceProfileProtocol.amneziaWg,
      _ => null,
    };
    if (protocol == null) return null;
    final status = json['status'];
    return VpnProfile(
      protocol: protocol,
      status: status is String && RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(status)
          ? status
          : 'unknown',
    );
  }
}

class DeviceProfiles {
  const DeviceProfiles({required this.profiles});

  final List<VpnProfile> profiles;

  bool _active(DeviceProfileProtocol protocol) => profiles.any(
    (profile) => profile.protocol == protocol && profile.status == 'active',
  );

  bool get hasWireGuardProfile => _active(DeviceProfileProtocol.wireGuard);
  bool get hasOpenVpnProfile => _active(DeviceProfileProtocol.openVpn);
  bool get hasAmneziaWgProfile => _active(DeviceProfileProtocol.amneziaWg);

  factory DeviceProfiles.fromJson(Map<String, dynamic> json) => DeviceProfiles(
    profiles: (json['profiles'] as List? ?? const [])
        .whereType<Map<String, dynamic>>()
        .map(VpnProfile.tryFromJson)
        .whereType<VpnProfile>()
        .toList(growable: false),
  );
}

/// Activation data is intentionally short-lived. It is handed straight to
/// the Windows OpenVPN bridge and is never displayed, logged or persisted by
/// Dart, which keeps only [notAfter]: at the next connection it decides
/// whether the certificate is renewed first. Natively, only the
/// private key and CSR are persisted (DPAPI); the certificate lives solely in
/// the broker's in-memory reconnect cache.
class OpenVpnActivation {
  const OpenVpnActivation({
    required this.deviceId,
    required this.protocol,
    required this.certificatePem,
    required this.caCertificatePem,
    required this.tlsCryptV2ClientKey,
    required this.endpoint,
    required this.dns,
    required this.address,
    required this.serverName,
    required this.remoteCertTlsServer,
    required this.ciphers,
    required this.notAfter,
    this.addresses = const [],
    this.allowedIps = const [],
    this.ipFamilies = const [IpFamily.ipv4],
    this.locationId,
  });

  final String deviceId;
  final String protocol;
  final String certificatePem;
  final String caCertificatePem;
  final String tlsCryptV2ClientKey;
  final String endpoint;
  final List<String> dns;
  final String address;
  final String serverName;
  final bool remoteCertTlsServer;
  final List<String> ciphers;
  final DateTime notAfter;
  final List<String> addresses;
  final List<String> allowedIps;
  final List<IpFamily> ipFamilies;

  /// The location of the device this activation was obtained for. The API
  /// does not repeat it in its answer.
  final String? locationId;

  OpenVpnActivation at(String? locationId) => OpenVpnActivation(
    deviceId: deviceId,
    protocol: protocol,
    certificatePem: certificatePem,
    caCertificatePem: caCertificatePem,
    tlsCryptV2ClientKey: tlsCryptV2ClientKey,
    endpoint: endpoint,
    dns: dns,
    address: address,
    serverName: serverName,
    remoteCertTlsServer: remoteCertTlsServer,
    ciphers: ciphers,
    notAfter: notAfter,
    addresses: addresses,
    allowedIps: allowedIps,
    ipFamilies: ipFamilies,
    locationId: locationId,
  );

  List<String> get effectiveAddresses =>
      addresses.isEmpty ? List.unmodifiable([address]) : addresses;
  bool get supportsIpv6 =>
      ipFamilies.length == 2 &&
      ipFamilies[0] == IpFamily.ipv4 &&
      ipFamilies[1] == IpFamily.ipv6;

  factory OpenVpnActivation.fromJson(
    Map<String, dynamic> json, {
    required String expectedDeviceId,
  }) {
    String requiredValue(String key) {
      final value = json[key];
      if (value is! String || value.isEmpty || value.contains('\u0000')) {
        throw const FormatException('Profil OpenVPN invalide.');
      }
      return value;
    }

    final deviceId = requiredValue('device_id');
    if (deviceId != expectedDeviceId ||
        !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(deviceId) ||
        json['protocol'] != 'openvpn') {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    final endpoint = requiredValue('endpoint');
    if (InternetAddress.tryParse(endpoint)?.type != InternetAddressType.IPv4) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final serverName = requiredValue('server_name');
    if (!RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$').hasMatch(serverName)) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final rawCiphers = json['ciphers'];
    if (rawCiphers is! List || rawCiphers.isEmpty) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final ciphers = rawCiphers
        .map((item) {
          if (item is! String ||
              !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(item)) {
            throw const FormatException('Profil OpenVPN invalide.');
          }
          return item;
        })
        .toList(growable: false);

    final rawDns = json['dns'];
    if (rawDns is! List || rawDns.isEmpty || rawDns.length > 8) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final dns = rawDns
        .map((item) {
          if (item is! String ||
              item.contains('\u0000') ||
              InternetAddress.tryParse(item)?.type !=
                  InternetAddressType.IPv4) {
            throw const FormatException('Profil OpenVPN invalide.');
          }
          return item;
        })
        .toList(growable: false);

    final address = requiredValue('address');
    final cidr = address.split('/');
    final prefix = cidr.length == 2 ? int.tryParse(cidr[1]) : null;
    if (cidr.length != 2 ||
        prefix == null ||
        prefix < 0 ||
        prefix > 32 ||
        InternetAddress.tryParse(cidr.first)?.type !=
            InternetAddressType.IPv4 ||
        json['remote_cert_tls_server'] != true) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final historicalAllowedIps = json.containsKey('allowed_ips')
        ? _stringList(json['allowed_ips'])
        : const <String>[];
    final tunnel = _parseTunnelIpConfiguration(
      json,
      address: address,
      historicalAllowedIps: historicalAllowedIps,
    );
    final notAfterRaw = requiredValue('not_after');
    final notAfter = DateTime.tryParse(notAfterRaw);
    if (!RegExp(r'^\d{4}-\d{2}-\d{2}T').hasMatch(notAfterRaw) ||
        notAfter == null) {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    final certificatePem = requiredValue('certificate_pem');
    final caCertificatePem = requiredValue('ca_certificate_pem');
    final tlsCryptV2ClientKey = requiredValue('tls_crypt_v2_client_key');
    if (!_isStrictPemSequence(
          certificatePem,
          label: 'CERTIFICATE',
          maxBytes: _maxOpenVpnCertificatePemBytes,
          allowMultiple: false,
        ) ||
        !_isStrictPemSequence(
          caCertificatePem,
          label: 'CERTIFICATE',
          maxBytes: _maxOpenVpnCertificatePemBytes,
          allowMultiple: true,
        ) ||
        !_isStrictPemSequence(
          tlsCryptV2ClientKey,
          label: 'OpenVPN tls-crypt-v2 client key',
          maxBytes: _maxOpenVpnTlsCryptV2KeyBytes,
          allowMultiple: false,
        )) {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: certificatePem,
      caCertificatePem: caCertificatePem,
      tlsCryptV2ClientKey: tlsCryptV2ClientKey,
      endpoint: endpoint,
      dns: dns,
      address: address,
      serverName: serverName,
      remoteCertTlsServer: true,
      ciphers: ciphers,
      notAfter: notAfter.toUtc(),
      addresses: tunnel.addresses,
      allowedIps: tunnel.allowedIps,
      ipFamilies: tunnel.ipFamilies,
    );
  }
}

class AuthSession {
  const AuthSession({required this.accessToken});

  final String accessToken;

  factory AuthSession.fromJson(Map<String, dynamic> json) {
    final accessToken = json['access_token'];
    if (accessToken is! String ||
        RegExp(r'^[\x21-\x7e]{1,8192}$').stringMatch(accessToken) !=
            accessToken) {
      throw const FormatException('Réponse d’authentification invalide.');
    }
    return AuthSession(accessToken: accessToken);
  }
}

bool _isSessionToken(Object? value) =>
    value is String &&
    RegExp(r'^[\x21-\x7e]{1,8192}$').stringMatch(value) == value;

DateTime? _sessionDate(Object? value) {
  if (value is! String || value.length > 64) return null;
  final date = DateTime.tryParse(value);
  // Only a date with its zone is an API UTC instant.
  return date != null && date.isUtc ? date : null;
}

/// The token pair of a renewable session and the API's UTC expiries, as the
/// upgrade and refresh routes return them.
class SessionTokens {
  const SessionTokens({
    required this.accessToken,
    required this.expiresAt,
    required this.refreshToken,
    required this.refreshExpiresAt,
  });

  final String accessToken;
  final DateTime expiresAt;
  final String refreshToken;
  final DateTime refreshExpiresAt;

  factory SessionTokens.fromJson(Map<String, dynamic> json) {
    final accessToken = json['access_token'];
    final refreshToken = json['refresh_token'];
    final expiresAt = _sessionDate(json['expires_at']);
    final refreshExpiresAt = _sessionDate(json['refresh_expires_at']);
    if (!_isSessionToken(accessToken) ||
        !_isSessionToken(refreshToken) ||
        expiresAt == null ||
        refreshExpiresAt == null) {
      // Never repeats a value.
      throw const FormatException('Session renouvelable invalide.');
    }
    return SessionTokens(
      accessToken: accessToken as String,
      expiresAt: expiresAt,
      refreshToken: refreshToken as String,
      refreshExpiresAt: refreshExpiresAt,
    );
  }

  Map<String, String> toJson() => {
    'access_token': accessToken,
    'expires_at': expiresAt.toUtc().toIso8601String(),
    'refresh_token': refreshToken,
    'refresh_expires_at': refreshExpiresAt.toUtc().toIso8601String(),
  };
}

/// A conversion ([upgrade]) or renewal that may have reached the server
/// without its answer. It is only ever sent again as it is: same route,
/// same presented [token], same [requestId].
class PendingSessionRequest {
  const PendingSessionRequest({
    required this.upgrade,
    required this.token,
    required this.requestId,
  });

  final bool upgrade;
  final String token;
  final String requestId;
}

/// The stored renewable session with its pending request, in one record so
/// that a single replacement stores a new pair and drops the request it
/// answers. [tokens] is null only while the first conversion is pending,
/// when the classic token is still the access token.
class RenewableSession {
  const RenewableSession({this.tokens, this.pending})
    : assert(tokens != null || pending != null);

  final SessionTokens? tokens;
  final PendingSessionRequest? pending;

  String get accessToken => tokens?.accessToken ?? pending!.token;

  String encode() => jsonEncode({
    'version': 1,
    ...?tokens?.toJson(),
    if (pending case final pending?)
      'pending': {
        'route': pending.upgrade ? 'upgrade' : 'refresh',
        'token': pending.token,
        'request_id': pending.requestId,
      },
  });

  factory RenewableSession.decode(String value) {
    try {
      final json = jsonDecode(value) as Map<String, dynamic>;
      final stored = json['pending'] as Map<String, dynamic>?;
      final pending = stored == null
          ? null
          : PendingSessionRequest(
              upgrade: switch (stored['route']) {
                'upgrade' => true,
                'refresh' => false,
                _ => throw const FormatException(),
              },
              token: stored['token'] as String,
              requestId: stored['request_id'] as String,
            );
      final tokens = json.containsKey('access_token')
          ? SessionTokens.fromJson(json)
          : null;
      if (json['version'] == 1 &&
          (tokens != null || pending?.upgrade == true) &&
          (pending == null ||
              (_isSessionToken(pending.token) &&
                  RegExp(
                    r'^[A-Za-z0-9_-]{43}$',
                  ).hasMatch(pending.requestId)))) {
        return RenewableSession(tokens: tokens, pending: pending);
      }
    } catch (_) {
      // Falls through: the error never repeats the stored value.
    }
    throw const FormatException('Session enregistrée illisible.');
  }
}

class UserProfile {
  const UserProfile({
    required this.userId,
    required this.email,
    required this.firstName,
    required this.emailVerified,
  });

  final String userId;
  final String email;
  final String firstName;
  final bool emailVerified;

  /// Refuses an answer without an account: it says nothing about whose
  /// session was checked.
  factory UserProfile.fromJson(Map<String, dynamic> json) {
    final userId = json['user_id'];
    if (userId is! String || userId.trim().isEmpty) {
      throw const FormatException('Missing account identifier.');
    }
    return UserProfile(
      userId: userId,
      email: json['email'] as String? ?? '',
      firstName: json['first_name'] as String? ?? '',
      emailVerified: json['email_verified'] as bool? ?? false,
    );
  }
}

/// The stealth transports this version knows, in the order fuzevpnd tries
/// them for each entry. It is the capacity declared to the API, which never
/// hands out a transport the application did not name.
const stealthTransportTypes = <String>[
  'vless-reality-raw',
  'vless-reality-xhttp',
];

final _engineVersionPattern = RegExp(r'^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$');
final _stealthTransportNamePattern = RegExp(r'^[a-z0-9][a-z0-9-]{0,39}$');
final _stealthIdentifierPattern = RegExp(r'^[A-Za-z0-9_-]{1,128}$');
final _stealthEntryIdPattern = RegExp(r'^[A-Za-z0-9_-]{1,80}$');

/// Three numbers of 1 to 3 digits, the only form of an engine version the
/// API accepts and returns.
bool isEngineVersion(Object? value) =>
    value is String && _engineVersionPattern.hasMatch(value);

/// Compares two Xray engine versions number by number, as the API does
/// (`26.11.10` is newer than `26.11.9`): negative when [a] is older, zero
/// when equal, positive when newer. Throws a [FormatException] for anything
/// but three numbers of 1 to 3 digits.
int compareEngineVersions(String a, String b) {
  List<int> numbers(String value) {
    if (!isEngineVersion(value)) {
      throw const FormatException('Version du moteur furtif invalide.');
    }
    return value.split('.').map(int.parse).toList(growable: false);
  }

  final left = numbers(a);
  final right = numbers(b);
  for (var index = 0; index < 3; index++) {
    final order = left[index].compareTo(right[index]);
    if (order != 0) return order;
  }
  return 0;
}

/// An API instant: RFC 3339 with its zone (the API writes UTC, at the
/// second). Null for anything else.
DateTime? _stealthInstant(Object? value) {
  if (value is! String ||
      value.length > 64 ||
      !RegExp(
        r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$',
      ).hasMatch(value)) {
    return null;
  }
  return DateTime.tryParse(value)?.toUtc();
}

/// RFC 3339 in UTC at the second, the form fuzevpnd parses. Truncating a
/// fraction only ever moves an expiry earlier.
String _rfc3339Seconds(DateTime value) {
  final utc = value.toUtc();
  String two(int number) => number.toString().padLeft(2, '0');
  return '${utc.year.toString().padLeft(4, '0')}-${two(utc.month)}-'
      '${two(utc.day)}T${two(utc.hour)}:${two(utc.minute)}:'
      '${two(utc.second)}Z';
}

/// `GET /v1/me/stealth`: whether the account is offered the stealth mode.
/// `location_ids` only helps choosing a location: for a device already
/// enrolled, the answer of `POST /v1/devices/{id}/stealth` decides.
class StealthAvailability {
  const StealthAvailability({
    required this.available,
    this.locationIds = const {},
    this.transports = const [],
    this.engineName,
    this.engineMinVersion,
  });

  /// Exactly `{"available":false}`: mode off, account without the right or
  /// without a usable entry.
  static const unavailable = StealthAvailability(available: false);

  final bool available;
  final Set<String> locationIds;

  /// What the account's entries offer, all nodes together; may name
  /// transports this version does not know.
  final List<String> transports;
  final String? engineName;

  /// Minimum Xray version of the application's engine: an entry silently
  /// refuses an older one.
  final String? engineMinVersion;

  bool get offersKnownTransport =>
      transports.any(stealthTransportTypes.contains);

  factory StealthAvailability.fromJson(Map<String, dynamic> json) {
    const invalid = FormatException('Disponibilité du mode furtif invalide.');
    final available = json['available'];
    if (available is! bool) throw invalid;
    if (!available) return unavailable;
    final locationIds = json['location_ids'];
    final transports = json['transports'];
    final engine = json['engine'];
    if (locationIds is! List ||
        locationIds.any(
          (id) => id is! String || !_stealthIdentifierPattern.hasMatch(id),
        ) ||
        transports is! List ||
        transports.any(
          (type) =>
              type is! String || !_stealthTransportNamePattern.hasMatch(type),
        ) ||
        engine is! Map) {
      throw invalid;
    }
    final engineName = engine['name'];
    final minVersion = engine['min_version'];
    if (engineName is! String ||
        !_stealthTransportNamePattern.hasMatch(engineName) ||
        !isEngineVersion(minVersion)) {
      throw invalid;
    }
    return StealthAvailability(
      available: true,
      locationIds: Set.unmodifiable(locationIds.cast<String>()),
      transports: List.unmodifiable(transports.cast<String>()),
      engineName: engineName,
      engineMinVersion: minVersion as String,
    );
  }
}

/// One way to reach a stealth entry. [uuid], [publicKey] and [shortId] are
/// bearer secrets shared by the accounts of the entry's group: they only
/// open the WireGuard port of the entry's nodes, where the device key is
/// still required, and are never displayed or logged.
class StealthTransport {
  const StealthTransport({
    required this.type,
    required this.uuid,
    required this.serverName,
    required this.publicKey,
    required this.shortId,
    this.fingerprint = 'chrome',
    this.path,
    this.mode,
  });

  final String type;
  final String uuid;
  final String serverName;
  final String publicKey;
  final String shortId;
  final String fingerprint;

  /// XHTTP only.
  final String? path;
  final String? mode;

  /// Null for a type this version does not know: it is skipped, never an
  /// error. A known type must be complete and well formed, with the rules of
  /// fuzevpnd, which would otherwise refuse the whole connection.
  static StealthTransport? fromJson(Object? json) {
    const invalid = FormatException('Entrée furtive invalide.');
    if (json is! Map) throw invalid;
    final type = json['type'];
    if (type is! String) throw invalid;
    if (!stealthTransportTypes.contains(type)) return null;

    String field(String key, bool Function(String value) valid) {
      final value = json[key];
      if (value is! String || !valid(value)) throw invalid;
      return value;
    }

    final uuid = field(
      'uuid',
      (value) =>
          RegExp(
            r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
          ).hasMatch(value) &&
          value != '00000000-0000-0000-0000-000000000000',
    );
    final serverName = field('server_name', _isStealthServerName);
    final publicKey = field('public_key', _isRealityPublicKey);
    final shortId = field(
      'short_id',
      (value) => RegExp(r'^([0-9a-f]{2}){0,8}$').hasMatch(value),
    );
    final fingerprint = json.containsKey('fingerprint')
        ? field('fingerprint', (value) => value == 'chrome')
        : 'chrome';
    final xhttp = type == 'vless-reality-xhttp';
    return StealthTransport(
      type: type,
      uuid: uuid,
      serverName: serverName,
      publicKey: publicKey,
      shortId: shortId,
      fingerprint: fingerprint,
      path: xhttp
          ? field(
              'path',
              (value) => RegExp(r'^/[A-Za-z0-9/_-]{1,64}$').hasMatch(value),
            )
          : null,
      mode: !xhttp
          ? null
          : json['mode'] == null
          ? 'auto'
          : field(
              'mode',
              (value) => const {
                'auto',
                'packet-up',
                'stream-up',
                'stream-one',
              }.contains(value),
            ),
    );
  }

  Map<String, Object> toDaemonArgs() => {
    'type': type,
    'uuid': uuid,
    'serverName': serverName,
    'publicKey': publicKey,
    'shortId': shortId,
    'fingerprint': fingerprint,
    'path': ?path,
    'mode': ?mode,
  };
}

/// A lowercase DNS name of 4 to 253 characters and at least two labels,
/// never an address nor an all-digit name.
bool _isStealthServerName(String value) {
  if (value.length < 4 ||
      value.length > 253 ||
      InternetAddress.tryParse(value) != null ||
      RegExp(r'^[0-9.]+$').hasMatch(value)) {
    return false;
  }
  final labels = value.split('.');
  return labels.length >= 2 &&
      labels.every(
        (label) =>
            RegExp(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(label),
      );
}

/// The 43 base64url characters Xray prints, decoding strictly to 32 bytes.
bool _isRealityPublicKey(String value) {
  if (!RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(value)) return false;
  try {
    final bytes = base64Url.decode('$value=');
    return bytes.length == 32 &&
        base64Url.encode(bytes).replaceAll('=', '') == value;
  } on FormatException {
    return false;
  }
}

/// A stealth entry (the node itself or a relay) and its transports, in the
/// order to try them.
class StealthEntry {
  const StealthEntry({
    required this.entryId,
    required this.address,
    required this.port,
    required this.transports,
    this.addressIpv6,
  });

  final String entryId;

  /// IPv4 literal; fuzevpnd also requires a public address.
  final String address;
  final String? addressIpv6;
  final int port;
  final List<StealthTransport> transports;

  /// Null when none of its transports is known to this version: the entry
  /// is skipped, as fuzevpnd would skip it.
  static StealthEntry? fromJson(Object? json) {
    const invalid = FormatException('Entrée furtive invalide.');
    if (json is! Map) throw invalid;
    final entryId = json['entry_id'];
    final address = json['address'];
    final addressIpv6 = json['address_ipv6'];
    final port = json['port'];
    final rawTransports = json['transports'];
    final ipv4 = address is String ? InternetAddress.tryParse(address) : null;
    if (entryId is! String ||
        !_stealthEntryIdPattern.hasMatch(entryId) ||
        ipv4 == null ||
        ipv4.type != InternetAddressType.IPv4 ||
        ipv4.address != address ||
        (addressIpv6 != null &&
            (addressIpv6 is! String ||
                addressIpv6.contains('%') ||
                InternetAddress.tryParse(addressIpv6)?.type !=
                    InternetAddressType.IPv6)) ||
        port is! int ||
        port < 1 ||
        port > 65535 ||
        rawTransports is! List ||
        rawTransports.isEmpty ||
        rawTransports.length > 8) {
      throw invalid;
    }
    final transports = rawTransports
        .map(StealthTransport.fromJson)
        .whereType<StealthTransport>()
        .toList(growable: false);
    if (transports.map((transport) => transport.type).toSet().length !=
        transports.length) {
      throw invalid;
    }
    if (transports.isEmpty) return null;
    return StealthEntry(
      entryId: entryId,
      address: address as String,
      addressIpv6: addressIpv6 as String?,
      port: port,
      transports: List.unmodifiable(transports),
    );
  }

  Map<String, Object> toDaemonArgs() => {
    'entryId': entryId,
    'address': address,
    'addressIpv6': ?addressIpv6,
    'port': port,
    'transports': [
      for (final transport in transports) transport.toDaemonArgs(),
    ],
  };
}

/// `POST /v1/devices/{id}/stealth`: the entries of one WireGuard device. The
/// WireGuard configuration is not repeated: the one of `POST /v1/devices`
/// stays in use, only its endpoint is replaced locally by fuzevpnd's engine.
class StealthEntries {
  const StealthEntries({
    required this.deviceId,
    required this.persistentKeepalive,
    required this.entries,
    required this.maxParallelConnections,
    required this.refreshAfter,
    required this.validUntil,
    this.source = const {},
  });

  final String deviceId;
  final int persistentKeepalive;
  final List<StealthEntry> entries;
  final int maxParallelConnections;

  /// From then on the entries are requested again (through the open tunnel
  /// when connected).
  final DateTime refreshAfter;

  /// No cached entry is tried from then on.
  final DateTime validUntil;

  /// The API answer as received, kept whole in the cache (the contract asks
  /// to keep the entire response).
  final Map<String, Object?> source;

  bool usableAt(DateTime now) => now.toUtc().isBefore(validUntil);
  bool refreshDueAt(DateTime now) => !now.toUtc().isBefore(refreshAfter);

  /// Throws a [FormatException] on a wrong shape, another device, or 0 or
  /// more than 3 entries. Transports of unknown types are dropped, and so is
  /// an entry left without any.
  factory StealthEntries.fromJson(
    Map<String, dynamic> json, {
    required String expectedDeviceId,
  }) {
    const invalid = FormatException('Entrées furtives invalides.');
    final deviceId = json['device_id'];
    final wireguard = json['wireguard'];
    final rawEntries = json['entries'];
    final policy = json['policy'];
    final refreshAfter = _stealthInstant(json['refresh_after']);
    final validUntil = _stealthInstant(json['valid_until']);
    if (deviceId is! String ||
        deviceId != expectedDeviceId ||
        wireguard is! Map ||
        rawEntries is! List ||
        rawEntries.isEmpty ||
        rawEntries.length > 3 ||
        policy is! Map ||
        refreshAfter == null ||
        validUntil == null ||
        refreshAfter.isAfter(validUntil)) {
      throw invalid;
    }
    final keepalive = wireguard['persistent_keepalive'];
    final maxConnections = policy['max_parallel_connections'];
    final order = policy['order'];
    if (keepalive is! int ||
        (keepalive != 0 && (keepalive < 10 || keepalive > 120)) ||
        maxConnections is! int ||
        maxConnections < 1 ||
        maxConnections > 3 ||
        (order != null && order is! String)) {
      throw invalid;
    }
    final entries = rawEntries
        .map(StealthEntry.fromJson)
        .whereType<StealthEntry>()
        .toList(growable: false);
    if (entries.isEmpty ||
        entries.map((entry) => entry.entryId).toSet().length !=
            entries.length) {
      throw invalid;
    }
    return StealthEntries(
      deviceId: deviceId,
      persistentKeepalive: keepalive,
      entries: List.unmodifiable(entries),
      maxParallelConnections: maxConnections,
      refreshAfter: refreshAfter,
      validUntil: validUntil,
      // A detached copy: the caller's map may change afterwards.
      source: Map.unmodifiable(
        jsonDecode(jsonEncode(json)) as Map<String, dynamic>,
      ),
    );
  }

  /// The `stealth` argument of fuzevpnd's `wireguard.connectStealth`.
  Map<String, Object> toDaemonArgs() => {
    'entries': [for (final entry in entries) entry.toDaemonArgs()],
    'persistentKeepalive': persistentKeepalive,
    'maxParallelConnections': maxParallelConnections,
    'validUntil': _rfc3339Seconds(validUntil),
  };

  Set<String> get _credentials => {
    for (final entry in entries)
      for (final transport in entry.transports)
        '${entry.entryId}\n${transport.uuid}\n${transport.shortId}',
  };

  /// Same entries with the same credentials (`entry_id`, `uuid`,
  /// `short_id`): such an answer cannot fix entries that just failed, so
  /// they are not requested again before [refreshAfter].
  bool sameCredentials(StealthEntries other) {
    final mine = _credentials;
    final theirs = other._credentials;
    return mine.length == theirs.length && mine.containsAll(theirs);
  }
}

/// The `stealth` object of fuzevpnd's `system.hello`: its embedded engine.
/// An older service has none and cannot offer the mode.
class StealthEngineInfo {
  const StealthEngineInfo({
    required this.engine,
    required this.version,
    required this.transports,
  });

  final String engine;
  final String version;
  final List<String> transports;

  /// What this application declares to the API: the transports both it and
  /// the service know, in the application's order.
  List<String> get supportedTransports =>
      List.unmodifiable(stealthTransportTypes.where(transports.contains));

  /// Null when [hello] carries no usable `stealth` object.
  static StealthEngineInfo? fromHello(Map<Object?, Object?>? hello) {
    final stealth = hello?['stealth'];
    if (stealth is! Map) return null;
    final engine = stealth['engine'];
    final version = stealth['version'];
    final transports = stealth['transports'];
    if (engine != 'xray-core' ||
        !isEngineVersion(version) ||
        transports is! List ||
        transports.any(
          (type) =>
              type is! String || !_stealthTransportNamePattern.hasMatch(type),
        )) {
      return null;
    }
    return StealthEngineInfo(
      engine: engine as String,
      version: version as String,
      transports: List.unmodifiable(transports.cast<String>()),
    );
  }
}

String? _stealthEntryIdOrNull(Object? value) =>
    value is String && _stealthEntryIdPattern.hasMatch(value) ? value : null;

String? _stealthTransportOrNull(Object? value) =>
    value is String && _stealthTransportNamePattern.hasMatch(value)
    ? value
    : null;

/// The answer of a successful `wireguard.connectStealth`: the entry and
/// transport that carried the handshake (no address, no secret). The tunnel
/// is up whatever the answer holds, so an unexpected value is only dropped.
class StealthConnectResult {
  const StealthConnectResult({this.entryId, this.transport});

  final String? entryId;
  final String? transport;

  factory StealthConnectResult.fromMap(Map<Object?, Object?>? value) =>
      StealthConnectResult(
        entryId: _stealthEntryIdOrNull(value?['entryId']),
        transport: _stealthTransportOrNull(value?['transport']),
      );
}

/// `wireguard.tunnelTransport`: whether the current WireGuard tunnel goes
/// through fuzevpnd's stealth engine.
class StealthTunnelState {
  const StealthTunnelState({
    required this.stealth,
    this.entryId,
    this.transport,
    this.amneziaWg = false,
  });

  static const direct = StealthTunnelState(stealth: false);
  static const amneziaWgTunnel = StealthTunnelState(
    stealth: false,
    amneziaWg: true,
  );

  final bool stealth;

  /// The tunnel runs on fuzevpnd's AmneziaWG engine (never with stealth).
  final bool amneziaWg;
  final String? entryId;
  final String? transport;

  factory StealthTunnelState.fromMap(Map<Object?, Object?>? value) {
    final stealth = value?['stealth'];
    if (stealth is! bool) {
      throw const FormatException('État du transport furtif invalide.');
    }
    if (!stealth) {
      return value?['amneziawg'] == true ? amneziaWgTunnel : direct;
    }
    return StealthTunnelState(
      stealth: true,
      entryId: _stealthEntryIdOrNull(value?['entryId']),
      transport: _stealthTransportOrNull(value?['transport']),
    );
  }
}

/// The stealth cache of one device, stored under `stealth_cache` in the
/// service's per-account vault, next to the WireGuard key: with it the app
/// connects without the API (blocked on some networks) until [entries]
/// expire. The vault belongs to a Linux user, not to a FuzeVPN account,
/// hence the account and device checked on every read.
class StealthCacheRecord {
  const StealthCacheRecord({
    required this.userId,
    required this.deviceId,
    required this.locationId,
    required this.engineVersion,
    required this.configuration,
    required this.entries,
    required this.receivedAt,
    this.engineOutdatedVersion,
  });

  static const version = 1;

  final String userId;
  final String deviceId;

  /// The location the device was enrolled on: the entries reach its node.
  final String locationId;

  /// Engine version declared when [entries] were requested.
  final String engineVersion;

  /// The configuration of `POST /v1/devices`, reused by a connection made
  /// while the API cannot be reached.
  final DeviceConfiguration configuration;
  final StealthEntries entries;
  final DateTime receivedAt;

  /// Version the API refused with `stealth_engine_outdated`: never declared
  /// again.
  final String? engineOutdatedVersion;

  bool usableAt(DateTime now) => entries.usableAt(now);

  StealthCacheRecord withEngineOutdatedVersion(String? value) =>
      StealthCacheRecord(
        userId: userId,
        deviceId: deviceId,
        locationId: locationId,
        engineVersion: engineVersion,
        configuration: configuration,
        entries: entries,
        receivedAt: receivedAt,
        engineOutdatedVersion: value,
      );

  String encode() => jsonEncode({
    'version': version,
    'userId': userId,
    'deviceId': deviceId,
    'locationId': locationId,
    'engineVersion': engineVersion,
    'configuration': {
      'deviceId': configuration.deviceId,
      'address': configuration.address,
      'addresses': configuration.addresses,
      'ipFamilies': [
        for (final family in configuration.ipFamilies) family.apiValue,
      ],
      'dns': configuration.dns,
      'serverPublicKey': configuration.serverPublicKey,
      'endpoint': configuration.endpoint,
      'allowedIps': configuration.allowedIps,
    },
    'entries': entries.source,
    'receivedAt': _rfc3339Seconds(receivedAt),
    'engineOutdatedVersion': ?engineOutdatedVersion,
  });

  /// Null when [value] is absent, unreadable, or belongs to another account
  /// or device: the cache is then simply empty. Never repeats a stored value.
  static StealthCacheRecord? decode(
    String? value, {
    required String userId,
    required String deviceId,
  }) {
    if (value == null) return null;
    try {
      final json = jsonDecode(value);
      if (json is! Map<String, dynamic> ||
          json['version'] != version ||
          json['userId'] != userId ||
          json['deviceId'] != deviceId) {
        return null;
      }
      final locationId = json['locationId'];
      final engineVersion = json['engineVersion'];
      final outdated = json['engineOutdatedVersion'];
      final receivedAt = _stealthInstant(json['receivedAt']);
      final stored = json['configuration'];
      final rawEntries = json['entries'];
      if (locationId is! String ||
          !_stealthIdentifierPattern.hasMatch(locationId) ||
          !isEngineVersion(engineVersion) ||
          (outdated != null && !isEngineVersion(outdated)) ||
          receivedAt == null ||
          stored is! Map<String, dynamic> ||
          stored['deviceId'] != deviceId ||
          rawEntries is! Map<String, dynamic>) {
        return null;
      }
      // Back to the API form, so that the enrollment rules check it again.
      final addresses = stored['addresses'];
      final configuration = DeviceConfiguration.fromJson({
        'device_id': stored['deviceId'],
        'address': stored['address'],
        'dns': stored['dns'],
        'server_public_key': stored['serverPublicKey'],
        'endpoint': stored['endpoint'],
        'allowed_ips': stored['allowedIps'],
        if (addresses is! List || addresses.isNotEmpty) ...{
          'addresses': addresses,
          'ip_families': stored['ipFamilies'],
        },
      });
      if (configuration.serverPublicKey.isEmpty ||
          configuration.endpoint.isEmpty) {
        return null;
      }
      return StealthCacheRecord(
        userId: userId,
        deviceId: deviceId,
        locationId: locationId,
        engineVersion: engineVersion as String,
        configuration: configuration,
        entries: StealthEntries.fromJson(
          rawEntries,
          expectedDeviceId: deviceId,
        ),
        receivedAt: receivedAt,
        engineOutdatedVersion: outdated as String?,
      );
    } catch (_) {
      // Unreadable: an empty cache. The error never repeats the value.
      return null;
    }
  }
}
