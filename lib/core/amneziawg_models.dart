// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// AmneziaWG direct (contract `amneziawg-api.md`, `schema_version: 1`).
///
/// AmneziaWG is a WireGuard tunnel whose packets fuzevpnd's amneziawg-go
/// engine disguises: the tunnel, its protection owner and the interface stay
/// WireGuard's, with a key pair of its own and a profile the API delivers
/// on dedicated routes. These models refuse anything the contract does not
/// describe: the engine must never run with parameters this version does not
/// understand.
const amneziaWgSchemaVersion = 1;

final _identifierPattern = RegExp(r'^[A-Za-z0-9_-]{1,128}$');
final _protocolVersionPattern = RegExp(r'^[0-9]{1,3}(\.[0-9]{1,3}){1,2}$');

/// `H1` to `H4`: a message type or a range of them, in decimal without a
/// leading zero (fuzevpnd checks the bounds and the overlaps again).
final _headerPattern = RegExp(r'^[1-9][0-9]{0,9}(-[1-9][0-9]{0,9})?$');

const _parameterNames = <String>{
  'S1',
  'S2',
  'S3',
  'S4',
  'H1',
  'H2',
  'H3',
  'H4',
  'HeaderProtectionKey',
  'RandomTrailers',
  'DisableCookies',
};

bool _isBase64Key(Object? value) {
  if (value is! String || value.length != 44) return false;
  try {
    final bytes = base64.decode(value);
    return bytes.length == 32 && base64.encode(bytes) == value;
  } on FormatException {
    return false;
  }
}

bool _isIpv4(String value) {
  final address = InternetAddress.tryParse(value);
  return address != null &&
      address.type == InternetAddressType.IPv4 &&
      address.address == value;
}

bool _isIpv6(String value) {
  final address = InternetAddress.tryParse(value);
  return address != null &&
      address.type == InternetAddressType.IPv6 &&
      !value.contains('%');
}

bool _isIpv4Prefix(String value) {
  final parts = value.split('/');
  if (parts.length != 2 || !_isIpv4(parts[0])) return false;
  final bits = int.tryParse(parts[1]);
  return bits != null && bits >= 0 && bits <= 32 && '$bits' == parts[1];
}

bool _isIpv6Prefix(String value) {
  final parts = value.split('/');
  if (parts.length != 2 || !_isIpv6(parts[0])) return false;
  final bits = int.tryParse(parts[1]);
  return bits != null && bits >= 0 && bits <= 128 && '$bits' == parts[1];
}

List<String>? _strings(Object? value, {required int max}) {
  if (value is! List || value.isEmpty || value.length > max) return null;
  if (value.any((item) => item is! String)) return null;
  return List.unmodifiable(value.cast<String>());
}

/// The locations of `GET /v1/locations` that offer AmneziaWG
/// (`supported_protocols` and `protocol_capabilities.amneziawg`), by
/// identifier, with their protocol versions and IP families.
class AmneziaWgCatalog {
  const AmneziaWgCatalog(this._locations);

  static const empty = AmneziaWgCatalog({});

  /// Location identifier → what it offers of AmneziaWG.
  final Map<String, AmneziaWgCapability> _locations;

  factory AmneziaWgCatalog.fromLocations(Iterable<Location> locations) =>
      AmneziaWgCatalog(
        Map.unmodifiable({
          for (final location in locations)
            if (location.amneziaWg != null &&
                _identifierPattern.hasMatch(location.id))
              location.id: location.amneziaWg!,
        }),
      );

  /// The version to ask for on [locationId]: the first of [engineVersions]
  /// the location announces, or null when they share none.
  String? protocolVersionFor(String locationId, List<String> engineVersions) {
    final announced = _locations[locationId]?.protocolVersions;
    if (announced == null) return null;
    for (final version in engineVersions) {
      if (announced.contains(version)) return version;
    }
    return null;
  }

  /// The IP families the profiles of [locationId] carry now: IPv4, and
  /// IPv6 while the node's IPv6 exit is confirmed. Null for a location that
  /// does not offer AmneziaWG.
  Set<IpFamily>? ipFamiliesFor(String locationId) =>
      _locations[locationId]?.ipFamilies;

  /// The locations AmneziaWG is offered on with [engineVersions].
  Set<String> locationIdsFor(List<String> engineVersions) => {
    for (final id in _locations.keys)
      if (protocolVersionFor(id, engineVersions) != null) id,
  };
}

/// The `amneziawg` object of fuzevpnd's `system.hello`: its embedded engine.
/// A service older than the protocol has none and cannot offer it.
class AmneziaWgEngineInfo {
  const AmneziaWgEngineInfo({
    required this.engine,
    required this.version,
    required this.protocolVersions,
  });

  final String engine;
  final String version;
  final List<String> protocolVersions;

  /// Null when [hello] carries no usable `amneziawg` object.
  static AmneziaWgEngineInfo? fromHello(Map<Object?, Object?>? hello) {
    final value = hello?['amneziawg'];
    if (value is! Map) return null;
    final engine = value['engine'];
    final version = value['version'];
    final versions = _strings(value['protocolVersions'], max: 8);
    if (engine != 'amneziawg-go' ||
        version is! String ||
        !RegExp(r'^[0-9A-Za-z.+-]{1,64}$').hasMatch(version) ||
        versions == null ||
        versions.any((v) => !_protocolVersionPattern.hasMatch(v))) {
      return null;
    }
    return AmneziaWgEngineInfo(
      engine: engine as String,
      version: version,
      protocolVersions: versions,
    );
  }
}

enum AmneziaWgProfileState { activating, ready }

/// A profile returned when creating a VPN device with AmneziaWG or reading
/// or attaching the profile of an existing device. [configuration] and
/// [parameters] are only set when [state] is ready.
class AmneziaWgProfile {
  const AmneziaWgProfile._({
    required this.deviceId,
    required this.locationId,
    required this.protocolVersion,
    required this.state,
    required this.source,
    this.configuration,
    this.mtu,
    this.persistentKeepalive,
    this.parameters,
  });

  final String deviceId;
  final String locationId;
  final String protocolVersion;
  final AmneziaWgProfileState state;

  /// The JSON received, kept for the protected cache only (it holds the
  /// header protection key): never logged, never shown.
  final Map<String, dynamic> source;
  final DeviceConfiguration? configuration;
  final int? mtu;
  final int? persistentKeepalive;
  final Map<String, Object>? parameters;

  bool get ready => state == AmneziaWgProfileState.ready;

  /// Creation binds the profile to [expectedLocationId] before the new device
  /// ID is known. Subsequent requests and cached profiles bind it to
  /// [expectedDeviceId]. Validation errors never repeat a received value.
  factory AmneziaWgProfile.fromJson(
    Map<String, dynamic> json, {
    String? expectedDeviceId,
    String? expectedLocationId,
    required List<String> protocolVersions,
  }) {
    Never invalid() =>
        throw const FormatException('Profil AmneziaWG invalide.');
    final deviceId = json['device_id'];
    final locationId = json['location_id'];
    final version = json['protocol_version'];
    final state = switch (json['state']) {
      'activating' => AmneziaWgProfileState.activating,
      'ready' => AmneziaWgProfileState.ready,
      _ => null,
    };
    if ((expectedDeviceId == null && expectedLocationId == null) ||
        json['schema_version'] != amneziaWgSchemaVersion ||
        json['protocol'] != 'amneziawg' ||
        version is! String ||
        !protocolVersions.contains(version) ||
        deviceId is! String ||
        !_identifierPattern.hasMatch(deviceId) ||
        (expectedDeviceId != null && deviceId != expectedDeviceId) ||
        locationId is! String ||
        !_identifierPattern.hasMatch(locationId) ||
        (expectedLocationId != null && locationId != expectedLocationId) ||
        state == null) {
      invalid();
    }
    if (state == AmneziaWgProfileState.activating) {
      return AmneziaWgProfile._(
        deviceId: deviceId,
        locationId: locationId,
        protocolVersion: version,
        state: state,
        source: json,
      );
    }

    // The endpoint is the IPv4 literal of the node. The profile is IPv4
    // (the service then blocks native IPv6) or dual stack: an IPv6 address
    // and IPv6 routes too, both or neither.
    final endpoint = json['endpoint'];
    final endpointParts = endpoint is String ? endpoint.split(':') : const [];
    final port = endpointParts.length == 2
        ? int.tryParse(endpointParts[1])
        : null;
    final families = _strings(json['ip_families'], max: 2);
    final addresses = _strings(json['addresses'], max: 8);
    final allowedIps = _strings(json['allowed_ips'], max: 64);
    final dns = _strings(json['dns'], max: 8);
    final mtu = json['mtu'];
    final keepalive = json['persistent_keepalive_seconds'];
    final dualStack =
        families != null &&
        families.length == 2 &&
        families[0] == 'ipv4' &&
        families[1] == 'ipv6';
    bool familiesOf(
      List<String>? values,
      bool Function(String) v4,
      bool Function(String) v6,
    ) =>
        values != null &&
        values.every((value) => v4(value) || (dualStack && v6(value))) &&
        values.any(v4);
    if (endpointParts.length != 2 ||
        !_isIpv4(endpointParts[0]) ||
        port == null ||
        port < 1 ||
        port > 65535 ||
        '$port' != endpointParts[1] ||
        !_isBase64Key(json['server_public_key']) ||
        families == null ||
        !(dualStack || (families.length == 1 && families.single == 'ipv4')) ||
        !familiesOf(addresses, _isIpv4Prefix, _isIpv6Prefix) ||
        (dualStack && !addresses!.any(_isIpv6Prefix)) ||
        !familiesOf(allowedIps, _isIpv4Prefix, _isIpv6Prefix) ||
        (dualStack && !allowedIps!.any(_isIpv6Prefix)) ||
        dns == null ||
        !dns.every(
          (server) => _isIpv4(server) || (dualStack && _isIpv6(server)),
        ) ||
        mtu is! int ||
        mtu < 1280 ||
        mtu > 1420 ||
        keepalive is! int ||
        keepalive < 10 ||
        keepalive > 120) {
      invalid();
    }

    final raw = json['parameters'];
    if (raw is! Map<String, dynamic> ||
        raw.length != _parameterNames.length ||
        !raw.keys.every(_parameterNames.contains)) {
      invalid();
    }
    final parameters = <String, Object>{};
    for (final name in const ['S1', 'S2', 'S3', 'S4']) {
      final value = raw[name];
      if (value is! int || value < 12 || value > 128) invalid();
      parameters[name] = value;
    }
    // A full packet leaves as MTU + S4 + 60 bytes over IPv4 (IPv4, UDP and
    // WireGuard transport overhead): beyond a path of 1500 bytes the engine
    // would fragment what it sends. The service checks the same sum.
    if (mtu + (parameters['S4'] as int) + 60 > 1500) invalid();
    for (final name in const ['H1', 'H2', 'H3', 'H4']) {
      final value = raw[name];
      if (value is! String || !_headerPattern.hasMatch(value)) invalid();
      parameters[name] = value;
    }
    final key = raw['HeaderProtectionKey'];
    if (!_isBase64Key(key) ||
        base64.decode(key as String).every((b) => b == 0)) {
      invalid();
    }
    parameters['HeaderProtectionKey'] = key;
    for (final name in const ['RandomTrailers', 'DisableCookies']) {
      final value = raw[name];
      if (value is! bool) invalid();
      parameters[name] = value;
    }

    return AmneziaWgProfile._(
      deviceId: deviceId,
      locationId: locationId,
      protocolVersion: version,
      state: state,
      source: json,
      configuration: DeviceConfiguration(
        deviceId: deviceId,
        address: addresses!.firstWhere(_isIpv4Prefix),
        addresses: addresses,
        dns: dns,
        serverPublicKey: json['server_public_key'] as String,
        endpoint: endpoint as String,
        allowedIps: allowedIps!,
        ipFamilies: dualStack ? dualStackIpFamilies : const [IpFamily.ipv4],
      ),
      mtu: mtu,
      persistentKeepalive: keepalive,
      parameters: Map.unmodifiable(parameters),
    );
  }

  /// The `amneziawg` argument of fuzevpnd's `wireguard.connectAmneziaWG`.
  Map<String, Object> toDaemonArgs() {
    if (!ready) throw StateError('Profil AmneziaWG en cours d’activation.');
    return {
      'protocolVersion': protocolVersion,
      'mtu': mtu!,
      'persistentKeepalive': persistentKeepalive!,
      'parameters': parameters!,
    };
  }
}

/// The ready profile of the current device, stored under
/// `amneziawg_profile` in the service's per-account vault, next to the
/// keys: it connects without the API (blocked on some networks). The vault
/// belongs to a Linux user, not to a FuzeVPN account, hence the account,
/// device and key checked on every read.
class AmneziaWgProfileRecord {
  const AmneziaWgProfileRecord({
    required this.userId,
    required this.publicKey,
    required this.profile,
  });

  static const version = 1;

  final String userId;

  /// The AmneziaWG public key the profile was delivered for: a recreated
  /// identity cannot use it.
  final String publicKey;
  final AmneziaWgProfile profile;

  String get deviceId => profile.deviceId;
  String get locationId => profile.locationId;

  String encode() => jsonEncode({
    'version': version,
    'userId': userId,
    'publicKey': publicKey,
    'profile': profile.source,
  });

  /// Null when [value] is absent, unreadable, of another account or device,
  /// or no longer understood. Never repeats a stored value.
  static AmneziaWgProfileRecord? decode(
    String? value, {
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) {
    if (value == null) return null;
    try {
      final json = jsonDecode(value);
      if (json is! Map<String, dynamic> ||
          json['version'] != version ||
          json['userId'] != userId ||
          !_isBase64Key(json['publicKey'])) {
        return null;
      }
      final stored = json['profile'];
      if (stored is! Map<String, dynamic>) return null;
      final profile = AmneziaWgProfile.fromJson(
        stored,
        expectedDeviceId: deviceId,
        protocolVersions: protocolVersions,
      );
      if (!profile.ready) return null;
      return AmneziaWgProfileRecord(
        userId: userId,
        publicKey: json['publicKey'] as String,
        profile: profile,
      );
    } catch (_) {
      return null;
    }
  }
}

/// A profile route's answer, with the delay its `Retry-After` asks before
/// the profile is read again (202 while activating).
typedef AmneziaWgProfileAnswer = ({
  AmneziaWgProfile profile,
  int? retryAfterSeconds,
});

/// What the settings say of AmneziaWG: offered, a service without the
/// engine (an update brings it), not offered by the API, or not known yet.
enum AmneziaWgStatus { unknown, available, engineMissing, unavailable }
