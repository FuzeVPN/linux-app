// SPDX-License-Identifier: MPL-2.0
// Synthetic stealth answers of the API contract (docs/stealth-api.md of the
// control plane). No real entry, credential or address.
import 'dart:convert';

import 'package:fuzevpn_linux/core/models.dart';

const stealthUuid1 = '2f1c7a64-3b5e-4c1d-9a8b-7e6f5d4c3b2a';
const stealthUuid2 = '9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a';

/// 43 base64url characters decoding to 32 bytes, like Xray's REALITY keys.
final stealthPublicKey = base64Url
    .encode(List<int>.generate(32, (index) => index * 7 % 256))
    .replaceAll('=', '');

Map<String, dynamic> stealthAvailabilityJson() => {
  'available': true,
  'location_ids': ['frankfurt-01', 'warsaw-01'],
  'transports': ['vless-reality-raw', 'vless-reality-xhttp'],
  'engine': {'name': 'xray-core', 'min_version': '26.11.9'},
};

Map<String, dynamic> stealthEntryJson(String entryId, String address) => {
  'entry_id': entryId,
  'address': address,
  'port': 443,
  'transports': [
    {
      'type': 'vless-reality-raw',
      'uuid': stealthUuid2,
      'server_name': 'cdn.example.test',
      'public_key': stealthPublicKey,
      'short_id': 'ff',
      'fingerprint': 'chrome',
    },
  ],
};

Map<String, dynamic> stealthEntriesJson({String deviceId = 'dev_1'}) => {
  'device_id': deviceId,
  'wireguard': {'persistent_keepalive': 25},
  'entries': [
    {
      'entry_id': 'ent_3f9a',
      'address': '203.0.113.24',
      'address_ipv6': '2001:db8::24',
      'port': 443,
      'transports': [
        {
          'type': 'vless-reality-raw',
          'uuid': stealthUuid1,
          'server_name': 'www.example.test',
          'public_key': stealthPublicKey,
          'short_id': '0123abcd',
          'fingerprint': 'chrome',
        },
        {
          'type': 'vless-reality-xhttp',
          'uuid': stealthUuid1,
          'server_name': 'www.example.test',
          'public_key': stealthPublicKey,
          'short_id': '0123abcd',
          'fingerprint': 'chrome',
          'path': '/fz_path-1',
          'mode': 'auto',
        },
      ],
    },
    {...stealthEntryJson('ent_77b0', '198.51.100.7'), 'port': 8443},
  ],
  'policy': {'max_parallel_connections': 3, 'order': 'as_listed'},
  'refresh_after': '2026-12-05T10:00:00Z',
  'valid_until': '2026-12-16T10:00:00Z',
};

StealthEntries stealthEntries({String deviceId = 'dev_1'}) =>
    StealthEntries.fromJson(
      stealthEntriesJson(deviceId: deviceId),
      expectedDeviceId: deviceId,
    );

/// A single-stack configuration as older enrollments return it.
const singleStackConfiguration = DeviceConfiguration(
  deviceId: 'dev_1',
  address: '10.8.0.2/32',
  dns: ['10.8.0.1'],
  serverPublicKey: 'server-public-key',
  endpoint: '203.0.113.10:51820',
  allowedIps: ['0.0.0.0/0'],
);

const dualStackConfiguration = DeviceConfiguration(
  deviceId: 'dev_1',
  address: '10.8.0.2/32',
  addresses: ['10.8.0.2/32', 'fd00::2/128'],
  ipFamilies: dualStackIpFamilies,
  dns: ['10.8.0.1'],
  serverPublicKey: 'server-public-key',
  endpoint: '203.0.113.10:51820',
  allowedIps: ['0.0.0.0/0', '::/0'],
);

StealthCacheRecord stealthCacheRecord({
  DeviceConfiguration configuration = singleStackConfiguration,
  String? engineOutdatedVersion,
}) => StealthCacheRecord(
  userId: 'user-1',
  deviceId: 'dev_1',
  locationId: 'frankfurt-01',
  engineVersion: '26.11.9',
  configuration: configuration,
  entries: stealthEntries(),
  receivedAt: DateTime.utc(2026, 12, 2, 10),
  engineOutdatedVersion: engineOutdatedVersion,
);
