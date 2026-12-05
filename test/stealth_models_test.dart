// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';

import 'support/stealth_fixtures.dart';

void main() {
  group('GET /v1/me/stealth', () {
    test('lit la disponibilité, ses emplacements et la version minimale', () {
      final availability = StealthAvailability.fromJson(
        stealthAvailabilityJson(),
      );
      expect(availability.available, isTrue);
      expect(availability.locationIds, {'frankfurt-01', 'warsaw-01'});
      expect(availability.transports, stealthTransportTypes);
      expect(availability.offersKnownTransport, isTrue);
      expect(availability.engineName, 'xray-core');
      expect(availability.engineMinVersion, '26.11.9');
    });

    test('{"available":false} est une réponse normale sans autre champ', () {
      final availability = StealthAvailability.fromJson(
        jsonDecode('{"available":false}') as Map<String, dynamic>,
      );
      expect(availability.available, isFalse);
      expect(availability.locationIds, isEmpty);
      expect(availability.transports, isEmpty);
      expect(availability.engineMinVersion, isNull);
    });

    test('une liste d’emplacements vide reste disponible', () {
      final availability = StealthAvailability.fromJson(
        stealthAvailabilityJson()..['location_ids'] = <Object?>[],
      );
      expect(availability.available, isTrue);
      expect(availability.locationIds, isEmpty);
    });

    test('un transport inconnu bien formé est gardé, sans compter', () {
      final availability = StealthAvailability.fromJson(
        stealthAvailabilityJson()..['transports'] = ['hysteria2'],
      );
      expect(availability.transports, ['hysteria2']);
      expect(availability.offersKnownTransport, isFalse);
    });

    test('refuse les formes et les types inattendus', () {
      final cases = <Map<String, dynamic>>[
        {},
        {'available': 'true'},
        {'available': 1},
        stealthAvailabilityJson()..remove('location_ids'),
        stealthAvailabilityJson()..['location_ids'] = 'frankfurt-01',
        stealthAvailabilityJson()..['location_ids'] = [1],
        stealthAvailabilityJson()..['location_ids'] = ['bad id'],
        stealthAvailabilityJson()..remove('transports'),
        stealthAvailabilityJson()..['transports'] = ['Vless'],
        stealthAvailabilityJson()..remove('engine'),
        stealthAvailabilityJson()..['engine'] = 'xray-core',
        stealthAvailabilityJson()..['engine'] = {'name': 'xray-core'},
        stealthAvailabilityJson()
          ..['engine'] = {'name': 'xray-core', 'min_version': '26.11'},
        stealthAvailabilityJson()
          ..['engine'] = {'name': 'xray-core', 'min_version': 26},
        stealthAvailabilityJson()
          ..['engine'] = {'name': 7, 'min_version': '26.11.9'},
      ];
      for (final json in cases) {
        expect(
          () => StealthAvailability.fromJson(json),
          throwsFormatException,
          reason: jsonEncode(json),
        );
      }
    });
  });

  group('POST /v1/devices/{id}/stealth', () {
    test('lit les entrées dans l’ordre, avec leurs transports', () {
      final entries = StealthEntries.fromJson(
        stealthEntriesJson(),
        expectedDeviceId: 'dev_1',
      );
      expect(entries.deviceId, 'dev_1');
      expect(entries.persistentKeepalive, 25);
      expect(entries.maxParallelConnections, 3);
      expect(entries.refreshAfter, DateTime.utc(2026, 12, 5, 10));
      expect(entries.validUntil, DateTime.utc(2026, 12, 16, 10));
      expect(entries.entries.map((entry) => entry.entryId), [
        'ent_3f9a',
        'ent_77b0',
      ]);
      final first = entries.entries.first;
      expect(first.address, '203.0.113.24');
      expect(first.addressIpv6, '2001:db8::24');
      expect(first.port, 443);
      expect(first.transports.map((transport) => transport.type), [
        'vless-reality-raw',
        'vless-reality-xhttp',
      ]);
      final raw = first.transports.first;
      expect(raw.uuid, stealthUuid1);
      expect(raw.serverName, 'www.example.test');
      expect(raw.publicKey, stealthPublicKey);
      expect(raw.shortId, '0123abcd');
      expect(raw.fingerprint, 'chrome');
      expect(raw.path, isNull);
      expect(raw.mode, isNull);
      final xhttp = first.transports.last;
      expect(xhttp.path, '/fz_path-1');
      expect(xhttp.mode, 'auto');
      expect(entries.entries.last.addressIpv6, isNull);
    });

    test('garde la réponse entière, détachée de la map lue', () {
      final json = stealthEntriesJson();
      final entries = StealthEntries.fromJson(json, expectedDeviceId: 'dev_1');
      json['device_id'] = 'dev_2';
      expect(entries.source, stealthEntriesJson());
      expect(
        () => entries.source['device_id'] = 'dev_3',
        throwsUnsupportedError,
      );
    });

    test('un mode XHTTP absent vaut auto', () {
      final json = stealthEntriesJson();
      final transports = (json['entries'] as List).first['transports'] as List;
      (transports.last as Map).remove('mode');
      final entries = StealthEntries.fromJson(json, expectedDeviceId: 'dev_1');
      expect(entries.entries.first.transports.last.mode, 'auto');
    });

    test('ignore les types de transport inconnus et une entrée sans '
        'transport connu', () {
      final json = stealthEntriesJson();
      final entries = json['entries'] as List;
      ((entries.first as Map)['transports'] as List).insert(0, {
        'type': 'hysteria2',
        'password': 'unknown-shape',
      });
      entries.add({
        'entry_id': 'ent_future',
        'address': '203.0.113.30',
        'port': 443,
        'transports': [
          {'type': 'vless-cdn-xhttp', 'anything': true},
        ],
      });
      final parsed = StealthEntries.fromJson(json, expectedDeviceId: 'dev_1');
      expect(parsed.entries.map((entry) => entry.entryId), [
        'ent_3f9a',
        'ent_77b0',
      ]);
      expect(parsed.entries.first.transports.map((value) => value.type), [
        'vless-reality-raw',
        'vless-reality-xhttp',
      ]);
    });

    test('aucune entrée utilisable est une réponse invalide', () {
      final json = stealthEntriesJson()
        ..['entries'] = [
          {
            'entry_id': 'ent_future',
            'address': '203.0.113.30',
            'port': 443,
            'transports': [
              {'type': 'hysteria2'},
            ],
          },
        ];
      expect(
        () => StealthEntries.fromJson(json, expectedDeviceId: 'dev_1'),
        throwsFormatException,
      );
    });

    test('refuse un autre appareil, 0 ou plus de 3 entrées', () {
      expect(
        () => StealthEntries.fromJson(
          stealthEntriesJson(),
          expectedDeviceId: 'dev_2',
        ),
        throwsFormatException,
      );
      expect(
        () => StealthEntries.fromJson(
          stealthEntriesJson()..['entries'] = <Object?>[],
          expectedDeviceId: 'dev_1',
        ),
        throwsFormatException,
      );
      final four = [
        for (var index = 0; index < 4; index++)
          stealthEntryJson('ent_$index', '203.0.113.${index + 1}'),
      ];
      expect(
        () => StealthEntries.fromJson(
          stealthEntriesJson()..['entries'] = four,
          expectedDeviceId: 'dev_1',
        ),
        throwsFormatException,
      );
      final three = four.sublist(0, 3);
      expect(
        StealthEntries.fromJson(
          stealthEntriesJson()..['entries'] = three,
          expectedDeviceId: 'dev_1',
        ).entries,
        hasLength(3),
      );
    });

    test('refuse un transport connu mal formé ou une forme inattendue', () {
      void expectInvalid(
        String reason,
        void Function(Map<String, dynamic> json) change,
      ) {
        final json = stealthEntriesJson();
        change(json);
        expect(
          () => StealthEntries.fromJson(json, expectedDeviceId: 'dev_1'),
          throwsFormatException,
          reason: reason,
        );
      }

      Map<dynamic, dynamic> entry(Map<String, dynamic> json) =>
          (json['entries'] as List).first as Map;
      Map<dynamic, dynamic> raw(Map<String, dynamic> json) =>
          (entry(json)['transports'] as List).first as Map;
      Map<dynamic, dynamic> xhttp(Map<String, dynamic> json) =>
          (entry(json)['transports'] as List).last as Map;

      expectInvalid('device_id absent', (json) => json.remove('device_id'));
      expectInvalid('entries objet', (json) => json['entries'] = {});
      expectInvalid('wireguard absent', (json) => json.remove('wireguard'));
      expectInvalid(
        'keepalive texte',
        (json) => json['wireguard'] = {'persistent_keepalive': '25'},
      );
      expectInvalid(
        'keepalive hors bornes',
        (json) => json['wireguard'] = {'persistent_keepalive': 5},
      );
      expectInvalid('policy absente', (json) => json.remove('policy'));
      expectInvalid(
        'plus de 3 connexions',
        (json) => json['policy'] = {'max_parallel_connections': 4},
      );
      expectInvalid(
        'refresh_after absent',
        (json) => json.remove('refresh_after'),
      );
      expectInvalid(
        'valid_until sans fuseau',
        (json) => json['valid_until'] = '2026-12-16T10:00:00',
      );
      expectInvalid(
        'refresh_after après valid_until',
        (json) => json['refresh_after'] = '2026-12-17T10:00:00Z',
      );
      expectInvalid(
        'entrées en double',
        (json) => (json['entries'] as List).add(
          stealthEntryJson('ent_3f9a', '203.0.113.50'),
        ),
      );
      expectInvalid('entry_id vide', (json) => entry(json)['entry_id'] = '');
      expectInvalid(
        'adresse IPv6 en IPv4',
        (json) => entry(json)['address'] = '2001:db8::1',
      );
      expectInvalid(
        'adresse non canonique',
        (json) => entry(json)['address'] = '203.0.113.024',
      );
      expectInvalid(
        'IPv6 invalide',
        (json) => entry(json)['address_ipv6'] = '203.0.113.1',
      );
      expectInvalid('port 0', (json) => entry(json)['port'] = 0);
      expectInvalid('port texte', (json) => entry(json)['port'] = '443');
      expectInvalid(
        'transports vides',
        (json) => entry(json)['transports'] = <Object?>[],
      );
      expectInvalid(
        'transport en double',
        (json) => (entry(json)['transports'] as List).add(raw(json)),
      );
      expectInvalid(
        'UUID en majuscules',
        (json) => raw(json)['uuid'] = stealthUuid1.toUpperCase(),
      );
      expectInvalid(
        'UUID nul',
        (json) => raw(json)['uuid'] = '00000000-0000-0000-0000-000000000000',
      );
      expectInvalid(
        'clé publique de 31 octets',
        (json) => raw(json)['public_key'] = base64Url
            .encode(List.filled(31, 9))
            .replaceAll('=', ''),
      );
      expectInvalid(
        'clé publique avec remplissage',
        (json) => raw(json)['public_key'] = '$stealthPublicKey=',
      );
      expectInvalid('short_id impair', (json) => raw(json)['short_id'] = 'abc');
      expectInvalid(
        'short_id en majuscules',
        (json) => raw(json)['short_id'] = 'ABCD',
      );
      expectInvalid(
        'nom de camouflage en IP',
        (json) => raw(json)['server_name'] = '203.0.113.9',
      );
      expectInvalid(
        'nom de camouflage à une étiquette',
        (json) => raw(json)['server_name'] = 'localhost',
      );
      expectInvalid(
        'nom de camouflage en majuscules',
        (json) => raw(json)['server_name'] = 'WWW.example.test',
      );
      expectInvalid(
        'empreinte firefox',
        (json) => raw(json)['fingerprint'] = 'firefox',
      );
      expectInvalid(
        'chemin XHTTP absent',
        (json) => xhttp(json).remove('path'),
      );
      expectInvalid(
        'chemin XHTTP relatif',
        (json) => xhttp(json)['path'] = 'path',
      );
      expectInvalid(
        'mode XHTTP inconnu',
        (json) => xhttp(json)['mode'] = 'stream-two',
      );
    });

    test('accepte un short_id vide et une empreinte absente', () {
      final json = stealthEntriesJson();
      final raw =
          (((json['entries'] as List).first as Map)['transports'] as List).first
              as Map;
      raw['short_id'] = '';
      raw.remove('fingerprint');
      final transport = StealthEntries.fromJson(
        json,
        expectedDeviceId: 'dev_1',
      ).entries.first.transports.first;
      expect(transport.shortId, '');
      expect(transport.fingerprint, 'chrome');
    });

    test('toDaemonArgs produit exactement l’argument stealth du service', () {
      final entries = StealthEntries.fromJson(
        stealthEntriesJson(),
        expectedDeviceId: 'dev_1',
      );
      expect(entries.toDaemonArgs(), {
        'entries': [
          {
            'entryId': 'ent_3f9a',
            'address': '203.0.113.24',
            'addressIpv6': '2001:db8::24',
            'port': 443,
            'transports': [
              {
                'type': 'vless-reality-raw',
                'uuid': stealthUuid1,
                'serverName': 'www.example.test',
                'publicKey': stealthPublicKey,
                'shortId': '0123abcd',
                'fingerprint': 'chrome',
              },
              {
                'type': 'vless-reality-xhttp',
                'uuid': stealthUuid1,
                'serverName': 'www.example.test',
                'publicKey': stealthPublicKey,
                'shortId': '0123abcd',
                'fingerprint': 'chrome',
                'path': '/fz_path-1',
                'mode': 'auto',
              },
            ],
          },
          {
            'entryId': 'ent_77b0',
            'address': '198.51.100.7',
            'port': 8443,
            'transports': [
              {
                'type': 'vless-reality-raw',
                'uuid': stealthUuid2,
                'serverName': 'cdn.example.test',
                'publicKey': stealthPublicKey,
                'shortId': 'ff',
                'fingerprint': 'chrome',
              },
            ],
          },
        ],
        'persistentKeepalive': 25,
        'maxParallelConnections': 3,
        'validUntil': '2026-12-16T10:00:00Z',
      });
    });

    test('validUntil est écrit en UTC à la seconde, jamais plus tard', () {
      final entries = StealthEntries.fromJson(
        stealthEntriesJson()
          ..['refresh_after'] = '2026-12-05T11:00:00+01:00'
          ..['valid_until'] = '2026-12-16T11:00:00.900+01:00',
        expectedDeviceId: 'dev_1',
      );
      expect(entries.refreshAfter, DateTime.utc(2026, 12, 5, 10));
      expect(entries.toDaemonArgs()['validUntil'], '2026-12-16T10:00:00Z');
    });

    test('validité et renouvellement suivent valid_until et refresh_after', () {
      final entries = StealthEntries.fromJson(
        stealthEntriesJson(),
        expectedDeviceId: 'dev_1',
      );
      expect(entries.refreshDueAt(DateTime.utc(2026, 12, 5, 9, 59)), isFalse);
      expect(entries.refreshDueAt(DateTime.utc(2026, 12, 5, 10)), isTrue);
      expect(entries.usableAt(DateTime.utc(2026, 12, 16, 9, 59)), isTrue);
      expect(entries.usableAt(DateTime.utc(2026, 12, 16, 10)), isFalse);
    });

    test('sameCredentials compare entry_id, uuid et short_id', () {
      StealthEntries parse(Map<String, dynamic> json) =>
          StealthEntries.fromJson(json, expectedDeviceId: 'dev_1');
      final reference = parse(stealthEntriesJson());

      expect(reference.sameCredentials(parse(stealthEntriesJson())), isTrue);
      // Other dates or order, same credentials.
      final reordered = stealthEntriesJson()
        ..['refresh_after'] = '2026-12-08T10:00:00Z';
      reordered['entries'] = (reordered['entries'] as List).reversed.toList();
      expect(reference.sameCredentials(parse(reordered)), isTrue);

      final otherUuid = stealthEntriesJson();
      ((((otherUuid['entries'] as List).last as Map)['transports'] as List)
                  .first
              as Map)['uuid'] =
          stealthUuid1;
      expect(reference.sameCredentials(parse(otherUuid)), isFalse);

      final otherShortId = stealthEntriesJson();
      ((((otherShortId['entries'] as List).last as Map)['transports'] as List)
                  .first
              as Map)['short_id'] =
          'fe';
      expect(reference.sameCredentials(parse(otherShortId)), isFalse);

      final otherEntry = stealthEntriesJson();
      ((otherEntry['entries'] as List).last as Map)['entry_id'] = 'ent_new';
      expect(reference.sameCredentials(parse(otherEntry)), isFalse);

      final fewer = stealthEntriesJson();
      (fewer['entries'] as List).removeLast();
      expect(reference.sameCredentials(parse(fewer)), isFalse);
      expect(parse(fewer).sameCredentials(reference), isFalse);
    });
  });

  group('version du moteur', () {
    test('compare nombre par nombre', () {
      expect(compareEngineVersions('26.11.10', '26.11.9'), greaterThan(0));
      expect(compareEngineVersions('26.11.9', '26.11.10'), lessThan(0));
      expect(compareEngineVersions('26.11.9', '26.11.9'), 0);
      expect(compareEngineVersions('26.9.9', '26.11.9'), lessThan(0));
      expect(compareEngineVersions('27.0.0', '26.11.9'), greaterThan(0));
      expect(compareEngineVersions('026.011.009', '26.11.9'), 0);
    });

    test('refuse ce qui n’est pas trois nombres de 1 à 3 chiffres', () {
      for (final value in [
        '26.11',
        '26.11.9.1',
        'v26.11.9',
        '26.11.1000',
        '',
      ]) {
        expect(
          () => compareEngineVersions(value, '26.11.9'),
          throwsFormatException,
          reason: value,
        );
        expect(isEngineVersion(value), isFalse, reason: value);
      }
    });
  });

  group('réponses du service', () {
    test('system.hello décrit le moteur furtif', () {
      final engine = StealthEngineInfo.fromHello({
        'version': '1.0.2',
        'stealth': {
          'engine': 'xray-core',
          'version': '26.11.9',
          'transports': ['vless-reality-xhttp', 'future', 'vless-reality-raw'],
        },
      });
      expect(engine, isNotNull);
      expect(engine!.version, '26.11.9');
      expect(engine.supportedTransports, stealthTransportTypes);
    });

    test('un service sans moteur ou mal formé n’en a pas', () {
      for (final hello in <Map<Object?, Object?>?>[
        null,
        {'version': '1.0.1'},
        {'stealth': 'xray-core'},
        {
          'stealth': {
            'engine': 'sing-box',
            'version': '1.0.0',
            'transports': [],
          },
        },
        {
          'stealth': {
            'engine': 'xray-core',
            'version': '26.11',
            'transports': <Object?>[],
          },
        },
        {
          'stealth': {
            'engine': 'xray-core',
            'version': '26.11.9',
            'transports': [1],
          },
        },
      ]) {
        expect(StealthEngineInfo.fromHello(hello), isNull, reason: '$hello');
      }
    });

    test('tunnelTransport et le résultat de connectStealth', () {
      expect(StealthTunnelState.fromMap({'stealth': false}).stealth, isFalse);
      final state = StealthTunnelState.fromMap({
        'stealth': true,
        'entryId': 'ent_3f9a',
        'transport': 'vless-reality-xhttp',
      });
      expect(state.stealth, isTrue);
      expect(state.entryId, 'ent_3f9a');
      expect(state.transport, 'vless-reality-xhttp');
      expect(() => StealthTunnelState.fromMap(null), throwsFormatException);
      expect(
        () => StealthTunnelState.fromMap({'stealth': 'yes'}),
        throwsFormatException,
      );

      final result = StealthConnectResult.fromMap({
        'entryId': 'ent_3f9a',
        'transport': 'vless-reality-raw',
      });
      expect(result.entryId, 'ent_3f9a');
      expect(result.transport, 'vless-reality-raw');
      // The tunnel is up whatever the answer: odd values are only dropped.
      final odd = StealthConnectResult.fromMap({
        'entryId': 'bad id',
        'transport': 7,
      });
      expect(odd.entryId, isNull);
      expect(odd.transport, isNull);
    });
  });

  group('cache du mode furtif', () {
    test('l’enregistrement se relit à l’identique', () {
      final record = stealthCacheRecord(
        engineOutdatedVersion: '26.11.8',
        configuration: dualStackConfiguration,
      );
      final decoded = StealthCacheRecord.decode(
        record.encode(),
        userId: 'user-1',
        deviceId: 'dev_1',
      );
      expect(decoded, isNotNull);
      expect(decoded!.locationId, 'frankfurt-01');
      expect(decoded.engineVersion, '26.11.9');
      expect(decoded.engineOutdatedVersion, '26.11.8');
      expect(decoded.receivedAt, DateTime.utc(2026, 12, 2, 10));
      expect(decoded.entries.source, stealthEntriesJson());
      expect(decoded.entries.sameCredentials(record.entries), isTrue);
      final configuration = decoded.configuration;
      expect(configuration.deviceId, 'dev_1');
      expect(configuration.address, '10.8.0.2/32');
      expect(configuration.addresses, ['10.8.0.2/32', 'fd00::2/128']);
      expect(configuration.supportsIpv6, isTrue);
      expect(configuration.dns, ['10.8.0.1']);
      expect(configuration.serverPublicKey, 'server-public-key');
      expect(configuration.endpoint, '203.0.113.10:51820');
      expect(configuration.allowedIps, ['0.0.0.0/0', '::/0']);
      expect(jsonDecode(decoded.encode()), jsonDecode(record.encode()));
    });

    test('la forme enregistrée suit la version 1', () {
      final json =
          jsonDecode(stealthCacheRecord().encode()) as Map<String, dynamic>;
      expect(json.keys.toSet(), {
        'version',
        'userId',
        'deviceId',
        'locationId',
        'engineVersion',
        'configuration',
        'entries',
        'receivedAt',
      });
      expect(json['version'], 1);
      expect(json['entries'], stealthEntriesJson());
      expect(json['receivedAt'], '2026-12-02T10:00:00Z');
      expect(
        (json['configuration'] as Map).keys.toSet(),
        containsAll({
          'deviceId',
          'address',
          'addresses',
          'dns',
          'serverPublicKey',
          'endpoint',
          'allowedIps',
        }),
      );
    });

    test('une configuration historique sans adresses se relit', () {
      final decoded = StealthCacheRecord.decode(
        stealthCacheRecord().encode(),
        userId: 'user-1',
        deviceId: 'dev_1',
      );
      expect(decoded!.configuration.effectiveAddresses, ['10.8.0.2/32']);
      expect(decoded.configuration.allowedIps, ['0.0.0.0/0']);
      expect(decoded.configuration.supportsIpv6, isFalse);
    });

    test('un autre compte, un autre appareil ou un contenu illisible est un '
        'cache vide', () {
      final value = stealthCacheRecord().encode();
      expect(
        StealthCacheRecord.decode(value, userId: 'user-2', deviceId: 'dev_1'),
        isNull,
      );
      expect(
        StealthCacheRecord.decode(value, userId: 'user-1', deviceId: 'dev_2'),
        isNull,
      );
      expect(
        StealthCacheRecord.decode(null, userId: 'user-1', deviceId: 'dev_1'),
        isNull,
      );
      final json = jsonDecode(value) as Map<String, dynamic>;
      for (final change in <void Function(Map<String, dynamic>)>[
        (json) => json['version'] = 2,
        (json) => json.remove('locationId'),
        (json) => json['engineVersion'] = '26',
        (json) => json['engineOutdatedVersion'] = 'old',
        (json) => json['receivedAt'] = 'yesterday',
        (json) => json['configuration'] = 'none',
        (json) => (json['configuration'] as Map)['deviceId'] = 'dev_2',
        (json) => (json['configuration'] as Map)['dns'] = <Object?>[],
        (json) => (json['entries'] as Map)['device_id'] = 'dev_2',
        (json) => (json['entries'] as Map)['entries'] = <Object?>[],
      ]) {
        final copy = jsonDecode(value) as Map<String, dynamic>;
        change(copy);
        expect(
          StealthCacheRecord.decode(
            jsonEncode(copy),
            userId: 'user-1',
            deviceId: 'dev_1',
          ),
          isNull,
        );
      }
      expect(json['userId'], 'user-1');
      for (final garbage in ['', 'null', '[]', '{', 'stealth']) {
        expect(
          StealthCacheRecord.decode(
            garbage,
            userId: 'user-1',
            deviceId: 'dev_1',
          ),
          isNull,
        );
      }
    });

    test('des entrées expirées se relisent mais ne servent plus', () {
      final record = StealthCacheRecord.decode(
        stealthCacheRecord().encode(),
        userId: 'user-1',
        deviceId: 'dev_1',
      )!;
      expect(record.usableAt(DateTime.utc(2026, 12, 16, 9)), isTrue);
      expect(record.usableAt(DateTime.utc(2026, 12, 16, 10)), isFalse);
      expect(
        record.withEngineOutdatedVersion('26.11.9').engineOutdatedVersion,
        '26.11.9',
      );
    });
  });
}
