// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/service_status.dart';

const _protection = <String, Object>{
  'protocol': 'wireguard',
  'phase': 'tunnel',
  'enforced': true,
  'splitTunnel': 'include',
  'killSwitch': true,
  'dnsProtection': true,
  'webRtcProtection': false,
  'ownedByAnotherUser': true,
  'ownerAway': true,
};

const _status = <String, Object?>{
  'tunnel': {
    'protocol': 'wireguard',
    'connected': true,
    'transport': 'stealth',
  },
  'protection': _protection,
  'releasePending': false,
  'resolverPending': true,
  'preparing': false,
};

void main() {
  test('partial state cannot stand in for the two connection reads', () {
    expect(tunnelSnapshot(null), isNull);
    expect(tunnelSnapshot({}), isNull);
    for (final tunnel in [
      42,
      {'protocol': 'wireguard', 'reason': 'serverSilent'},
      {'protocol': 'openvpn', 'connected': 0},
      {'protocol': 'unknown', 'connected': true},
    ]) {
      final status = {'tunnel': tunnel, 'protection': _protection};
      expect(tunnelSnapshot(status), isNull);
      final partial = tunnelInPlace(status);
      expect(partial.ownedByAnotherUser, isTrue);
      expect(partial.reason, isNull);
      expect(partial.announces, isFalse);
      expect(partial.stopped, isNull);
    }
  });

  test('an explicit stop can still have pending firewall and DNS cleanup', () {
    final snapshot = tunnelSnapshot({
      ..._status,
      'tunnel': null,
      'protection': null,
      'releasePending': true,
      'stopped': true,
    })!;
    expect(snapshot.wireGuard || snapshot.openVpn, isFalse);
    expect(snapshot.service.stopped, isTrue);
    for (final protocol in VpnProtocol.values) {
      final status = snapshot.protection![protocol]!;
      expect(status.active, isFalse);
      expect(status.phase, 'inactive');
      expect(status.releasePending, isTrue);
      expect(status.resolverPending, isTrue);
    }
  });

  test('complete protection belongs to a single protocol', () {
    final snapshot = tunnelSnapshot(_status)!;
    expect(snapshot.wireGuard, isTrue);
    expect(snapshot.openVpn, isFalse);
    expect(snapshot.transport?.stealth, isTrue);
    expect(snapshot.service.announces, isTrue);
    expect(snapshot.service.preparing, isFalse);
    final held = snapshot.protection![VpnProtocol.wireGuard]!;
    expect(held.active && held.ownedByAnotherUser && held.ownerAway, isTrue);
    expect(held.killSwitch, isTrue);
    expect(held.blocksTraffic, isFalse);
    final other = snapshot.protection![VpnProtocol.openVpn]!;
    expect(
      other.active || other.ownedByAnotherUser || other.ownerAway,
      isFalse,
    );
    expect(held.resolverPending && other.resolverPending, isTrue);
  });

  test('a switch can prepare another protocol before removing the old one', () {
    final status = {
      ..._status,
      'tunnel': {
        'protocol': 'wireguard',
        'connected': false,
        'reason': 'replaced',
      },
      'protection': {
        ..._protection,
        'phase': 'prepared',
        'protocol': 'openvpn',
        'enforced': false,
        'killSwitch': false,
        'dnsProtection': false,
      },
    };
    final snapshot = tunnelSnapshot(status)!;
    expect(snapshot.service.reason, 'replaced');
    final applied = snapshot.protection![VpnProtocol.openVpn]!;
    expect(applied.active, isTrue);
    expect(applied.killSwitch, isFalse);
    expect(snapshot.inForce?.killSwitch, isTrue);
    expect(serviceOptions(status)?.inForce?.dnsProtection, isTrue);
    expect(serviceOptions(status)?.keepsOptions, isTrue);
  });

  test('an inconsistent transition keeps the reason for recovery', () {
    for (final (reason, protection) in [
      ('serverSilent', null),
      ('interfaceLost', {..._protection, 'phase': 'prepared'}),
      ('replaced', _protection),
    ]) {
      final snapshot = tunnelSnapshot({
        ..._status,
        'tunnel': {
          'protocol': 'wireguard',
          'connected': false,
          'reason': reason,
        },
        'protection': protection,
      })!;
      expect(snapshot.service.reason, reason);
      expect(snapshot.protection, isNull);
    }
  });

  test(
    'partial protection requires both fallback reads, preserving tunnel state',
    () {
      for (final status in [
        for (final key in ['releasePending', 'resolverPending', 'protection'])
          {..._status}..remove(key),
        {..._status, 'releasePending': true},
        {..._status, 'resolverPending': 'false'},
        {..._status, 'protection': null},
        for (final key in _protection.keys)
          {
            ..._status,
            'protection': {..._protection}..remove(key),
          },
        for (final change in [
          {'protocol': 'openvpn'},
          {'protocol': 'unknown'},
          {'phase': 'prepared'},
          {'phase': 'inactive'},
          {'splitTunnel': 'unknown'},
          {'enforced': false},
          {'ownedByAnotherUser': false},
          {'ownerAway': 0},
        ])
          {
            ..._status,
            'protection': {..._protection, ...change},
          },
      ]) {
        final snapshot = tunnelSnapshot(status)!;
        expect(snapshot.wireGuard, isTrue);
        expect(snapshot.protection, isNull, reason: status.toString());
      }
    },
  );

  test('only choosing options rejects an unreadable protection record', () {
    final status = {..._status, 'protection': 'invalid'};
    expect(tunnelSnapshot(status)!.protection, isNull);
    expect(tunnelSnapshot(status)!.inForce, isNull);
    expect(() => serviceOptions(status), throwsFormatException);
    expect(serviceOptions(null), isNull);
    expect(serviceOptions({})?.keepsOptions, isFalse);
  });
}
