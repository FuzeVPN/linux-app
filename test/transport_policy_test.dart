// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/transport_policy.dart';

const _wg = VpnProtocol.wireGuard;
const _ovpn = VpnProtocol.openVpn;
const _direct = Location(
  id: 'wg',
  city: 'A',
  countryCode: 'FR',
  displayName: 'A',
);
const _open = Location(
  id: 'ovpn',
  city: 'B',
  countryCode: 'FR',
  displayName: 'B',
  supportedProtocols: {_ovpn},
);
const _amnezia = Location(
  id: 'awg',
  city: 'C',
  countryCode: 'FR',
  displayName: 'C',
  supportedProtocols: {},
);

TransportPolicy _policy(
  VpnProtocolPreference preference, {
  bool linux = true,
  bool openVpn = true,
  bool noEngine = false,
  Set<String>? stealth,
}) => TransportPolicy(
  preference: preference,
  linux: linux,
  openVpnRuntimeAvailable: openVpn,
  amneziaWgEngineMissing: noEngine,
  amneziaWgLocationIds: const {'awg'},
  stealthLocationIds: stealth,
);

void main() {
  test(
    'only transport errors allow another engine on the current platform',
    () {
      ConnectionFallback? next(
        VpnProtocol protocol,
        String code, {
        bool linux = false,
      }) => ConnectionFallback.afterNative(protocol, code, linux: linux);
      const retry = ConnectionFallback.nextTransport;
      expect(next(_wg, 'tunnel_handshake_timeout', linux: true), retry);
      expect(next(_wg, 'endpoint_resolution_failed', linux: true), isNull);
      expect(next(_wg, 'endpoint_resolution_failed'), retry);
      expect(next(_ovpn, 'openvpn_no_server_response'), retry);
      expect(next(_wg, 'openvpn_no_server_response'), isNull);
      expect(next(_ovpn, 'openvpn_client_certificate_rejected'), isNull);
      expect(next(_wg, 'storage_error'), isNull);
      expect(ConnectionFallback.exhaustedBy('stealth_entries_expired'), isTrue);
      expect(ConnectionFallback.exhaustedBy('permission_denied'), isFalse);
    },
  );

  const auto = VpnProtocolPreference.automatic;
  const wg = VpnProtocolPreference.wireGuard;
  const awg = VpnProtocolPreference.amneziaWg;
  const stealth = VpnProtocolPreference.stealth;
  const open = VpnProtocolPreference.openVpn;
  const nodes = [_open, _amnezia, _direct];

  test('network hints only defer direct transports, once per attempt', () {
    for (final (pending, available, preferred, expected) in [
      (false, true, awg, [awg, stealth]),
      (false, true, null, [stealth, awg]),
      (false, false, null, [stealth]),
      (true, true, awg, [awg, stealth, wg]),
      (true, true, stealth, [stealth, wg, awg]),
      (true, false, stealth, [stealth, wg]),
      (true, true, null, [wg, awg, stealth]),
      (true, false, null, [wg, stealth]),
    ]) {
      expect(
        TransportPolicy.linuxFallbacks(
          wireGuardPending: pending,
          amneziaAvailable: available,
          preferred: preferred,
        ),
        expected,
      );
    }
  });

  test('catalogue and migration agree on the first usable protocol', () {
    for (final (policy, expected) in [
      (_policy(auto), [null, _wg, _wg]),
      (_policy(auto, noEngine: true), [null, null, _wg]),
      (_policy(auto, linux: false), [_ovpn, null, _wg]),
      (_policy(auto, linux: false, openVpn: false), [null, null, _wg]),
      (_policy(wg), [null, null, _wg]),
      (_policy(awg), [null, _wg, null]),
      (_policy(stealth), [null, null, _wg]),
      (_policy(stealth, stealth: {'ovpn', 'awg'}), [null, null, null]),
      (_policy(open), [_ovpn, null, null]),
      (_policy(open, openVpn: false), [null, null, null]),
    ]) {
      expect(nodes.map(policy.compatibleProtocol), expected);
      for (final (index, node) in nodes.indexed) {
        expect(
          policy.preferredLocation([node]),
          expected[index] == null ? null : node,
        );
      }
    }
  });

  test('automatic selection preserves a valid choice, then prefers direct', () {
    for (final linux in [true, false]) {
      final policy = _policy(auto, linux: linux);
      final alternative = linux ? _amnezia : _open;
      expect(
        policy.preferredLocation(nodes, selectedId: alternative.id),
        alternative,
      );
      expect(policy.preferredLocation(nodes), _direct);
      const second = Location(
        id: 'wg-2',
        city: 'D',
        countryCode: 'FR',
        displayName: 'D',
      );
      expect(
        policy.preferredLocation([...nodes, second], selectedId: 'missing'),
        _direct,
      );
      expect(
        policy.preferredLocation([...nodes, second], selectedId: second.id),
        second,
      );
      expect(policy.preferredLocation(nodes.take(2).toList()), alternative);
      expect(
        policy.planFor(_direct),
        linux ? ConnectionPlan.linuxAutomatic : ConnectionPlan.windowsAutomatic,
      );
      expect(
        policy.planFor(alternative),
        linux ? ConnectionPlan.linuxAutomatic : ConnectionPlan.openVpn,
      );
    }
    expect(_policy(auto).planFor(_open), isNull);
    expect(_policy(auto).planFor(null), isNull);
    expect(_policy(auto).planFor(_amnezia)!.supportedBy(_amnezia), isTrue);
    expect(ConnectionPlan.stealth.supportedBy(_amnezia), isFalse);
    expect(ConnectionPlan.amneziaWg.supportedBy(_amnezia), isTrue);
  });

  test('an explicit OpenVPN attempt may recheck a missing runtime', () {
    final policy = _policy(open, openVpn: false);
    expect(policy.compatibleProtocol(_open), isNull);
    expect(policy.planFor(_open), ConnectionPlan.openVpn);
    expect(policy.planFor(_open)!.supportedBy(_direct), isFalse);
  });

  test('restoring the former tunnel overrides every new preference', () {
    for (final preference in VpnProtocolPreference.values) {
      final policy = _policy(preference);
      for (final (transport, expected) in const [
        (WireGuardTransport.direct, ConnectionPlan.wireGuard),
        (WireGuardTransport.stealth, ConnectionPlan.stealth),
        (WireGuardTransport.amneziaWg, ConnectionPlan.amneziaWg),
      ]) {
        expect(
          policy.planFor(_direct, forced: _wg, restored: transport),
          expected,
        );
        expect(
          policy.planFor(_open, forced: _ovpn, restored: transport),
          ConnectionPlan.openVpn,
        );
      }
    }
  });

  test('resuming a forced protocol never enters the automatic chain', () {
    for (final (preference, expected) in [
      (
        auto,
        [
          ConnectionPlan.wireGuard,
          ConnectionPlan.stealth,
          ConnectionPlan.amneziaWg,
        ],
      ),
      (
        wg,
        [
          ConnectionPlan.wireGuard,
          ConnectionPlan.stealth,
          ConnectionPlan.amneziaWg,
        ],
      ),
      (
        awg,
        [
          ConnectionPlan.amneziaWg,
          ConnectionPlan.stealth,
          ConnectionPlan.amneziaWg,
        ],
      ),
      (
        stealth,
        [
          ConnectionPlan.stealth,
          ConnectionPlan.stealth,
          ConnectionPlan.stealth,
        ],
      ),
    ]) {
      final policy = _policy(preference);
      expect(
        WireGuardTransport.values.map(
          (mode) => policy.planFor(_direct, forced: _wg, resume: mode),
        ),
        expected,
      );
    }
  });

  test('only direct manual plans can write network hints', () {
    expect(ConnectionPlan.wireGuard.manualStep, wg);
    expect(ConnectionPlan.amneziaWg.manualStep, awg);
    for (final plan in [
      ConnectionPlan.stealth,
      ConnectionPlan.openVpn,
      ConnectionPlan.linuxAutomatic,
      ConnectionPlan.windowsAutomatic,
    ]) {
      expect(plan.manualStep, isNull);
    }
  });
}
