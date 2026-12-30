// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/native_protection.dart';

void main() {
  const wg = VpnProtocol.wireGuard;
  const ovpn = VpnProtocol.openVpn;

  test('sign-out never infers an idle VPN from an unanswered read', () {
    const values = [true, false, null];
    final readings = [
      for (final w in values)
        for (final o in values) (wireGuard: w, openVpn: o),
    ];
    for (final tunnels in readings) {
      for (final filters in readings) {
        final presence = (tunnels: tunnels, filters: filters);
        final bits = [
          tunnels.wireGuard,
          filters.wireGuard,
          tunnels.openVpn,
          filters.openVpn,
        ];
        expect(presence.unknown, bits.contains(null));
        expect(presence.idle, bits.every((value) => value == false));
        VpnProtocol? stop({VpnProtocol? active, VpnProtocol? retained}) =>
            presence.protocolToStop(
              active: active,
              retained: retained,
              unconfirmed: presence.unknown,
            );
        expect(stop(active: ovpn, retained: wg), ovpn);
        expect(stop() == null, presence.idle);
        if (bits.take(2).contains(true)) {
          expect(stop(retained: ovpn), wg);
        } else if (bits.contains(true)) {
          expect(stop(retained: wg), ovpn);
        } else {
          expect(stop(retained: wg), wg);
        }
      }
    }
  });

  test('only an unread owner can survive a missing positive observation', () {
    for (final w in [true, false, null]) {
      for (final o in [true, false, null]) {
        final ProtocolReadings readings = (wireGuard: w, openVpn: o);
        final active = w == true
            ? wg
            : o == true
            ? ovpn
            : null;
        expect(readings.active, active);
        expect(readings.retaining(null), active);
        expect(readings.retaining(wg), active ?? (w == null ? wg : null));
        expect(readings.retaining(ovpn), active ?? (o == null ? ovpn : null));
        expect(readings.absent, w == false && o == false);
        expect(readings.unknown, w == null || o == null);
        expect(readings.duplicate, w == true && o == true);
      }
    }
  });

  test('a legacy bit preserves a stop action without claiming a block', () {
    final protection = NativeProtection();
    const status = NetworkProtectionStatus(
      active: true,
      phase: 'prepared',
      killSwitch: true,
      runtimeAbsent: true,
    );
    VpnStatus observed({bool preparing = false}) => protection.observedStatus(
      connected: null,
      retained: wg,
      preparing: preparing,
    );
    protection.record(wg, (status: status, active: true), linux: false);
    expect(observed(preparing: true), VpnStatus.blocked);
    protection.record(wg, (status: null, active: true), linux: false);
    expect(protection.presence.active, wg);
    expect(protection.runtimeAbsent, isTrue);
    expect(observed(), VpnStatus.error);
    expect(observed(preparing: true), VpnStatus.disconnected);
    protection.tunnelDisconnected();
    expect(protection.runtimeAbsent, isFalse);
  });

  test(
    'an unread status or a stop cannot confirm firewall and DNS cleanup',
    () {
      const pending = NetworkProtectionStatus(
        active: false,
        phase: 'inactive',
        killSwitch: false,
        releasePending: true,
        resolverPending: true,
      );
      final protection = NativeProtection();
      protection.record(wg, (status: pending, active: false), linux: false);
      expect(protection.releasePending, isFalse);
      protection.record(wg, (status: pending, active: false), linux: true);
      protection.record(ovpn, (status: null, active: null), linux: true);
      protection.tunnelDisconnected();
      expect(protection.resolverPending, isTrue);
      expect(
        protection.observedStatus(
          connected: null,
          retained: null,
          preparing: false,
        ),
        VpnStatus.error,
      );
      protection.tunnelConnected();
      expect(protection.releasePending, isFalse);
      expect(protection.resolverPending, isFalse);
    },
  );
}
