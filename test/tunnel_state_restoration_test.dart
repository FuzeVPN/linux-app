// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';

import 'support/audit_fixtures.dart' as audit;

// The first read of the tunnel fails while the service is still starting;
// the restoration that follows finds a WireGuard tunnel that goes through
// the stealth engine.
class _LateStealthWireGuard extends audit.ProbeWireGuard {
  int reads = 0;
  int transportReads = 0;

  @override
  Future<bool> isConnected() async {
    if (reads++ == 0) throw PlatformException(code: 'broker_unavailable');
    return connected;
  }

  @override
  Future<StealthTunnelState> tunnelTransport() async {
    transportReads++;
    return const StealthTunnelState(stealth: true);
  }
}

void main() {
  testWidgets('a tunnel restored after a failed first read shows its '
      'transport', (tester) async {
    final wg = _LateStealthWireGuard()
      ..connected = true
      ..protectionActive = true;
    final controller = audit.makeController(wg: wg);
    await controller.initialize();
    await tester.pump();
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.activeProtocol, VpnProtocol.wireGuard);
    // Read by the restoration itself, not by a later observation.
    expect(wg.reads, 2);
    expect(wg.transportReads, 1);
    expect(controller.stealthActive, isTrue);
    controller.dispose();
  });
}
