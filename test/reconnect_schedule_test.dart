// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/reconnect_schedule.dart';
import 'package:fuzevpn_linux/core/transport_policy.dart';

void main() {
  for (final linux in [true, false]) {
    testWidgets('one timer per retry and one report per outage, Linux=$linux', (
      tester,
    ) async {
      final retries = ReconnectSchedule(
        linux: linux,
        elapsed: () => Duration.zero,
      );
      expect(retries.canSchedule, isFalse);
      retries.lost(VpnProtocol.wireGuard, WireGuardTransport.stealth);
      var fired = 0;
      var scheduledDuringCallback = false;
      void run() {
        scheduledDuringCallback = retries.scheduled;
        retries.countAttempt();
        fired++;
      }

      for (final seconds in [
        3,
        6,
        12,
        24,
        48,
        if (linux) ...[300, 300],
      ]) {
        final before = fired;
        retries.schedule(run);
        retries.schedule(() => fail('duplicate timer'), delay: Duration.zero);
        expect(retries.deferDiagnostic, before != 5);
        await tester.pump(Duration(seconds: seconds - 1));
        expect(fired, before);
        await tester.pump(const Duration(seconds: 1));
        expect(fired, before + 1);
        expect(scheduledDuringCallback, isFalse);
      }
      expect(retries.deferDiagnostic, isFalse);
      expect(retries.initialAttemptsExhausted, isTrue);
      expect(retries.canSchedule, linux);
      retries.cancel();
      expect(retries.protocol, isNull);
      expect(retries.transport, WireGuardTransport.direct);
      expect(retries.initialAttemptsExhausted, isFalse);
    });
  }

  testWidgets('a burst of adapter hints preserves the last scheduled retry', (
    tester,
  ) async {
    final retries = ReconnectSchedule(linux: true, elapsed: () => Duration.zero)
      ..remember(VpnProtocol.openVpn, WireGuardTransport.direct);
    var calls = 0;
    for (var i = 0; i < 5; i++) {
      final delay = retries.restartForEvent(resumed: false);
      expect(delay, const Duration(seconds: 3));
      retries.schedule(() => calls++, delay: delay);
    }
    expect(retries.restartForEvent(resumed: false), isNull);
    await tester.pump(const Duration(seconds: 3));
    expect(calls, 1);
    expect(retries.restartForEvent(resumed: true), const Duration(seconds: 2));
    expect(retries.restartForEvent(resumed: false), const Duration(seconds: 3));
    retries.schedule(() => calls++);
    retries.cancel();
    await tester.pump(const Duration(minutes: 10));
    expect(calls, 1);
  });

  test('a shorter quiet period never shortens a previous one', () {
    var elapsed = Duration.zero;
    final retries = ReconnectSchedule(linux: false, elapsed: () => elapsed);
    retries.ignoreEventsFor(const Duration(seconds: 12));
    elapsed = const Duration(seconds: 4);
    retries.ignoreEventsFor(const Duration(seconds: 3));
    elapsed = const Duration(seconds: 11);
    expect(retries.ignoringEvents, isTrue);
    elapsed = const Duration(seconds: 12);
    expect(retries.ignoringEvents, isFalse);
    retries.ignoreEventsFor(const Duration(seconds: 10));
    retries.lost(VpnProtocol.wireGuard, WireGuardTransport.amneziaWg);
    expect(retries.ignoringEvents, isFalse);
    expect(retries.transport, WireGuardTransport.amneziaWg);
  });
}
