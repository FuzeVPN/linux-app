// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/migration_polling.dart';
import 'package:fuzevpn_linux/core/models.dart';

const _marker = StoredLocationMigration(
  migrationId: 'move',
  deviceId: 'device',
  targetLocationId: 'target',
  userId: 'account',
);

MigrationPolling _polling(WidgetTester tester) {
  final clock = tester.binding.clock;
  final start = clock.now();
  return MigrationPolling(
    now: clock.now,
    elapsed: () => clock.now().difference(start),
  )..restart();
}

void main() {
  testWidgets(
    'One timer, one second minimum and an inclusive two-minute limit',
    (tester) async {
      final polling = _polling(tester);
      var polls = 0;
      void poll() => polls++;

      polling.schedule(3, () => fail('superseded timer'));
      expect(polling.schedule(0, poll), isTrue);
      await tester.pump(const Duration(milliseconds: 999));
      expect(polls, 0);
      await tester.pump(const Duration(milliseconds: 1));
      expect(polls, 1);
      expect(polling.scheduled, isFalse);
      expect(polling.schedule(119, poll), isTrue);
      await tester.pump(const Duration(seconds: 119));
      expect(polls, 2);
      expect(polling.schedule(1, poll), isFalse);
      polling.pause(() => fail('no Retry-After to wait for'));
      expect(polling.paused, isTrue);
      expect(polling.scheduled, isFalse);
      polling.restart();
      expect(polling.paused, isFalse);
      expect(polling.schedule(1, poll), isTrue);
      await tester.pump(const Duration(seconds: 1));
      expect(polls, 3);
    },
  );

  testWidgets('Restarting the window cancels the previous poll', (
    tester,
  ) async {
    final polling = _polling(tester);
    var polls = 0;
    polling.schedule(2, () => polls++);
    polling.restart(marker: _marker);
    await tester.pump(const Duration(seconds: 2));
    expect(polls, 0);
    expect(polling.scheduled, isFalse);
  });

  testWidgets('A pending Retry-After takes precedence over an earlier poll', (
    tester,
  ) async {
    final polling = _polling(tester);
    var polls = 0;
    polling.deferRetry(_marker, const Duration(seconds: 8));
    await tester.pump(const Duration(seconds: 3));
    expect(polling.schedule(2, () => polls++), isTrue);
    await tester.pump(const Duration(seconds: 4));
    expect(polls, 0);
    expect(polling.retryPending, isTrue);
    await tester.pump(const Duration(seconds: 1));
    expect(polls, 1);
    expect(polling.retryPending, isFalse);
  });

  testWidgets('A long wait after relaunch wakes the button without polling', (
    tester,
  ) async {
    final original = _polling(tester);
    final saved = original.deferRetry(_marker, const Duration(minutes: 5));
    await tester.pump(const Duration(minutes: 1));
    final polling = _polling(tester)..restart(marker: saved);
    var available = false;
    expect(polling.schedule(1, () => fail('unexpected poll')), isFalse);
    polling.pause(() => available = true);
    await tester.pump(const Duration(seconds: 239));
    expect(available, isFalse);
    expect(polling.retryPending, isTrue);
    await tester.pump(const Duration(seconds: 1));
    expect(available, isTrue);
    expect(polling.retryPending, isFalse);
    expect(polling.paused, isTrue);
  });

  testWidgets('A manual poll consumes a legacy deadline and its timer', (
    tester,
  ) async {
    final deadline = tester.binding.clock.now().add(const Duration(seconds: 5));
    final legacy = StoredLocationMigration(
      migrationId: _marker.migrationId,
      deviceId: _marker.deviceId,
      targetLocationId: _marker.targetLocationId,
      userId: _marker.userId,
      retryNotBefore: deadline,
    );
    final polling = _polling(tester)..restart(marker: legacy);
    expect(polling.retryPending, isTrue);
    polling.schedule(10, () => fail('manual refresh has already started'));
    await tester.pump(const Duration(seconds: 5));
    expect(polling.retryPending, isFalse);
    polling.beginPoll();
    expect(polling.scheduled, isFalse);
    await tester.pump(const Duration(seconds: 5));
  });

  test(
    'Clock changes cannot extend a restored wait past the original delay',
    () {
      var wall = DateTime.utc(2026, 12, 1);
      var elapsed = Duration.zero;
      final polling = MigrationPolling(now: () => wall, elapsed: () => elapsed);
      final saved = polling.deferRetry(_marker, const Duration(seconds: 10));
      wall = wall.subtract(const Duration(hours: 1));
      polling.restart(marker: saved);
      wall = wall.add(const Duration(days: 1));
      elapsed = const Duration(seconds: 9);
      expect(polling.retryPending, isTrue);
      elapsed = const Duration(seconds: 10);
      expect(polling.retryPending, isFalse);
      polling.restart(marker: saved);
      expect(polling.retryPending, isFalse);
    },
  );

  testWidgets(
    'Cancellation invalidates replies but only clearing forgets a wait',
    (tester) async {
      final polling = _polling(tester);
      final epoch = polling.epoch;
      polling.deferRetry(_marker, const Duration(seconds: 15));
      polling.schedule(2, () => fail('cancelled poll'));
      polling.cancel();
      expect(polling.epoch, isNot(epoch));
      expect(polling.scheduled, isFalse);
      expect(polling.retryPending, isTrue);
      polling.pause(() => fail('cleared move'));
      polling.cancel(clear: true);
      expect(polling.paused, isFalse);
      expect(polling.retryPending, isFalse);
      await tester.pump(const Duration(minutes: 5));
    },
  );
}
