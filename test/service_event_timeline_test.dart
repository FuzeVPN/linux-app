// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/service_event_timeline.dart';

void main() {
  final start = DateTime.utc(2026, 1, 1);
  const tick = Duration(microseconds: 1);
  late DateTime wall;
  late Duration elapsed;
  late ServiceEventTimeline timeline;

  setUp(() {
    wall = start;
    elapsed = Duration.zero;
    timeline = ServiceEventTimeline(now: () => wall, elapsed: () => elapsed);
  });

  test('commands and receipts remain ordered across clock corrections', () {
    elapsed = const Duration(minutes: 1);
    expect(timeline.timestamp(), start);
    wall = wall.subtract(const Duration(hours: 2));
    timeline.recordConnectRequest();
    expect(timeline.lastConnectRequest, start.add(tick));
    elapsed -= tick;
    expect(timeline.timestamp(), start.add(tick * 2));
    elapsed = const Duration(minutes: 2);
    expect(timeline.timestamp(), start.add(const Duration(minutes: 1)));
  });

  test('only receipts at or after the latest connect request count', () {
    expect(timeline.hasCurrentArrival([start]), isTrue);
    timeline.recordConnectRequest();
    final old = timeline.timestamp();
    timeline.recordConnectRequest();
    final latest = timeline.lastConnectRequest!;
    expect(timeline.hasCurrentArrival([old]), isFalse);
    expect(timeline.consumeLegacyStops([old]), isFalse);
    expect(timeline.hasCurrentArrival([old, latest]), isTrue);
    expect(timeline.consumeLegacyStops([old, latest]), isTrue);
  });

  test('a stop in flight can receive one echo before it returns', () async {
    final reply = Completer<void>();
    final sending = timeline.sendDisconnect(() => reply.future);
    elapsed = const Duration(minutes: 12);
    final arrival = timeline.timestamp();
    expect(timeline.consumeLegacyStops([arrival]), isFalse);
    reply.complete();
    await sending;
    expect(timeline.consumeLegacyStops([arrival]), isTrue);
  });

  test('legacy batches consume echoes even after an unrelated stop', () async {
    final earlier = timeline.timestamp();
    await timeline.sendDisconnect(() async {});
    await timeline.sendDisconnect(() async {});
    final one = timeline.timestamp();
    final two = timeline.timestamp();
    expect(timeline.consumeLegacyStops([earlier, one, two]), isTrue);
    expect(timeline.consumeLegacyStops([two]), isTrue);
  });

  test('the earliest matching stop consumes the first echo', () async {
    await timeline.sendDisconnect(() async {});
    elapsed = const Duration(seconds: 3);
    await timeline.sendDisconnect(() async {});
    expect(timeline.consumeLegacyStops([timeline.timestamp()]), isFalse);
    elapsed = const Duration(seconds: 6);
    expect(timeline.consumeLegacyStops([timeline.timestamp()]), isFalse);
  });

  test('lost replies close the span and grace is strictly under 5 s', () async {
    final sending = timeline.sendDisconnect(() async {
      elapsed = const Duration(seconds: 2);
      throw StateError('lost reply');
    });
    await expectLater(sending, throwsStateError);
    final cutoff = start.add(elapsed + const Duration(seconds: 5));
    expect(timeline.consumeLegacyStops([cutoff]), isTrue);
    expect(timeline.consumeLegacyStops([cutoff.subtract(tick)]), isFalse);
  });

  for (final over in [Duration.zero, tick]) {
    test('late delivery at 10 minutes plus $over', () async {
      await timeline.sendDisconnect(
        () async => elapsed = const Duration(seconds: 1),
      );
      elapsed += const Duration(minutes: 10) + over;
      await timeline.sendDisconnect(() async {});
      expect(timeline.consumeLegacyStops([start]), over > Duration.zero);
    });
  }

  test('a new send keeps at most the last 32 spans', () async {
    const gap = Duration(seconds: 6);
    for (var i = 0; i < 33; i++) {
      await timeline.sendDisconnect(() async {});
      elapsed += gap;
    }
    expect(timeline.consumeLegacyStops([start]), isTrue);
    expect(timeline.consumeLegacyStops([start.add(gap)]), isFalse);
  });

  test(
    'a new service forgets pending echoes but preserves the request',
    () async {
      timeline.recordConnectRequest();
      final request = timeline.lastConnectRequest;
      final reply = Completer<void>();
      final sending = timeline.sendDisconnect(() => reply.future);
      timeline.clearDisconnects();
      reply.complete();
      await sending;
      expect(timeline.lastConnectRequest, request);
      expect(timeline.consumeLegacyStops([timeline.timestamp()]), isTrue);
    },
  );
}
