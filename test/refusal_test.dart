// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/refusal.dart';

void main() {
  late DateTime date;
  late Duration elapsed;
  RetryDeadline deadline(Duration wait) =>
      RetryDeadline(wait, now: () => date, elapsed: () => elapsed);
  setUp(() {
    date = DateTime.utc(2026, 12, 3);
    elapsed = Duration.zero;
  });

  test('a wait ends after the announced time, whatever the clock does', () {
    final wait = deadline(const Duration(seconds: 60));
    expect(wait.seconds, 60);
    date = date.subtract(const Duration(hours: 2));
    elapsed = const Duration(milliseconds: 58500);
    expect(wait.seconds, 2);
    expect(wait.passed, isFalse);
    elapsed = const Duration(seconds: 60);
    expect(wait.passed, isTrue);
    expect(wait.seconds, 0);
  });

  test('the time the computer sleeps counts', () {
    final wait = deadline(const Duration(minutes: 10));
    elapsed = const Duration(seconds: 5);
    date = date.add(const Duration(minutes: 10));
    expect(wait.passed, isTrue);
  });

  test('only the refusals of a server name it', () {
    for (final (code, named) in [
      ('node_unavailable', true),
      ('server_full', true),
      ('capacity_unavailable', true),
      ('ipv6_unavailable', true),
      ('rate_limited', false),
      ('server_error', false),
    ]) {
      final refusal = Refusal.of(
        ApiException(statusCode: 503, errorCode: code),
        step: VpnProtocolPreference.stealth,
        locationId: 'alpha-01',
        deadline: deadline(const Duration(seconds: 30)),
      );
      expect(refusal.locationId, named ? 'alpha-01' : null, reason: code);
      expect(refusal.key, DeviceKey.wireGuard);
      expect(refusal.answer.errorCode, code);
      expect(refusal.answer.retryAfterSeconds, 30);
    }
  });
}
