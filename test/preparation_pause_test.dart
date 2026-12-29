// SPDX-License-Identifier: MPL-2.0
// The profiles prepared in the background while the API fails: attempts
// farther and farther apart, never inside a wait the server announced, and
// at once when the network comes back or the user chooses something.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/linux_opening.dart';
import 'support/linux_service.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  const hour = Duration(hours: 1);
  int asked(LinuxOpening o, String request) =>
      o.computer.events.where((event) => event == request).length;

  Future<LinuxOpening> watching(
    WidgetTester tester, {
    String protocol = 'wireguard',
    bool enrolled = true,
    required void Function(AccountServer) failing,
  }) async {
    final o = LinuxOpening(
      tester,
      protocol: protocol,
      launch: false,
      enrolled: enrolled,
    );
    failing(o.server);
    await o.show();
    return o;
  }

  Future<void> networkReturns(LinuxOpening o) =>
      o.computer.connectivity(o.app, WindowsConnectivityEvent.networkAvailable);

  for (final (name, answer) in [
    ('a server failure', refusal(500, 'internal')),
    ('no answer', unanswered),
    ('a limit without a wait', refusal(429, 'rate_limited')),
  ]) {
    testWidgets('$name to the registration', (tester) async {
      final o = await watching(
        tester,
        enrolled: false,
        failing: (server) => server.refusals['register'] = answer,
      );
      expect(asked(o, 'register'), 1);
      await o.pass(const Duration(minutes: 3));
      expect(asked(o, 'register'), greaterThan(1));
      await o.pass(hour);
      expect(asked(o, 'register'), inInclusiveRange(5, 9));

      if (answer.statusCode != 429) {
        final before = asked(o, 'register');
        await networkReturns(o);
        expect(asked(o, 'register'), before + 1);
        // The attempts are close again.
        await o.pass(const Duration(minutes: 1));
        expect(asked(o, 'register'), before + 2);
      }

      o.server.refusals.clear();
      await o.pass(hour);
      expect(o.server.devicesOfAccount, ['dev_new_1']);
      await o.hide();
    });
  }

  testWidgets('another server is asked as soon as it is chosen', (
    tester,
  ) async {
    final o = await watching(
      tester,
      enrolled: false,
      failing: (server) =>
          server.refusals['register'] = refusal(500, 'internal'),
    );
    await o.pass(hour);
    final before = asked(o, 'register');
    await o.run(o.app.selectLocation(beta));
    expect(asked(o, 'register'), before + 1);
    await o.hide();
  });

  testWidgets('a wait the server announced holds when the network returns', (
    tester,
  ) async {
    final o = await watching(
      tester,
      enrolled: false,
      failing: (server) =>
          server.refusals['register'] = refusal(503, 'unavailable', 600),
    );
    expect(asked(o, 'register'), 1);
    await o.pass(const Duration(minutes: 5));
    await networkReturns(o);
    await o.pass(const Duration(minutes: 4));
    expect(asked(o, 'register'), 1);
    o.server.refusals.clear();
    await o.pass(const Duration(minutes: 2));
    expect(asked(o, 'register'), 2);
    expect(o.server.devicesOfAccount, ['dev_new_1']);
    await o.hide();
  });

  testWidgets('the Stealth entries fail: the direct profile is kept', (
    tester,
  ) async {
    final o = await watching(
      tester,
      protocol: 'stealth',
      failing: (server) =>
          server.refusals['stealth'] = refusal(503, 'unavailable'),
    );
    await o.pass(hour);
    expect(asked(o, 'stealth'), inInclusiveRange(5, 9));
    expect(asked(o, 'attach wireguard'), 1);

    o.server.refusals.clear();
    final before = asked(o, 'stealth');
    await networkReturns(o);
    expect(asked(o, 'stealth'), before + 1);
    await o.pass(hour);
    expect(asked(o, 'stealth'), before + 1);
    await o.hide();
  });

  testWidgets('the availability of Stealth waits as long as announced', (
    tester,
  ) async {
    final o = await watching(
      tester,
      protocol: 'stealth',
      failing: (server) => server.refusals['stealth availability'] = refusal(
        429,
        'rate_limited',
        3600,
      ),
    );
    expect(o.server.stealthAvailabilityReads, 1);
    await o.pass(const Duration(minutes: 30));
    expect(asked(o, 'attach wireguard'), 1);
    // Neither the settings nor the network ask before the end.
    await o.run(o.app.refreshStealthAvailability());
    await networkReturns(o);
    await o.pass(const Duration(minutes: 29));
    expect(o.server.stealthAvailabilityReads, 1);
    expect(asked(o, 'stealth'), 0);

    o.server.refusals.clear();
    await o.pass(const Duration(minutes: 2));
    expect(o.server.stealthAvailabilityReads, 2);
    expect(asked(o, 'stealth'), 1);
    await o.hide();
  });

  testWidgets('the availability of Stealth fails without a wait', (
    tester,
  ) async {
    final o = await watching(
      tester,
      protocol: 'stealth',
      failing: (server) =>
          server.refusals['stealth availability'] = refusal(500, 'internal'),
    );
    await o.pass(hour);
    final reads = o.server.stealthAvailabilityReads;
    expect(reads, inInclusiveRange(5, 9));
    expect(asked(o, 'attach wireguard'), 1);
    expect(asked(o, 'stealth'), 0);

    o.server.refusals.clear();
    await networkReturns(o);
    expect(o.server.stealthAvailabilityReads, reads + 1);
    expect(asked(o, 'stealth'), 1);
    await o.hide();
  });
}
