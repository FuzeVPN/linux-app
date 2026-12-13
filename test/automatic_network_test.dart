// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/automatic_network.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const service = MethodChannel('com.fuzevpn/linux_system');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const network = AutomaticNetwork();
  const direct = VpnProtocolPreference.wireGuard;
  const amnezia = VpnProtocolPreference.amneziaWg;
  const reply = {'generation': 'A', 'wireguard': true, 'amneziawg': false};

  setUp(() {
    final previous = PlatformFeatures.debugLinuxOverride;
    PlatformFeatures.debugLinuxOverride = true;
    addTearDown(() {
      PlatformFeatures.debugLinuxOverride = previous;
      messenger.setMockMethodCallHandler(service, null);
    });
  });

  test('only direct transports can be skipped or reported', () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(service, (call) async {
      calls.add(call);
      return reply;
    });
    final plan = await network.forLocation('n-1');
    expect(plan.shouldSkip(direct), isTrue);
    expect(plan.shouldSkip(amnezia), isFalse);
    await plan.markWorking(direct);
    await plan.markBlocked(amnezia);
    for (final step in [
      VpnProtocolPreference.stealth,
      VpnProtocolPreference.openVpn,
      VpnProtocolPreference.automatic,
    ]) {
      expect(plan.shouldSkip(step), isFalse);
      await plan.markBlocked(step);
      await plan.markWorking(step);
    }
    expect(calls.map((call) => call.method), everyElement('automaticNetwork'));
    expect(calls.map((call) => call.arguments), [
      {'locationId': 'n-1'},
      {
        'locationId': 'n-1',
        'generation': 'A',
        'step': 'wireguard',
        'blocked': false,
      },
      {
        'locationId': 'n-1',
        'generation': 'A',
        'step': 'amneziawg',
        'blocked': true,
      },
    ]);
  });

  test(
    'old or unreadable services keep the complete automatic chain',
    () async {
      for (final value in [
        null,
        <String, Object>{},
        {...reply, 'generation': ''},
        {...reply, 'amneziawg': 0},
        PlatformException(code: 'not_implemented'),
      ]) {
        var calls = 0;
        messenger.setMockMethodCallHandler(service, (call) async {
          calls++;
          if (value is PlatformException) throw value;
          return value;
        });
        final plan = await network.forLocation('n-1');
        expect(plan.shouldSkip(direct), isFalse);
        expect(plan.shouldSkip(amnezia), isFalse);
        await plan.markBlocked(direct);
        expect(calls, 1);
      }
    },
  );

  test('failed feedback never fails a connection', () async {
    var calls = 0;
    messenger.setMockMethodCallHandler(service, (call) async {
      if (++calls == 1) return reply;
      throw PlatformException(code: 'broker_unavailable');
    });
    final plan = await network.forLocation('n-1');
    await plan.markWorking(direct);
    await plan.markBlocked(amnezia);
    expect(calls, 3);
  });

  test('no IPC outside Linux or without a selected location', () async {
    var calls = 0;
    messenger.setMockMethodCallHandler(service, (call) async {
      calls++;
      return reply;
    });
    final absent = await network.forLocation('');
    PlatformFeatures.debugLinuxOverride = false;
    final unsupported = await network.forLocation('n');
    for (final plan in [absent, unsupported]) {
      expect(plan.shouldSkip(direct), isFalse);
      await plan.markBlocked(direct);
    }
    expect(calls, 0);
  });
}
