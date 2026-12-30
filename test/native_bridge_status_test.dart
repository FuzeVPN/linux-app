// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/openvpn_bridge.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
  const openVpnChannel = MethodChannel('com.fuzevpn/windows_openvpn');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() {
    messenger.setMockMethodCallHandler(wireGuardChannel, null);
    messenger.setMockMethodCallHandler(openVpnChannel, null);
  });

  test(
    'suspending, resuming and stopping use the selected bridge only',
    () async {
      final calls = <(String, String, Object?)>[];
      for (final channel in [wireGuardChannel, openVpnChannel]) {
        messenger.setMockMethodCallHandler(channel, (call) async {
          calls.add((channel.name, call.method, call.arguments));
          return call.method == 'reconnect' ? true : null;
        });
      }
      final wg = WireGuardBridge()
        ..configureNetworkProtection(
          killSwitch: false,
          dnsProtection: true,
          webRtcProtection: false,
        );
      final ovpn = OpenVpnBridge()..configureAutomaticReconnect(false);
      for (final (channel, bridge) in [
        (wireGuardChannel, wg),
        (openVpnChannel, ovpn),
      ]) {
        await bridge.prepareNetworkProtection();
        await bridge.suspendForMigration();
        expect(await bridge.reconnect(), isTrue);
        await bridge.disconnect();
        expect(calls.map((entry) => entry.$1), everyElement(channel.name));
        expect(calls.map((entry) => entry.$2), [
          'prepareConnection',
          'suspendForMigration',
          'reconnect',
          'disconnect',
        ]);
        expect(calls.first.$3, {
          'killSwitch': bridge == ovpn,
          'dnsProtection': true,
          'webRtcProtection': bridge == ovpn,
        });
        expect(calls.skip(1).map((entry) => entry.$3), everyElement(isNull));
        calls.clear();
      }
    },
  );

  test(
    'only an explicit native empty address list authorizes pre-runtime DNS',
    () async {
      messenger.setMockMethodCallHandler(wireGuardChannel, (_) async => null);
      await expectLater(
        WireGuardBridge().resolveApiAddresses(),
        throwsFormatException,
      );
      messenger.setMockMethodCallHandler(
        wireGuardChannel,
        (_) async => <String>[],
      );
      expect(await WireGuardBridge().resolveApiAddresses(), isEmpty);
    },
  );

  test(
    'both bridges preserve actual partial-policy and Windows ownership flags',
    () async {
      Future<Object?> status(MethodCall call) async => {
        'active': true,
        'killSwitch': false,
        'phase': 'tunnel',
        'ownedByAnotherUser': true,
      };
      messenger.setMockMethodCallHandler(wireGuardChannel, status);
      messenger.setMockMethodCallHandler(openVpnChannel, status);
      for (final state in [
        await WireGuardBridge().networkProtectionStatus(),
        await OpenVpnBridge().networkProtectionStatus(),
      ]) {
        expect(state.active, isTrue);
        expect(state.blocksTraffic, isFalse);
        expect(state.ownedByAnotherUser, isTrue);
      }
    },
  );

  test('the kill switch of an inclusion is not a full block', () async {
    for (final (mode, blocks) in [
      (null, true),
      ('off', true),
      ('exclude', true),
      ('include', false),
    ]) {
      messenger.setMockMethodCallHandler(
        wireGuardChannel,
        (_) async => {
          'active': true,
          'killSwitch': true,
          'phase': 'prepared',
          'splitTunnel': ?mode,
        },
      );
      final state = await WireGuardBridge().networkProtectionStatus();
      expect(state.killSwitch, isTrue);
      expect(state.blocksTraffic, blocks, reason: '$mode');
    }
  });

  test(
    'malformed or absent native state cannot become a full-block claim',
    () async {
      for (final value in [
        null,
        {'active': true, 'killSwitch': true, 'phase': 'inactive'},
      ]) {
        messenger.setMockMethodCallHandler(
          wireGuardChannel,
          (_) async => value,
        );
        await expectLater(
          WireGuardBridge().networkProtectionStatus(),
          throwsFormatException,
        );
      }
    },
  );
}
