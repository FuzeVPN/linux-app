// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/audit_fixtures.dart' as audit;

const _wg = DaemonChannel('wireguard');
const _ovpn = DaemonChannel('openvpn');
const _wireGuard = MethodChannel('com.fuzevpn/windows_wireguard');
const _openVpn = MethodChannel('com.fuzevpn/windows_openvpn');
const _system = MethodChannel('com.fuzevpn/linux_system');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <List<Object?>>[];
  String? generation;
  int cancellations = 0;
  Future<void> run(Future<void> Function() action) =>
      DaemonChannel.runConnectionCommand(
        action,
        onCancelled: () => cancellations++,
      );

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    calls.clear();
    generation = 'service:1';
    cancellations = 0;
    for (final channel in [_wireGuard, _openVpn]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add([call.method, call.arguments]);
        if (call.method == 'prepareConnection' && generation != null) {
          return {'stopGeneration': generation};
        }
        return null;
      });
    }
  });
  tearDown(() {
    for (final channel in [_wireGuard, _openVpn, _system]) {
      messenger.setMockMethodCallHandler(channel, null);
    }
    PlatformFeatures.debugLinuxOverride = false;
  });

  test(
    'a passive status read covers both reconnects without preparation',
    () async {
      messenger.setMockMethodCallHandler(_system, (call) async {
        calls.add([call.method, call.arguments]);
        return {'stopGeneration': 'service:8'};
      });
      await run(() async {
        await DaemonChannel.trackStopWithoutPreparation();
        await _wg.invokeMethod<bool>('reconnect');
        await DaemonChannel.trackStopWithoutPreparation();
        await _ovpn.invokeMethod<bool>('reconnect');
      });
      expect(calls, [
        [
          'status',
          {'trackStop': true},
        ],
        [
          'reconnect',
          {'stopGeneration': 'service:8'},
        ],
        [
          'reconnect',
          {'stopGeneration': 'service:8'},
        ],
      ]);
    },
  );

  test('one generation covers activation and all protocol fallbacks', () async {
    const options = {'killSwitch': true};
    await run(() async {
      await _wg.invokeMethod<void>('prepareConnection', options);
      await _wg.invokeMethod<void>('connect', options);
      await _ovpn.invokeMethod<void>('prepareConnection', options);
      await _ovpn.invokeMethod<void>('importAndConnect', options);
      await _wg.invokeMapMethod<Object?, Object?>('connectStealth', options);
      await _wg.invokeMethod<void>('connectAmneziaWG', options);
      await _wg.invokeMethod<void>('suspendForMigration');
      await _wg.invokeMethod<void>('connect');
      await _wg.invokeMethod<void>('disconnect');
      generation = 'service:2';
      await _ovpn.invokeMethod<void>('prepareConnection');
      await _ovpn.invokeMethod<void>('connect');
    });
    const guarded = {...options, 'stopGeneration': 'service:1'};
    expect(calls, [
      [
        'prepareConnection',
        {...options, 'trackStop': true},
      ],
      ['connect', guarded],
      [
        'prepareConnection',
        {...guarded, 'trackStop': true},
      ],
      ['importAndConnect', guarded],
      ['connectStealth', guarded],
      ['connectAmneziaWG', guarded],
      ['suspendForMigration', null],
      [
        'connect',
        {'stopGeneration': 'service:1'},
      ],
      ['disconnect', null],
      [
        'prepareConnection',
        {'trackStop': true},
      ],
      [
        'connect',
        {'stopGeneration': 'service:2'},
      ],
    ]);
    expect(cancellations, 0);
  });

  test(
    'callbacks, independent commands and legacy services stay isolated',
    () async {
      final later = Completer<void>();
      late Future<void> callback;
      await run(() async {
        await _wg.invokeMethod<void>('prepareConnection');
        callback = later.future.then((_) => _wg.invokeMethod<void>('connect'));
        generation = null;
        await run(() async {
          await _ovpn.invokeMethod<void>('prepareConnection');
          await _ovpn.invokeMethod<void>('importAndConnect');
        });
        await _wg.invokeMethod<void>('connect');
      });
      later.complete();
      await callback;
      await run(() => _wg.invokeMethod<void>('connect'));
      await _wg.invokeMethod<void>('prepareConnection');
      expect(calls, [
        [
          'prepareConnection',
          {'trackStop': true},
        ],
        [
          'prepareConnection',
          {'trackStop': true},
        ],
        ['importAndConnect', null],
        [
          'connect',
          {'stopGeneration': 'service:1'},
        ],
        ['connect', null],
        ['connect', null],
        ['prepareConnection', null],
      ]);
      expect(cancellations, 0);
    },
  );

  for (final next in ['new-service:1', null]) {
    test('a fallback refuses a changed or lost generation ($next)', () async {
      final cancelled = throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'operation_cancelled',
        ),
      );
      await run(() async {
        await _wg.invokeMethod<void>('prepareConnection');
        generation = next;
        await expectLater(
          _ovpn.invokeMethod<void>('prepareConnection'),
          cancelled,
        );
        await expectLater(_wg.invokeMethod<void>('connect'), cancelled);
        await expectLater(_ovpn.invokeMethod<void>('disconnect'), cancelled);
      });
      expect(cancellations, 1);
      expect(calls, hasLength(2));
    });
  }

  for (final killSwitch in [true, false]) {
    for (final replacement in [
      null,
      VpnProtocol.wireGuard,
      VpnProtocol.openVpn,
    ]) {
      test(
        'a missed CLI stop during enrollment leaves $replacement intact, kill switch $killSwitch',
        () async {
          var cancelled = false;
          var snapshots = 0;
          messenger.setMockMethodCallHandler(_system, (call) async {
            if (call.method != 'status') return {};
            snapshots++;
            if (call.arguments is Map && call.arguments['trackStop'] == true) {
              calls.add(['status', true]);
              return {'stopGeneration': 'service:1'};
            }
            return {
              'tunnel': cancelled && replacement != null
                  ? {
                      'connected': true,
                      'protocol': replacement.name.toLowerCase(),
                    }
                  : null,
            };
          });
          for (final channel in [_wireGuard, _openVpn]) {
            messenger.setMockMethodCallHandler(channel, (call) async {
              final protocol = channel == _wireGuard
                  ? VpnProtocol.wireGuard
                  : VpnProtocol.openVpn;
              final active = cancelled && replacement == protocol;
              switch (call.method) {
                case 'isAvailable':
                  return true;
                case 'isConnected':
                  return active;
                case 'networkProtectionStatus':
                  return {
                    'active': active,
                    'killSwitch': active,
                    'phase': active ? 'tunnel' : 'inactive',
                  };
                case 'getOrCreatePublicKey':
                  return 'synthetic';
                case 'prepareConnection':
                  calls.add([call.method, call.arguments['trackStop']]);
                  return {'stopGeneration': 'service:1'};
                case 'connect':
                  calls.add([call.method, call.arguments['stopGeneration']]);
                  // No waitEvent reply reaches the window.
                  cancelled = true;
                  throw PlatformException(code: 'operation_cancelled');
                case 'importAndConnect':
                case 'connectStealth':
                case 'disconnect':
                  calls.add([call.method, null]);
              }
              return null;
            });
          }
          const location = Location(
            id: 'source',
            city: 'Source',
            countryCode: 'DE',
            displayName: 'Source',
            supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
          );
          final app = AppController(
            api: audit.ProbeApi(),
            store: audit.ProbeStore(),
            window: audit.ProbeWindow(),
          );
          addTearDown(app.dispose);
          await app.initialize();
          app
            ..killSwitchEnabled = killSwitch
            ..locations = const [location]
            ..selectedLocation = location
            ..protocolPreference = VpnProtocolPreference.automatic;
          final before = snapshots;
          await app.quickConnect();
          expect(calls, [
            [killSwitch ? 'prepareConnection' : 'status', true],
            ['connect', 'service:1'],
          ]);
          expect(snapshots, greaterThan(before));
          expect(app.isConnectionBusy, isFalse);
          expect(app.activeProtocol, replacement);
          expect(
            app.vpnStatus,
            replacement == null ? VpnStatus.disconnected : VpnStatus.connected,
          );
          expect(app.tunnelLocationId, isNull);
          expect(app.connectedAt, isNull);
        },
      );
    }
  }
}
