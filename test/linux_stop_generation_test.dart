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

class _DelayedRegistration extends audit.ProbeApi {
  final started = Completer<void>();
  final release = Completer<void>();
  late Future<void> Function() interrupt;
  late Future<void> stop;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    // Deliberately enter from the command's zone. A user stop must not
    // inherit its pending activation's generation.
    stop = interrupt();
    started.complete();
    await release.future;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <List<Object?>>[];
  String? generation;
  var failActivation = false;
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
    failActivation = false;
    cancellations = 0;
    for (final channel in [_wireGuard, _openVpn]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add([call.method, call.arguments]);
        if (call.method == 'prepareConnection' && generation != null) {
          return {'stopGeneration': generation};
        }
        if (failActivation &&
            const {
              'connect',
              'importAndConnect',
              'connectStealth',
              'connectAmneziaWG',
            }.contains(call.method)) {
          throw PlatformException(code: 'tunnel_failure');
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
    final failed = throwsA(
      isA<PlatformException>().having(
        (error) => error.code,
        'code',
        'tunnel_failure',
      ),
    );
    await run(() async {
      failActivation = true;
      await _wg.invokeMethod<void>('prepareConnection', options);
      await expectLater(_wg.invokeMethod<void>('connect', options), failed);
      await _ovpn.invokeMethod<void>('prepareConnection', options);
      await expectLater(
        _ovpn.invokeMethod<void>('importAndConnect', options),
        failed,
      );
      await expectLater(
        _wg.invokeMapMethod<Object?, Object?>('connectStealth', options),
        failed,
      );
      await expectLater(
        _wg.invokeMethod<void>('connectAmneziaWG', options),
        failed,
      );
      await _wg.invokeMethod<void>('suspendForMigration');
      await expectLater(_wg.invokeMethod<void>('connect'), failed);
      await _wg.invokeMethod<void>('disconnect');
      generation = 'service:2';
      failActivation = false;
      await _ovpn.invokeMethod<void>('prepareConnection');
      await _ovpn.invokeMethod<void>('connect');
      expect(DaemonChannel.currentStopGeneration, isNull);
      await expectLater(
        _wg.invokeMethod<void>('disconnectAll'),
        throwsA(isA<PlatformException>()),
      );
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
      [
        'suspendForMigration',
        {'stopGeneration': 'service:1'},
      ],
      [
        'connect',
        {'stopGeneration': 'service:1'},
      ],
      [
        'disconnect',
        {'stopGeneration': 'service:1', 'trackStop': true},
      ],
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
    'device side effects follow the persisted binding at dispatch',
    () async {
      String? binding;
      await DaemonChannel.runConnectionCommand(
        () async {
          await _wg.invokeMethod<void>('prepareConnection');
          await _wg.invokeMethod<void>('prepareIdentityForAccount');
          binding = '';
          await _wg.invokeMethod<void>('getOrCreatePublicKey');
          binding = 'device-1';
          await _ovpn.invokeMethod<void>('getOrCreateCsr', {
            'deviceId': binding,
          });
          await _ovpn.invokeMethod<void>('deleteProfile');
          await _wg.invokeMethod<void>('connect', {'deviceId': binding});
        },
        onCancelled: () => cancellations++,
        expectedDeviceId: () => binding,
      );
      const first = {'stopGeneration': 'service:1'};
      const registered = {...first, 'expectedDeviceId': 'device-1'};
      expect(calls, [
        [
          'prepareConnection',
          {'trackStop': true},
        ],
        ['prepareIdentityForAccount', first],
        [
          'getOrCreatePublicKey',
          {...first, 'expectedDeviceId': ''},
        ],
        [
          'getOrCreateCsr',
          {...registered, 'deviceId': 'device-1'},
        ],
        ['deleteProfile', registered],
        [
          'connect',
          {...registered, 'deviceId': 'device-1'},
        ],
      ]);
    },
  );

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

  test(
    'an observed generation is claimed once, not on migration or fallback',
    () async {
      messenger.setMockMethodCallHandler(_system, (call) async {
        expect(call.arguments, {'trackStop': true});
        return {'stopGeneration': 'service:0'};
      });
      String? continuation;
      await run(() async {
        await DaemonChannel.trackStopWithoutPreparation();
        expect(DaemonChannel.currentStopGenerationPrepared, isFalse);
        await _wg.invokeMethod<void>('prepareConnection');
        expect(DaemonChannel.currentStopGenerationPrepared, isTrue);
        await _wg.invokeMethod<void>('suspendForMigration');
        continuation = DaemonChannel.currentStopGeneration;
      });
      expect(continuation, 'service:1');
      expect(DaemonChannel.currentStopGeneration, isNull);
      expect(DaemonChannel.currentStopGenerationPrepared, isFalse);
      await run(() async {
        expect(
          DaemonChannel.resumeStopGeneration(continuation, prepared: true),
          isTrue,
        );
        await _ovpn.invokeMethod<void>('prepareConnection');
        await _ovpn.invokeMethod<void>('suspendForMigration');
      });
      expect(calls, [
        [
          'prepareConnection',
          {
            'trackStop': true,
            'stopGeneration': 'service:0',
            'newAttempt': true,
          },
        ],
        [
          'suspendForMigration',
          {'stopGeneration': 'service:1'},
        ],
        [
          'prepareConnection',
          {'trackStop': true, 'stopGeneration': 'service:1'},
        ],
        [
          'suspendForMigration',
          {'stopGeneration': 'service:1'},
        ],
      ]);
    },
  );

  for (final tunnel in [_wireGuard, _openVpn]) {
    test('a rejected suspension cannot continue on ${tunnel.name}', () async {
      final channel = tunnel == _wireGuard ? _wg : _ovpn;
      messenger.setMockMethodCallHandler(tunnel, (call) async {
        calls.add([call.method, call.arguments]);
        if (call.method == 'prepareConnection') {
          return {'stopGeneration': 'old-attempt'};
        }
        throw PlatformException(code: 'operation_cancelled');
      });
      await run(() async {
        await channel.invokeMethod<void>('prepareConnection');
        await expectLater(
          channel.invokeMethod<void>('suspendForMigration'),
          throwsA(isA<PlatformException>()),
        );
        await expectLater(
          channel.invokeMethod<void>('disconnectAll'),
          throwsA(isA<PlatformException>()),
        );
      });
      expect(cancellations, 1);
      expect(calls, [
        [
          'prepareConnection',
          {'trackStop': true},
        ],
        [
          'suspendForMigration',
          {'stopGeneration': 'old-attempt'},
        ],
      ]);
    });
  }

  test(
    'a stop during a deferred command prevents any new side effect',
    () async {
      messenger.setMockMethodCallHandler(_system, (call) async {
        calls.add([call.method, call.arguments]);
        return {'stopGeneration': 'service:4'};
      });
      await run(() async {
        expect(DaemonChannel.resumeStopGeneration('service:3'), isTrue);
        expect(await DaemonChannel.readStopGeneration(), 'service:4');
        expect(DaemonChannel.currentStopGeneration, 'service:3');
        await expectLater(
          DaemonChannel.validateStopGeneration(),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'operation_cancelled',
            ),
          ),
        );
        await expectLater(
          _ovpn.invokeMethod<void>('suspendForMigration'),
          throwsA(isA<PlatformException>()),
        );
      });
      await run(() async {
        await DaemonChannel.trackStopWithoutPreparation();
        expect(DaemonChannel.resumeStopGeneration('service:3'), isFalse);
        expect(DaemonChannel.currentStopGeneration, 'service:4');
      });
      expect(calls, [
        [
          'status',
          {'trackStop': true, 'generationOnly': true},
        ],
        [
          'status',
          {'trackStop': true, 'generationOnly': true},
        ],
        [
          'status',
          {'trackStop': true},
        ],
      ]);
      expect(cancellations, 1);
    },
  );

  for (final lost in [false, true]) {
    test(
      'a conditional disconnect must return its generation, lost=$lost',
      () async {
        messenger.setMockMethodCallHandler(_system, (call) async {
          return {'stopGeneration': 'service:0', 'trackedDisconnect': true};
        });
        messenger.setMockMethodCallHandler(_openVpn, (call) async {
          calls.add([call.method, call.arguments]);
          return lost ? null : {'stopGeneration': 'service:1'};
        });
        await run(() async {
          await DaemonChannel.trackStopWithoutPreparation();
          final stop = _ovpn.invokeMethod<void>('disconnect');
          if (lost) {
            await expectLater(stop, throwsA(isA<PlatformException>()));
            return;
          }
          await stop;
          generation = 'service:2';
          await _wg.invokeMethod<void>('prepareConnection');
          expect(DaemonChannel.currentStopGeneration, 'service:2');
        });
        expect(cancellations, lost ? 1 : 0);
        expect(calls, [
          [
            'disconnect',
            {'trackStop': true, 'stopGeneration': 'service:0'},
          ],
          if (!lost)
            [
              'prepareConnection',
              {
                'trackStop': true,
                'stopGeneration': 'service:1',
                'newAttempt': true,
              },
            ],
        ]);
      },
    );
  }

  for (final duringPost in [false, true]) {
    for (final result in ['stopped', 'replacement', 'legacy', 'lost']) {
      test(
        'a global disconnect does not stop a replacement, result=$result, during POST=$duringPost',
        () async {
          final api = duringPost ? _DelayedRegistration() : audit.ProbeApi();
          final requested = Completer<void>();
          String? active = duringPost ? null : 'wireguard';
          messenger.setMockMethodCallHandler(_system, (call) async {
            return {
              if (call.arguments is Map && call.arguments['trackStop'] == true)
                'stopGeneration': 'service:0',
              'tunnel': active == null
                  ? null
                  : {'protocol': active, 'connected': true},
            };
          });
          for (final channel in [_wireGuard, _openVpn]) {
            final name = channel == _wireGuard ? 'wireguard' : 'openvpn';
            messenger.setMockMethodCallHandler(channel, (call) async {
              switch (call.method) {
                case 'getOrCreatePublicKey':
                  return 'synthetic';
                case 'prepareConnection':
                  return {'stopGeneration': 'service:1'};
                case 'connect':
                case 'importAndConnect':
                  calls.add([name, call.method]);
                  return null;
                case 'disconnectAll':
                  calls.add([name, call.method, call.arguments]);
                  if (!requested.isCompleted) requested.complete();
                  if (result == 'legacy') {
                    throw PlatformException(code: 'not_implemented');
                  }
                  active = result == 'stopped' || duringPost ? null : 'openvpn';
                  if (result == 'lost') {
                    throw PlatformException(code: 'broker_response_timeout');
                  }
                  return null;
                case 'disconnect':
                  calls.add([name, call.method, call.arguments]);
                  active = null;
                  return null;
                case 'isAvailable':
                  return true;
                case 'isConnected':
                case 'isNetworkProtectionActive':
                  return active == name;
                case 'networkProtectionStatus':
                  return {
                    'active': active == name,
                    'killSwitch': active == name,
                    'phase': active == name ? 'tunnel' : 'inactive',
                  };
              }
              return null;
            });
          }
          final app = AppController(
            api: api,
            store: audit.ProbeStore(),
            window: audit.ProbeWindow(),
          );
          addTearDown(app.dispose);
          await app.initialize();
          final replaced = result == 'replacement' || result == 'lost';
          if (api is _DelayedRegistration) {
            api.interrupt = app.disconnectVpn;
            final connecting = app.quickConnect();
            try {
              await api.started.future.timeout(const Duration(seconds: 5));
              await requested.future.timeout(const Duration(seconds: 5));
              expect(app.vpnStatus, VpnStatus.disconnecting);
              if (replaced) active = 'openvpn';
            } finally {
              api.release.complete();
            }
            await connecting;
            await api.stop;
          } else {
            expect(app.activeProtocol, VpnProtocol.wireGuard);
            await app.disconnectVpn();
          }
          expect(calls, [
            ['wireguard', 'disconnectAll', null],
            if (result == 'legacy') ['wireguard', 'disconnect', null],
            if (result == 'legacy' && duringPost)
              ['openvpn', 'disconnect', null],
          ]);
          expect(active, replaced ? 'openvpn' : null);
          expect(app.activeProtocol, replaced ? VpnProtocol.openVpn : null);
          if (result == 'replacement') {
            expect(app.errorMessage, isNull);
            expect(app.tunnelLocationId, isNull);
          }
          expect(
            app.vpnStatus,
            replaced ? VpnStatus.connected : VpnStatus.disconnected,
          );
        },
      );
    }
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
            ['status', true],
            if (killSwitch) ['prepareConnection', true],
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
