// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/audit_fixtures.dart' as audit;

const _wireGuard = MethodChannel('com.fuzevpn/windows_wireguard');
const _openVpn = MethodChannel('com.fuzevpn/windows_openvpn');
const _system = MethodChannel('com.fuzevpn/linux_system');

class _DeviceLimitApi extends audit.ProbeApi {
  int registrations = 0;

  // Both places are taken by other devices.
  @override
  Future<DeviceList> devices(String token) async => const DeviceList(
    limit: 2,
    devices: [
      audit.device,
      VpnDevice(
        deviceId: 'device-other',
        name: 'Other',
        location: audit.source,
        createdAt: null,
      ),
    ],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrations++;
    throw const ApiException(
      statusCode: 409,
      errorCode: 'device_limit',
      observedHttpStatus: 409,
    );
  }
}

/// A refusal of the account, known before any tunnel, does not leave the
/// network cut by the protection the connection armed (ubuntu2204, device
/// limit). A protection found in place stays, as after a failed tunnel.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <List<Object?>>[];
  var protection = false;
  var armedBefore = false;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    calls.clear();
    protection = false;
    armedBefore = false;
    messenger.setMockMethodCallHandler(_system, (call) async {
      if (call.method != 'status') return null;
      final tracked =
          call.arguments is Map && call.arguments['trackStop'] == true;
      return {if (tracked) 'stopGeneration': 'service:0', 'tunnel': null};
    });
    for (final channel in [_wireGuard, _openVpn]) {
      final name = channel == _wireGuard ? 'wireguard' : 'openvpn';
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'getOrCreatePublicKey':
            return 'synthetic';
          case 'isAvailable':
            return true;
          case 'isConnected':
            return false;
          case 'isNetworkProtectionActive':
            return protection && name == 'wireguard';
          case 'networkProtectionStatus':
            final active = protection && name == 'wireguard';
            return {
              'active': active,
              'killSwitch': active,
              'phase': active ? 'prepared' : 'inactive',
            };
          case 'prepareConnection':
            calls.add([name, call.method]);
            final armed = !protection && !armedBefore;
            protection = true;
            return {'stopGeneration': 'service:1', 'armed': armed};
          case 'connect':
          case 'disconnect':
          case 'disconnectAll':
            calls.add([name, call.method, call.arguments]);
            if (call.method != 'connect') protection = false;
            return {'stopGeneration': 'service:2'};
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

  for (final preference in [
    VpnProtocolPreference.wireGuard,
    VpnProtocolPreference.automatic,
  ]) {
    for (final armed in [true, false]) {
      test('a device limit releases only the protection the connection armed, '
          '${preference.name}, armed=$armed', () async {
        final api = _DeviceLimitApi();
        final app = AppController(
          api: api,
          store: audit.ProbeStore(),
          window: audit.ProbeWindow(),
        );
        addTearDown(app.dispose);
        await app.initialize();
        app.protocolPreference = preference;
        // Without arming, the service found a protection already in place.
        armedBefore = !armed;

        await app.quickConnect();

        expect(api.registrations, 1);
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.deviceLimit,
        );
        expect(
          app.deviceEnrollmentIssue?.message,
          'Limite atteinte. Retirez un appareil avant d’en ajouter un autre.',
        );
        expect(calls, [
          ['wireguard', 'prepareConnection'],
          // Conditional: the service refuses it if another client prepared,
          // connected or stopped since.
          if (armed)
            [
              'wireguard',
              'disconnectAll',
              {'trackStop': true, 'stopGeneration': 'service:1'},
            ],
        ]);
        expect(protection, !armed);
        if (armed) {
          expect(app.vpnStatus, VpnStatus.error);
          expect(app.retainsBlockingProtection, isFalse);
          expect(app.errorMessage, isNull);
        } else {
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.errorMessage, contains('kill switch'));
        }
      });
    }
  }

  test('a tunnel tried since the preparation keeps its protection', () async {
    messenger.setMockMethodCallHandler(_wireGuard, (call) async {
      if (call.method == 'prepareConnection') {
        return {'stopGeneration': 'service:1', 'armed': true};
      }
      if (call.method == 'connect') {
        throw PlatformException(code: 'tunnel_handshake_timeout');
      }
      return null;
    });
    const wg = DaemonChannel('wireguard');
    final seen = <bool>[];
    await DaemonChannel.runConnectionCommand(() async {
      seen.add(DaemonChannel.currentPreparationArmedWithoutTunnel);
      await wg.invokeMethod<void>('prepareConnection', {'killSwitch': true});
      seen.add(DaemonChannel.currentPreparationArmedWithoutTunnel);
      await expectLater(
        wg.invokeMethod<void>('connect'),
        throwsA(isA<PlatformException>()),
      );
      seen.add(DaemonChannel.currentPreparationArmedWithoutTunnel);
      // A later preparation finds the first one's protection in place.
      await wg.invokeMethod<void>('prepareConnection', {'killSwitch': true});
      seen.add(DaemonChannel.currentPreparationArmedWithoutTunnel);
    }, onCancelled: () {});
    expect(seen, [false, true, false, false]);
    expect(DaemonChannel.currentPreparationArmedWithoutTunnel, isFalse);
  });
}
