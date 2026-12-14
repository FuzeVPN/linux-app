// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/openvpn_bridge.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

// The service brings a lost tunnel back by itself, also once the window is
// closed. It follows the automatic reconnection setting of the account,
// which each connection carries.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<List<MethodCall>> record(String name) async {
    final channel = MethodChannel(name);
    final calls = <MethodCall>[];
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    return calls;
  }

  Object? setting(MethodCall call) =>
      (call.arguments as Map<Object?, Object?>)['autoReconnect'];

  test('a WireGuard connection carries the automatic reconnection '
      'setting', () async {
    final calls = await record('com.fuzevpn/windows_wireguard');
    const configuration = DeviceConfiguration(
      deviceId: 'device-1',
      address: '10.10.0.2/24',
      dns: ['10.10.0.1'],
      serverPublicKey: 'public-key-not-displayed',
      endpoint: '198.51.100.10:51820',
      allowedIps: ['0.0.0.0/0', '::/0'],
      addresses: ['10.10.0.2/24', 'fd00::2/128'],
      ipFamilies: dualStackIpFamilies,
    );
    final bridge = WireGuardBridge();
    await bridge.connect(configuration);
    bridge.configureAutomaticReconnect(false);
    await bridge.connect(configuration);
    bridge.configureAutomaticReconnect(true);
    await bridge.connect(configuration);

    expect(calls.map((call) => call.method), ['connect', 'connect', 'connect']);
    expect(calls.map(setting), [true, false, true]);
  });

  test('an OpenVPN connection carries the automatic reconnection '
      'setting', () async {
    final calls = await record('com.fuzevpn/windows_openvpn');
    final activation = OpenVpnActivation(
      deviceId: 'device-1',
      protocol: 'openvpn',
      certificatePem: 'certificate-not-displayed',
      caCertificatePem: 'ca-not-displayed',
      tlsCryptV2ClientKey: 'tls-key-not-displayed',
      endpoint: '198.51.100.10',
      dns: const ['10.10.0.1'],
      address: '10.10.0.2/24',
      serverName: 'frankfurt-01.openvpn.fuzevpn.internal',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
      addresses: const ['10.10.0.2/24', 'fd00::2/128'],
      allowedIps: const ['0.0.0.0/0', '::/0'],
      ipFamilies: dualStackIpFamilies,
    );
    final bridge = OpenVpnBridge();
    await bridge.importAndConnect(activation);
    bridge.configureAutomaticReconnect(false);
    await bridge.importAndConnect(activation);

    expect(calls.map((call) => call.method), [
      'importAndConnect',
      'importAndConnect',
    ]);
    expect(calls.map(setting), [true, false]);
  });
}
