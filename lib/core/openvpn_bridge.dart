// SPDX-License-Identifier: MPL-2.0
import 'daemon_channel.dart';
import 'models.dart';
import 'tunnel_bridge.dart';

/// OpenVPN private material never crosses this boundary. The CSR is public;
/// activation material is passed once to native code for encrypted import and
/// is deliberately not retained by this class.
class OpenVpnBridge extends TunnelBridge {
  OpenVpnBridge() : super(_channel);

  static const _channel = DaemonChannel('openvpn');

  Future<bool> isAvailable() async =>
      await _channel.invokeMethod<bool>('isAvailable') ?? false;

  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async =>
      await _channel.invokeMethod<String>('getOrCreateCsr', {
        'accountId': accountId,
        'deviceId': deviceId,
      }) ??
      (throw StateError('CSR OpenVPN indisponible.'));

  /// Creates a separate pending P-256 identity for certificate renewal. The
  /// native layer swaps it in only after the replacement tunnel is connected.
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async =>
      await _channel.invokeMethod<String>('renewCsr', {
        'accountId': accountId,
        'deviceId': deviceId,
      }) ??
      (throw StateError('CSR OpenVPN indisponible.'));

  Future<void> importAndConnect(OpenVpnActivation activation) =>
      _channel.invokeMethod<void>('importAndConnect', {
        'locationId': ?activation.locationId,
        'certificatePem': activation.certificatePem,
        'caCertificatePem': activation.caCertificatePem,
        'tlsCryptV2ClientKey': activation.tlsCryptV2ClientKey,
        'endpoint': activation.endpoint,
        'dns': activation.dns,
        'address': activation.address,
        'addresses': activation.effectiveAddresses,
        'allowedIps': activation.allowedIps,
        'ipv6Enabled': activation.supportsIpv6,
        'serverName': activation.serverName,
        'remoteCertTlsServer': activation.remoteCertTlsServer,
        'ciphers': activation.ciphers,
        ...connectionOptions,
      });

  /// Stops OpenVPN then deletes its encrypted profile, certificate and key.
  Future<void> deleteProfile() => _channel.invokeMethod<void>('deleteProfile');
}
