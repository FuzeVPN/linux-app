// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';

void main() {
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('wording', () {
    test('names Linux instead of Windows on Linux', () {
      PlatformFeatures.debugLinuxOverride = true;
      for (final language in [AppLanguage.french, AppLanguage.english]) {
        final strings = AppStrings.forLanguage(language);
        final text = strings.text('Lancer avec Windows');
        expect(text, contains('Linux'));
        expect(text, isNot(contains('Windows')));
      }
    });

    test('keeps Windows wording on Windows', () {
      PlatformFeatures.debugLinuxOverride = false;
      expect(
        AppStrings.forLanguage(AppLanguage.french).text('Lancer avec Windows'),
        'Lancer avec Windows',
      );
    });

    test('Linux has no in-app update, and one switch for its reports', () {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(
        () => PlatformFeatures.debugLinuxDiagnosticReportsOverride = null,
      );
      expect(PlatformFeatures.inAppUpdates, isFalse);
      expect(
        PlatformFeatures.diagnosticReports,
        PlatformFeatures.linuxDiagnosticReports,
      );
      for (final reports in [false, true]) {
        PlatformFeatures.debugLinuxDiagnosticReportsOverride = reports;
        expect(PlatformFeatures.diagnosticReports, reports);
      }
      // The switch is that of Linux alone.
      PlatformFeatures.debugLinuxOverride = false;
      PlatformFeatures.debugLinuxDiagnosticReportsOverride = false;
      expect(PlatformFeatures.diagnosticReports, isTrue);
    });
  });

  group('service socket', () {
    test('calls that may wait for a Stealth connection wait longer', () {
      const regular = Duration(seconds: 90);
      expect(DaemonChannel.longOperationTimeout, const Duration(minutes: 6));
      // A connection, and the calls that take the lock of the service a
      // connection through Stealth holds.
      for (final (channel, method) in [
        ('wireguard', 'connectStealth'),
        ('wireguard', 'connectAmneziaWG'),
        ('wireguard', 'reconnect'),
        ('wireguard', 'connect'),
        ('wireguard', 'prepareConnection'),
        ('wireguard', 'prepareIdentityForAccount'),
        ('wireguard', 'getOrCreatePublicKey'),
        ('wireguard', 'disconnect'),
        ('openvpn', 'connect'),
        ('openvpn', 'reconnect'),
      ]) {
        expect(
          DaemonChannel.responseTimeout(channel, method, regular),
          DaemonChannel.longOperationTimeout,
          reason: '$channel.$method',
        );
      }
      // Reads of the state, and the other channels.
      for (final (channel, method) in [
        ('wireguard', 'isConnected'),
        ('wireguard', 'tunnelTransport'),
        ('wireguard', 'trafficStatistics'),
        ('openvpn', 'isAvailable'),
        ('system', 'hello'),
        ('store', 'read'),
      ]) {
        expect(
          DaemonChannel.responseTimeout(channel, method, regular),
          regular,
          reason: '$channel.$method',
        );
      }
      // A longer wait chosen by the caller is kept.
      const longer = Duration(minutes: 7);
      expect(
        DaemonChannel.responseTimeout('wireguard', 'connectStealth', longer),
        longer,
      );
    });

    final unixSockets = Platform.isLinux || Platform.isMacOS;
    late Directory directory;

    setUp(() {
      DaemonChannel.debugRouteThroughMethodChannels = false;
      if (unixSockets) {
        directory = Directory.systemTemp.createTempSync('fuzevpn-socket-');
      }
    });

    tearDown(() {
      DaemonChannel.debugRouteThroughMethodChannels = true;
      if (unixSockets) directory.deleteSync(recursive: true);
    });

    Future<Map<String, Object?>> serveOnce(
      String path,
      Map<String, Object?> response,
    ) async {
      final server = await ServerSocket.bind(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
      final socket = await server.first;
      final line = await utf8.decoder
          .bind(socket)
          .transform(const LineSplitter())
          .first;
      socket.add(utf8.encode('${jsonEncode(response)}\n'));
      await socket.flush();
      await socket.close();
      await server.close();
      return jsonDecode(line) as Map<String, Object?>;
    }

    test('a connection closed unread is a stable failure', () async {
      final path = '${directory.path}/daemon.sock';
      final server = await ServerSocket.bind(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
      addTearDown(server.close);
      server.listen((socket) async {
        // The request stays in the socket: the kernel resets the client.
        await Future<void>.delayed(const Duration(milliseconds: 100));
        socket.destroy();
      });
      await expectLater(
        DaemonChannel('wireguard', socketPath: path).invokeMethod('connect'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'broker_protocol_error',
          ),
        ),
      );
    }, skip: !unixSockets);

    test('sends one versioned request and decodes the result', () async {
      final path = '${directory.path}/daemon.sock';
      final request = serveOnce(path, {
        'result': {'received': 10, 'sent': 20},
      });
      // Let the server bind before connecting.
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final channel = DaemonChannel('wireguard', socketPath: path);
      final value = await channel.invokeMapMethod<Object?, Object?>(
        'trafficStatistics',
      );
      expect(value, {'received': 10, 'sent': 20});
      expect(await request, {
        'v': DaemonChannel.protocolVersion,
        'channel': 'wireguard',
        'method': 'trafficStatistics',
      });
    }, skip: !unixSockets);

    test('maps service errors to platform exceptions', () async {
      final path = '${directory.path}/daemon.sock';
      final request = serveOnce(path, {
        'error': {
          'code': 'tunnel_handshake_timeout',
          'message': 'The VPN server did not confirm the secure connection.',
        },
      });
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final channel = DaemonChannel('wireguard', socketPath: path);
      await expectLater(
        channel.invokeMethod<void>('connect', {'endpoint': 'x'}),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'tunnel_handshake_timeout',
          ),
        ),
      );
      // A connection the interface starts outlives it in the service.
      expect((await request)['args'], {'endpoint': 'x', 'detach': true});
    }, skip: !unixSockets);

    test('connections are detached from the interface, nothing else '
        'is', () async {
      var requests = 0;
      Future<Object?> argsOf(
        String channel,
        String method, [
        Object? arguments,
      ]) async {
        // One socket file per request: none is reused after its server.
        final path = '${directory.path}/daemon${requests++}.sock';
        final request = serveOnce(path, {'result': null});
        await Future<void>.delayed(const Duration(milliseconds: 50));
        await DaemonChannel(
          channel,
          socketPath: path,
        ).invokeMethod<Object?>(method, arguments);
        return (await request)['args'];
      }

      expect(await argsOf('wireguard', 'reconnect'), {'detach': true});
      expect(await argsOf('wireguard', 'connectStealth', {'stealth': 's'}), {
        'stealth': 's',
        'detach': true,
      });
      expect(await argsOf('wireguard', 'tunnelTransport'), isNull);
      expect(await argsOf('system', 'connectivity'), isNull);
      expect(await argsOf('openvpn', 'reconnect'), {'detach': true});
      expect(await argsOf('openvpn', 'importAndConnect', {'profile': 'p'}), {
        'profile': 'p',
        'detach': true,
      });
      expect(await argsOf('wireguard', 'disconnect'), isNull);
      expect(await argsOf('wireguard', 'prepareConnection', {'a': 1}), {
        'a': 1,
      });
      expect(await argsOf('system', 'waitEvent'), isNull);
    }, skip: !unixSockets);

    test('an absent service is broker_unavailable', () async {
      final channel = DaemonChannel(
        'wireguard',
        socketPath: unixSockets
            ? '${directory.path}/missing.sock'
            : '/run/fuzevpn/missing.sock',
      );
      await expectLater(
        channel.invokeMethod<bool>('isConnected'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'broker_unavailable',
          ),
        ),
      );
    });
  });
}
