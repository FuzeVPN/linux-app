// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';

/// Calls the privileged FuzeVPN service (`fuzevpnd`) over its local socket.
///
/// It offers the subset of [MethodChannel] used by the native bridges, so the
/// bridges shared with Windows only change the object they call. Failures are
/// [PlatformException]s carrying the service's stable codes, which the
/// interface already understands (`broker_unavailable`, `tunnel_failure`...).
///
/// One connection carries one request line and one response line. The
/// service authenticates the caller with the kernel's peer credentials;
/// nothing in the request claims an identity.
class DaemonChannel {
  const DaemonChannel(
    this.channel, {
    this.socketPath = defaultSocketPath,
    this.timeout = const Duration(seconds: 90),
  });

  static const defaultSocketPath = '/run/fuzevpn/daemon.sock';

  /// Widget and controller tests replace the service with method-channel
  /// doubles under the channel names shared with Windows
  /// (test/flutter_test_config.dart turns this on). The socket transport
  /// itself is covered by test/daemon_channel_test.dart.
  static bool debugRouteThroughMethodChannels = false;

  static const _testChannelNames = {
    'wireguard': 'com.fuzevpn/windows_wireguard',
    'openvpn': 'com.fuzevpn/windows_openvpn',
    'store': 'com.fuzevpn/windows_secure_store',
    'system': 'com.fuzevpn/linux_system',
  };
  static const protocolVersion = 1;
  static const _maxResponseBytes = 512 * 1024;

  final String channel;
  final String socketPath;
  final Duration timeout;

  MethodChannel get _testChannel =>
      MethodChannel(_testChannelNames[channel] ?? 'com.fuzevpn/$channel');

  Future<T?> invokeMethod<T>(String method, [Object? arguments]) async {
    if (debugRouteThroughMethodChannels) {
      return _testChannel.invokeMethod<T>(method, arguments);
    }
    return await _call(method, arguments) as T?;
  }

  Future<Map<K, V>?> invokeMapMethod<K, V>(
    String method, [
    Object? arguments,
  ]) async {
    if (debugRouteThroughMethodChannels) {
      return _testChannel.invokeMapMethod<K, V>(method, arguments);
    }
    final value = await _call(method, arguments);
    if (value == null) return null;
    if (value is! Map) {
      throw PlatformException(code: 'broker_protocol_error');
    }
    return value.cast<K, V>();
  }

  Future<List<T>?> invokeListMethod<T>(
    String method, [
    Object? arguments,
  ]) async {
    if (debugRouteThroughMethodChannels) {
      return _testChannel.invokeListMethod<T>(method, arguments);
    }
    final value = await _call(method, arguments);
    if (value == null) return null;
    if (value is! List) {
      throw PlatformException(code: 'broker_protocol_error');
    }
    return value.cast<T>();
  }

  Future<Object?> _call(String method, Object? arguments) async {
    final Socket socket;
    try {
      socket = await Socket.connect(
        InternetAddress(socketPath, type: InternetAddressType.unix),
        0,
        timeout: const Duration(seconds: 3),
      );
    } on SocketException {
      throw PlatformException(
        code: 'broker_unavailable',
        message: 'The FuzeVPN service is not running.',
      );
    } on TimeoutException {
      throw PlatformException(code: 'broker_unavailable');
    }
    try {
      final request = jsonEncode({
        'v': protocolVersion,
        'channel': channel,
        'method': method,
        'args': ?arguments,
      });
      try {
        socket.add(utf8.encode('$request\n'));
        await socket.flush();
      } on SocketException {
        throw PlatformException(code: 'broker_write_failed');
      }
      final String line;
      try {
        line = await _readLine(socket).timeout(timeout);
      } on TimeoutException {
        throw PlatformException(code: 'broker_response_timeout');
      }
      final Object? decoded;
      try {
        decoded = jsonDecode(line);
      } on FormatException {
        throw PlatformException(code: 'broker_protocol_error');
      }
      if (decoded is! Map) {
        throw PlatformException(code: 'broker_protocol_error');
      }
      final error = decoded['error'];
      if (error is Map) {
        final code = error['code'];
        final message = error['message'];
        throw PlatformException(
          code: code is String && code.isNotEmpty ? code : 'native_operation_failed',
          message: message is String ? message : null,
          details: error['details'],
        );
      }
      return decoded['result'];
    } finally {
      socket.destroy();
    }
  }

  static Future<String> _readLine(Stream<List<int>> stream) async {
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in stream) {
      final newline = chunk.indexOf(10);
      if (newline >= 0) {
        bytes.add(chunk.sublist(0, newline));
        return utf8.decode(bytes.takeBytes());
      }
      bytes.add(chunk);
      if (bytes.length > _maxResponseBytes) {
        throw PlatformException(code: 'broker_protocol_error');
      }
    }
    throw PlatformException(code: 'broker_protocol_error');
  }
}
