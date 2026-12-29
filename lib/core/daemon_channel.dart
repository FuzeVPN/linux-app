// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;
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
  /// itself is covered by test/linux_platform_test.dart and
  /// test/linux_mode_test.dart.
  static bool debugRouteThroughMethodChannels = false;

  /// Tests that run the Linux interface against a fake service point every
  /// channel at its temporary socket (test/linux_mode_test.dart).
  static String? debugSocketPathOverride;

  static const _testChannelNames = {
    'wireguard': 'com.fuzevpn/windows_wireguard',
    'openvpn': 'com.fuzevpn/windows_openvpn',
    'store': 'com.fuzevpn/windows_secure_store',
    'system': 'com.fuzevpn/linux_system',
  };
  static const protocolVersion = 1;
  static const _maxResponseBytes = 512 * 1024;

  /// Connections the interface starts carry `"detach": true`: the service
  /// completes them even if this process exits meanwhile, which would
  /// otherwise close the socket and cancel the request (the Quit dialog
  /// promises that the installed service keeps an operation it received).
  /// Disconnect still cancels them. The `fuzevpn` command sends no flag, so
  /// that Ctrl+C keeps cancelling its own connection.
  static const _detachedMethods = {
    'wireguard': {'connect', 'connectAmneziaWG', 'connectStealth', 'reconnect'},
    'openvpn': {'connect', 'importAndConnect', 'reconnect'},
  };

  /// How long the interface waits for the answer of a call of the tunnel
  /// channels that may run or wait for a connection through Stealth:
  /// `connectStealth`, `reconnect` (which replays the last connection), and
  /// every other call that takes the lock of the service, which such a
  /// connection holds, its own or the one the service starts at login. The
  /// service gives the Stealth attempts five minutes for up to twelve
  /// handshakes and return-traffic checks. Leave an extra minute for setup
  /// and the checks of a sign-in page, the clock and connectivity.
  static const longOperationTimeout = Duration(minutes: 6);

  /// The calls of the tunnel channels that only read the state of the
  /// service, without its lock: they keep [timeout].
  static const _stateReads = {
    'wireguard': {
      'isConnected',
      'isNetworkProtectionActive',
      'networkProtectionStatus',
      'trafficStatistics',
      'tunnelTransport',
    },
    'openvpn': {
      'isAvailable',
      'isConnected',
      'isNetworkProtectionActive',
      'networkProtectionStatus',
      'trafficStatistics',
    },
  };

  /// The other calls of the tunnel channels that change neither the tunnel
  /// nor the protection.
  static const _routeKeepers = {
    'resolveApiAddresses',
    'getPublicKeyForPreparation',
    'updateStealthEntries',
    'deviceMoved',
  };

  static final _routeListeners = <void Function()>{};

  /// [listener] is called after each answer, a failure included, of a call
  /// that may have changed the way to the API: a connection opened before it
  /// may lead nowhere, and a request that reuses it only times out.
  static void addRouteListener(void Function() listener) =>
      _routeListeners.add(listener);

  static void removeRouteListener(void Function() listener) =>
      _routeListeners.remove(listener);

  /// The time [method] of [channel] may take to answer: [timeout], or
  /// [longOperationTimeout] for a call of a tunnel channel that may wait
  /// for a connection through Stealth.
  @visibleForTesting
  static Duration responseTimeout(
    String channel,
    String method,
    Duration timeout,
  ) {
    final reads = _stateReads[channel];
    if (reads == null || reads.contains(method)) return timeout;
    return longOperationTimeout > timeout ? longOperationTimeout : timeout;
  }

  final String channel;
  final String socketPath;
  final Duration timeout;

  MethodChannel get _testChannel =>
      MethodChannel(_testChannelNames[channel] ?? 'com.fuzevpn/$channel');

  /// One command can prepare several protocols, with enrollment between
  /// calls. Keep its service generation across both bridges and all awaits.
  static Future<void> runConnectionCommand(
    Future<void> Function() action, {
    required void Function() onCancelled,
    void Function()? onDeviceChanged,
    String? Function()? expectedDeviceId,
  }) async {
    final command = _ConnectionCommand(
      onCancelled,
      onDeviceChanged,
      expectedDeviceId,
    );
    try {
      await runZoned(action, zoneValues: {_ConnectionCommand: command});
    } finally {
      // Timers and other callbacks may outlive the command's zone.
      command.close();
    }
  }

  static _ConnectionCommand? get _command {
    final command = Zone.current[_ConnectionCommand] as _ConnectionCommand?;
    return command?.onCancelled == null ? null : command;
  }

  /// Carry a command across a deferred migration or an automatic retry.
  /// A later timer runs in a new zone and must not silently adopt a newer
  /// service generation than the one which scheduled it.
  static String? get currentStopGeneration => _command?._generation;
  static bool get currentStopGenerationPrepared => _command?._prepared ?? false;

  /// Whether the first preparation of this command armed the protection
  /// (the service had neither a protection nor a tunnel) and no tunnel was
  /// tried since. Only such a protection may be released when the account
  /// refuses the device.
  static bool get currentPreparationArmedWithoutTunnel {
    final command = _command;
    return command != null &&
        command._armed == true &&
        !command._activationTried;
  }

  /// Whether the service connected the tunnel of this command after it
  /// compared its generation: no other client connected since that generation
  /// was read, and the service did not restart either.
  static bool get currentActivationVerified =>
      _command?._activationVerified ?? false;

  static bool resumeStopGeneration(
    String? generation, {
    bool prepared = false,
  }) {
    if (generation == null) return true;
    final command = _command;
    if (command == null || command._finished || generation.isEmpty) {
      return false;
    }
    final current = command._generation;
    if (current != null && current != generation) return false;
    command._generation = generation;
    if (prepared) command._prepared = true;
    return true;
  }

  /// Read without changing the enclosing command (e.g. after activation).
  static Future<String?> readStopGeneration() async {
    final status = await const DaemonChannel(
      'system',
    )._call('status', const {'trackStop': true, 'generationOnly': true});
    return _ConnectionCommand.generationOf(status);
  }

  /// A user's interruption must not inherit the generation of the command
  /// being interrupted, even if a callback runs in that command's zone.
  /// [ownOnly] leaves the VPN of every other account alone; a service that
  /// does not announce it ignores it (WireGuardBridge.stopsOwnOnly).
  static Future<void> interruptConnection({bool ownOnly = false}) async {
    await const DaemonChannel(
      'wireguard',
    )._call('disconnectAll', ownOnly ? const {'ownOnly': true} : null);
  }

  /// Check the same service generation before side effects outside IPC.
  static Future<void> validateStopGeneration() async {
    final command = _command;
    if (command == null || command._generation == null) return;
    await command.invoke(const DaemonChannel('system')._call, 'status', null);
  }

  /// Follow stops during enrollment even if this command does not prepare
  /// network protection. A status read never activates a tunnel.
  static Future<void> trackStopWithoutPreparation() async {
    final command = _command;
    if (command == null || command._generation != null) return;
    await command.invoke(const DaemonChannel('system')._call, 'status', null);
  }

  Future<T?> invokeMethod<T>(String method, [Object? arguments]) async {
    final command = _command;
    if (command != null && (channel == 'wireguard' || channel == 'openvpn')) {
      return await command.invoke(_call, method, arguments) as T?;
    }
    return await _call(method, arguments) as T?;
  }

  Future<Map<K, V>?> invokeMapMethod<K, V>(
    String method, [
    Object? arguments,
  ]) async {
    final value = await invokeMethod<Object?>(method, arguments);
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
    final reads = _stateReads[channel];
    if (reads == null ||
        reads.contains(method) ||
        _routeKeepers.contains(method)) {
      return _exchange(method, arguments);
    }
    try {
      return await _exchange(method, arguments);
    } finally {
      for (final listener in [..._routeListeners]) {
        listener();
      }
    }
  }

  Future<Object?> _exchange(String method, Object? arguments) async {
    if (debugRouteThroughMethodChannels) {
      return _testChannel.invokeMethod<Object?>(method, arguments);
    }
    final Socket socket;
    try {
      socket = await Socket.connect(
        InternetAddress(
          debugSocketPathOverride ?? socketPath,
          type: InternetAddressType.unix,
        ),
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
        'args': ?_withDetach(method, arguments),
      });
      try {
        socket.add(utf8.encode('$request\n'));
        await socket.flush();
      } on SocketException {
        throw PlatformException(code: 'broker_write_failed');
      }
      final Object? decoded;
      try {
        decoded = jsonDecode(
          await _readLine(
            socket,
          ).timeout(responseTimeout(channel, method, timeout)),
        );
      } on TimeoutException {
        throw PlatformException(code: 'broker_response_timeout');
      } on SocketException {
        // The service closed the connection before it read the request (it
        // stops or was killed): the same as a connection closed unanswered.
        throw PlatformException(code: 'broker_protocol_error');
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
          code: code is String && code.isNotEmpty
              ? code
              : 'native_operation_failed',
          message: message is String ? message : null,
          details: error['details'],
        );
      }
      return decoded['result'];
    } finally {
      socket.destroy();
    }
  }

  Object? _withDetach(String method, Object? arguments) {
    if (!(_detachedMethods[channel]?.contains(method) ?? false)) {
      return arguments;
    }
    if (arguments == null) return const {'detach': true};
    if (arguments is Map) return {...arguments, 'detach': true};
    return arguments;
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

class _ConnectionCommand {
  _ConnectionCommand(
    this.onCancelled,
    this.onDeviceChanged,
    this.expectedDeviceId,
  );

  void Function()? onCancelled;
  void Function()? onDeviceChanged;
  String? Function()? expectedDeviceId;
  String? _generation;
  bool _prepared = false;
  bool _trackedDisconnect = false;
  bool _finished = false;
  // What the calls of a finished command are answered.
  String _finishedCode = 'operation_cancelled';
  // Set by the first preparation only: a later one finds the protection of
  // the first in place.
  bool? _armed;
  bool _activationTried = false;
  bool _activationVerified = false;

  static String? generationOf(Object? reply) {
    final value = reply is Map ? reply['stopGeneration'] : null;
    return value is String && value.isNotEmpty ? value : null;
  }

  void close() {
    onCancelled = null;
    onDeviceChanged = null;
    expectedDeviceId = null;
    _generation = null;
  }

  Future<Object?> invoke(
    Future<Object?> Function(String, Object?) call,
    String method,
    Object? arguments,
  ) async {
    const deviceMethods = {
      'prepareIdentityForAccount',
      'getOrCreatePublicKey',
      'recreateIdentityForAccount',
      'getOrCreateAmneziaWGPublicKey',
      'recreateAmneziaWGIdentity',
      'getOrCreateCsr',
      'renewCsr',
      'deleteProfile',
      'connect',
      'connectStealth',
      'connectAmneziaWG',
      'importAndConnect',
    };
    const activations = {
      'connect',
      'importAndConnect',
      'reconnect',
      'connectStealth',
      'connectAmneziaWG',
    };
    final status = method == 'status';
    final prepare = method == 'prepareConnection';
    final disconnect = method == 'disconnect' || method == 'disconnectAll';
    if (!status &&
        !prepare &&
        !disconnect &&
        method != 'suspendForMigration' &&
        method != 'deviceMoved' &&
        !deviceMethods.contains(method) &&
        !activations.contains(method)) {
      return call(method, arguments);
    }
    if (_finished) throw PlatformException(code: _finishedCode);
    final generation = _generation;
    // The enrollment may have just persisted a new binding. Read it at
    // dispatch, never from the state before enrollment began.
    final deviceId = deviceMethods.contains(method)
        ? expectedDeviceId?.call()
        : null;
    // A passive observation belongs to no attempt yet. The service compares
    // it and claims the new attempt under its lock. Protocol fallbacks and
    // migration suspensions then use the returned generation unchanged.
    final claim = prepare && generation != null && !_prepared;
    if (status || prepare || generation != null || deviceId != null) {
      arguments = {
        if (arguments is Map) ...arguments,
        'expectedDeviceId': ?deviceId,
        if (status || prepare || disconnect) 'trackStop': true,
        if (status && generation != null) 'generationOnly': true,
        if (!status) 'stopGeneration': ?generation,
        if (claim) 'newAttempt': true,
      };
    }
    if (activations.contains(method)) _activationTried = true;
    try {
      final result = await call(method, arguments);
      if (prepare) _armed ??= result is Map && result['armed'] == true;
      if (disconnect) {
        // A protocol switch deliberately advances the generation. Accept
        // only its own reply, never a later observation of another client.
        final next = generationOf(result);
        if (generation != null && _trackedDisconnect && next == null) {
          throw PlatformException(code: 'operation_cancelled');
        }
        _generation = next;
        _prepared = false;
      } else if (status || prepare) {
        final next = generationOf(result);
        if (generation != null &&
            (next == null || (!claim && generation != next))) {
          throw PlatformException(code: 'operation_cancelled');
        }
        if (status && result is Map && result['trackedDisconnect'] == true) {
          _trackedDisconnect = true;
        }
        _generation = next;
        if (prepare) _prepared = next != null;
      } else if (activations.contains(method) &&
          (method != 'reconnect' || result == true)) {
        // A successful activation consumes the claim. A failed native
        // attempt (including reconnect=false) may still fall back.
        _finished = true;
        _activationVerified = generation != null;
        _generation = null;
        _prepared = false;
      }
      return result;
    } on PlatformException catch (error) {
      if (error.code == 'operation_cancelled' && !_finished) {
        _finished = true;
        onCancelled?.call();
      } else if (error.code == 'device_changed' && !_finished) {
        // Not a stop: the command goes no further with the former device,
        // and its owner says so once it has ended.
        _finished = true;
        _finishedCode = error.code;
        onDeviceChanged?.call();
      }
      rethrow;
    }
  }
}
