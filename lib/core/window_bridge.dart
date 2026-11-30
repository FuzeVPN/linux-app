// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import '../brand_config.dart';
import 'daemon_channel.dart';
import 'platform_features.dart';

enum WindowsConnectivityEvent { networkAvailable, systemResumed }

/// Window, notification-area, startup and connectivity integration.
///
/// The native runner implements the `fuzevpn/window` channel (show, quit,
/// tray availability, notifications, close requests) on Windows and Linux.
/// On Linux, the device name and launch at login are handled here (XDG
/// autostart), and connectivity events come from the FuzeVPN service.
class WindowBridge {
  const WindowBridge();

  static const _channel = MethodChannel('fuzevpn/window');
  static const _daemon = DaemonChannel('system');
  static const _fallbackDeviceName = 'FuzeVPN ${BrandConfig.appVersion} -- Linux';
  static const _autostartFile = 'com.fuzevpn.FuzeVPN.desktop';

  static bool get _supported => Platform.isWindows || Platform.isLinux;

  /// Linux events come from the service. Tests drive them through the
  /// `fuzevpn/window` channel instead, as on Windows.
  static bool get _linuxServiceEvents =>
      PlatformFeatures.isLinux &&
      !DaemonChannel.debugRouteThroughMethodChannels;

  Future<String> deviceName() async {
    if (PlatformFeatures.isLinux) return _linuxDeviceName();
    if (!Platform.isWindows) return _fallbackDeviceName;
    try {
      final value = await _channel.invokeMethod<String>('getDeviceName');
      final name = value?.trim();
      return name == null || name.isEmpty ? _fallbackDeviceName : name;
    } catch (_) {
      return _fallbackDeviceName;
    }
  }

  /// "FuzeVPN 1.0.0 -- Ubuntu 24.04 LTS", like the Windows label.
  static Future<String> _linuxDeviceName() async {
    try {
      final lines = await File('/etc/os-release').readAsLines();
      for (final line in lines) {
        if (!line.startsWith('PRETTY_NAME=')) continue;
        var value = line.substring('PRETTY_NAME='.length).trim();
        if (value.length >= 2 &&
            (value.startsWith('"') || value.startsWith("'"))) {
          value = value.substring(1, value.length - 1);
        }
        final clean = value.replaceAll(RegExp(r'[\x00-\x1f\x7f]'), '').trim();
        if (clean.isNotEmpty && clean.length <= 60) {
          return 'FuzeVPN ${BrandConfig.appVersion} -- $clean';
        }
      }
    } catch (_) {
      // The generic label remains accurate.
    }
    return _fallbackDeviceName;
  }

  Future<void> show() async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('show');
    } on PlatformException {
      // The tray remains usable even if the window cannot be restored.
    } on MissingPluginException {
      // Headless test runs have no window.
    }
  }

  /// Exits after the caller confirms the runtime-specific consequence: an
  /// installed service retains its lifetime, tunnel and kill switch; the
  /// portable engine stops with this window and keeps a kill switch that no
  /// explicit stop released beforehand.
  Future<void> quit() async {
    if (!_supported) return;
    await _channel.invokeMethod<void>('quit');
  }

  Future<bool> isLaunchAtStartupEnabled() async {
    if (PlatformFeatures.isLinux) {
      final file = _linuxAutostartFile();
      return file != null && await file.exists();
    }
    if (!Platform.isWindows) return false;
    return await _channel.invokeMethod<bool>('isLaunchAtStartupEnabled') ??
        false;
  }

  Future<void> setTrayAvailable(bool available) async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('setTrayAvailable', {
        'available': available,
      });
    } catch (_) {
      if (!available) await show();
    }
  }

  Future<void> setLaunchAtStartup(bool enabled) async {
    if (PlatformFeatures.isLinux) {
      await _setLinuxAutostart(enabled);
      return;
    }
    if (!Platform.isWindows) return;
    await _channel.invokeMethod<void>('setLaunchAtStartup', {
      'enabled': enabled,
    });
  }

  static File? _linuxAutostartFile() {
    final configHome = Platform.environment['XDG_CONFIG_HOME'];
    final home = Platform.environment['HOME'];
    final base = configHome != null && configHome.startsWith('/')
        ? configHome
        : home != null && home.startsWith('/')
        ? '$home/.config'
        : null;
    return base == null ? null : File('$base/autostart/$_autostartFile');
  }

  static Future<void> _setLinuxAutostart(bool enabled) async {
    final file = _linuxAutostartFile();
    if (file == null) {
      throw PlatformException(code: 'startup_update_failed');
    }
    try {
      if (!enabled) {
        if (await file.exists()) await file.delete();
        return;
      }
      await file.parent.create(recursive: true);
      // The installed launcher is /usr/bin/fuzevpn-gui; --minimized starts
      // in the notification area, as on Windows.
      await file.writeAsString(
        '[Desktop Entry]\n'
        'Type=Application\n'
        'Name=FuzeVPN\n'
        'Exec=/usr/bin/fuzevpn-gui --minimized\n'
        'Icon=com.fuzevpn.FuzeVPN\n'
        'Terminal=false\n'
        'X-GNOME-Autostart-enabled=true\n'
        'X-GNOME-Autostart-Delay=3\n',
        flush: true,
      );
    } on FileSystemException {
      throw PlatformException(code: 'startup_update_failed');
    }
  }

  Future<void> showNotification({
    required String title,
    required String message,
  }) async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('showNotification', {
        'title': title,
        'message': message,
      });
    } on PlatformException {
      // Notifications are informative and must never affect the VPN state.
    } on MissingPluginException {
      // Same: no notification service.
    }
  }

  // The channel has a single native-to-Dart handler: both subscriptions
  // share it, and it is removed once neither is registered.
  static Future<void> Function(WindowsConnectivityEvent event)?
  _connectivityHandler;
  static Future<void> Function()? _closeRequestHandler;
  static int _linuxListenerGeneration = 0;

  static void _syncNativeEventHandler() {
    _channel.setMethodCallHandler(
      _connectivityHandler == null && _closeRequestHandler == null
          ? null
          : _handleNativeEvent,
    );
  }

  static Future<void> _handleNativeEvent(MethodCall call) async {
    switch (call.method) {
      case 'networkAvailable':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.networkAvailable,
        );
      case 'systemResumed':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.systemResumed,
        );
      case 'closeRequested':
        final handler = _closeRequestHandler;
        if (handler == null) return;
        // The confirmation may stay open for a long time: the native call
        // never waits for it, and a failure there never reaches the runner.
        unawaited(Future<void>.sync(handler).catchError((Object _) {}));
    }
  }

  /// Long-polls the service for network and resume events.
  static Future<void> _linuxConnectivityLoop(int generation) async {
    var failures = 0;
    while (generation == _linuxListenerGeneration) {
      try {
        final value = await _daemon.invokeMapMethod<Object?, Object?>(
          'waitEvent',
        );
        failures = 0;
        if (generation != _linuxListenerGeneration) return;
        final event = switch (value?['event']) {
          'networkAvailable' => WindowsConnectivityEvent.networkAvailable,
          'systemResumed' => WindowsConnectivityEvent.systemResumed,
          _ => null,
        };
        if (event != null) {
          try {
            await _connectivityHandler?.call(event);
          } catch (_) {
            // The handler reports its own failures.
          }
        }
      } catch (_) {
        // Service restarting or unavailable: retry with a bounded delay.
        failures++;
        await Future<void>.delayed(
          Duration(seconds: failures < 6 ? 2 * failures : 15),
        );
      }
    }
  }

  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {
    if (!_supported) return;
    _connectivityHandler = handler;
    if (_linuxServiceEvents) {
      final generation = ++_linuxListenerGeneration;
      unawaited(_linuxConnectivityLoop(generation));
      return;
    }
    _syncNativeEventHandler();
  }

  void stopConnectivityListener() {
    if (!_supported) return;
    _connectivityHandler = null;
    if (_linuxServiceEvents) {
      _linuxListenerGeneration++;
      return;
    }
    _syncNativeEventHandler();
  }

  /// Registers what answers a request to close the window that could not be
  /// turned into "hide to the notification area" because no icon exists
  /// there. The window then stays open and is the only place left to quit
  /// from: [handler] opens the Quit confirmation. The request itself changes
  /// nothing in the VPN. Passing null removes the registration.
  void setCloseRequestHandler(Future<void> Function()? handler) {
    if (!_supported) return;
    _closeRequestHandler = handler;
    _syncNativeEventHandler();
  }
}
