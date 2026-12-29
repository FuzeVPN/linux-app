// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/services.dart';

import '../brand_config.dart';
import 'daemon_channel.dart';
import 'platform_features.dart';

enum WindowsConnectivityEvent { networkAvailable, systemResumed }

/// A tunnel change the Linux service announced. Another client (the
/// `fuzevpn` command, root) acts on the same tunnel as this window.
enum ServiceTunnelEvent {
  // A service predating origin tracking cannot distinguish the sender.
  connected,
  disconnected,
  connectedElsewhere,
  disconnectedElsewhere,
  subscribed,
  reconcile,
  historyLost,
  restarted,
}

/// A write the Linux service announced in the preferences it keeps for this
/// account: another client (the `fuzevpn` command) changed what this window
/// last read.
enum ServicePreferencesEvent { changed }

/// Follows a tunnel change the Linux service announced. [receivedAt] holds
/// when each announcement handed over in this call arrived, on the clock
/// given at registration: those that arrive while the handler still runs
/// are handed over together once it returns, so their arrival, not their
/// delivery, tells what this window was doing when the service sent them.
typedef ServiceTunnelEventHandler =
    Future<void> Function(ServiceTunnelEvent event, List<DateTime> receivedAt);

/// Position in the service's event stream (`waitEvent`). The service numbers
/// its events and keeps the last ones: a request naming the last event
/// received gets those published since at once, so nothing published while
/// the previous one was handled is lost. A service that does not number its
/// events (or a restarted one, with another epoch) is simply waited on.
/// Public for its tests only.
class ServiceEventCursor {
  int? _seq;
  String? _epoch;
  bool needsSnapshot = false;
  bool restarted = false;
  bool historyLost = false;

  /// The arguments of the next `waitEvent`, or null before any numbered
  /// response.
  Map<String, Object?>? get request {
    final seq = _seq;
    final epoch = _epoch;
    if (seq == null || epoch == null) return null;
    return {'after': seq, 'epoch': epoch};
  }

  /// Records a response and returns the event it carries, or null when it
  /// carries none or one already received.
  String? accept(Map<Object?, Object?>? response) {
    needsSnapshot = false;
    restarted = false;
    historyLost = false;
    if (response == null) return null;
    final event = response['event'];
    final seq = response['seq'];
    final epoch = response['epoch'];
    if (seq is! int || epoch is! String || epoch.isEmpty) {
      needsSnapshot = restarted = _epoch != null;
      _seq = null;
      _epoch = null;
    } else if (epoch != _epoch) {
      needsSnapshot = true;
      restarted = _epoch != null;
      _seq = seq;
      _epoch = epoch;
    } else {
      final last = _seq;
      if (last != null && seq <= last) {
        if (seq < last && event == 'none' && response['own'] is bool) {
          _seq = seq;
          needsSnapshot = historyLost = true;
        }
        // Nothing newer: a timeout carries the current number.
        return null;
      }
      needsSnapshot = historyLost =
          last != null && (seq > last + 1 || event == 'none');
      _seq = seq;
    }
    return event is String && event != 'none' ? event : null;
  }
}

/// The event the interface follows for the name of a `waitEvent` response,
/// or null for none, for a name it does not know, and for the echo of what
/// this very process did ([own] is true): a command it sent already commits
/// its result, and it knows the preferences it wrote. Public for its tests
/// only.
Object? serviceEventFor(String? name, Object? own) => switch (name) {
  'networkAvailable' => WindowsConnectivityEvent.networkAvailable,
  'systemResumed' => WindowsConnectivityEvent.systemResumed,
  'tunnelConnected' ||
  'tunnelDisconnected' ||
  'statusChanged' ||
  'preferencesChanged' when own == true => null,
  'statusChanged' => ServiceTunnelEvent.reconcile,
  'tunnelConnected' when own == false => ServiceTunnelEvent.connectedElsewhere,
  'tunnelDisconnected' when own == false =>
    ServiceTunnelEvent.disconnectedElsewhere,
  'tunnelConnected' => ServiceTunnelEvent.connected,
  'tunnelDisconnected' => ServiceTunnelEvent.disconnected,
  'preferencesChanged' => ServicePreferencesEvent.changed,
  _ => null,
};

/// Delivers tunnel announcements in order without waiting for connectivity
/// hints. A hint can spend seconds loading the account before an automatic
/// connection, and a stop received meanwhile must be acted on immediately.
/// Preference changes have their own stream for the same reason: reading
/// them again neither waits for a tunnel change being handled nor delays
/// the next one. Each stream coalesces repeated events. Public for its
/// tests only.
class CoalescingEventQueue<T extends Object> {
  CoalescingEventQueue(Future<void> Function(T event) deliver)
    : _connectivity = _EventStream(deliver),
      _tunnel = _EventStream(deliver),
      _preferences = _EventStream(deliver);

  final _EventStream<T> _connectivity;
  final _EventStream<T> _tunnel;
  final _EventStream<T> _preferences;

  void add(T event, {bool moveToEnd = false}) {
    final stream = switch (event) {
      WindowsConnectivityEvent() => _connectivity,
      ServicePreferencesEvent() => _preferences,
      _ => _tunnel,
    };
    stream.add(event, moveToEnd: moveToEnd);
  }

  void clear() {
    _connectivity.clear();
    _tunnel.clear();
    _preferences.clear();
  }
}

class _EventStream<T extends Object> {
  _EventStream(this._deliver);

  final Future<void> Function(T event) _deliver;
  // Insertion-ordered: a kind already waiting keeps its place.
  final _pending = <T>{};
  bool _running = false;

  void add(T event, {bool moveToEnd = false}) {
    if (moveToEnd) _pending.remove(event);
    _pending.add(event);
    if (!_running) unawaited(_drain());
  }

  void clear() => _pending.clear();

  Future<void> _drain() async {
    _running = true;
    try {
      while (_pending.isNotEmpty) {
        final next = _pending.first;
        _pending.remove(next);
        try {
          await _deliver(next);
        } catch (_) {
          // The handler reports its own failures.
        }
      }
    } finally {
      _running = false;
    }
  }
}

/// Window, notification-area, startup and connectivity integration.
///
/// The native runner implements the `fuzevpn/window` channel (show, quit,
/// tray availability, notifications, close requests) on Windows and Linux.
/// On Linux, the device name and launch at login are handled here (XDG
/// autostart), and connectivity events come from the FuzeVPN service.
class WindowBridge {
  const WindowBridge({this._executableAvailable = _hasExecutable});

  final bool Function(String name, String? path) _executableAvailable;

  static const _channel = MethodChannel('fuzevpn/window');
  static const _daemon = DaemonChannel('system');
  static const _fallbackDeviceName =
      'FuzeVPN ${BrandConfig.appVersion} -- Linux';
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
      if (file == null) return false;
      try {
        final contents = await file.readAsString();
        return await _checkAutostartEntry(contents);
      } on PathNotFoundException {
        // A missing entry is disabled. Other I/O errors leave it unknown.
        return false;
      }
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

  Future<bool> _checkAutostartEntry(String contents) {
    // Both Exec and TryExec may probe directories on network filesystems.
    final environment = debugEnvironment ?? Platform.environment;
    final check = _executableAvailable;
    return Isolate.run(
      () => linuxAutostartEntryEnabled(
        contents,
        environment: environment,
        executableAvailable: check,
      ),
    );
  }

  /// The entry written in ~/.config/autostart when launch at login is on.
  /// The installed launcher is /usr/bin/fuzevpn-gui; --minimized starts in
  /// the notification area, as on Windows.
  static const linuxAutostartEntry =
      '[Desktop Entry]\n'
      'Type=Application\n'
      'Name=FuzeVPN\n'
      'Exec=/usr/bin/fuzevpn-gui --minimized\n'
      'Icon=com.fuzevpn.FuzeVPN\n'
      'Terminal=false\n'
      'X-GNOME-Autostart-enabled=true\n'
      'X-GNOME-Autostart-Delay=3\n';

  /// Whether an autostart entry really starts FuzeVPN at login. Desktop
  /// session settings turn an entry off without deleting it, by writing
  /// `Hidden=true` (XDG Autostart: the entry is then ignored, Xfce) or
  /// `X-GNOME-Autostart-enabled=false` (GNOME, MATE, Cinnamon); an entry
  /// edited to launch something else is not FuzeVPN's either.
  static bool linuxAutostartEntryEnabled(
    String contents, {
    Map<String, String>? environment,
    bool Function(String name, String? path) executableAvailable =
        _hasExecutable,
  }) {
    final env = environment ?? debugEnvironment ?? Platform.environment;
    final desktops = (env['XDG_CURRENT_DESKTOP'] ?? '')
        .split(':')
        .where((name) => name.isNotEmpty)
        .toSet();
    var inMainGroup = false;
    var launchesInterface = false;
    for (final rawLine in contents.split('\n')) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      if (line.startsWith('[')) {
        inMainGroup = line == '[Desktop Entry]';
        continue;
      }
      if (!inMainGroup) continue;
      final separator = line.indexOf('=');
      if (separator <= 0) continue;
      final key = line.substring(0, separator).trim();
      final value = line.substring(separator + 1).trim();
      switch (key) {
        case 'Type':
          if (value != 'Application') return false;
        case 'Hidden':
          if (value == 'true') return false;
        case 'X-GNOME-Autostart-enabled':
          if (value == 'false') return false;
        case 'OnlyShowIn':
          if (!value.split(';').any(desktops.contains)) return false;
        case 'NotShowIn':
          if (value.split(';').any(desktops.contains)) return false;
        case 'TryExec':
          if (!executableAvailable(value, env['PATH'])) return false;
        case 'Exec':
          launchesInterface = _launchesInterface(
            value,
            env['PATH'],
            executableAvailable,
          );
      }
    }
    return launchesInterface;
  }

  // Check access to an executable name, never a command line, as
  // the current user, without running anything named by the desktop file.
  static bool _hasExecutable(String name, String? path) {
    if (name.isEmpty || name.contains('\x00')) return false;
    if (name.contains('/') && !name.startsWith('/')) return false;
    final candidates = name.startsWith('/')
        ? [name]
        : (path ?? '/usr/bin:/bin')
              .split(':')
              .map((dir) => dir.isEmpty ? name : '$dir/$name');
    for (final candidate in candidates) {
      if (!File(candidate).existsSync()) continue;
      try {
        if (Process.runSync('/usr/bin/test', ['-x', candidate]).exitCode == 0) {
          return true;
        }
      } on ProcessException {
        return false;
      }
    }
    return false;
  }

  static bool _launchesInterface(
    String exec,
    String? path,
    bool Function(String name, String? path) executableAvailable,
  ) {
    // Keep a quoted executable or an env assignment with spaces together.
    // This parser recognises arguments only. It never interprets a shell.
    final parts = <String>[];
    final word = StringBuffer();
    String? quote;
    var started = false;
    for (var i = 0; i < exec.length; i++) {
      final char = exec[i];
      if (char == r'\') {
        if (++i == exec.length) return false;
        word.write(exec[i] == 's' ? ' ' : exec[i]);
      } else if (quote != null) {
        if (char == quote) {
          quote = null;
        } else {
          word.write(char);
        }
      } else if (char == '"' || char == "'") {
        quote = char;
      } else if (char == ' ' || char == '\t') {
        if (started) parts.add(word.toString());
        word.clear();
        started = false;
        continue;
      } else {
        word.write(char);
      }
      started = true;
    }
    if (quote != null) return false;
    if (started) parts.add(word.toString());
    if (parts.isEmpty) return false;
    var program = parts.first;
    if (program == 'env' || program.endsWith('/env')) {
      if (!executableAvailable(program, path)) return false;
      final assignments = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*=');
      var index = 1;
      while (index < parts.length && assignments.hasMatch(parts[index])) {
        final assignment = parts[index++];
        if (assignment.startsWith('PATH=')) path = assignment.substring(5);
      }
      if (index == parts.length) return false;
      program = parts[index];
    }
    return program.split('/').last == 'fuzevpn-gui' &&
        executableAvailable(program, path);
  }

  /// Tests replace the process environment read for the autostart
  /// directory (XDG_CONFIG_HOME, HOME) with temporary directories.
  static Map<String, String>? debugEnvironment;

  static File? _linuxAutostartFile() {
    final environment = debugEnvironment ?? Platform.environment;
    final configHome = environment['XDG_CONFIG_HOME'];
    final home = environment['HOME'];
    final base = configHome != null && configHome.startsWith('/')
        ? configHome
        : home != null && home.startsWith('/')
        ? '$home/.config'
        : null;
    return base == null ? null : File('$base/autostart/$_autostartFile');
  }

  Future<void> _setLinuxAutostart(bool enabled) async {
    final file = _linuxAutostartFile();
    if (file == null) {
      throw PlatformException(code: 'startup_update_failed');
    }
    try {
      if (!enabled) {
        if (await file.exists()) await file.delete();
        return;
      }
      if (!await _checkAutostartEntry(linuxAutostartEntry)) {
        throw PlatformException(code: 'startup_update_failed');
      }
      await file.parent.create(recursive: true);
      // Replaces an entry a desktop turned off (Hidden=true...).
      await file.writeAsString(linuxAutostartEntry, flush: true);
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

  /// Removes the last notification from a desktop that keeps them. The
  /// Windows runner has no such call.
  Future<void> withdrawNotification() async {
    if (!PlatformFeatures.isLinux) return;
    try {
      await _channel.invokeMethod<void>('withdrawNotification');
    } on PlatformException {
      // Like showNotification.
    } on MissingPluginException {
      // Same: no notification service.
    }
  }

  // The channel has a single native-to-Dart handler: both subscriptions
  // share it, and it is removed once neither is registered.
  static Future<void> Function(WindowsConnectivityEvent event)?
  _connectivityHandler;
  static ServiceTunnelEventHandler? _tunnelEventHandler;
  static DateTime Function() _tunnelEventClock = DateTime.now;
  // Arrival times of the tunnel announcements not handed over yet.
  static final _tunnelEventReceipts = <ServiceTunnelEvent, List<DateTime>>{};
  static Future<void> Function()? _preferencesHandler;
  static Future<void> Function()? _closeRequestHandler;
  static int _linuxListenerGeneration = 0;
  static final _serviceEvents = CoalescingEventQueue<Object>(
    _deliverServiceEvent,
  );

  static Future<void> _deliverServiceEvent(Object event) async {
    switch (event) {
      case final WindowsConnectivityEvent connectivity:
        await _connectivityHandler?.call(connectivity);
      case final ServiceTunnelEvent tunnel:
        final receivedAt = _tunnelEventReceipts.remove(tunnel) ?? <DateTime>[];
        await _tunnelEventHandler?.call(tunnel, receivedAt);
      case ServicePreferencesEvent.changed:
        await _preferencesHandler?.call();
    }
  }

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

  /// Long-polls the service for network, resume, tunnel and preference
  /// events. The next request leaves at once, independently of the delivery
  /// streams.
  static Future<void> _linuxConnectivityLoop(int generation) async {
    var failures = 0;
    final cursor = ServiceEventCursor();
    while (generation == _linuxListenerGeneration) {
      try {
        final value = await _daemon.invokeMapMethod<Object?, Object?>(
          'waitEvent',
          {'sync': true, ...?cursor.request},
        );
        failures = 0;
        if (generation != _linuxListenerGeneration) return;
        final name = cursor.accept(value);
        final own = value?['own'];
        // A new subscription, a restart and an overflow all require a
        // snapshot, even if the reply itself was just a timeout.
        if (cursor.needsSnapshot) {
          _queueTunnelEvent(
            cursor.restarted
                ? ServiceTunnelEvent.restarted
                : cursor.historyLost
                ? ServiceTunnelEvent.historyLost
                : ServiceTunnelEvent.subscribed,
          );
          // A preference may have been written before this position too.
          _serviceEvents.add(ServicePreferencesEvent.changed);
        }
        final event = serviceEventFor(name, own);
        if (event is ServiceTunnelEvent) {
          _queueTunnelEvent(event);
        } else if (event != null) {
          _serviceEvents.add(event);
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

  static void _queueTunnelEvent(ServiceTunnelEvent event) {
    final arrivals = _tunnelEventReceipts[event] ??= <DateTime>[];
    if (arrivals.length == 32) arrivals.removeAt(0);
    arrivals.add(_tunnelEventClock());
    // A stop/start/stop burst ends in a stop, regardless of how long the
    // preceding handler took. Keep the most recent order of tunnel changes.
    _serviceEvents.add(event, moveToEnd: true);
  }

  /// A tunnel snapshot may still be in flight when an automatic connection
  /// is about to start. A stop already read from the socket takes precedence
  /// even before its handler runs. The service filters this client's echoes.
  bool hasPendingServiceStop(DateTime? latestRequest) {
    for (final event in const [
      ServiceTunnelEvent.disconnectedElsewhere,
      ServiceTunnelEvent.disconnected,
    ]) {
      final arrivals = _tunnelEventReceipts[event];
      if (arrivals != null &&
          arrivals.isNotEmpty &&
          (latestRequest == null || !arrivals.last.isBefore(latestRequest))) {
        return true;
      }
    }
    return false;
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
      _serviceEvents.clear();
      _tunnelEventReceipts.clear();
      return;
    }
    _syncNativeEventHandler();
  }

  /// Registers what follows the tunnel changes the Linux service announces
  /// while the connectivity listener runs. Passing null removes it. Windows
  /// has no other client of its service and announces none. Arrivals are
  /// timed with [clock] (the system clock by default).
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    _tunnelEventHandler = handler;
    _tunnelEventClock = clock ?? DateTime.now;
  }

  /// Registers what follows a write another client (the `fuzevpn` command)
  /// made to the preferences the Linux service keeps for this account,
  /// announced while the connectivity listener runs. Writes announced while
  /// [handler] still runs are handed over once, when it returns. Passing
  /// null removes it. A service that predates the announcement sends none.
  void setServicePreferencesHandler(Future<void> Function()? handler) {
    _preferencesHandler = handler;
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
