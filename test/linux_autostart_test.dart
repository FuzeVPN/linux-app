// SPDX-License-Identifier: MPL-2.0
// Launch at login on Linux is on only while the XDG autostart entry really
// starts the interface: desktops turn entries off without deleting them.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as fixtures;

// The parser tests model installed programs without requiring an installation.
// The filesystem tests below use the real executable lookup.
bool _installed(String name, String? path) => const {
  '/usr/bin/fuzevpn-gui',
  '/opt/fuzevpn/fuzevpn-gui',
  '/opt/Fuze VPN/fuzevpn-gui',
  'fuzevpn-gui',
  '/usr/bin/env',
  'env',
}.contains(name);

class _DelayedStartupWindow extends fixtures.ProbeWindow {
  final read = Completer<bool>();
  int reads = 0;
  bool enabled = false;
  @override
  Future<bool> isLaunchAtStartupEnabled() =>
      reads++ == 0 ? read.future : Future.value(enabled);
  @override
  Future<void> setLaunchAtStartup(bool value) async => enabled = value;
}

void main() {
  bool enabled(String contents) => WindowBridge.linuxAutostartEntryEnabled(
    contents,
    executableAvailable: _installed,
  );

  test('the entry FuzeVPN writes is enabled', () {
    expect(enabled(WindowBridge.linuxAutostartEntry), isTrue);
    expect(
      enabled(WindowBridge.linuxAutostartEntry.replaceAll('\n', '\r\n')),
      isTrue,
    );
  });

  test('Hidden=true turns the entry off (Xfce, XDG Autostart)', () {
    expect(
      enabled('${WindowBridge.linuxAutostartEntry}Hidden=true\n'),
      isFalse,
    );
    expect(
      enabled('${WindowBridge.linuxAutostartEntry}Hidden=false\n'),
      isTrue,
    );
  });

  test('X-GNOME-Autostart-enabled=false turns the entry off', () {
    expect(
      enabled(
        WindowBridge.linuxAutostartEntry.replaceAll(
          'X-GNOME-Autostart-enabled=true',
          'X-GNOME-Autostart-enabled=false',
        ),
      ),
      isFalse,
    );
  });

  test('an entry that launches something else is not FuzeVPN', () {
    expect(
      enabled(
        WindowBridge.linuxAutostartEntry.replaceAll(
          'Exec=/usr/bin/fuzevpn-gui --minimized',
          'Exec=/usr/bin/true',
        ),
      ),
      isFalse,
    );
    expect(enabled('[Desktop Entry]\nType=Application\n'), isFalse);
    expect(enabled(''), isFalse);
  });

  test('the launcher is recognised wherever it is installed', () {
    expect(enabled('[Desktop Entry]\nExec=fuzevpn-gui --minimized\n'), isTrue);
    expect(
      enabled('[Desktop Entry]\nExec=env GDK_BACKEND=x11 fuzevpn-gui\n'),
      isTrue,
    );
    expect(
      enabled('[Desktop Entry]\nExec="/opt/fuzevpn/fuzevpn-gui"\n'),
      isTrue,
    );
  });

  test('keys of other groups and localized keys are ignored', () {
    expect(
      enabled(
        '${WindowBridge.linuxAutostartEntry}'
        '[Desktop Action other]\nHidden=true\n',
      ),
      isTrue,
    );
    expect(
      enabled('${WindowBridge.linuxAutostartEntry}Hidden[fr]=true\n'),
      isTrue,
    );
  });

  test('XDG desktop lists match complete names in a composite session', () {
    bool shown(String condition, [String desktop = 'ubuntu:GNOME']) =>
        WindowBridge.linuxAutostartEntryEnabled(
          '${WindowBridge.linuxAutostartEntry}$condition\n',
          environment: {'XDG_CURRENT_DESKTOP': desktop},
          executableAvailable: _installed,
        );
    expect(shown('OnlyShowIn=KDE;'), isFalse);
    expect(shown('OnlyShowIn=KDE;GNOME;'), isTrue);
    expect(shown('OnlyShowIn=GNOME;', ''), isFalse);
    expect(shown('NotShowIn=GNOME-Classic;'), isTrue);
    expect(shown('NotShowIn=GNOME;KDE;'), isFalse);
    expect(shown('NotShowIn=ubuntu;'), isFalse);
    expect(shown('OnlyShowIn=KDE;', 'KDE'), isTrue);
    expect(shown('[Desktop Action Extra]\nOnlyShowIn=KDE;'), isTrue);
  });

  test(
    'quoted env assignments and executable names remain single arguments',
    () {
      bool launches(String command) =>
          enabled('[Desktop Entry]\nExec=$command\n');
      expect(
        launches('env "LABEL=Fuze VPN" /usr/bin/fuzevpn-gui --minimized'),
        isTrue,
      );
      expect(
        launches(
          '/usr/bin/env LABEL="Fuze VPN" KEY=2 "/opt/Fuze VPN/fuzevpn-gui"',
        ),
        isTrue,
      );
      expect(
        launches('env "LABEL=Fuze VPN" /usr/bin/other fuzevpn-gui'),
        isFalse,
      );
      expect(launches('env "LABEL=Fuze VPN /usr/bin/fuzevpn-gui'), isFalse);
      expect(launches('env LABEL=fuzevpn-gui'), isFalse);
    },
  );

  test('a missing TryExec or one naming a directory disables startup', () {
    expect(enabled('${WindowBridge.linuxAutostartEntry}TryExec=/\n'), isFalse);
    expect(
      enabled(
        '${WindowBridge.linuxAutostartEntry}TryExec=/absent/fuzevpn-missing\n',
      ),
      isFalse,
    );
    expect(
      WindowBridge.linuxAutostartEntryEnabled(
        '${WindowBridge.linuxAutostartEntry}TryExec=fuzevpn-missing\n',
        environment: const {'PATH': '/absent'},
      ),
      isFalse,
    );
  });

  test('a removed custom launcher is not reported as enabled', () {
    expect(
      WindowBridge.linuxAutostartEntryEnabled(
        '[Desktop Entry]\nType=Application\n'
        'Exec=/uninstalled-placeholder-2935744/bin/fuzevpn-gui --minimized\n',
      ),
      isFalse,
    );
  });

  test('a late launch-at-login read cannot overwrite a saved change', () async {
    final window = _DelayedStartupWindow();
    final app = fixtures.makeController(window: window);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.launchWithWindowsKnown, isFalse);
    expect(app.readingLaunchAtStartup, isTrue);
    await app.setLaunchWithWindows(true);
    expect(app.launchWithWindowsKnown, isTrue);
    window.read.complete(false);
    await pumpEventQueue();
    expect(app.launchWithWindows, isTrue);
    expect(app.readingLaunchAtStartup, isFalse);
  });

  test('a failed launch-at-login read stays unknown until retried', () async {
    final window = _DelayedStartupWindow()..enabled = true;
    final app = fixtures.makeController(window: window);
    addTearDown(app.dispose);
    await app.initialize();
    window.read.completeError(const FileSystemException('unavailable'));
    await pumpEventQueue();
    expect(app.launchWithWindowsKnown, isFalse);
    expect(app.readingLaunchAtStartup, isFalse);
    await app.readLaunchAtStartup();
    expect(app.launchWithWindowsKnown, isTrue);
    expect(app.launchWithWindows, isTrue);
  });

  test(
    'disposing the controller ignores a late launch-at-login read',
    () async {
      final window = _DelayedStartupWindow();
      final app = fixtures.makeController(window: window);
      await app.initialize();
      app.dispose();
      window.read.complete(true);
      await pumpEventQueue();
      expect(app.launchWithWindowsKnown, isFalse);
    },
  );

  test(
    'a missing packaged launcher does not replace a custom entry on enable',
    () async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      final directory = Directory.systemTemp.createTempSync('fuzevpn-xdg-');
      addTearDown(() => directory.deleteSync(recursive: true));
      WindowBridge.debugEnvironment = {'XDG_CONFIG_HOME': directory.path};
      addTearDown(() => WindowBridge.debugEnvironment = null);
      final entry = File(
        '${directory.path}/autostart/com.fuzevpn.FuzeVPN.desktop',
      );
      entry.parent.createSync();
      const contents = '[Desktop Entry]\nExec=fuzevpn-gui\n';
      entry.writeAsStringSync(contents);
      final bridge = WindowBridge(executableAvailable: (_, _) => false);
      await expectLater(
        bridge.setLaunchAtStartup(true),
        throwsA(isA<PlatformException>()),
      );
      expect(entry.readAsStringSync(), contents);
    },
    skip: !Platform.isLinux,
  );

  test(
    'TryExec checks executable access via PATH without invoking the program',
    () async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      final directory = Directory.systemTemp.createTempSync('fuzevpn-xdg-');
      addTearDown(() => directory.deleteSync(recursive: true));
      WindowBridge.debugEnvironment = {
        'PATH': directory.path,
        'XDG_CONFIG_HOME': directory.path,
      };
      addTearDown(() => WindowBridge.debugEnvironment = null);
      const bridge = WindowBridge();
      final entry = File(
        '${directory.path}/autostart/com.fuzevpn.FuzeVPN.desktop',
      );
      entry.parent.createSync();
      Link('${directory.path}/fuzevpn-gui').createSync('/usr/bin/false');
      const contents = '[Desktop Entry]\nExec=fuzevpn-gui --minimized\n';
      final required = File('${directory.path}/required');
      entry.writeAsStringSync('${contents}TryExec=required\n');
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      required.writeAsStringSync('not an executable');
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      required.deleteSync();
      Link(required.path).createSync('/usr/bin/false');
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
      entry.writeAsStringSync('${contents}TryExec=/usr/bin/false\n');
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
    },
    skip: !Platform.isLinux,
  );

  test(
    'Exec needs an accessible target even with a valid TryExec',
    () async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      final directory = Directory.systemTemp.createTempSync('fuzevpn-xdg-');
      addTearDown(() => directory.deleteSync(recursive: true));
      final bin = Directory('${directory.path}/Apps with spaces')..createSync();
      final launcher = File('${bin.path}/fuzevpn-gui');
      final entry = File(
        '${directory.path}/autostart/com.fuzevpn.FuzeVPN.desktop',
      );
      entry.parent.createSync();
      WindowBridge.debugEnvironment = {
        'PATH': bin.path,
        'XDG_CONFIG_HOME': directory.path,
      };
      addTearDown(() => WindowBridge.debugEnvironment = null);
      const bridge = WindowBridge();
      for (final check in ['', 'TryExec=/usr/bin/false\n']) {
        for (final command in [
          '"${launcher.path}" --minimized',
          'fuzevpn-gui',
          '/usr/bin/env "PATH=${bin.path}" fuzevpn-gui',
        ]) {
          entry.writeAsStringSync('[Desktop Entry]\n${check}Exec=$command\n');
          expect(
            await bridge.isLaunchAtStartupEnabled(),
            isFalse,
            reason: command,
          );
          launcher.writeAsStringSync('not executable');
          expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
          launcher.deleteSync();
          final link = Link(launcher.path)..createSync('/usr/bin/false');
          expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
          link.deleteSync();
          expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
        }
      }
    },
    skip: !Platform.isLinux,
  );
}
