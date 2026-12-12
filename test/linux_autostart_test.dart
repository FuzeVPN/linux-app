// SPDX-License-Identifier: MPL-2.0
// Launch at login on Linux is on only while the XDG autostart entry really
// starts the interface: desktops turn entries off without deleting them.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

void main() {
  bool enabled(String contents) =>
      WindowBridge.linuxAutostartEntryEnabled(contents);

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
      await bridge.setLaunchAtStartup(true);
      final entry = File(
        '${directory.path}/autostart/com.fuzevpn.FuzeVPN.desktop',
      );
      final required = File('${directory.path}/required');
      entry.writeAsStringSync(
        '${WindowBridge.linuxAutostartEntry}TryExec=required\n',
      );
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      required.writeAsStringSync('not an executable');
      expect(await bridge.isLaunchAtStartupEnabled(), isFalse);
      required.deleteSync();
      Link(required.path).createSync('/usr/bin/false');
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
      entry.writeAsStringSync(
        '${WindowBridge.linuxAutostartEntry}TryExec=/usr/bin/false\n',
      );
      expect(await bridge.isLaunchAtStartupEnabled(), isTrue);
    },
    skip: !Platform.isLinux,
  );
}
