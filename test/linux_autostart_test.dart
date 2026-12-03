// SPDX-License-Identifier: MPL-2.0
// Launch at login on Linux is on only while the XDG autostart entry really
// starts the interface: desktops turn entries off without deleting them.
import 'package:flutter_test/flutter_test.dart';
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
    expect(enabled('${WindowBridge.linuxAutostartEntry}Hidden=true\n'), isFalse);
    expect(enabled('${WindowBridge.linuxAutostartEntry}Hidden=false\n'), isTrue);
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
    expect(
      enabled('[Desktop Entry]\nExec=fuzevpn-gui --minimized\n'),
      isTrue,
    );
    expect(
      enabled('[Desktop Entry]\nExec=env GDK_BACKEND=x11 fuzevpn-gui\n'),
      isTrue,
    );
    expect(enabled('[Desktop Entry]\nExec="/opt/fuzevpn/fuzevpn-gui"\n'), isTrue);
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
}
