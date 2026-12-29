// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// Differences between the Windows and Linux builds of the shared interface.
abstract final class PlatformFeatures {
  /// Tests may force a platform; production reads the running system.
  static bool? debugLinuxOverride;

  static bool get isLinux => debugLinuxOverride ?? Platform.isLinux;

  /// Tests may force the account that runs the window.
  static bool? debugRootOverride;

  /// Linux: the window runs with the rights of root, which no rule of the
  /// service on the owner of a VPN stops. Unknown counts as root.
  static bool get runsAsRoot {
    if (debugRootOverride case final forced?) return forced;
    try {
      // Real, effective, saved and file system uids.
      final uids = File('/proc/self/status')
          .readAsLinesSync()
          .firstWhere((line) => line.startsWith('Uid:'))
          .split(RegExp(r'\s+'));
      return uids[2] == '0';
    } catch (_) {
      return isLinux;
    }
  }

  /// Windows updates itself; Linux packages are updated by APT or DNF from
  /// the FuzeVPN repositories.
  static bool get inAppUpdates => !isLinux;

  /// The diagnostic report API accepts Windows, Android and the browser
  /// extension. Linux reports wait for a `linux` platform on the server.
  static bool get diagnosticReports => !isLinux;

  /// Interface texts name the running system.
  static String adaptWording(String text) =>
      isLinux ? text.replaceAll('Windows', 'Linux') : text;
}
