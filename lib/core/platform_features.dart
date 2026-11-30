// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// Differences between the Windows and Linux builds of the shared interface.
abstract final class PlatformFeatures {
  /// Tests may force a platform; production reads the running system.
  static bool? debugLinuxOverride;

  static bool get isLinux => debugLinuxOverride ?? Platform.isLinux;

  /// Windows updates itself; Linux packages are updated by APT or DNF from
  /// the FuzeVPN repositories.
  static bool get inAppUpdates => !isLinux;

  /// The diagnostic report API accepts Windows, Android and the browser
  /// extension. Linux reports wait for a `linux` platform on the server.
  static bool get diagnosticReports => !isLinux;

  /// The privileged runtime is a systemd service that keeps running when the
  /// interface quits, like the installed Windows service.
  static bool get installedService => isLinux;

  /// Interface texts name the running system.
  static String adaptWording(String text) =>
      isLinux ? text.replaceAll('Windows', 'Linux') : text;
}
