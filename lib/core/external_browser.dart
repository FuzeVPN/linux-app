// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:url_launcher/url_launcher.dart';

import 'platform_features.dart';

/// Starts a program; [Process.start] outside tests.
typedef ExternalProcessStarter =
    Future<Process> Function(
      String executable,
      List<String> arguments, {
      ProcessStartMode mode,
    });

/// Opens web pages in the default browser, outside the interface.
///
/// On Linux, the launcher of the toolkit (GIO) starts the browser as a child
/// of the interface, in the systemd unit that the desktop created for the
/// interface. When the kernel ends one of the two for lack of memory, systemd
/// stops that whole unit, and the other goes with it. The browser is
/// therefore started by `systemd-run --user --scope`, which gives it a unit
/// of its own, as a desktop does for each application it starts; `xdg-open`
/// picks the browser. Without systemd-run, a user manager or xdg-open, the
/// launcher of the toolkit is used.
class ExternalBrowser {
  ExternalBrowser({
    this._start,
    Future<bool> Function(Uri url)? fallback,
    this._linux,
    this.settle = const Duration(seconds: 3),
  }) : _fallback = fallback ?? _launchWithToolkit;

  /// Tests set it so that no page opened without an injected starter ever
  /// starts a real program: only the launcher of the toolkit, whose method
  /// channel the tests replace, is used.
  static bool debugToolkitOnly = false;

  final ExternalProcessStarter? _start;
  final Future<bool> Function(Uri url) _fallback;
  final bool? _linux;

  /// How long xdg-open may run before the page counts as opened. It returns
  /// once the browser is started, except where it runs the browser itself
  /// (no known desktop), until the browser ends.
  final Duration settle;

  static Future<bool> _launchWithToolkit(Uri url) =>
      launchUrl(url, mode: LaunchMode.externalApplication);

  /// Arguments of systemd-run for [url].
  static List<String> scopeArguments(Uri url) => [
    '--user',
    '--scope',
    '--quiet',
    '--collect',
    '--description=Web browser opened by FuzeVPN',
    '--',
    'xdg-open',
    url.toString(),
  ];

  /// Opens [url]; false when no browser could be started.
  Future<bool> open(Uri url) async {
    final ExternalProcessStarter? start =
        _start ?? (debugToolkitOnly ? null : Process.start);
    if (start != null &&
        (_linux ?? PlatformFeatures.isLinux) &&
        await _openInOwnScope(start, url)) {
      return true;
    }
    return _fallback(url);
  }

  Future<bool> _openInOwnScope(ExternalProcessStarter start, Uri url) async {
    final Process process;
    try {
      // The output goes where the output of the interface goes: no pipe
      // that would close under a browser still running when the interface
      // quits.
      process = await start(
        'systemd-run',
        scopeArguments(url),
        mode: ProcessStartMode.inheritStdio,
      );
    } on ProcessException {
      return false;
    }
    final code = await process.exitCode.timeout(settle, onTimeout: () => 0);
    return code == 0;
  }
}
