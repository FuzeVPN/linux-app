// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/external_browser.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

/// Every test reaches the service through method-channel doubles instead of
/// the system socket, so no test depends on a running fuzevpnd. Pages are
/// opened through the url_launcher channel, which tests replace, never by
/// starting a browser of the host. The diagnostic log and the queue of reports
/// go to a temporary directory: those of the account running the tests belong
/// to its own application.
///
/// The shared tests check the behaviour common with Windows whatever the
/// host; test/linux_platform_test.dart turns the Linux adaptations on.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  DaemonChannel.debugRouteThroughMethodChannels = true;
  ExternalBrowser.debugToolkitOnly = true;
  PlatformFeatures.debugLinuxOverride = false;
  PlatformFeatures.debugRootOverride = false;
  final state = Directory.systemTemp.createTempSync('fuzevpn-test-state-');
  DiagnosticLog.debugDirectoryOverride = state.path;
  tearDownAll(() {
    try {
      state.deleteSync(recursive: true);
    } on FileSystemException {
      // A line still being written keeps the directory open on Windows.
    }
  });
  await testMain();
}
