// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:fuzevpn_linux/core/daemon_channel.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

/// Every test reaches the service through method-channel doubles instead of
/// the system socket, so no test depends on a running fuzevpnd.
///
/// The shared tests check the behaviour common with Windows whatever the
/// host; test/linux_platform_test.dart turns the Linux adaptations on.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  DaemonChannel.debugRouteThroughMethodChannels = true;
  PlatformFeatures.debugLinuxOverride = false;
  await testMain();
}
