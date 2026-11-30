// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:fuzevpn_linux/core/daemon_channel.dart';

/// Every test reaches the service through method-channel doubles instead of
/// the system socket, so no test depends on a running fuzevpnd.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  DaemonChannel.debugRouteThroughMethodChannels = true;
  await testMain();
}
