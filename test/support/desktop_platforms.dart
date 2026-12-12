// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

/// Run the shared desktop channel contracts in both modes. The channels
/// are mocked here. The real Linux service socket has its own Linux tests.
void desktopPlatforms(void Function() tests) {
  for (final linux in [true, false]) {
    group(linux ? 'Linux' : 'Windows', () {
      setUp(() {
        final previous = PlatformFeatures.debugLinuxOverride;
        PlatformFeatures.debugLinuxOverride = linux;
        addTearDown(() => PlatformFeatures.debugLinuxOverride = previous);
      });
      tests();
    }, skip: !Platform.isLinux && !Platform.isWindows);
  }
}
