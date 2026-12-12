// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;

const _other = UserProfile(
  userId: 'other-id',
  email: 'b@example.invalid',
  firstName: 'B',
  emailVerified: true,
);

class _Store extends fixture.ProbeStore {
  String active = 'synthetic-token-a';

  @override
  Future<String?> token() async => active;
}

class _Api extends fixture.ProbeApi {
  _Api(this.owner, this.delayed);

  final UserProfile owner;
  final bool delayed;
  int checks = 0;

  @override
  Future<UserProfile> me(String token) async {
    if (token == 'synthetic-token-a') return fixture.account;
    checks++;
    // A redundant second /me previously left enough time to present the
    // mandatory sign-in dialog even after the first had confirmed the user.
    if (delayed || checks > 1) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    return owner;
  }
}

void main() {
  for (final (label, owner, delayed) in [
    ('same account', fixture.account, false),
    ('new account', _other, false),
    ('new account with a delayed response', _other, true),
  ]) {
    testWidgets('Refreshing devices after a CLI login, $label', (tester) async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final store = _Store();
      final api = _Api(owner, delayed);
      final app = fixture.makeController(api: api, store: store);
      try {
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        expect(app.profile?.userId, fixture.account.userId);
        expect(app.vpnStatus, VpnStatus.disconnected);
        final login = find.byKey(const ValueKey('sign-in-browser'));
        expect(login, findsNothing);
        await tester.tap(find.text('Appareils').first);
        await tester.pumpAndSettle();

        // The CLI and the window read the same account storage.
        store.active = 'synthetic-token-b';
        await tester.tap(find.byTooltip('Actualiser les appareils'));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 100));
        await tester.pump(const Duration(milliseconds: 100));
        await tester.pumpAndSettle();
        expect(app.profile?.userId, owner.userId);
        expect(app.savedSessionVerificationPending, isFalse);
        expect(login, findsNothing);
        expect(api.checks, 1);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    });
  }
}
