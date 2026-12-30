// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

class _CatalogueController extends ConnectionUxController {
  int sorts = 0;

  @override
  List<Location> get orderedLocations {
    sorts++;
    return super.orderedLocations;
  }
}

void main() {
  testWidgets('typing and status updates reuse the order until inputs change', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1080, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final controller = _CatalogueController()..section = AppSection.locations;
    addTearDown(controller.dispose);
    controller.locations = [...controller.locations];
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    final search = find.byKey(const ValueKey('location-search'));
    final first = find.byKey(const ValueKey('location-server-de-1'));
    final second = find.byKey(const ValueKey('location-server-de-2'));
    bool firstOnTop() =>
        tester.getTopLeft(first).dy < tester.getTopLeft(second).dy;

    for (final query in ['fr', 'frank']) {
      await tester.enterText(search, query);
      await tester.pumpAndSettle();
    }
    controller
      ..vpnStatus = VpnStatus.connected
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(firstOnTop(), isTrue);
    expect(controller.sorts, 1);

    controller.recentLocationIds.add('de-2');
    controller.notifyListeners();
    await tester.pumpAndSettle();
    expect(firstOnTop(), isFalse);
    controller.favoriteLocationIds.add('de-1');
    controller.notifyListeners();
    await tester.pumpAndSettle();
    expect(firstOnTop(), isTrue);
    expect(find.text('Favoris · 1'), findsOneWidget);

    // Same list and identifier, new server details. "Frank" only matches
    // France in German (Frankreich), and Frankfurt in either language.
    controller.locations[0] = const Location(
      id: 'de-1',
      countryCode: 'FR',
      city: 'Paris',
      displayName: 'Paris 1',
      p2pAllowed: true,
    );
    controller.notifyListeners();
    await tester.pumpAndSettle();
    expect(first, findsNothing);
    expect(second, findsOneWidget);
    expect(find.text('P2P · 1'), findsOneWidget);
    controller
      ..language = AppLanguage.german
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(first, findsOneWidget);
    expect(second, findsOneWidget);
  });
}
