// SPDX-License-Identifier: MPL-2.0
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_theme.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/material_fonts.dart';

class _LanguageController extends ConnectionUxController {}

// Material icons can mirror their own glyph, independently of row ordering.
bool _pointsLeft(WidgetTester tester, Finder button) {
  final icon = find.descendant(of: button, matching: find.byType(Icon));
  final glyph = tester.widget<Icon>(icon).icon;
  expect(
    glyph,
    isIn([
      Icons.chevron_left,
      Icons.chevron_right,
      Icons.arrow_back,
      Icons.arrow_forward,
    ]),
  );
  final mirrors = tester
      .widgetList<Transform>(
        find.descendant(of: icon, matching: find.byType(Transform)),
      )
      .where((transform) => transform.transform.entry(0, 0) < 0)
      .length;
  return (glyph == Icons.chevron_left || glyph == Icons.arrow_back) !=
      mirrors.isOdd;
}

void main() {
  testWidgets('language selector shows every language in alphabetical order', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 680);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    tester.platformDispatcher.localeTestValue = const Locale('en');
    tester.platformDispatcher.localesTestValue = const [Locale('en')];
    addTearDown(tester.platformDispatcher.clearLocaleTestValue);
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    final app = _LanguageController()
      ..section = AppSection.settings
      ..language = AppLanguage.system;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final dropdown = tester.widget<DropdownButton<AppLanguage>>(
      find.byType(DropdownButton<AppLanguage>),
    );
    expect(dropdown.items!.map((item) => item.value), AppLanguage.sortedValues);
    expect(dropdown.items, hasLength(71));
    expect(dropdown.items!.first.value, AppLanguage.system);
    expect(find.text('System'), findsWidgets);
    expect(find.text('Système'), findsNothing);
    expect(dropdown.menuMaxHeight, 440);
    await tester.tap(find.byType(DropdownButton<AppLanguage>));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  for (final width in [580.0, 1080.0]) {
    testWidgets('location arrows follow reading direction at width $width', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = Size(width, 860);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      for (final language in [
        AppLanguage.french,
        ...AppLanguage.values.where((language) => language.isRightToLeft),
      ]) {
        final app = _LanguageController()
          ..language = language
          ..section = AppSection.locations;
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        final select = find.byKey(const ValueKey('location-select-country-DE'));
        final open = find.byKey(const ValueKey('location-open-country-DE'));
        final rtl = language.isRightToLeft;
        expect(tester.getCenter(open).dx < tester.getCenter(select).dx, rtl);
        expect(_pointsLeft(tester, open), rtl, reason: language.name);
        await tester.tap(open);
        await tester.pumpAndSettle();
        final back = find.byKey(const ValueKey('location-back-countries'));
        expect(_pointsLeft(tester, back), !rtl, reason: language.name);
        expect(tester.takeException(), isNull, reason: language.name);
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    });
  }

  testWidgets('RTL keeps email input LTR', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 680);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    for (final language in [
      AppLanguage.arabic,
      AppLanguage.persian,
      AppLanguage.urdu,
    ]) {
      final loggedOut = _LanguageController()
        ..language = language
        ..profile = null;
      await tester.pumpWidget(FuzeVpnApp(controller: loggedOut));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      final email = find.byWidgetPredicate(
        (widget) =>
            widget is TextField &&
            widget.keyboardType == TextInputType.emailAddress,
      );
      expect(tester.widget<TextField>(email).textDirection, TextDirection.ltr);
      await tester.enterText(email, 'test@example.invalid');
      expect(
        tester.widget<TextField>(email).controller!.text,
        'test@example.invalid',
      );
      expect(tester.takeException(), isNull, reason: language.name);
      await tester.pumpWidget(const SizedBox.shrink());
      loggedOut.dispose();
    }
  });

  testWidgets('Windows Chinese variants select different catalogs and fonts', (
    tester,
  ) async {
    for (final region in ['CN', 'TW']) {
      tester.platformDispatcher.localeTestValue = Locale('zh', region);
      tester.platformDispatcher.localesTestValue = [Locale('zh', region)];
      addTearDown(tester.platformDispatcher.clearLocaleTestValue);
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);
      final app = _LanguageController()..language = AppLanguage.system;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      final context = tester.element(find.byType(Scaffold).first);
      expect(
        Localizations.localeOf(context).scriptCode,
        region == 'TW' ? 'Hant' : 'Hans',
      );
      expect(Directionality.of(context), TextDirection.ltr);
      expect(Theme.of(context).textTheme.headlineMedium!.letterSpacing, 0);
      for (final style in [
        Theme.of(context).textTheme.bodyMedium!,
        Theme.of(context).textTheme.bodySmall!,
        Theme.of(context).textTheme.labelMedium!,
      ]) {
        expect(style.fontFamily, 'Archivo');
        expect(
          style.fontFamilyFallback,
          contains(
            region == 'TW' ? 'Microsoft JhengHei UI' : 'Microsoft YaHei UI',
          ),
        );
      }
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  final linuxFonts =
      Platform.isLinux &&
      Platform.environment['FUZEVPN_TEST_LINUX_FONTS'] == '1';
  testWidgets(
    'render multilingual previews with desktop fonts',
    (tester) async {
      PlatformFeatures.debugLinuxOverride = linuxFonts;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      await tester.runAsync(() async {
        final directory = await Directory.systemTemp.createTemp(
          'fuzevpn-fonts-',
        );
        try {
          if (linuxFonts) {
            // Use the interpreter that owns Ubuntu's python3-fonttools.
            final process = await Process.run('/usr/bin/python3', [
              'test/support/linux_fonts.py',
              directory.path,
            ]);
            expect(process.exitCode, 0, reason: process.stderr.toString());
          }
          final fonts = {
            'Archivo': 'assets/fonts/Archivo-Variable.ttf',
            if (linuxFonts)
              for (final family in [
                'Noto Sans Arabic',
                'Noto Sans CJK JP',
                'Noto Sans CJK TC',
              ])
                family: '${directory.path}/$family',
            if (Platform.isWindows) ...{
              'Segoe UI Variable Display': 'C:/Windows/Fonts/SegUIVar.ttf',
              'Segoe UI': 'C:/Windows/Fonts/segoeui.ttf',
              'Roboto': 'C:/Windows/Fonts/segoeui.ttf',
              'Tahoma': 'C:/Windows/Fonts/tahoma.ttf',
              'Nirmala UI': 'C:/Windows/Fonts/Nirmala.ttf',
              'Yu Gothic UI': 'C:/Windows/Fonts/YuGothR.ttc',
              'Malgun Gothic': 'C:/Windows/Fonts/malgun.ttf',
              'Microsoft JhengHei UI': 'C:/Windows/Fonts/msjh.ttc',
              'Microsoft YaHei UI': 'C:/Windows/Fonts/msyh.ttc',
              'Leelawadee UI': 'C:/Windows/Fonts/LeelawUI.ttf',
            },
            'MaterialIcons': materialIconsFont().path,
          };
          for (final entry in fonts.entries) {
            final file = File(entry.value);
            if (Platform.isWindows && !await file.exists()) continue;
            final loader = FontLoader(entry.key);
            loader.addFont(
              Future.value(ByteData.sublistView(await file.readAsBytes())),
            );
            await loader.load();
          }
        } finally {
          await directory.delete(recursive: true);
        }
      });
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1080, 680);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      for (final scenario in [
        (AppLanguage.arabic, AppSection.settings, ThemeMode.light, false),
        (AppLanguage.japanese, AppSection.connection, ThemeMode.light, false),
        (
          AppLanguage.traditionalChinese,
          AppSection.locations,
          ThemeMode.dark,
          false,
        ),
        (AppLanguage.urdu, AppSection.connection, ThemeMode.light, true),
      ]) {
        const requested = String.fromEnvironment('PREVIEW_LOCALES');
        if (!linuxFonts &&
            requested.isNotEmpty &&
            !requested.split(',').contains(scenario.$1.storageValue)) {
          continue;
        }
        if (linuxFonts) {
          final language = scenario.$1;
          final locale = language.locale!;
          final label = AppStrings.forLanguage(
            language,
          ).text('Connexion rapide');
          final theme = AppTheme.light(locale: locale);
          final boundary = GlobalKey();
          await tester.pumpWidget(
            Center(
              child: RepaintBoundary(
                key: boundary,
                child: ColoredBox(
                  color: Colors.white,
                  child: SizedBox(
                    width: 240,
                    height: 64,
                    child: Center(
                      child: Text(
                        label,
                        locale: locale,
                        textDirection: language.isRightToLeft
                            ? TextDirection.rtl
                            : TextDirection.ltr,
                        style: theme.textTheme.bodyMedium!.copyWith(
                          fontSize: 24,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          );
          await expectLater(
            find.byKey(boundary),
            matchesGoldenFile('goldens/linux/${language.storageValue}.png'),
          );
        }
        final app = _LanguageController()
          ..language = scenario.$1
          ..section = scenario.$2
          ..themeMode = scenario.$3;
        if (scenario.$4) app.profile = null;
        final boundaryKey = GlobalKey();
        await tester.pumpWidget(
          RepaintBoundary(
            key: boundaryKey,
            child: FuzeVpnApp(controller: app),
          ),
        );
        await tester.pumpAndSettle();
        await tester.runAsync(
          () => precacheImage(
            const AssetImage('assets/branding/fuzevpn-emblem-512.png'),
            boundaryKey.currentContext!,
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull, reason: scenario.$1.name);
        final boundary =
            boundaryKey.currentContext!.findRenderObject()!
                as RenderRepaintBoundary;
        await tester.runAsync(() async {
          final image = await boundary.toImage(pixelRatio: 1);
          try {
            final bytes = await image.toByteData(
              format: ui.ImageByteFormat.png,
            );
            final file = File(
              'build/previews/locales/${scenario.$1.storageValue}-${scenario.$2.name}.png',
            );
            await file.parent.create(recursive: true);
            await file.writeAsBytes(bytes!.buffer.asUint8List());
          } finally {
            image.dispose();
          }
        });
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    },
    skip: !Platform.isWindows && !linuxFonts,
  );
}
