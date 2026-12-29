// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/brand_config.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/framework_editing_labels.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  testWidgets(
    'compact menu exposes the localized tooltip at both breakpoints',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final app = ConnectionUxController();
      addTearDown(app.dispose);
      for (final (width, scale) in [(720.0, 1.0), (1120.0, 2.0)]) {
        tester.view.physicalSize = Size(width, 780);
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        for (final language in [
          AppLanguage.hausa,
          AppLanguage.malagasy,
          AppLanguage.somali,
          AppLanguage.yoruba,
          AppLanguage.igbo,
          AppLanguage.kinyarwanda,
        ]) {
          app.language = language;
          await tester.pumpWidget(FuzeVpnApp(controller: app));
          await tester.pumpAndSettle();
          final label = frameworkDrawerLabels[language.storageValue]!;
          expect(find.byTooltip('Open navigation menu'), findsNothing);
          expect(find.byTooltip(label), findsOneWidget);
          final node = tester.getSemantics(find.byType(DrawerButton));
          expect(node.getSemanticsData().tooltip, label);
          expect(tester.takeException(), isNull);
        }
      }
    },
  );

  for (final (reports, browserOpens) in [
    (true, true),
    (false, true),
    (false, false),
  ]) {
    testWidgets(
      'Linux help keeps the local command visible with reports=$reports '
      'and browser=$browserOpens',
      (tester) async {
        PlatformFeatures.debugLinuxDiagnosticReportsOverride = reports;
        final state = DiagnosticLog.debugDirectoryOverride;
        DiagnosticLog.debugDirectoryOverride = '$state/fuzevpn';
        addTearDown(() {
          PlatformFeatures.debugLinuxDiagnosticReportsOverride = null;
          DiagnosticLog.debugDirectoryOverride = state;
        });
        const channel = MethodChannel('plugins.flutter.io/url_launcher');
        final messenger = tester.binding.defaultBinaryMessenger;
        final urls = <String>[];
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'launch') {
            urls.add((call.arguments as Map)['url'] as String);
          }
          return browserOpens;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final app = ConnectionUxController()
          ..vpnStatus = VpnStatus.error
          ..errorMessage = 'Aucune connexion VPN n’a été établie.';
        addTearDown(app.dispose);
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('Consultez le diagnostic'),
          reports ? findsOneWidget : findsNothing,
        );
        final action = find.widgetWithText(
          OutlinedButton,
          reports ? 'Diagnostic' : 'Aide',
        );
        await tester.ensureVisible(action);
        await tester.pumpAndSettle();
        await tester.tap(action);
        await tester.pumpAndSettle();
        expect(app.section, AppSection.help);
        expect(urls, isEmpty);
        const support = 'Ouvrir l’assistance Web';
        expect(find.text(support), findsOneWidget);
        expect(
          find.widgetWithText(FilledButton, 'Diagnostic'),
          reports ? findsOneWidget : findsNothing,
        );
        expect(find.byType(Switch), reports ? findsOneWidget : findsNothing);
        expect(
          find.textContaining('une chronologie technique'),
          reports ? findsOneWidget : findsNothing,
        );
        expect(find.textContaining('journaux techniques'), findsNothing);
        expect(find.text('fuzevpn diagnostics'), findsOneWidget);
        // The log some error messages send the user to.
        final log = DiagnosticLog.filePath!;
        expect(log, endsWith('/fuzevpn/diagnostic.log'));
        expect(find.widgetWithText(SelectableText, log), findsOneWidget);
        await tester.tap(find.widgetWithText(TextButton, support));
        await tester.pumpAndSettle();
        expect(urls, [BrandConfig.support('fr').toString()]);
        expect(
          find.text('Le navigateur n’a pas pu être ouvert.'),
          browserOpens ? findsNothing : findsOneWidget,
        );
        expect(find.text('fuzevpn diagnostics'), findsOneWidget);
      },
    );
  }

  testWidgets(
    'device rows and confirmations distinguish trimmed and missing names',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1120, 880);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final data = DeviceList.fromJson({
        'limit': 5,
        'devices': [
          {'device_id': 'd-001234', 'name': 'Bureau'},
          {'device_id': 'd-002345', 'name': 'Bureau '},
          {'device_id': 'd-003456', 'name': '\u00a0Bureau'},
          {'device_id': 'd-004567', 'name': ' \u00a0 '},
          {'device_id': 'd-005678'},
        ],
      });
      final app = ConnectionUxController()
        ..section = AppSection.devices
        ..devices = data.devices
        ..deviceLimit = data.limit;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      for (final (index, device) in data.devices.indexed) {
        final id = device.deviceId;
        final row = find.byKey(ValueKey('device-row-$id'));
        final label = index < 3 ? 'Bureau' : 'Appareil sans nom';
        final suffix = '#${id.substring(2)}';
        expect(
          find.descendant(of: row, matching: find.text(label)),
          findsOneWidget,
        );
        expect(
          find.descendant(of: row, matching: find.text(suffix)),
          findsOneWidget,
        );
        final button = find.byKey(ValueKey('device-remove-$id'));
        await tester.ensureVisible(button);
        await tester.pumpAndSettle();
        await tester.tap(button);
        await tester.pumpAndSettle();
        final dialog = find.byType(AlertDialog);
        expect(
          find.descendant(
            of: dialog,
            matching: find.textContaining('« $label »'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(of: dialog, matching: find.text(suffix)),
          findsOneWidget,
        );
        await tester.tap(find.text('Annuler'));
        await tester.pumpAndSettle();
      }
    },
  );
}
