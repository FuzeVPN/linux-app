// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';

import 'app_controller.dart';
import 'app_exit.dart';
import 'app_shell.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/tray_controller.dart';
import 'core/window_bridge.dart';
import 'l10n/app_localizations.dart';
import 'l10n/framework_localizations.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final controller = AppController();
  final navigatorKey = GlobalKey<NavigatorState>();
  Future<void> confirmExit() async {
    final context = navigatorKey.currentContext;
    if (context != null) await requestAppExit(context, controller);
  }

  // Without a notification-area icon, closing the window cannot hide it:
  // Windows keeps it open and this opens the same Quit confirmation, so that
  // a way to quit always exists.
  const WindowBridge().setCloseRequestHandler(confirmExit);
  await TrayController(controller, onQuitRequested: confirmExit).initialize();
  runApp(FuzeVpnApp(controller: controller, navigatorKey: navigatorKey));
}

class FuzeVpnApp extends StatefulWidget {
  const FuzeVpnApp({super.key, this.controller, this.navigatorKey});

  final AppController? controller;
  final GlobalKey<NavigatorState>? navigatorKey;

  @override
  State<FuzeVpnApp> createState() => _FuzeVpnAppState();
}

class _FuzeVpnAppState extends State<FuzeVpnApp> with WidgetsBindingObserver {
  late final AppController _controller = widget.controller ?? AppController();
  late (AppLanguage, ThemeMode) _builtAppearance;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _controller.initialize();
    _controller.addListener(_refreshAppearance);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_refreshAppearance);
    if (widget.controller == null) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _controller.renewSessionIfDue();
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) setState(() {});
  }

  // The shell observes all changes. Only appearance changes require new
  // themes and application-wide localization settings.
  void _refreshAppearance() {
    if ((_controller.language, _controller.themeMode) != _builtAppearance) {
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    final language = _controller.language;
    final themeMode = _controller.themeMode;
    _builtAppearance = (language, themeMode);
    final locale = language.resolved.locale;
    return MaterialApp(
      navigatorKey: widget.navigatorKey,
      title: BrandConfig.appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(locale: locale),
      darkTheme: AppTheme.dark(locale: locale),
      themeMode: themeMode,
      locale: language.locale,
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...appFrameworkLocalizationsDelegates,
      ],
      localeListResolutionCallback: (locales, supportedLocales) =>
          AppLanguageLocale.fromLocales(locales).locale,
      home: ListenableBuilder(
        listenable: _controller,
        builder: (_, _) => AppShell(controller: _controller),
      ),
    );
  }
}
