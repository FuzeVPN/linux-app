// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'package:tray_manager/tray_manager.dart' as tray;

import '../app_controller.dart';
import '../brand_config.dart';
import '../l10n/app_localizations.dart';
import 'models.dart';
import 'platform_features.dart';
import 'vpn_notification_policy.dart';
import 'window_bridge.dart';

/// What the menu's connection item does, as decided when that menu was built.
enum _ConnectionItemIntent { connect, stop, retryVerification, retryAccount }

class TrayController with tray.TrayListener, WidgetsBindingObserver {
  TrayController(
    this._controller, {
    WindowBridge? window,
    this._onQuitRequested,
  }) : _window = window ?? const WindowBridge();

  final AppController _controller;
  final WindowBridge _window;
  final Future<void> Function()? _onQuitRequested;
  bool _isReady = false;
  bool _listening = false;
  int _generation = 0;
  int _connectionClick = 0;
  Future<void> _menuRefreshQueue = Future<void>.value();
  VpnStatus _previousStatus = VpnStatus.disconnected;
  bool _statusUnconfirmed = false;
  // The intent of the connection item in the menu Windows currently holds.
  // A click acts on it, never on a toggle evaluated at click time: a menu
  // that went stale can then neither start nor stop the VPN the wrong way.
  _ConnectionItemIntent _connectionItemIntent = _ConnectionItemIntent.connect;
  // The last menu sent, and the generation it was sent under.
  int? _appliedMenuGeneration;
  String? _appliedMenuSignature;

  Future<void> initialize() async {
    if (!Platform.isWindows && !Platform.isLinux) return;
    dispose();
    final generation = _generation;
    _listening = true;
    WidgetsBinding.instance.addObserver(this);
    tray.trayManager.addListener(this);
    _controller.addListener(_onControllerChanged);
    _previousStatus = _controller.vpnStatus;
    _statusUnconfirmed = _controller.tunnelStatusUnconfirmed;
    try {
      // A stable StatusNotifierItem Id keeps the user's tray settings
      // across launches on Linux; the title names the entry and describes
      // the icon to screen readers.
      await tray.trayManager.setIcon(
        _iconPath(),
        id: 'com.fuzevpn.FuzeVPN',
        title: BrandConfig.appName,
      );
      if (generation != _generation) return;
      await _setToolTip('FuzeVPN');
      if (generation != _generation) return;
      _isReady = true;
      await _refreshMenu();
      if (generation != _generation || !_isReady) return;
      await _window.setTrayAvailable(true);
    } catch (_) {
      // A missing notification-area icon must never prevent the VPN app from
      // starting. No account or tunnel data is logged here.
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  void dispose() {
    _generation++;
    _isReady = false;
    if (!_listening) return;
    _listening = false;
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onControllerChanged);
    tray.trayManager.removeListener(this);
  }

  // Windows takes an .ico; the Linux AppIndicator takes a PNG installed next
  // to the executable of the bundle.
  String _iconPath() =>
      '${File(Platform.resolvedExecutable).parent.path}${Platform.pathSeparator}'
      'fuzevpn_tray.${Platform.isLinux ? 'png' : 'ico'}';

  void _onControllerChanged() {
    _notifyForImportantStatusChange();
    unawaited(_refreshMenuSafely());
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) {
      unawaited(_refreshMenuSafely());
    }
  }

  Future<void> _refreshMenuSafely() async {
    final generation = _generation;
    try {
      await _refreshMenu();
    } catch (_) {
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  void _notifyForImportantStatusChange() {
    final previous = _previousStatus;
    final current = _controller.vpnStatus;
    final wasUnconfirmed = _statusUnconfirmed;
    _statusUnconfirmed = _controller.tunnelStatusUnconfirmed;
    // Keep the last definite observation so a real loss after a failed
    // read is still reported, but a successful read isn't a new connection.
    if (!_statusUnconfirmed) _previousStatus = current;
    // Desktop notifications use the window channel, independent of the icon.
    if (!_listening) return;
    if (_controller.runtimeVerificationPending) return;
    final event = vpnNotificationEventFor(
      previous: previous,
      current: current,
      initialized: _controller.isInitialized,
      enabled: _controller.windowsNotificationsEnabled,
      explicitStopRequested: _controller.explicitStopRequested,
      unconfirmed: _statusUnconfirmed,
      wasUnconfirmed: wasUnconfirmed,
    );
    if (event == null) return;
    final language = _controller.language == AppLanguage.system
        ? AppLanguageLocale.fromLocale(
            WidgetsBinding.instance.platformDispatcher.locale,
          )
        : _controller.language;
    final strings = AppStrings.forLanguage(language);
    if (event == VpnNotificationEvent.stopRefused) {
      unawaited(
        _window.showNotification(
          title: BrandConfig.appName,
          message: strings.text(
            'Le tunnel VPN est toujours actif. Réessayez la déconnexion.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.statusUnknown) {
      unawaited(
        _window.showNotification(
          title: strings.text('État VPN inconnu'),
          message: strings.text(
            'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.connected) {
      final location = _controller.locations
          .where((item) => item.id == _controller.tunnelLocationId)
          .firstOrNull
          ?.displayName;
      unawaited(
        _window.showNotification(
          title: strings.text('VPN connecté'),
          message: location == null
              ? strings.text('Votre connexion VPN est maintenant protégée.')
              : strings
                    .text('Connexion établie sur {location}.')
                    .replaceAll('{location}', location),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.unexpectedDisconnection) {
      unawaited(
        _window.showNotification(
          title: strings.text('VPN déconnecté'),
          message: strings.text(
            'La connexion VPN s’est interrompue de manière inattendue.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.importantError) {
      unawaited(
        _window.showNotification(
          title: strings.text('Connexion VPN impossible'),
          message: strings.text(
            'FuzeVPN n’a pas pu établir ou rétablir la protection.',
          ),
        ),
      );
    }
  }

  Future<void> _refreshMenu() {
    if (!_isReady) return Future<void>.value();
    final generation = _generation;
    // A native tooltip call may finish after a newer controller notification.
    // Keep tooltip/menu pairs ordered and read the latest state at execution.
    final refresh = _menuRefreshQueue.then(
      (_) => _applyMenuRefresh(generation),
    );
    // Preserve each caller's error while allowing recovery to enqueue again.
    _menuRefreshQueue = refresh.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
    return refresh;
  }

  Future<void> _applyMenuRefresh(int generation) async {
    if (!_isReady || generation != _generation) return;
    final verificationPending = _controller.runtimeVerificationPending;
    // A running connection, reconnection or renewal can be stopped from
    // here too; any other busy cause keeps the item off.
    final canCancel = _controller.canCancelConnection;
    // Another account's protection is only ever released, once its owner
    // is away.
    final ownerAway = _controller.runtimeOwnerAway;
    final stops =
        canCancel || _controller.requiresExplicitDisconnect || ownerAway;
    final intent = verificationPending
        ? _ConnectionItemIntent.retryVerification
        : stops
        ? _ConnectionItemIntent.stop
        : _controller.savedSessionVerificationPending ||
              _controller.isVerifyingSavedSession
        ? _ConnectionItemIntent.retryAccount
        : _ConnectionItemIntent.connect;
    // The unknown state keeps its passive retry and adds the explicit stop.
    final offersForcedStop =
        verificationPending && _controller.canDisconnectVpn;
    final isBusy = _controller.isConnectionBusy;
    final signedIn = _controller.profile != null;
    final trayLanguage = _controller.language == AppLanguage.system
        ? AppLanguageLocale.fromLocale(
            WidgetsBinding.instance.platformDispatcher.locale,
          )
        : _controller.language;
    final strings = AppStrings.forLanguage(trayLanguage);
    // The startup resume runs before the controller is initialized: its
    // live state is shown, as in the window.
    final status = verificationPending || _controller.tunnelStatusUnconfirmed
        ? strings.text('État VPN inconnu')
        : !(_controller.isInitialized ||
              _controller.isConnectionCommandRunning ||
              _controller.isStoppingVpn)
        ? strings.text('VPN : vérification en cours')
        : switch (_controller.vpnStatus) {
            VpnStatus.connected => strings.text('VPN : protégé'),
            VpnStatus.preparing => strings.text('VPN : préparation'),
            VpnStatus.connecting => strings.text('VPN : connexion en cours'),
            VpnStatus.disconnecting => strings.text(
              'VPN : déconnexion en cours',
            ),
            VpnStatus.blocked => strings.text('VPN : trafic bloqué'),
            VpnStatus.error => strings.text(
              _controller.incompleteProtectionNotice ??
                  'VPN : connexion impossible',
            ),
            VpnStatus.disconnected => strings.text('VPN : non protégé'),
          };

    final items = <tray.MenuItem>[
      tray.MenuItem(key: 'open', label: strings.text('Ouvrir FuzeVPN')),
      tray.MenuItem(label: status, disabled: true),
      tray.MenuItem.separator(),
      tray.MenuItem(
        key: 'connection',
        label: switch (intent) {
          _ConnectionItemIntent.retryVerification ||
          _ConnectionItemIntent.retryAccount => strings.text('Réessayer'),
          _ConnectionItemIntent.stop => strings.text('Déconnecter'),
          _ConnectionItemIntent.connect =>
            signedIn
                ? strings.text('Connexion rapide')
                : strings.text('Se connecter'),
        },
        disabled:
            (isBusy && !canCancel) ||
            (intent == _ConnectionItemIntent.retryAccount &&
                !_controller.canRetrySavedSessionVerification) ||
            (_controller.runtimeOwnedByAnotherUser && !ownerAway),
      ),
      if (offersForcedStop)
        tray.MenuItem(key: 'disconnect', label: strings.text('Déconnecter')),
      tray.MenuItem(
        key: 'locations',
        label: strings.text('Choisir un emplacement'),
      ),
      tray.MenuItem(key: 'settings', label: strings.text('Réglages')),
      tray.MenuItem(key: 'help', label: strings.text('Aide')),
      tray.MenuItem.separator(),
      tray.MenuItem(key: 'quit', label: strings.text('Quitter FuzeVPN')),
    ];
    // The controller notifies for many changes the menu does not show (a
    // tunnel owned by another account is polled every few seconds). An
    // identical menu is not sent again: the Linux host would otherwise
    // rebuild its whole menu, with new item ids, at every notification.
    // The menu the system holds keeps the ids the plugin resolves clicks
    // with, and the intent recorded with it.
    final signature = [
      status,
      intent.name,
      for (final item in items)
        '${item.type}|${item.key}|${item.label}|${item.disabled}',
    ].join('\u001f');
    if (generation == _appliedMenuGeneration &&
        signature == _appliedMenuSignature) {
      return;
    }

    await _setToolTip('FuzeVPN — $status');
    if (!_isReady || generation != _generation) return;

    // Recorded in the same turn as the menu it describes replaces the
    // previous one: clicks are resolved against that menu.
    _connectionItemIntent = intent;
    await tray.trayManager.setContextMenu(tray.Menu(items: items));
    // Each new icon (initialization, recovery) runs under a new generation,
    // so its first menu is always sent.
    _appliedMenuGeneration = generation;
    _appliedMenuSignature = signature;
  }

  @override
  void onTrayIconUnavailable() {
    _generation++;
    _isReady = false;
    unawaited(_window.setTrayAvailable(false));
  }

  @override
  void onTrayIconAvailable() {
    if (!_listening) return;
    unawaited(_restoreTray());
  }

  Future<void> _restoreTray() async {
    final generation = ++_generation;
    _isReady = true;
    await _refreshMenuSafely();
    if (generation == _generation && _isReady) {
      await _window.setTrayAvailable(true);
    }
  }

  @override
  void onTrayIconMouseDown() {
    unawaited(_show(AppSection.connection));
  }

  @override
  void onTrayIconRightMouseDown() {
    // A Linux AppIndicator opens its menu itself.
    if (Platform.isLinux) return;
    unawaited(tray.trayManager.popUpContextMenu());
  }

  /// AppIndicator (Linux) has no tooltip: the status stays readable as the
  /// first, disabled, menu item.
  Future<void> _setToolTip(String text) async {
    if (PlatformFeatures.isLinux) return;
    await tray.trayManager.setToolTip(text);
  }

  @override
  void onTrayMenuItemClick(tray.MenuItem menuItem) {
    switch (menuItem.key) {
      case 'open':
        unawaited(_show(AppSection.connection));
        break;
      case 'connection':
        unawaited(_handleConnection(_connectionItemIntent));
        break;
      case 'disconnect':
        unawaited(_handleConnection(_ConnectionItemIntent.stop));
        break;
      case 'locations':
        unawaited(_show(AppSection.locations));
        break;
      case 'settings':
        unawaited(_show(AppSection.settings));
        break;
      case 'help':
        unawaited(_show(AppSection.help));
        break;
      case 'quit':
        unawaited(_quit());
        break;
    }
  }

  Future<void> _show(AppSection section) async {
    _controller.selectSection(section);
    await _window.show();
  }

  Future<void> _handleConnection(_ConnectionItemIntent intent) async {
    final generation = _generation;
    final click = ++_connectionClick;
    final revision = _controller.tunnelRevision;
    await _show(AppSection.connection);
    // Presenting the window can outlive a whole stop / connect cycle.
    // Even when the menu looks identical again the old click has expired.
    if (generation != _generation ||
        click != _connectionClick ||
        revision != _controller.tunnelRevision) {
      return;
    }
    switch (intent) {
      case _ConnectionItemIntent.stop:
        await _controller.disconnectVpn();
      case _ConnectionItemIntent.retryVerification:
        // Passive, and a no-op once the state is known again.
        await _controller.retryRuntimeVerification();
      case _ConnectionItemIntent.retryAccount:
        if (!_controller.canRetrySavedSessionVerification ||
            _controller.requiresExplicitDisconnect) {
          return;
        }
        await _controller.retrySavedSessionVerification();
      case _ConnectionItemIntent.connect:
        // Meanwhile a tunnel came up or a protection was retained: an item
        // that offered to connect never disconnects.
        if (_controller.requiresExplicitDisconnect ||
            _controller.savedSessionVerificationPending ||
            _controller.isVerifyingSavedSession ||
            _controller.runtimeVerificationPending) {
          return;
        }
        await _controller.quickConnect();
    }
  }

  Future<void> _quit() async {
    final request = _onQuitRequested;
    if (request != null) {
      await _window.show();
      await request();
      return;
    }
    try {
      await tray.trayManager.destroy();
    } finally {
      await _window.quit();
    }
  }
}
