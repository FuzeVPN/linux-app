// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show listEquals, setEquals;
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';

import 'app_controller.dart';
import 'app_exit.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/amneziawg_models.dart';
import 'core/diagnostic_log.dart';
import 'core/external_browser.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/platform_features.dart';
import 'core/split_tunnel.dart';
import 'core/traffic_statistics.dart';
import 'core/windows_update_controller.dart';
import 'country_flag_assets.dart';
import 'fuze_emblem.dart';
import 'l10n/app_localizations.dart';
import 'l10n/date_time_format.dart';
import 'l10n/text_folding.dart';
import 'windows_update_panel.dart';

part 'settings_page.dart';
part 'connection_page.dart';
part 'devices_page.dart';
part 'locations_page.dart';
part 'diagnostics_panel.dart';
part 'account_subscription_panel.dart';

class AppShell extends StatefulWidget {
  const AppShell({super.key, required this.controller});

  final AppController controller;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  // Keep the active page and its form state when the sidebar becomes a drawer.
  final _contentKey = GlobalKey();
  final _shortcutFocus = FocusNode();
  final _scaffold = GlobalKey<ScaffoldState>();
  int _searchRequest = 0;
  // What Settings opens on: its first category, unless a page asks for one.
  _SettingsCategory _settingsCategory = _SettingsCategory.general;
  late AppSection _section;
  _SignInRequest? get _signInRequest => _activeSignInRequests[controller];
  bool _authenticationGateScheduled = false;
  // As [_SignInRequest.resumeAfter], until the dialog opens.
  int? _resumeAfterSignIn;
  String? _dismissedUpdateVersion;

  AppController get controller => widget.controller;

  @override
  void initState() {
    super.initState();
    _section = controller.section;
    controller.addListener(_handleControllerChanged);
    _scheduleAuthenticationGate();
  }

  @override
  void didUpdateWidget(covariant AppShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (controller.section != AppSection.locations) _searchRequest = 0;
    if (controller.section != AppSection.settings) {
      _settingsCategory = _SettingsCategory.general;
    }
    if (oldWidget.controller != controller) {
      oldWidget.controller.removeListener(_handleControllerChanged);
      controller.addListener(_handleControllerChanged);
    }
    _scheduleAuthenticationGate();
  }

  @override
  void dispose() {
    controller.removeListener(_handleControllerChanged);
    _shortcutFocus.dispose();
    super.dispose();
  }

  // On leaving a button, don't let focus traversal implicitly choose a
  // different action (for instance Help) for a following Enter key.
  void _navigateByKeyboard(AppSection section) {
    final menuOpen = _scaffold.currentState?.isDrawerOpen ?? false;
    if (menuOpen || section != controller.section) {
      _shortcutFocus.requestFocus();
    }
    if (menuOpen) _scaffold.currentState!.closeDrawer();
    controller.selectSection(section);
  }

  // The same when a button of the page itself opened another page.
  void _releasePageFocus() {
    if (_section == controller.section) return;
    _section = controller.section;
    final page = _contentKey.currentContext;
    FocusManager.instance.primaryFocus?.context?.visitAncestorElements((
      ancestor,
    ) {
      if (ancestor == page) _shortcutFocus.requestFocus();
      return ancestor != page;
    });
  }

  void openSettings(_SettingsCategory category) {
    _settingsCategory = category;
    controller.selectSection(AppSection.settings);
  }

  void _handleControllerChanged() {
    _releasePageFocus();
    _scheduleAuthenticationGate();
  }

  void _scheduleAuthenticationGate() {
    if (!mounted || !_requiresSignIn(controller)) {
      _resumeAfterSignIn = null;
      return;
    }
    if (controller.takeSignInConnectionRequest()) {
      _resumeAfterSignIn = controller.connectionDecisions;
    }
    if (_signInRequest case final request?) {
      request.resumeAfter = _resumeAfterSignIn ?? request.resumeAfter;
      _resumeAfterSignIn = null;
      return;
    }
    if (_authenticationGateScheduled) return;
    _authenticationGateScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      // Startup or a stop requested inside Quit may make sign-in mandatory.
      // Keep Quit reachable and recheck the account and tunnel on cancellation.
      while (mounted) {
        final exit = pendingAppExit(controller);
        if (exit == null) break;
        if (await exit) {
          _authenticationGateScheduled = false;
          return;
        }
      }
      _authenticationGateScheduled = false;
      if (!mounted) return;
      if (!_requiresSignIn(controller)) {
        _resumeAfterSignIn = null;
        return;
      }
      final resumeAfter = _resumeAfterSignIn;
      _resumeAfterSignIn = null;
      await _showSignInDialog(context, controller, resumeAfter: resumeAfter);
      _scheduleAuthenticationGate();
    });
  }

  @override
  Widget build(BuildContext context) {
    Widget shell = LayoutBuilder(
      builder: (context, constraints) {
        final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
        final desktop = constraints.maxWidth >= 1040 && textScale <= 1.35;
        if (!desktop) {
          return Scaffold(
            key: _scaffold,
            appBar: AppBar(
              toolbarHeight: 64,
              title: const _FuzeBrand(),
              actions: [
                IconButton(
                  tooltip: context.tr('Ouvrir l’aide'),
                  onPressed: () => controller.selectSection(AppSection.help),
                  icon: const Icon(Icons.help_outline),
                ),
                _AccountBlock(controller: controller, compact: true),
                const SizedBox(width: 8),
              ],
            ),
            drawer: Drawer(
              backgroundColor: AppTheme.brand,
              child: _Sidebar(
                controller: controller,
                compact: false,
                closeOnSelect: true,
              ),
            ),
            body: _body(),
          );
        }
        return Scaffold(
          body: SafeArea(
            child: Row(
              children: [
                // Tab goes through the whole menu, then the whole page.
                FocusTraversalGroup(
                  child: _Sidebar(controller: controller, compact: false),
                ),
                Expanded(child: FocusTraversalGroup(child: _body())),
              ],
            ),
          ),
        );
      },
    );
    shell = CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.digit1, control: true): () =>
            _navigateByKeyboard(AppSection.connection),
        const SingleActivator(LogicalKeyboardKey.digit2, control: true): () =>
            _navigateByKeyboard(AppSection.locations),
        const SingleActivator(LogicalKeyboardKey.comma, control: true): () =>
            _navigateByKeyboard(AppSection.settings),
        const SingleActivator(LogicalKeyboardKey.keyF, control: true): () {
          _searchRequest++;
          _navigateByKeyboard(AppSection.locations);
        },
      },
      child: Focus(
        focusNode: _shortcutFocus,
        autofocus: true,
        skipTraversal: true,
        child: FocusTraversalGroup(child: shell),
      ),
    );

    if (!MediaQuery.highContrastOf(context)) return shell;

    final theme = Theme.of(context);
    final highContrastBorder = theme.colorScheme.onSurface;
    return Theme(
      data: theme.copyWith(
        colorScheme: theme.colorScheme.copyWith(
          outline: highContrastBorder,
          outlineVariant: highContrastBorder,
        ),
        dividerColor: highContrastBorder,
        focusColor: theme.colorScheme.primary.withValues(alpha: 0.24),
        cardTheme: theme.cardTheme.copyWith(
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(6),
            side: BorderSide(color: highContrastBorder, width: 1.5),
          ),
        ),
      ),
      child: shell,
    );
  }

  Widget _body() => LayoutBuilder(
    builder: (context, constraints) => SingleChildScrollView(
      key: const ValueKey('shell-content-scroll'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _updateNotice(),
          _savedSessionNotice(),
          // Preserve each page's viewport and fixed controls. Large notices
          // scroll away instead of shrinking that viewport or overflowing.
          SizedBox(
            height: constraints.maxHeight,
            child: _Content(
              key: _contentKey,
              controller: controller,
              searchRequest: _searchRequest,
              settingsCategory: _settingsCategory,
            ),
          ),
        ],
      ),
    ),
  );

  Widget _savedSessionNotice() {
    if (!controller.showsSavedSessionNotice) {
      return const SizedBox.shrink();
    }
    // Try again is always offered, greyed while nothing can be checked.
    return Padding(
      key: const ValueKey('saved-session-verification-notice'),
      padding: const EdgeInsets.all(16),
      child: _NoticeCard(
        icon: Icons.account_circle_outlined,
        title: 'Vérification du compte',
        message: [
          context.tr('Votre session est conservée. Réessayez sa vérification.'),
          if (controller.savedSessionVerificationErrorMessage
              case final message?)
            context.tr(message),
        ].join('\n'),
        actionLabel: 'Réessayer',
        onAction: _savedSessionRetry(controller),
        showDisabledAction: true,
      ),
    );
  }

  Widget _updateNotice() {
    final update = controller.updates;
    final version = update.release?.version.toString();
    if (version == null ||
        version == _dismissedUpdateVersion ||
        (update.status != WindowsUpdateStatus.available &&
            update.status != WindowsUpdateStatus.ready)) {
      return const SizedBox.shrink();
    }
    return Material(
      color: Theme.of(context).colorScheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        child: Row(
          children: [
            Expanded(
              child: Text(context.tr('Une nouvelle version est disponible.')),
            ),
            TextButton(
              onPressed: () => _showUpdatesDialog(context, controller),
              child: Text(context.tr('Mises à jour')),
            ),
            IconButton(
              tooltip: context.tr('Plus tard'),
              onPressed: () =>
                  setState(() => _dismissedUpdateVersion = version),
              icon: const Icon(Icons.close),
            ),
          ],
        ),
      ),
    );
  }
}

class _FuzeBrand extends StatelessWidget {
  const _FuzeBrand({this.compact = false, this.onDark = false});

  final bool compact;
  final bool onDark;

  @override
  Widget build(BuildContext context) {
    final color = onDark
        ? AppTheme.ivory
        : Theme.of(context).colorScheme.onSurface;
    return Semantics(
      label: 'FuzeVPN',
      container: true,
      image: true,
      excludeSemantics: true,
      child: FittedBox(
        fit: BoxFit.scaleDown,
        alignment: AlignmentDirectional.centerStart,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            FuzeEmblem(color: color),
            if (!compact) ...[
              const SizedBox(width: 8),
              Text(
                'FuzeVPN',
                textScaler: TextScaler.noScaling,
                style: Theme.of(context).textTheme.titleLarge?.copyWith(
                  color: color,
                  fontSize: 25,
                  letterSpacing: -0.9,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.controller,
    required this.compact,
    this.closeOnSelect = false,
  });

  final AppController controller;
  final bool compact;
  final bool closeOnSelect;

  void _select(BuildContext context, AppSection section) {
    controller.selectSection(section);
    if (closeOnSelect) Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) => SizedBox(
    width: compact
        ? 80
        : closeOnSelect
        ? 280
        : 220,
    child: Material(
      color: AppTheme.brand,
      child: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: EdgeInsets.fromLTRB(compact ? 20 : 22, 26, 18, 20),
              child: _FuzeBrand(compact: compact, onDark: true),
            ),
            if (!compact)
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
                child: Row(
                  children: [
                    Container(width: 20, height: 2, color: AppTheme.signal),
                    const SizedBox(width: 9),
                    Text(
                      PlatformFeatures.isLinux ? 'LINUX' : 'WINDOWS',
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: AppTheme.ivory.withValues(alpha: 0.6),
                        fontSize: 10,
                        letterSpacing: 1.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                children: [
                  _NavItem(
                    section: AppSection.connection,
                    label: 'Connexion',
                    icon: Icons.shield_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.connection),
                  ),
                  _NavItem(
                    section: AppSection.locations,
                    label: 'Emplacements',
                    icon: Icons.public_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.locations),
                  ),
                  _NavItem(
                    section: AppSection.devices,
                    label: 'Appareils',
                    icon: Icons.devices_other_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.devices),
                  ),
                  Padding(
                    padding: const EdgeInsets.symmetric(
                      vertical: 16,
                      horizontal: 12,
                    ),
                    child: Divider(
                      color: AppTheme.ivory.withValues(alpha: 0.12),
                    ),
                  ),
                  _NavItem(
                    section: AppSection.settings,
                    label: 'Réglages',
                    icon: Icons.tune_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.settings),
                  ),
                  _NavItem(
                    section: AppSection.help,
                    label: _helpLabel,
                    icon: Icons.help_outline,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.help),
                  ),
                ],
              ),
            ),
            Divider(color: AppTheme.ivory.withValues(alpha: 0.12)),
            _AccountBlock(
              controller: controller,
              compact: compact,
              onDark: true,
            ),
          ],
        ),
      ),
    ),
  );
}

class _NavItem extends StatefulWidget {
  const _NavItem({
    required this.section,
    required this.label,
    required this.icon,
    required this.controller,
    required this.compact,
    this.onSelected,
  });

  final AppSection section;
  final String label;
  final IconData icon;
  final AppController controller;
  final bool compact;
  final VoidCallback? onSelected;

  @override
  State<_NavItem> createState() => _NavItemState();
}

class _NavItemState extends State<_NavItem> {
  bool _focused = false;
  AppSection get section => widget.section;
  String get label => widget.label;
  IconData get icon => widget.icon;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  VoidCallback? get onSelected => widget.onSelected;

  @override
  Widget build(BuildContext context) {
    final displayLabel = context.tr(label);
    final selected = controller.section == section;
    final color = selected
        ? AppTheme.signal
        : AppTheme.ivory.withValues(alpha: 0.68);
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Tooltip(
        message: displayLabel,
        child: Semantics(
          button: true,
          selected: selected,
          child: Material(
            color: selected
                ? AppTheme.signal.withValues(alpha: 0.1)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(6),
            child: InkWell(
              onTap: onSelected ?? () => controller.selectSection(section),
              onFocusChange: (focused) => setState(() => _focused = focused),
              focusColor: Colors.transparent,
              hoverColor: AppTheme.ivory.withValues(alpha: 0.05),
              borderRadius: BorderRadius.circular(6),
              child: Container(
                constraints: const BoxConstraints(minHeight: 46),
                padding: EdgeInsets.symmetric(
                  horizontal: compact ? 16 : 14,
                  vertical: 13,
                ),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(
                    width: 2,
                    color: _focused
                        ? AppTheme.signal
                        : selected
                        ? AppTheme.signal.withValues(alpha: 0.22)
                        : Colors.transparent,
                  ),
                ),
                child: Row(
                  mainAxisAlignment: compact
                      ? MainAxisAlignment.center
                      : MainAxisAlignment.start,
                  children: [
                    Icon(icon, color: color, size: 21),
                    if (!compact) ...[
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          displayLabel,
                          style: Theme.of(context).textTheme.labelLarge
                              ?.copyWith(
                                color: color,
                                fontWeight: selected
                                    ? FontWeight.w700
                                    : FontWeight.w500,
                              ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _AccountBlock extends StatefulWidget {
  const _AccountBlock({
    required this.controller,
    required this.compact,
    this.onDark = false,
  });

  final AppController controller;
  final bool compact;
  final bool onDark;

  @override
  State<_AccountBlock> createState() => _AccountBlockState();
}

class _AccountBlockState extends State<_AccountBlock> {
  bool _focused = false;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  bool get onDark => widget.onDark;

  @override
  Widget build(BuildContext context) {
    final signedIn = controller.profile != null;
    final theme = Theme.of(context);
    final foreground = onDark ? AppTheme.ivory : theme.colorScheme.onSurface;
    final sessionPending = controller.savedSessionVerificationPending;
    final label = signedIn
        ? (controller.profile!.firstName.isNotEmpty
              ? controller.profile!.firstName
              : controller.profile!.email)
        : context.tr(
            sessionPending ? 'Vérification du compte' : 'Compte non connecté',
          );
    final avatar = Container(
      width: 36,
      height: 36,
      decoration: BoxDecoration(
        color: onDark
            ? AppTheme.signal.withValues(alpha: 0.12)
            : theme.colorScheme.primaryContainer,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Icon(
        signedIn || sessionPending ? Icons.person_outline : Icons.login,
        color: onDark ? AppTheme.signal : theme.colorScheme.onPrimaryContainer,
        size: 20,
      ),
    );
    if (compact) {
      return IconButton(
        tooltip: context.tr('Mon compte'),
        onPressed: () => _openAccountDestination(context, controller),
        icon: avatar,
      );
    }
    return Padding(
      padding: const EdgeInsets.all(12),
      child: Tooltip(
        message: context.tr('Mon compte'),
        child: Semantics(
          button: true,
          child: Material(
            color: onDark
                ? AppTheme.ivory.withValues(alpha: 0.04)
                : theme.colorScheme.surface,
            borderRadius: BorderRadius.circular(6),
            child: InkWell(
              borderRadius: BorderRadius.circular(6),
              onFocusChange: (focused) => setState(() => _focused = focused),
              focusColor: Colors.transparent,
              hoverColor: onDark
                  ? AppTheme.ivory.withValues(alpha: 0.05)
                  : null,
              onTap: () => _openAccountDestination(context, controller),
              child: Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(
                    width: 2,
                    color: _focused
                        ? (onDark ? AppTheme.signal : theme.colorScheme.primary)
                        : Colors.transparent,
                  ),
                ),
                child: Row(
                  children: [
                    avatar,
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            label,
                            // Status labels wrap; a name or email stays on one.
                            maxLines: signedIn ? 1 : 2,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.labelLarge?.copyWith(
                              color: foreground,
                            ),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            context.tr(
                              signedIn
                                  ? 'Mon compte'
                                  : sessionPending
                                  ? 'Réessayer'
                                  : 'Se connecter',
                            ),
                            style: theme.textTheme.labelSmall?.copyWith(
                              color: foreground.withValues(alpha: 0.58),
                            ),
                          ),
                        ],
                      ),
                    ),
                    Icon(
                      Icons.chevron_right,
                      size: 16,
                      color: foreground.withValues(alpha: 0.45),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _Content extends StatelessWidget {
  const _Content({
    super.key,
    required this.controller,
    required this.searchRequest,
    required this.settingsCategory,
  });

  final AppController controller;
  final int searchRequest;
  final _SettingsCategory settingsCategory;

  // Keep the fade, but remove a departing page from all input paths on the
  // first frame, even when several pages are still fading at the same time.
  static Widget _page(Widget child, {required bool active}) => IgnorePointer(
    key: child.key,
    ignoring: !active,
    child: ExcludeSemantics(
      excluding: !active,
      child: ExcludeFocus(excluding: !active, child: child),
    ),
  );

  @override
  Widget build(BuildContext context) => AnimatedSwitcher(
    layoutBuilder: (current, previous) => Stack(
      alignment: Alignment.center,
      children: [
        for (final page in previous) _page(page, active: false),
        if (current != null) _page(current, active: true),
      ],
    ),
    duration: MediaQuery.disableAnimationsOf(context)
        ? Duration.zero
        : const Duration(milliseconds: 180),
    child: switch (controller.section) {
      AppSection.connection => _ConnectionPage(
        key: const ValueKey('connection'),
        controller: controller,
      ),
      AppSection.locations => _LocationsPage(
        key: const ValueKey('locations'),
        controller: controller,
        searchRequest: searchRequest,
      ),
      AppSection.devices => DevicesPage(
        key: const ValueKey('devices'),
        controller: controller,
      ),
      AppSection.settings => _SettingsPage(
        key: const ValueKey('settings'),
        controller: controller,
        initialCategory: settingsCategory,
      ),
      AppSection.help when !PlatformFeatures.diagnosticReports =>
        const _LinuxHelpPage(key: ValueKey('help')),
      AppSection.help => _DiagnosticsPage(
        key: const ValueKey('help'),
        controller: controller,
      ),
    },
  );
}

class _PageLayout extends StatelessWidget {
  const _PageLayout({
    required this.title,
    required this.subtitle,
    required this.child,
    this.action,
    this.maxWidth = 1040,
    this.centerContent = false,
  });

  final String title;
  final String? subtitle;
  final Widget child;
  final Widget? action;
  final double maxWidth;
  final bool centerContent;

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) => SingleChildScrollView(
        padding: EdgeInsets.all(constraints.maxWidth >= 760 ? 24 : 16),
        child: Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxWidth: maxWidth,
              minHeight: math.max(
                0,
                constraints.maxHeight - (constraints.maxWidth >= 760 ? 48 : 32),
              ),
            ),
            child: Column(
              mainAxisAlignment: centerContent
                  ? MainAxisAlignment.center
                  : MainAxisAlignment.start,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _PageHeading(
                  title: title,
                  subtitle: subtitle == null ? null : context.tr(subtitle!),
                  action: action,
                ),
                const SizedBox(height: 20),
                child,
              ],
            ),
          ),
        ),
      ),
    ),
  );
}

/// Keeps what changes inside [child] from laying out and drawing what is
/// around it. [child] must fill a place of fixed size.
///
/// A RepaintBoundary alone is not enough below a LayoutBuilder: a widget that
/// rebuilds there lays that builder out again, and everything laid out again
/// is drawn again, up to the whole page. The builder added here takes those
/// rebuilds for itself, and with a fixed size its layout stops here.
class _OwnLayer extends StatelessWidget {
  const _OwnLayer({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) =>
      RepaintBoundary(child: LayoutBuilder(builder: (context, _) => child));
}

/// Page title behind the signal accent bar, shared by every page. [action]
/// sits beside the title when it fits and below it otherwise.
class _PageHeading extends StatelessWidget {
  const _PageHeading({required this.title, this.subtitle, this.action});

  final String title;

  /// Already localized, including any dynamic server names.
  final String? subtitle;
  final Widget? action;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final heading = Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 3,
            height: 36,
            margin: const EdgeInsetsDirectional.only(end: 16, top: 2),
            color: AppTheme.signal,
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  context.tr(title),
                  style: Theme.of(context).textTheme.headlineMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                    letterSpacing: AppTheme.tracking(context, -0.8),
                  ),
                ),
                if (subtitle != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    subtitle!,
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      );
      if (action == null) return heading;
      final inline =
          constraints.maxWidth >=
          (action is IconButton ? 360 : 640) *
              math.max(1, MediaQuery.textScalerOf(context).scale(14) / 14);
      return inline
          ? Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: heading),
                const SizedBox(width: 24),
                action!,
              ],
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [heading, const SizedBox(height: 12), action!],
            );
    },
  );
}

class _LocationRow extends StatelessWidget {
  const _LocationRow({
    super.key,
    required this.location,
    this.title,
    this.unavailableReason,
    required this.selected,
    required this.favorite,
    required this.recent,
    required this.onTap,
    required this.onToggleFavorite,
  });

  final Location location;
  final String? title;
  final String? unavailableReason;
  final bool selected;
  final bool favorite;
  final bool recent;
  final VoidCallback? onTap;
  final VoidCallback onToggleFavorite;

  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    enabled: onTap != null,
    selected: selected,
    label:
        '${location.displayName}, ${location.city}, ${_countryName(context, location.countryCode)}${location.p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}${favorite ? ', ${context.tr('Favori')}' : ''}${recent ? ', ${context.tr('Récent')}' : ''}${selected ? ', ${context.tr('Sélectionné')}' : ''}${unavailableReason == null ? '' : ', $unavailableReason'}',
    child: LayoutBuilder(
      builder: (context, constraints) {
        final showRecent =
            recent &&
            constraints.maxWidth >=
                520 *
                    math.max(
                      1,
                      MediaQuery.textScalerOf(context).scale(14) / 14,
                    );
        return Material(
          color: selected
              ? Theme.of(context).colorScheme.primaryContainer
              : Colors.transparent,
          // Same selection marking as the country and city rows.
          child: DecoratedBox(
            decoration: BoxDecoration(
              border: BorderDirectional(
                start: BorderSide(
                  color: selected ? AppTheme.signal : Colors.transparent,
                  width: 3,
                ),
              ),
            ),
            child: InkWell(
              onTap: onTap,
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 15,
                ),
                child: Row(
                  children: [
                    ExcludeSemantics(
                      child: _CountryFlag(
                        countryCode: location.countryCode,
                        width: 36,
                        height: 24,
                      ),
                    ),
                    const SizedBox(width: 14),
                    // The label above already reads all of it.
                    Expanded(
                      child: ExcludeSemantics(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              title ?? location.displayName,
                              style: Theme.of(context).textTheme.titleMedium
                                  ?.copyWith(
                                    fontWeight: FontWeight.w700,
                                    fontSize: 15,
                                    color: unavailableReason == null
                                        ? null
                                        : Theme.of(
                                            context,
                                          ).colorScheme.onSurfaceVariant,
                                  ),
                            ),
                            const SizedBox(height: 3),
                            Text(
                              unavailableReason ??
                                  (title == null
                                      ? '${location.city} · ${_countryName(context, location.countryCode)}'
                                      : location.displayName),
                              style: TextStyle(
                                color: Theme.of(
                                  context,
                                ).colorScheme.onSurfaceVariant,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    if (location.p2pAllowed)
                      const Padding(
                        padding: EdgeInsetsDirectional.only(start: 8, end: 8),
                        child: _P2pBadge(),
                      ),
                    if (showRecent)
                      Padding(
                        padding: const EdgeInsetsDirectional.only(end: 8),
                        child: ExcludeSemantics(
                          child: _LocationTag(
                            icon: Icons.history,
                            label: context.tr('Récent'),
                          ),
                        ),
                      ),
                    IconButton(
                      tooltip: context.tr(
                        favorite
                            ? 'Retirer des favoris'
                            : 'Ajouter aux favoris',
                      ),
                      onPressed: onToggleFavorite,
                      icon: Icon(
                        favorite ? Icons.star : Icons.star_border,
                        color: favorite
                            ? AppTheme.warningFor(context)
                            : Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                    if (selected) ...[
                      const SizedBox(width: 4),
                      Icon(
                        Icons.check_circle,
                        color: Theme.of(context).colorScheme.onPrimaryContainer,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        );
      },
    ),
  );
}

/// Lets [child] keep the keyboard focus while it is disabled. The focus would
/// otherwise go back to the control visited before, which the next Enter key
/// would then activate.
class _KeepsFocusWhileDisabled extends StatelessWidget {
  const _KeepsFocusWhileDisabled({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) => MediaQuery(
    data: MediaQuery.of(
      context,
    ).copyWith(navigationMode: NavigationMode.directional),
    child: child,
  );
}

class _LocationTag extends StatelessWidget {
  const _LocationTag({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(icon, size: 14, color: Theme.of(context).colorScheme.primary),
      const SizedBox(width: 4),
      Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
          color: Theme.of(context).colorScheme.primary,
          fontWeight: FontWeight.w600,
        ),
      ),
    ],
  );
}

/// Gold outline marking a server where P2P (torrent) traffic is allowed. The
/// row's semantic label already says so; the tooltip explains it on hover.
class _P2pBadge extends StatelessWidget {
  const _P2pBadge();

  @override
  Widget build(BuildContext context) {
    final gold = AppTheme.premiumFor(context);
    return Tooltip(
      message: context.tr('P2P autorisé'),
      excludeFromSemantics: true,
      child: ExcludeSemantics(
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          decoration: BoxDecoration(
            color: gold.withValues(alpha: 0.08),
            border: Border.all(color: gold, width: 1.2),
            borderRadius: BorderRadius.circular(4),
          ),
          child: Text(
            'P2P',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: gold,
              fontWeight: FontWeight.w800,
              letterSpacing: AppTheme.tracking(context, 0.6),
            ),
          ),
        ),
      ),
    );
  }
}

Future<void> _requestLocationChange(
  BuildContext context,
  AppController controller,
  Location target,
) async {
  if (controller.section != AppSection.locations ||
      controller.isConnectionBusy) {
    return;
  }
  final revision = controller.tunnelRevision;
  final accountId = controller.profile?.userId;
  final preparation = await controller.prepareLocationChange(target);
  if (!context.mounted || controller.section != AppSection.locations) return;
  switch (preparation) {
    case LocationChangePreparation.selectedLocally:
    case LocationChangePreparation.alreadyOnTarget:
      return;
    case LocationChangePreparation.saveFailed:
    case LocationChangePreparation.noLongerPublished:
      final message = preparation == LocationChangePreparation.saveFailed
          ? 'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.'
          : 'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(context.tr(message))));
      return;
    case LocationChangePreparation.unavailable:
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            context.tr('Impossible de vérifier cet appareil pour le moment.'),
          ),
        ),
      );
      return;
    case LocationChangePreparation.migrationInProgress:
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            context.tr('Un changement de serveur est déjà en cours.'),
          ),
        ),
      );
      return;
    case LocationChangePreparation.confirmationRequired:
      bool current() =>
          controller.section == AppSection.locations &&
          !controller.isConnectionBusy &&
          revision == controller.tunnelRevision &&
          accountId == controller.profile?.userId &&
          controller.isPreparedTargetCurrent(target);
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => ListenableBuilder(
          listenable: controller,
          builder: (context, _) {
            final valid = current();
            return AlertDialog(
              scrollable: true,
              title: Text(context.tr('Changer de serveur ?')),
              content: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    target.displayName,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    context.tr(
                      valid
                          ? 'Souhaitez-vous vraiment changer de serveur ? Votre connexion VPN sera interrompue pendant le changement, puis rétablie automatiquement.'
                          : 'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.',
                    ),
                  ),
                ],
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(dialogContext).pop(false),
                  child: Text(context.tr('Annuler')),
                ),
                FilledButton(
                  onPressed: valid
                      ? () => Navigator.of(dialogContext).pop(current())
                      : null,
                  child: Text(context.tr('Changer de serveur')),
                ),
              ],
            );
          },
        ),
      );
      if (confirmed == true && context.mounted && current()) {
        await controller.confirmPreparedLocationChange();
        if (!context.mounted || controller.section != AppSection.locations) {
          return;
        }
        final failure = controller.localizeLocationChangeFailure(context.tr);
        if (failure != null) {
          ScaffoldMessenger.of(
            context,
          ).showSnackBar(SnackBar(content: Text(failure)));
        }
      } else {
        controller.cancelPreparedLocationChange(target);
      }
      return;
  }
}

Future<void> _showUpdatesDialog(
  BuildContext context,
  AppController controller,
) => showDialog<void>(
  context: context,
  builder: (dialogContext) => AnimatedBuilder(
    animation: controller,
    builder: (context, _) => AlertDialog(
      scrollable: true,
      contentPadding: const EdgeInsets.all(8),
      content: SizedBox(
        width: 500,
        child: WindowsUpdatePanel(
          controller: controller.updates,
          canInstall: controller.canInstallUpdate,
          installationError: controller.updateInstallationError,
          onInstall: controller.installPreparedUpdate,
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext),
          child: Text(context.tr('Fermer')),
        ),
      ],
    ),
  ),
);

class _NoticeCard extends StatelessWidget {
  const _NoticeCard({
    required this.icon,
    required this.title,
    required this.message,
    this.messageLocalized = false,
    this.detail,
    this.actionLabel,
    this.onAction,
    this.showDisabledAction = false,
    this.firstAction,
  });

  final IconData icon;
  final String title;
  final String message;
  final bool messageLocalized;

  /// Already translated text shown under [message].
  final String? detail;
  final String? actionLabel;
  final VoidCallback? onAction;
  final bool showDisabledAction;

  /// Another way out, before [actionLabel]: its translated text and effect.
  final (String, VoidCallback)? firstAction;

  @override
  Widget build(BuildContext context) => Semantics(
    liveRegion: true,
    child: Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: LayoutBuilder(
          builder: (context, constraints) {
            final inlineAction =
                firstAction == null &&
                constraints.maxWidth >=
                    660 *
                        math.max(
                          1,
                          MediaQuery.textScalerOf(context).scale(14) / 14,
                        );
            final button = onAction == null && !showDisabledAction
                ? null
                : OutlinedButton(
                    onPressed: onAction,
                    child: Text(context.tr(actionLabel!)),
                  );
            final first = firstAction;
            final action = first == null
                ? button
                : Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton(onPressed: first.$2, child: Text(first.$1)),
                      ?button,
                    ],
                  );
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(
                  icon,
                  size: 22,
                  color: Theme.of(context).colorScheme.primary,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        messageLocalized ? message : context.tr(message),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                      if (detail != null) ...[
                        const SizedBox(height: 8),
                        Text(
                          detail!,
                          key: const ValueKey('notice-card-detail'),
                        ),
                      ],
                      if (action != null && !inlineAction) ...[
                        const SizedBox(height: 8),
                        action,
                      ],
                    ],
                  ),
                ),
                if (action != null && inlineAction) ...[
                  const SizedBox(width: 16),
                  action,
                ],
              ],
            );
          },
        ),
      ),
    ),
  );
}

class _DeviceEnrollmentIssueCard extends StatelessWidget {
  const _DeviceEnrollmentIssueCard({
    required this.controller,
    required this.issue,
  });

  final AppController controller;
  final DeviceEnrollmentIssue issue;

  /// The action of the card for [kind] is the same connection again.
  static bool retries(DeviceEnrollmentIssueKind? kind) => const {
    DeviceEnrollmentIssueKind.openVpnOperationPending,
    DeviceEnrollmentIssueKind.rateLimited,
    DeviceEnrollmentIssueKind.unknown,
    DeviceEnrollmentIssueKind.deviceRemoved,
  }.contains(kind);

  @override
  Widget build(BuildContext context) {
    // Toggling from a retained kill switch would only disconnect. Hide the
    // retry instead when the controller cannot honour it.
    final VoidCallback? retry = controller.canRetryConnection
        ? controller.retryConnection
        : null;
    // A profile kept for another key or an expired certificate: a renewal
    // (new key) replaces it.
    final VoidCallback? renew = controller.canRenewOpenVpnProfile
        ? controller.renewOpenVpnProfile
        : null;
    // The server refuses to renew a revoked profile: a new key replaces it.
    final VoidCallback? replace = controller.canRenewOpenVpnProfile
        ? controller.replaceRevokedOpenVpnProfile
        : null;
    final city = controller.returnableDeviceCity;
    final removable = controller.devicesReachable
        ? controller.devices.where(controller.isCurrentDevice).firstOrNull
        : null;
    final (String, VoidCallback?) action = switch (issue.kind) {
      DeviceEnrollmentIssueKind.sessionExpired => (
        'Se connecter',
        () => _showSignInDialog(context, controller),
      ),
      // The Web confirmation page needs the link from the e-mail itself, so
      // the app sends a new one with its own session instead.
      DeviceEnrollmentIssueKind.emailVerificationRequired => (
        'Renvoyer l’e-mail',
        controller.canResendVerificationEmail
            ? controller.resendVerificationEmail
            : null,
      ),
      DeviceEnrollmentIssueKind.subscriptionRequired => (
        'Mon compte',
        () => _openAccountDestination(context, controller),
      ),
      DeviceEnrollmentIssueKind.deviceLocationLocked when removable != null => (
        'Retirer l’appareil',
        controller.isConnectionBusy || controller.revokingDeviceId != null
            ? null
            : () => _confirmRevocation(context, controller, removable),
      ),
      DeviceEnrollmentIssueKind.deviceLimit ||
      DeviceEnrollmentIssueKind.deviceKeysReplaced ||
      DeviceEnrollmentIssueKind.deviceLocationLocked => (
        'Gérer mes appareils',
        () => controller.selectSection(AppSection.devices),
      ),
      DeviceEnrollmentIssueKind.deviceExists => (
        'Gérer sur le Web',
        () => _openWebsite(context, BrandConfig.portalDashboard),
      ),
      DeviceEnrollmentIssueKind.deviceIdentityRevoked => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(context, controller),
      ),
      DeviceEnrollmentIssueKind.localIdentityUnavailable => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(
          context,
          controller,
          replaceCurrentDevice: true,
        ),
      ),
      DeviceEnrollmentIssueKind.openVpnProfileExists => (
        'Renouveler le profil',
        renew,
      ),
      DeviceEnrollmentIssueKind.openVpnProfileRevoked => (
        'Renouveler le profil',
        replace,
      ),
      DeviceEnrollmentIssueKind.openVpnOperationPending => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.openVpnSignerUnavailable => (
        'Voir les réglages',
        () => context.findAncestorStateOfType<_AppShellState>()!.openSettings(
          _SettingsCategory.connection,
        ),
      ),
      DeviceEnrollmentIssueKind.nodeUnavailable => (
        'Voir les options',
        () => _showNodeUnavailableDialog(context, controller),
      ),
      DeviceEnrollmentIssueKind.serverFull ||
      DeviceEnrollmentIssueKind.capacityUnavailable => (
        'Choisir un emplacement',
        () => controller.selectSection(AppSection.locations),
      ),
      DeviceEnrollmentIssueKind.rateLimited => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.unknown => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.deviceRemoved => ('Connecter', retry),
    };
    final notice =
        issue.kind == DeviceEnrollmentIssueKind.emailVerificationRequired
        ? controller.verificationEmailNotice
        : null;
    return _NoticeCard(
      icon: Icons.info_outline,
      title: issue.title,
      message: issue.localizedMessage(context.tr),
      messageLocalized: true,
      detail: notice == null
          ? issue.kind == DeviceEnrollmentIssueKind.deviceExists
                ? _blockedWebsiteNotice(context, controller)
                : null
          : context
                .tr(notice)
                .replaceAll(
                  '{seconds}',
                  '${controller.verificationEmailRetryAfterSeconds ?? ''}',
                ),
      firstAction: city == null
          ? null
          : (
              context
                  .tr('Revenir à {city}')
                  .replaceAll('{city}', city.displayName),
              controller.returnToDeviceCity,
            ),
      actionLabel: action.$1,
      onAction: action.$2,
      showDisabledAction:
          issue.kind == DeviceEnrollmentIssueKind.emailVerificationRequired,
    );
  }
}

class _ConnectionState {
  const _ConnectionState({
    required this.label,
    required this.description,
    required this.icon,
    required this.color,
  });

  final String label;
  final String description;
  final IconData icon;
  final Color color;
}

_ConnectionState _connectionState(
  VpnStatus value,
  BuildContext context,
) => switch (value) {
  VpnStatus.connected => _ConnectionState(
    label: context.tr('Protégé'),
    description: context.tr('Votre connexion est protégée par FuzeVPN.'),
    icon: Icons.lock_outline,
    color: AppTheme.successFor(context),
  ),
  VpnStatus.connecting => _ConnectionState(
    label: context.tr('Connexion en cours'),
    description: context.tr('Nous établissons une connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.preparing => _ConnectionState(
    label: context.tr('Préparation de la connexion'),
    description: context.tr('Nous préparons votre connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.disconnecting => _ConnectionState(
    label: context.tr('Déconnexion en cours'),
    description: context.tr('Nous arrêtons le tunnel VPN en toute sécurité.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.blocked => _ConnectionState(
    label: context.tr(
      PlatformFeatures.isLinux
          ? 'Trafic bloqué par le kill switch'
          : 'Trafic bloqué',
    ),
    description: context.tr('Internet est bloqué par les protections du VPN.'),
    icon: Icons.gpp_maybe_outlined,
    color: AppTheme.warningFor(context),
  ),
  VpnStatus.error => _ConnectionState(
    label: context.tr('Connexion impossible'),
    description: context.tr(
      PlatformFeatures.diagnosticReports
          ? 'La connexion nécessite votre attention. Consultez le diagnostic.'
          : 'Revenez dans quelques instants ou contactez l’assistance.',
    ),
    icon: Icons.error_outline,
    color: Theme.of(context).colorScheme.error,
  ),
  VpnStatus.disconnected => _ConnectionState(
    label: context.tr('Non protégé'),
    description: context.tr(
      'Votre trafic utilise actuellement votre connexion Internet normale.',
    ),
    icon: Icons.shield_outlined,
    color: Theme.of(context).colorScheme.onSurface,
  ),
};

String _formatDuration(Duration value) {
  final hours = value.inHours;
  final minutes = value.inMinutes.remainder(60).toString().padLeft(2, '0');
  final seconds = value.inSeconds.remainder(60).toString().padLeft(2, '0');
  return hours > 0 ? '$hours:$minutes:$seconds' : '$minutes:$seconds';
}

class _CountryFlag extends StatelessWidget {
  const _CountryFlag({
    required this.countryCode,
    required this.width,
    required this.height,
  });

  final String countryCode;
  final double width;
  final double height;

  @override
  Widget build(BuildContext context) {
    final normalizedCode = countryCode.trim().toUpperCase();
    final isIsoCode = _isIsoCountryCode(normalizedCode);
    // Decided synchronously: a country published by the API after this build
    // shows its bundled flag at once, without waiting for an asset lookup.
    final flagAsset = isIsoCode ? countryFlagAsset(normalizedCode) : null;

    return Semantics(
      key: ValueKey('country-flag-$normalizedCode'),
      label: flagAsset != null
          ? context
                .tr('Drapeau : {country}')
                .replaceAll('{country}', _countryName(context, normalizedCode))
          : _countryName(context, normalizedCode),
      child: Container(
        width: width,
        height: height,
        clipBehavior: Clip.antiAlias,
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(4),
          border: Border.all(color: Theme.of(context).dividerColor),
        ),
        child: !isIsoCode
            ? Icon(
                Icons.flag_outlined,
                size: height * 0.75,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              )
            : flagAsset == null
            ? _CountryCodeBadge(normalizedCode)
            : Image.asset(
                flagAsset,
                fit: BoxFit.cover,
                filterQuality: FilterQuality.medium,
                cacheWidth: _flagCacheWidth(context, width, height),
                // The enclosing Semantics node already names the flag.
                excludeFromSemantics: true,
                errorBuilder: (context, error, stackTrace) =>
                    _CountryCodeBadge(normalizedCode),
              ),
      ),
    );
  }
}

bool _isIsoCountryCode(String code) {
  if (code.length != 2) return false;
  final units = code.codeUnits;
  return !units.any((unit) => unit < 0x41 || unit > 0x5A);
}

/// Decoded width, in physical pixels, of a flag shown in a [width] by
/// [height] box, so that a long list does not keep full-size bitmaps. Null
/// keeps the image at its own width.
///
/// The displayed width times the device pixel ratio is not enough on its own:
/// - [BoxFit.cover] scales a flag wider than the box up to the box height. A
///   third of the bundled flags are 2:1, so the box width alone would decode
///   them too small and stretch them; twice the height covers them.
/// - Decoding straight to a much smaller size drops source pixels and leaves
///   jagged stripes at 24 by 16. Halving at most stays clean; the rest of the
///   reduction is left to [FilterQuality.medium] when the flag is painted.
int? _flagCacheWidth(BuildContext context, double width, double height) {
  final displayedWidth =
      (math.max(width, height * 2) * MediaQuery.devicePixelRatioOf(context))
          .ceil();
  // Never enlarge while decoding.
  if (displayedWidth >= countryFlagImageWidth) return null;
  return math.max(displayedWidth, countryFlagImageWidth ~/ 2);
}

/// The ISO code on a neutral background, for a code without a bundled flag.
class _CountryCodeBadge extends StatelessWidget {
  const _CountryCodeBadge(this.countryCode);

  final String countryCode;

  @override
  Widget build(BuildContext context) => CustomPaint(
    painter: _CountryCodeBadgePainter(countryCode),
    child: const SizedBox.expand(),
  );
}

class _CountryCodeBadgePainter extends CustomPainter {
  const _CountryCodeBadgePainter(this.countryCode);

  final String countryCode;

  @override
  void paint(Canvas canvas, Size size) =>
      _genericFlag(canvas, size, countryCode);

  @override
  bool shouldRepaint(covariant _CountryCodeBadgePainter oldDelegate) =>
      oldDelegate.countryCode != countryCode;
}

void _genericFlag(Canvas canvas, Size size, String code) {
  // An ISO badge is honest when no flag image is bundled for the code or the
  // bundled image cannot be read. Never invent a national flag from hashed
  // colors.
  canvas.drawRect(Offset.zero & size, Paint()..color = const Color(0xffe4e7ea));
  final painter = TextPainter(
    text: TextSpan(
      text: code,
      style: TextStyle(
        color: const Color(0xff101820),
        fontSize: size.height * .60,
        fontFamily: 'Segoe UI',
        fontWeight: FontWeight.w700,
      ),
    ),
    textDirection: TextDirection.ltr,
    maxLines: 1,
  )..layout(maxWidth: size.width);
  painter.paint(
    canvas,
    Offset(
      (size.width - painter.width) / 2,
      (size.height - painter.height) / 2,
    ),
  );
  painter.dispose();
}

String _countryName(BuildContext context, String code) =>
    AppLocalizations.of(context).strings.countryName(code);

Future<void> _requestConnection(
  BuildContext context,
  AppController controller,
  _ConnectionAction intent,
) async {
  // The service can change the state after pointer-down, even before Flutter
  // paints another frame. Never turn that gesture into a different command.
  if (controller.section != AppSection.connection ||
      _connectionAction(controller) != intent) {
    return;
  }
  if (controller.isConnectionBusy && !controller.canCancelConnection) return;
  switch (intent) {
    case _ConnectionAction.retryRuntime:
      await controller.retryRuntimeVerification();
    case _ConnectionAction.cancel:
    case _ConnectionAction.disconnect:
      await controller.disconnectVpn();
    case _ConnectionAction.account:
      await _openAccountDestination(context, controller);
    case _ConnectionAction.retryAccount:
      await controller.retrySavedSessionVerification();
    case _ConnectionAction.connect:
      if (controller.profile == null) {
        await _showSignInDialog(
          context,
          controller,
          resumeAfter: controller.connectionDecisions,
        );
      } else {
        await controller.quickConnect();
      }
  }
}

// The shared account can change while the panel or its confirmation is
// open. Remove only the stale route, even when another dialog covers it.
Future<T?> _showAccountDialog<T>({
  required BuildContext context,
  required AppController controller,
  required String userId,
  required WidgetBuilder builder,
}) => showDialog<T>(
  context: context,
  // A resize can rebuild the route before the account change is published.
  builder: (_) => LayoutBuilder(
    builder: (_, _) => ListenableBuilder(
      listenable: controller,
      builder: (context, _) {
        if (controller.profile?.userId == userId) return builder(context);
        final route = ModalRoute.of<T>(context);
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (route != null && route.isActive) {
            route.navigator?.removeRoute(route);
          }
        });
        return const SizedBox.shrink();
      },
    ),
  ),
);

/// Checks the kept session again. While the VPN state is unknown, that state
/// is checked first, which then verifies the session, as the primary action
/// does. Null while a check or a VPN operation runs.
Future<void> Function()? _savedSessionRetry(AppController controller) =>
    controller.canRetrySavedSessionVerification
    ? controller.retrySavedSessionVerification
    : controller.runtimeVerificationPending &&
          controller.isInitialized &&
          !controller.isConnectionBusy
    ? controller.retryRuntimeVerification
    : null;

Future<void> _openAccountDestination(
  BuildContext context,
  AppController controller,
) async {
  final profile = controller.profile;
  if (controller.savedSessionVerificationPending) {
    await _savedSessionRetry(controller)?.call();
    return;
  }
  if (profile == null) {
    await _showSignInDialog(context, controller);
    return;
  }
  final navigator = Navigator.of(context, rootNavigator: true);
  final action = await _showAccountDialog<String>(
    context: context,
    controller: controller,
    userId: profile.userId,
    builder: (dialogContext) =>
        _AccountDialog(controller: controller, userId: profile.userId),
  );
  if (!navigator.mounted) return;
  if (action == 'quit') {
    await requestAppExit(navigator.context, controller);
  } else if (action == 'signOut') {
    if (controller.profile?.userId != profile.userId) return;
    if (controller.signOutStopsVpn) {
      final confirmed = await _showAccountDialog<bool>(
        context: navigator.context,
        controller: controller,
        userId: profile.userId,
        builder: (dialogContext) => AlertDialog(
          scrollable: true,
          title: Text(dialogContext.tr('Se déconnecter du compte ?')),
          content: Text(
            dialogContext.tr(
              'Cette action ferme votre session et demande l’arrêt du VPN.',
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext, false),
              child: Text(dialogContext.tr('Annuler')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialogContext, true),
              child: Text(dialogContext.tr('Se déconnecter du compte')),
            ),
          ],
        ),
      );
      if (confirmed != true || !navigator.mounted) return;
    }
    if (controller.profile?.userId != profile.userId) return;
    final failure = await controller.signOutAccount(profile.userId);
    if (navigator.mounted &&
        controller.profile?.userId == profile.userId &&
        failure != null) {
      ScaffoldMessenger.of(
        navigator.context,
      ).showSnackBar(SnackBar(content: Text(navigator.context.tr(failure))));
    }
  }
}

class _AccountDialog extends StatefulWidget {
  const _AccountDialog({required this.controller, required this.userId});

  final AppController controller;
  final String userId;

  @override
  State<_AccountDialog> createState() => _AccountDialogState();
}

class _AccountDialogState extends State<_AccountDialog>
    with WidgetsBindingObserver {
  final accountScrollController = ScrollController();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) => _refresh());
  }

  void _refresh() {
    if (mounted && widget.controller.profile?.userId == widget.userId) {
      unawaited(widget.controller.refreshSubscription());
    }
  }

  // The subscription is managed in the browser, from a link of this dialog.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _refresh();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    accountScrollController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final dialogContext = context;
    if (widget.controller.profile?.userId != widget.userId) {
      return const SizedBox.shrink();
    }
    return AlertDialog(
      title: Row(
        children: [
          const Icon(Icons.account_circle_outlined, size: 25),
          const SizedBox(width: 12),
          Expanded(child: Text(context.tr('Mon compte'))),
        ],
      ),
      content: SizedBox(
        width: 440,
        child: Scrollbar(
          controller: accountScrollController,
          thumbVisibility: true,
          child: SingleChildScrollView(
            controller: accountScrollController,
            padding: const EdgeInsetsDirectional.only(end: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: Theme.of(
                      dialogContext,
                    ).colorScheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: SelectableText(
                    widget.controller.profile!.email,
                    style: Theme.of(dialogContext).textTheme.bodyLarge
                        ?.copyWith(fontWeight: FontWeight.w600),
                  ),
                ),
                const SizedBox(height: 16),
                _AccountSubscriptionPanel(
                  controller: widget.controller,
                  accountIsCurrent:
                      widget.controller.profile?.userId == widget.userId,
                ),
                const SizedBox(height: 10),
                _DialogWebsiteLink(
                  controller: widget.controller,
                  url: BrandConfig.portalDashboard,
                  button: (open) => OutlinedButton.icon(
                    onPressed: open,
                    icon: const Icon(Icons.open_in_new),
                    label: Text(context.tr('Gérer mon abonnement sur le Web')),
                  ),
                ),
                const SizedBox(height: 12),
                const Divider(),
                const SizedBox(height: 8),
                FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: Theme.of(dialogContext).colorScheme.error,
                    foregroundColor: Theme.of(
                      dialogContext,
                    ).colorScheme.onError,
                  ),
                  onPressed: () => Navigator.pop(dialogContext, 'signOut'),
                  icon: const Icon(Icons.logout),
                  label: Text(context.tr('Se déconnecter du compte')),
                ),
                const SizedBox(height: 4),
                TextButton.icon(
                  onPressed: () => Navigator.pop(dialogContext, 'quit'),
                  icon: const Icon(Icons.power_settings_new),
                  label: Text(context.tr('Quitter FuzeVPN')),
                ),
              ],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext),
          child: Text(context.tr('Fermer')),
        ),
      ],
    );
  }
}

Future<void> _confirmIdentityReset(
  BuildContext context,
  AppController controller, {
  bool replaceCurrentDevice = false,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Créer une nouvelle identité VPN ?')),
      content: Text(
        context.tr(
          'Le tunnel VPN sera déconnecté et l’identité VPN locale actuelle sera supprimée. Une nouvelle identité sera créée pour ce compte uniquement.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(context.tr('Annuler')),
        ),
        FilledButton(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(context.tr('Continuer')),
        ),
      ],
    ),
  );
  if (confirmed == true && context.mounted) {
    await controller.retryAfterIdentityReset(
      replaceCurrentDevice: replaceCurrentDevice,
    );
  }
}

Future<void> _showNodeUnavailableDialog(
  BuildContext context,
  AppController controller,
) async {
  // From a retained kill switch a toggle would only disconnect: offer the
  // retry only when the same connection can run again with WFP in place.
  final canRetry = controller.canRetryConnection;
  final action = await showDialog<String>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Emplacement indisponible')),
      content: Text(
        context.tr('Réessayez maintenant ou choisissez un autre emplacement.'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: Text(context.tr('Annuler')),
        ),
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop('location'),
          child: Text(context.tr('Choisir un emplacement')),
        ),
        if (canRetry)
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop('retry'),
            child: Text(context.tr('Réessayer')),
          ),
      ],
    ),
  );
  if (!context.mounted) return;
  if (action == 'location') {
    controller.selectSection(AppSection.locations);
  } else if (action == 'retry') {
    await controller.retryConnection();
  }
}

final _activeSignInRequests = Expando<_SignInRequest>();

// The same condition controls presentation, the modal barrier and the
// actions inside an already open form. A new tunnel must expose Disconnect.
bool _requiresSignIn(AppController controller) =>
    controller.isInitialized &&
    controller.profile == null &&
    !controller.savedSessionVerificationPending &&
    !controller.runtimeVerificationPending &&
    !controller.requiresExplicitDisconnect &&
    !controller.runtimeOwnedByAnotherUser &&
    !controller.isConnectionBusy;

Future<void> _showSignInDialog(
  BuildContext context,
  AppController controller, {
  int? resumeAfter,
}) {
  if (pendingAppExit(controller) != null) return Future.value();
  if (controller.savedSessionVerificationPending) {
    return _savedSessionRetry(controller)?.call() ?? Future.value();
  }
  if (_activeSignInRequests[controller] case final request?) {
    request.resumeAfter = resumeAfter ?? request.resumeAfter;
    return request.completion;
  }
  final request = _SignInRequest(resumeAfter: resumeAfter);
  _activeSignInRequests[controller] = request;
  return request.completion = _presentSignInDialog(
    context,
    controller,
    request,
  );
}

Future<void> _presentSignInDialog(
  BuildContext context,
  AppController controller,
  _SignInRequest request,
) async {
  try {
    final navigator = Navigator.of(context, rootNavigator: true);
    final signedIn = await navigator.push<bool>(
      _SignInRoute(
        context: context,
        controller: controller,
        request: request,
        themes: InheritedTheme.capture(from: context, to: navigator.context),
      ),
    );
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
    if (signedIn == true && navigator.mounted) {
      ScaffoldMessenger.of(navigator.context).showSnackBar(
        SnackBar(
          content: Text(navigator.context.tr('Vous êtes connecté à FuzeVPN.')),
        ),
      );
      if (request.resumeAfter == controller.connectionDecisions &&
          controller.profile != null &&
          !controller.isConnectionBusy &&
          !controller.requiresExplicitDisconnect &&
          !controller.runtimeVerificationPending &&
          !controller.runtimeOwnedByAnotherUser) {
        await controller.quickConnect();
      }
    }
  } finally {
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
  }
}

class _SignInRequest {
  _SignInRequest({required this.resumeAfter});

  /// [AppController.connectionDecisions] when a connection was asked for,
  /// which resumes once signed in. Null when none was.
  int? resumeAfter;
  late Future<void> completion;
}

class _SignInRoute extends DialogRoute<bool> {
  _SignInRoute({
    required super.context,
    required AppController controller,
    required this.request,
    required super.themes,
  }) : appController = controller,
       super(builder: (_) => _SignInDialog(controller: controller)) {
    appController.addListener(_onControllerChanged);
  }

  final _SignInRequest request;
  final AppController appController;

  void _onControllerChanged() {
    // A tunnel established and then stopped while this dialog was open
    // supersedes the earlier connection request, even if it is idle again.
    if (appController.requiresExplicitDisconnect ||
        appController.runtimeOwnedByAnotherUser ||
        appController.runtimeVerificationPending ||
        appController.isStoppingVpn) {
      request.resumeAfter = null;
    }
    changedInternalState();
  }

  @override
  bool get barrierDismissible =>
      !_requiresSignIn(appController) && !appController.browserSignInBusy;

  @override
  void dispose() {
    appController.removeListener(_onControllerChanged);
    super.dispose();
  }
}

class _SignInDialog extends StatefulWidget {
  const _SignInDialog({required this.controller});

  final AppController controller;

  @override
  State<_SignInDialog> createState() => _SignInDialogState();
}

class _SignInDialogState extends State<_SignInDialog> {
  final _emailController = TextEditingController();
  final _passwordController = TextEditingController();
  final _submissionErrorKey = GlobalKey();
  bool _isSubmitting = false;
  bool _isBrowserSubmitting = false;
  bool _isReopeningBrowser = false;
  int _browserAttempt = 0;
  String? _submissionErrorMessage;

  bool get _browserActive =>
      _isBrowserSubmitting || widget.controller.browserSignInBusy;
  bool get _browserCommitting =>
      widget.controller.browserSignInStatus ==
      BrowserSignInStatus.completingSignIn;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_closeOnceSignedIn);
  }

  // The `fuzevpn` command can sign in beside this form.
  void _closeOnceSignedIn() {
    if (widget.controller.profile == null || _isSubmitting || _browserActive) {
      return;
    }
    _completeSignIn();
  }

  @override
  void dispose() {
    widget.controller.removeListener(_closeOnceSignedIn);
    _browserAttempt++;
    if (_isBrowserSubmitting) widget.controller.cancelBrowserSignIn();
    _emailController.clear();
    _passwordController.clear();
    _emailController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  void _completeSignIn() {
    // A native close request may have pushed Quit above this form. Complete
    // only the sign-in route, even when both routes return a boolean.
    final route = ModalRoute.of<bool>(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    if (route.isCurrent) {
      navigator.pop(true);
    } else {
      navigator.removeRoute(route, true);
    }
  }

  Future<void> _submit() async {
    if (_isSubmitting || _browserActive) return;
    setState(() {
      _isSubmitting = true;
      _submissionErrorMessage = null;
    });
    final success = await widget.controller.signIn(
      email: _emailController.text.trim(),
      password: _passwordController.text,
    );
    if (!mounted) return;
    if (success) {
      _completeSignIn();
    } else {
      setState(() {
        _isSubmitting = false;
        _submissionErrorMessage = widget.controller.errorMessage;
      });
      _revealSubmissionError();
    }
  }

  void _revealSubmissionError() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final errorContext = _submissionErrorKey.currentContext;
      if (errorContext != null) {
        unawaited(Scrollable.ensureVisible(errorContext, alignment: 0.5));
      }
    });
  }

  Future<void> _signInWithBrowser() async {
    if (_isSubmitting || _browserActive) return;
    final attempt = ++_browserAttempt;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _isBrowserSubmitting = true;
      _submissionErrorMessage = null;
    });
    var success = false;
    String? failure;
    try {
      success = await widget.controller.signInWithBrowser();
      failure = widget.controller.browserSignInErrorMessage;
    } catch (_) {
      failure =
          'La connexion par navigateur n’a pas pu être terminée. Réessayez.';
    }
    if (!mounted || attempt != _browserAttempt) return;
    if (success) {
      _isBrowserSubmitting = false;
      _completeSignIn();
    } else {
      setState(() {
        _isBrowserSubmitting = false;
        _submissionErrorMessage = failure;
      });
      _revealSubmissionError();
    }
  }

  Future<void> _reopenBrowser() async {
    if (!_browserActive || _browserCommitting || _isReopeningBrowser) return;
    final attempt = _browserAttempt;
    setState(() => _isReopeningBrowser = true);
    try {
      await widget.controller.reopenBrowserSignIn();
    } catch (_) {
      if (mounted && attempt == _browserAttempt) {
        setState(() {
          _submissionErrorMessage = 'Le navigateur n’a pas pu être ouvert.';
        });
      }
    } finally {
      if (mounted && attempt == _browserAttempt) {
        setState(() => _isReopeningBrowser = false);
      }
    }
  }

  void _cancelBrowserSignIn() {
    if (_browserCommitting) return;
    _browserAttempt++;
    widget.controller.cancelBrowserSignIn();
    setState(() {
      _isBrowserSubmitting = false;
      _isReopeningBrowser = false;
      _submissionErrorMessage = null;
    });
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.controller,
    builder: (context, _) => _buildDialog(context),
  );

  Widget _buildDialog(BuildContext context) {
    final busy = _isSubmitting || _browserActive;
    final authenticationRequired = _requiresSignIn(widget.controller);
    final compact = MediaQuery.sizeOf(context).height < 700;
    final sectionGap = compact ? 12.0 : 18.0;
    return PopScope(
      canPop: !authenticationRequired && !busy,
      child: AlertDialog(
        scrollable: true,
        titlePadding: compact ? const EdgeInsets.fromLTRB(24, 20, 24, 0) : null,
        contentPadding: compact
            ? const EdgeInsets.fromLTRB(24, 12, 24, 12)
            : null,
        actionsPadding: compact
            ? const EdgeInsets.fromLTRB(24, 0, 24, 16)
            : null,
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(9),
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.primaryContainer,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Icon(
                Icons.login,
                size: 22,
                color: Theme.of(context).colorScheme.onPrimaryContainer,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Text(
                context.tr('Se connecter'),
                style: Theme.of(context).textTheme.titleLarge,
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: AutofillGroup(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: Text(
                      context.tr(
                        'Utilisez votre compte FuzeVPN. La création de compte se fait sur le Web.',
                      ),
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                  if (PlatformFeatures.isLinux &&
                      widget.controller.vpnStatus == VpnStatus.connected) ...[
                    const SizedBox(height: 8),
                    Text(
                      context.tr(
                        'Changer de compte interrompt la connexion VPN en cours.',
                      ),
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                  SizedBox(height: compact ? 12 : 20),
                  if (_browserActive)
                    _browserWaitingCard(context)
                  else ...[
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        key: const ValueKey('sign-in-browser'),
                        onPressed: busy ? null : _signInWithBrowser,
                        icon: const Icon(Icons.open_in_browser_outlined),
                        label: Text(context.tr('Continuer dans le navigateur')),
                      ),
                    ),
                    SizedBox(height: sectionGap),
                    Row(
                      children: [
                        const Expanded(child: Divider()),
                        const SizedBox(width: 12),
                        Flexible(
                          flex: 2,
                          fit: FlexFit.tight,
                          child: Text(
                            context.tr('ou par e-mail'),
                            textAlign: TextAlign.center,
                            style: Theme.of(context).textTheme.bodySmall
                                ?.copyWith(
                                  color: Theme.of(
                                    context,
                                  ).colorScheme.onSurfaceVariant,
                                ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        const Expanded(child: Divider()),
                      ],
                    ),
                    SizedBox(height: sectionGap),
                    TextField(
                      controller: _emailController,
                      enabled: !busy,
                      textDirection: TextDirection.ltr,
                      keyboardType: TextInputType.emailAddress,
                      autofillHints: const [AutofillHints.email],
                      textInputAction: TextInputAction.next,
                      autofocus: true,
                      decoration: InputDecoration(
                        labelText: context.tr('Adresse e-mail'),
                        prefixIcon: const Icon(Icons.alternate_email),
                      ),
                    ),
                    SizedBox(height: compact ? 12 : 14),
                    TextField(
                      controller: _passwordController,
                      enabled: !busy,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      autofillHints: const [AutofillHints.password],
                      onSubmitted: (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: context.tr('Mot de passe'),
                        prefixIcon: const Icon(Icons.lock_outline),
                      ),
                    ),
                  ],
                  if (!_browserActive && _submissionErrorMessage != null) ...[
                    const SizedBox(height: 12),
                    Align(
                      key: _submissionErrorKey,
                      alignment: AlignmentDirectional.centerStart,
                      child: Semantics(
                        key: const ValueKey('sign-in-submission-error'),
                        liveRegion: true,
                        child: Text(
                          context.tr(_submissionErrorMessage!),
                          style: TextStyle(
                            color: Theme.of(context).colorScheme.error,
                          ),
                        ),
                      ),
                    ),
                  ],
                  SizedBox(height: sectionGap),
                  const Divider(),
                  SizedBox(height: compact ? 2 : 6),
                  Column(
                    children: [
                      _DialogWebsiteLink(
                        controller: widget.controller,
                        url: BrandConfig.portalRegister,
                        button: (open) => Center(
                          child: TextButton(
                            onPressed: busy ? null : open,
                            child: Text(
                              context.tr('Créer un compte sur le Web'),
                            ),
                          ),
                        ),
                      ),
                      if (PlatformFeatures.diagnosticReports)
                        Row(
                          children: [
                            if (PlatformFeatures.inAppUpdates)
                              Expanded(
                                child: TextButton(
                                  onPressed: busy
                                      ? null
                                      : () => _showUpdatesDialog(
                                          context,
                                          widget.controller,
                                        ),
                                  child: Text(
                                    context.tr('Mises à jour'),
                                    textAlign: TextAlign.center,
                                  ),
                                ),
                              ),
                            Expanded(
                              child: TextButton(
                                onPressed: busy
                                    ? null
                                    : () => _showDiagnosticsDialog(
                                        context,
                                        widget.controller,
                                      ),
                                child: Text(
                                  context.tr('Diagnostic local'),
                                  textAlign: TextAlign.center,
                                ),
                              ),
                            ),
                          ],
                        ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: busy
                ? null
                : () => requestAppExit(context, widget.controller),
            child: Text(context.tr('Quitter FuzeVPN')),
          ),
          if (!authenticationRequired && !_browserActive)
            TextButton(
              onPressed: _isSubmitting
                  ? null
                  : () => Navigator.of(context).pop(),
              child: Text(context.tr('Annuler')),
            ),
          if (!_browserActive)
            FilledButton(
              onPressed: _isSubmitting ? null : _submit,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_isSubmitting) ...[
                    // Its own layer: each turn of the indicator would
                    // otherwise draw the whole window again.
                    const SizedBox(
                      width: 14,
                      height: 14,
                      child: RepaintBoundary(
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                    ),
                    const SizedBox(width: 10),
                  ],
                  Flexible(
                    child: Text(
                      context.tr(_isSubmitting ? 'Connexion…' : 'Se connecter'),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _browserWaitingCard(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final status = widget.controller.browserSignInStatus;
    final message =
        widget.controller.browserSignInErrorMessage ?? _submissionErrorMessage;
    final title = status == BrowserSignInStatus.openingBrowser
        ? 'Ouverture du navigateur…'
        : _browserCommitting
        ? 'Finalisation de la connexion…'
        : 'Connexion dans le navigateur';
    // The wait for the browser lasts up to ten minutes, while the user is
    // elsewhere: a still icon then. An indeterminate indicator makes the
    // interface draw a new frame continuously for as long as it is shown,
    // which costs memory and processor time under software rendering (a
    // virtual machine without 3D acceleration), next to a browser starting.
    // The short steps keep theirs, in a layer of its own so that each turn
    // draws the indicator again and not the dialog.
    final waitingInBrowser =
        status == BrowserSignInStatus.waitingForBrowser && !_browserCommitting;
    return Container(
      key: const ValueKey('sign-in-browser-waiting'),
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: scheme.primaryContainer.withValues(alpha: 0.55),
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(
                width: 20,
                height: 20,
                child: waitingInBrowser
                    ? Icon(
                        Icons.open_in_browser_outlined,
                        key: const ValueKey('sign-in-browser-waiting-icon'),
                        size: 20,
                        color: scheme.primary,
                      )
                    : const RepaintBoundary(
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Semantics(
                  liveRegion: true,
                  child: Text(
                    context.tr(title),
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            context.tr(
              _browserCommitting
                  ? 'Votre compte est en cours de vérification.'
                  : 'Terminez la connexion dans votre navigateur. FuzeVPN vous connectera automatiquement.',
            ),
            style: Theme.of(
              context,
            ).textTheme.bodyMedium?.copyWith(color: scheme.onSurfaceVariant),
          ),
          if (message != null) ...[
            const SizedBox(height: 12),
            Semantics(
              liveRegion: true,
              child: Text(
                context.tr(message),
                style: TextStyle(color: scheme.error),
              ),
            ),
          ],
          if (!_browserCommitting) ...[
            const SizedBox(height: 16),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const ValueKey('sign-in-browser-reopen'),
                  onPressed:
                      status == BrowserSignInStatus.openingBrowser ||
                          _isReopeningBrowser
                      ? null
                      : _reopenBrowser,
                  icon: const Icon(Icons.open_in_new, size: 18),
                  label: Text(context.tr('Ouvrir à nouveau le navigateur')),
                ),
                TextButton(
                  key: const ValueKey('sign-in-browser-cancel'),
                  onPressed: _cancelBrowserSignIn,
                  child: Text(context.tr('Annuler la connexion')),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

/// The browser is cut off while the protections block everything. Null for the
/// protection of another account that this one cannot release.
String? _blockedWebsiteNotice(BuildContext context, AppController controller) =>
    controller.vpnStatus == VpnStatus.blocked &&
        (!controller.runtimeOwnedByAnotherUser || controller.runtimeOwnerAway)
    ? context.tr(
        'Internet est bloqué par les protections du VPN. Déconnectez le VPN avant d’ouvrir le site Web, puis reconnectez-le.',
      )
    : null;

/// A web page opened from a dialog. The dialog covers the messages of the
/// window, for the eye and for a screen reader: a failure shows here, with
/// the address to open by hand.
class _DialogWebsiteLink extends StatefulWidget {
  const _DialogWebsiteLink({
    required this.controller,
    required this.url,
    required this.button,
  });

  final AppController controller;
  final Uri url;
  final Widget Function(VoidCallback open) button;

  @override
  State<_DialogWebsiteLink> createState() => _DialogWebsiteLinkState();
}

class _DialogWebsiteLinkState extends State<_DialogWebsiteLink> {
  final _errorKey = GlobalKey();
  bool _failed = false;

  Future<void> _open() async {
    setState(() => _failed = false);
    final opened = await _launchWebsite(widget.url);
    if (!mounted || opened) return;
    setState(() => _failed = true);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_errorKey.currentContext case final error?) {
        unawaited(Scrollable.ensureVisible(error, alignment: 0.5));
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final blocked = _blockedWebsiteNotice(context, widget.controller);
    final error = TextStyle(color: Theme.of(context).colorScheme.error);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (blocked != null) ...[
          _SubscriptionNotice(icon: Icons.gpp_maybe_outlined, message: blocked),
          const SizedBox(height: 10),
        ],
        widget.button(_open),
        if (_failed) ...[
          const SizedBox(height: 8),
          Semantics(
            key: _errorKey,
            container: true,
            liveRegion: true,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 4,
              children: [
                Text(
                  context.tr('Le navigateur n’a pas pu être ouvert.'),
                  style: error,
                ),
                SelectableText(
                  widget.url.toString(),
                  textDirection: TextDirection.ltr,
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

/// False when no browser could be started.
Future<bool> _launchWebsite(Uri url) async {
  try {
    return await ExternalBrowser().open(url);
  } on PlatformException {
    // ShellExecute can report a policy/access error instead of returning false.
    return false;
  }
}

Future<void> _openWebsite(BuildContext context, Uri url) async {
  if (!await _launchWebsite(url) && context.mounted) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(context.tr('Le navigateur n’a pas pu être ouvert.')),
      ),
    );
  }
}
