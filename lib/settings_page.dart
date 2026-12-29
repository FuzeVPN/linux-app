// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

enum _SettingsCategory { general, connection, privacy, updates }

class _UnavailableSetting extends StatelessWidget {
  const _UnavailableSetting({
    required this.title,
    required this.icon,
    required this.retry,
  });

  final String title;
  final IconData icon;
  final VoidCallback? retry;

  @override
  Widget build(BuildContext context) => ListTile(
    leading: Icon(icon),
    title: Text(context.tr(title)),
    subtitle: Text(context.tr('Indisponible')),
    trailing: IconButton(
      tooltip: context.tr('Réessayer'),
      onPressed: retry,
      icon: const Icon(Icons.refresh),
    ),
  );
}

/// Linux packages are updated by APT or DNF: no in-app update category.
List<_SettingsCategory> get _visibleSettingsCategories => [
  for (final category in _SettingsCategory.values)
    if (category != _SettingsCategory.updates || PlatformFeatures.inAppUpdates)
      category,
];

class _SettingsPage extends StatefulWidget {
  const _SettingsPage({
    super.key,
    required this.controller,
    required this.initialCategory,
  });

  final AppController controller;
  final _SettingsCategory initialCategory;

  @override
  State<_SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<_SettingsPage> {
  late _SettingsCategory _category = widget.initialCategory;
  final _languageFieldKey = GlobalKey<FormFieldState<AppLanguage>>();
  // Keep the draft and any pending submission when the panel changes parents.
  final _splitTunnelPanelKey = GlobalKey<_SplitTunnelPanelState>();
  bool _restoringLanguageSelection = false;
  AppController get controller => widget.controller;

  Future<void> _selectLanguage(AppLanguage? value) async {
    if (value == null || _restoringLanguageSelection) return;
    await controller.setLanguage(value);
    if (!mounted) return;
    final field = _languageFieldKey.currentState;
    if (field != null && field.value != controller.language) {
      // A failed save leaves the controller's persisted language unchanged.
      // didChange also invokes onChanged; restoring must not enqueue a retry.
      _restoringLanguageSelection = true;
      try {
        field.didChange(controller.language);
      } finally {
        _restoringLanguageSelection = false;
      }
    }
  }

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) {
        final general = <Widget>[
          _SettingsPanel(
            icon: Icons.palette_outlined,
            title: 'Général',
            subtitle: 'Apparence, langue et intégration à Windows.',
            children: [
              Text(
                context.tr('Apparence'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              const SizedBox(height: 12),
              _SettingsSegmentedControl<ThemeMode>(
                segments: [
                  ButtonSegment(
                    value: ThemeMode.light,
                    icon: const Icon(Icons.light_mode_outlined),
                    label: Text(context.tr('Clair')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.dark,
                    icon: const Icon(Icons.dark_mode_outlined),
                    label: Text(context.tr('Sombre')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.system,
                    icon: const Icon(Icons.settings_brightness_outlined),
                    label: Text(context.tr('Système')),
                  ),
                ],
                selected: {controller.themeMode},
                onSelectionChanged: (value) => controller.setTheme(value.first),
              ),
              const SizedBox(height: 20),
              DropdownButtonFormField<AppLanguage>(
                key: _languageFieldKey,
                initialValue: controller.language,
                isExpanded: true,
                itemHeight: null,
                menuMaxHeight: 440,
                decoration: InputDecoration(
                  labelText: context.tr('Langue'),
                  prefixIcon: const Icon(Icons.language_outlined),
                ),
                items: AppLanguage.sortedValues
                    .map(
                      (value) => DropdownMenuItem(
                        value: value,
                        child: Row(
                          children: [
                            if (value == AppLanguage.system)
                              const Icon(Icons.language_outlined, size: 24)
                            else
                              _CountryFlag(
                                countryCode: value.flagCountryCode!,
                                width: 24,
                                height: 16,
                              ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                AppLocalizations.of(
                                  context,
                                ).strings.languageName(value),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                textDirection: value == AppLanguage.system
                                    ? Directionality.of(context)
                                    : value.isRightToLeft
                                    ? TextDirection.rtl
                                    : TextDirection.ltr,
                              ),
                            ),
                          ],
                        ),
                      ),
                    )
                    .toList(growable: false),
                onChanged: _selectLanguage,
              ),
            ],
          ),
          _SettingsPanel(
            icon: Icons.window_outlined,
            title: 'Windows',
            subtitle: 'Démarrage et notifications.',
            edgeToEdge: true,
            children: [
              if (!controller.launchWithWindowsKnown)
                _UnavailableSetting(
                  title: 'Lancer avec Windows',
                  icon: Icons.power_settings_new_outlined,
                  retry: controller.readingLaunchAtStartup
                      ? null
                      : controller.readLaunchAtStartup,
                )
              else
                SwitchListTile(
                  secondary: const Icon(Icons.power_settings_new_outlined),
                  title: Text(context.tr('Lancer avec Windows')),
                  // Linux shows the window if the desktop has no tray host.
                  subtitle: PlatformFeatures.isLinux
                      ? null
                      : Text(
                          context.tr(
                            'Démarre discrètement près de l’horloge, sans ouvrir la fenêtre.',
                          ),
                        ),
                  value: controller.launchWithWindows,
                  onChanged: controller.setLaunchWithWindows,
                ),
              const Divider(height: 1),
              if (!controller.notificationsEnabledKnown)
                _UnavailableSetting(
                  title: 'Notifications Windows',
                  icon: Icons.notifications_none_outlined,
                  retry:
                      !controller.isInitialized ||
                          controller.retryingLaunchPreferences
                      ? null
                      : () => controller.retryLaunchPreferences(
                          notificationsOnly: true,
                        ),
                )
              else
                SwitchListTile(
                  secondary: const Icon(Icons.notifications_none_outlined),
                  title: Text(context.tr('Notifications Windows')),
                  subtitle: Text(
                    context.tr(
                      'Affiche uniquement les connexions, interruptions inattendues et erreurs importantes.',
                    ),
                  ),
                  value: controller.windowsNotificationsEnabled,
                  onChanged: controller.setWindowsNotifications,
                ),
              if (controller.experienceSettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
        ];

        final privacy = <Widget>[
          _SettingsPanel(
            icon: Icons.shield_outlined,
            title: 'Sécurité',
            subtitle: 'Protections appliquées à votre ordinateur.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.shield_outlined),
                title: Text(context.tr('Kill switch')),
                subtitle: Text(
                  context.tr(
                    'Bloque le trafic qui tenterait de sortir en dehors du tunnel VPN.',
                  ),
                ),
                value: controller.killSwitchEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setKillSwitch
                    : null,
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.dns_outlined),
                title: Text(context.tr('Protection DNS')),
                subtitle: Text(
                  context.tr(
                    'Bloque le DNS hors du tunnel sur les ports 53 et 853. Pour couvrir aussi le DNS via HTTPS, activez le kill switch.',
                  ),
                ),
                value: controller.dnsProtectionEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setDnsProtection
                    : null,
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.public_outlined),
                title: Text(context.tr('Protection WebRTC')),
                subtitle: Text(
                  context.tr(
                    PlatformFeatures.isLinux &&
                            controller.splitTunnel.effectiveMode == 'include'
                        ? 'Cette protection ne s’applique pas quand le tunnel fractionné est réglé sur « Seulement via le VPN ». Un site peut alors voir votre adresse IP réelle avec WebRTC.'
                        : 'Bloque l’UDP hors du tunnel VPN. Pour couvrir aussi WebRTC via TCP/TLS, activez le kill switch.',
                  ),
                ),
                value: controller.webRtcProtectionEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setWebRtcProtection
                    : null,
              ),
              if (!controller.canChangeNetworkProtection)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(
                      'Déconnectez le VPN pour modifier ces protections.',
                    ),
                  ),
                ),
              if (controller.securityAppliesAfterDisconnect)
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
                  child: Text(
                    context.tr(
                      'Ce changement s’appliquera après une déconnexion.',
                    ),
                  ),
                ),
              if (controller.securitySettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              const Divider(height: 1),
              _KeepsFocusWhileDisabled(
                child: _AdBlockerSwitch(controller: controller),
              ),
            ],
          ),
          _SplitTunnelPanel(key: _splitTunnelPanelKey, controller: controller),
        ];

        final automaticOnLinux =
            PlatformFeatures.isLinux &&
            controller.protocolPreference == VpnProtocolPreference.automatic;
        final connection = <Widget>[
          _SettingsPanel(
            icon: Icons.sync_outlined,
            title: 'Connexion',
            subtitle: 'Connexion et reconnexion automatiques.',
            edgeToEdge: true,
            children: [
              if (!controller.autoConnectKnown)
                _UnavailableSetting(
                  title: 'Connexion au démarrage',
                  icon: Icons.login_outlined,
                  retry:
                      !controller.isInitialized ||
                          controller.retryingLaunchPreferences
                      ? null
                      : controller.retryLaunchPreferences,
                )
              else
                SwitchListTile(
                  secondary: const Icon(Icons.login_outlined),
                  title: Text(context.tr('Connexion au démarrage')),
                  subtitle: Text(
                    context.tr(
                      'Se connecte automatiquement au dernier emplacement utilisé.',
                    ),
                  ),
                  value: controller.autoConnectOnLaunch,
                  onChanged: controller.setAutoConnectOnLaunch,
                ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.sync_outlined),
                title: Text(context.tr('Reconnexion automatique')),
                // Automatic mode re-evaluates the transport on a new network.
                subtitle: automaticOnLinux
                    ? null
                    : Text(
                        context.tr(
                          'Rétablit le même protocole après une sortie de veille ou un changement de réseau.',
                        ),
                      ),
                value: controller.automaticReconnectEnabled,
                onChanged: controller.setAutomaticReconnect,
              ),
              if (controller.experienceSettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              if (controller.securitySettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
          _ProtocolPanel(controller: controller),
        ];

        final panels = switch (_category) {
          _SettingsCategory.general => general,
          _SettingsCategory.connection => connection,
          _SettingsCategory.privacy => privacy,
          _SettingsCategory.updates => <Widget>[
            WindowsUpdatePanel(
              controller: controller.updates,
              canInstall: controller.canInstallUpdate,
              installationError: controller.updateInstallationError,
              onInstall: controller.installPreparedUpdate,
            ),
          ],
        };
        final wide =
            constraints.maxWidth >= 960 &&
            MediaQuery.textScalerOf(context).scale(14) <= 18;
        final compactCategories =
            constraints.maxWidth < 620 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        String categoryLabel(_SettingsCategory category) =>
            context.tr(switch (category) {
              _SettingsCategory.general => 'Général',
              _SettingsCategory.connection => 'Connexion',
              _SettingsCategory.privacy => 'Sécurité',
              _SettingsCategory.updates => 'Mises à jour',
            });
        IconData categoryIcon(_SettingsCategory category) => switch (category) {
          _SettingsCategory.general => Icons.palette_outlined,
          _SettingsCategory.connection => Icons.sync_outlined,
          _SettingsCategory.privacy => Icons.shield_outlined,
          _SettingsCategory.updates => Icons.system_update_alt,
        };
        final panelList = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (var index = 0; index < panels.length; index++) ...[
              if (index > 0) const SizedBox(height: 20),
              panels[index],
            ],
          ],
        );
        final scrollingPanels = SingleChildScrollView(
          key: ValueKey('settings-content-${_category.name}'),
          padding: const EdgeInsets.only(bottom: 24),
          child: panelList,
        );
        return Padding(
          padding: EdgeInsets.fromLTRB(
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            0,
          ),
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1040),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const _PageHeading(title: 'Réglages'),
                  const SizedBox(height: 20),
                  if (wide)
                    Expanded(
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          SizedBox(
                            width: 208,
                            child: SingleChildScrollView(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  for (final category
                                      in _visibleSettingsCategories)
                                    Padding(
                                      padding: const EdgeInsets.only(bottom: 4),
                                      child: ChoiceChip(
                                        key: ValueKey(
                                          'settings-category-${category.name}',
                                        ),
                                        avatar: Icon(
                                          categoryIcon(category),
                                          size: 18,
                                          color: _category == category
                                              ? Theme.of(context)
                                                    .colorScheme
                                                    .onSecondaryContainer
                                              : Theme.of(
                                                  context,
                                                ).colorScheme.primary,
                                        ),
                                        label: SizedBox(
                                          width: 116,
                                          child: Text(categoryLabel(category)),
                                        ),
                                        showCheckmark: false,
                                        side: BorderSide(
                                          color: _category == category
                                              ? Theme.of(
                                                  context,
                                                ).colorScheme.outlineVariant
                                              : Colors.transparent,
                                        ),
                                        shape: RoundedRectangleBorder(
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                        ),
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 12,
                                          vertical: 10,
                                        ),
                                        backgroundColor: Colors.transparent,
                                        selectedColor: Theme.of(
                                          context,
                                        ).colorScheme.surface,
                                        selected: _category == category,
                                        onSelected: (selected) {
                                          if (selected) {
                                            setState(
                                              () => _category = category,
                                            );
                                          }
                                        },
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          const SizedBox(width: 32),
                          Expanded(child: scrollingPanels),
                        ],
                      ),
                    )
                  else ...[
                    if (compactCategories)
                      Semantics(
                        label: context.tr('Réglages'),
                        child: DropdownButtonFormField<_SettingsCategory>(
                          key: const ValueKey('settings-category-selector'),
                          initialValue: _category,
                          isExpanded: true,
                          itemHeight: null,
                          decoration: const InputDecoration(
                            prefixIcon: Icon(Icons.tune_outlined),
                          ),
                          items: [
                            for (final category in _visibleSettingsCategories)
                              DropdownMenuItem(
                                value: category,
                                child: Text(categoryLabel(category)),
                              ),
                          ],
                          onChanged: (category) {
                            if (category != null) {
                              setState(() => _category = category);
                            }
                          },
                        ),
                      )
                    else
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          for (final category in _visibleSettingsCategories)
                            ChoiceChip(
                              key: ValueKey(
                                'settings-category-${category.name}',
                              ),
                              // A category keeps its emblem when selected.
                              // Material 3 otherwise paints an animated check
                              // and selection scrim over this avatar.
                              showCheckmark: false,
                              avatar: Icon(
                                categoryIcon(category),
                                size: 18,
                                color: _category == category
                                    ? Theme.of(
                                        context,
                                      ).colorScheme.onSecondaryContainer
                                    : Theme.of(context).colorScheme.primary,
                              ),
                              label: Text(categoryLabel(category)),
                              selected: _category == category,
                              onSelected: (selected) {
                                if (selected) {
                                  setState(() => _category = category);
                                }
                              },
                            ),
                        ],
                      ),
                    const SizedBox(height: 16),
                    Expanded(child: scrollingPanels),
                  ],
                ],
              ),
            ),
          ),
        );
      },
    ),
  );
}

class _SettingsPanel extends StatelessWidget {
  const _SettingsPanel({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.children,
    this.edgeToEdge = false,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final List<Widget> children;
  final bool edgeToEdge;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    child: ListTileTheme(
      data: ListTileTheme.of(context).copyWith(
        contentPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 8),
        minVerticalPadding: 10,
        iconColor: Theme.of(context).colorScheme.onSurfaceVariant,
        titleTextStyle: Theme.of(context).textTheme.titleSmall,
        subtitleTextStyle: Theme.of(context).textTheme.bodyMedium?.copyWith(
          color: Theme.of(context).colorScheme.onSurfaceVariant,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.all(22),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: AppTheme.signal.withValues(alpha: 0.18),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(icon, size: 20),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: Theme.of(context).textTheme.titleLarge,
                      ),
                      const SizedBox(height: 6),
                      Text(
                        context.tr(subtitle),
                        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          if (edgeToEdge)
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            )
          else
            Padding(
              padding: const EdgeInsets.all(22),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            ),
        ],
      ),
    ),
  );
}

/// The VPN protocol choice, one tile per protocol with its description.
class _ProtocolPanel extends StatefulWidget {
  const _ProtocolPanel({required this.controller});

  final AppController controller;

  @override
  State<_ProtocolPanel> createState() => _ProtocolPanelState();
}

class _ProtocolPanelState extends State<_ProtocolPanel> {
  @override
  void initState() {
    super.initState();
    // The Stealth mode may have been enabled for this account since its
    // profile was loaded: ask each time the connection settings open, once
    // the current frame is built.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(widget.controller.refreshStealthAvailability());
        // And the AmneziaWG catalog, which may have changed too.
        unawaited(widget.controller.refreshAmneziaWg());
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final enabled = controller.canChangeNetworkProtection;
    final linux = PlatformFeatures.isLinux;
    final stealthOffered = controller.stealthOffered;
    final stealthChosen =
        controller.protocolPreference == VpnProtocolPreference.stealth;
    // Keep Linux choices stable while the service and catalogue load.
    // Availability affects the note under a choice, not its position.
    final stealthShown = linux || stealthOffered || stealthChosen;
    // Only the chosen Stealth preference explains why it cannot be used.
    final stealthNote = stealthChosen
        ? switch (controller.stealthStatus) {
            StealthStatus.engineOutdated =>
              'Une mise à jour de FuzeVPN est nécessaire pour utiliser le mode Stealth.',
            StealthStatus.unavailable || StealthStatus.unsupportedService =>
              'Le mode Stealth n’est pas disponible pour ce compte ou cet appareil.',
            // No engine known: the service did not answer, or has none.
            _ when !linux && !stealthOffered =>
              'Le mode Stealth n’est pas disponible pour ce compte ou cet appareil.',
            _ => null,
          }
        : null;
    final amneziaWgChosen =
        controller.protocolPreference == VpnProtocolPreference.amneziaWg;
    final amneziaWgNote = amneziaWgChosen
        ? switch (controller.amneziaWgStatus) {
            AmneziaWgStatus.engineMissing =>
              'Une mise à jour de FuzeVPN est nécessaire pour utiliser AmneziaWG.',
            AmneziaWgStatus.unavailable =>
              'AmneziaWG n’est pas disponible pour le moment.',
            _ => null,
          }
        : null;
    Widget tile(
      VpnProtocolPreference value,
      String title,
      String description,
    ) => RadioListTile<VpnProtocolPreference>(
      key: ValueKey('protocol-preference-${value.name}'),
      value: value,
      enabled: enabled,
      title: Text(title),
      subtitle: Text(context.tr(description)),
    );
    Widget note(String message) => Padding(
      padding: const EdgeInsets.all(20),
      child: Text(
        context.tr(message),
        style: TextStyle(color: Theme.of(context).colorScheme.error),
      ),
    );
    List<Widget> amneziaWgTiles() => [
      const Divider(height: 1),
      tile(
        VpnProtocolPreference.amneziaWg,
        'AmneziaWG',
        linux
            ? 'Pour les réseaux qui bloquent WireGuard. À choisir seulement si la connexion échoue autrement.'
            : 'Pour les réseaux qui bloquent WireGuard. À choisir seulement si la connexion échoue autrement : le split tunneling n’y est pas disponible.',
      ),
      if (amneziaWgNote != null) note(amneziaWgNote),
    ];
    return _SettingsPanel(
      icon: Icons.tune_outlined,
      title: 'Protocole VPN',
      subtitle: 'Choisissez le moteur VPN utilisé.',
      edgeToEdge: true,
      children: [
        RadioGroup<VpnProtocolPreference>(
          groupValue: controller.protocolSelectionPending
              ? null
              : controller.protocolPreference,
          onChanged: (value) {
            if (value != null) controller.setProtocolPreference(value);
          },
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            // Linux: Automatic, WireGuard, AmneziaWG, OpenVPN, then Stealth,
            // so the panel follows the sequence Automatic tries; OpenVPN is a
            // manual choice. Elsewhere AmneziaWG stays after OpenVPN. Each
            // description says what the choice brings, not how it works.
            children: [
              tile(
                VpnProtocolPreference.automatic,
                context.tr('Automatique'),
                linux
                    ? 'Recommandé. FuzeVPN utilise la connexion la plus rapide et ne change de protocole que si votre réseau la bloque. Vous n’avez rien à régler.'
                    : stealthOffered
                    ? 'Choisit pour vous : WireGuard d’abord, puis OpenVPN, puis Stealth si la connexion reste bloquée.'
                    : 'WireGuard est prioritaire. OpenVPN est essayé une seule fois si WireGuard ne peut pas démarrer.',
              ),
              const Divider(height: 1),
              tile(
                VpnProtocolPreference.wireGuard,
                'WireGuard',
                'Le plus rapide. Connexion quasi instantanée et débits élevés, avec un chiffrement moderne : le bon choix au quotidien, pour le streaming et les jeux.',
              ),
              if (linux) ...amneziaWgTiles(),
              const Divider(height: 1),
              tile(
                VpnProtocolPreference.openVpn,
                'OpenVPN',
                'La valeur sûre. Un protocole éprouvé depuis plus de vingt ans, audité à plusieurs reprises et reconnu pour sa fiabilité.',
              ),
              if (!linux && controller.amneziaWgOffered) ...amneziaWgTiles(),
              if (stealthShown) ...[
                const Divider(height: 1),
                tile(
                  VpnProtocolPreference.stealth,
                  AppLocalizations.of(context).strings.stealthModeName,
                  'En dernier recours, pour les réseaux qui bloquent tous les VPN. Plus lent que les autres protocoles : à utiliser seulement si aucun autre ne se connecte.',
                ),
                if (stealthNote != null) note(stealthNote),
              ],
            ],
          ),
        ),
        if (!enabled)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(
                'Déconnectez-vous avant de modifier le protocole VPN.',
              ),
            ),
          ),
      ],
    );
  }
}

class _SettingsSegmentedControl<T> extends StatelessWidget {
  const _SettingsSegmentedControl({
    required this.segments,
    required this.selected,
    required this.onSelectionChanged,
    this.showSelectedIcon = false,
  });

  final List<ButtonSegment<T>> segments;
  final Set<T> selected;
  final ValueChanged<Set<T>>? onSelectionChanged;

  /// Replaces the selected segment's icon with a check mark.
  final bool showSelectedIcon;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final painter = TextPainter(
        textDirection: Directionality.of(context),
        textScaler: MediaQuery.textScalerOf(context),
        maxLines: 1,
      );
      var segmentWidth = 0.0;
      for (final segment in segments) {
        final label = segment.label;
        painter.text = TextSpan(
          text: label is Text ? label.data ?? '' : '',
          style: Theme.of(context).textTheme.labelLarge,
        );
        painter.layout();
        segmentWidth = math.max(
          segmentWidth,
          painter.width + (segment.icon == null ? 0 : 32) + 40,
        );
      }
      painter.dispose();
      final vertical = constraints.maxWidth < segmentWidth * segments.length;
      // The parent already stretches the control to the available width.
      // Keep expansion off on both axes: a retained horizontal expansion
      // would request infinite height after a switch in a scrolling panel.
      return SegmentedButton<T>(
        showSelectedIcon: showSelectedIcon,
        direction: vertical ? Axis.vertical : Axis.horizontal,
        segments: segments,
        selected: selected,
        onSelectionChanged: onSelectionChanged,
      );
    },
  );
}

/// The account's DNS ad blocker. Unlike the protections above it, the
/// servers apply it within seconds, so it stays editable while connected.
class _AdBlockerSwitch extends StatefulWidget {
  const _AdBlockerSwitch({required this.controller});

  final AppController controller;

  @override
  State<_AdBlockerSwitch> createState() => _AdBlockerSwitchState();
}

class _AdBlockerSwitchState extends State<_AdBlockerSwitch> {
  String? _readFor;

  // Another device may have changed the choice: read it each time the switch
  // appears, once the current frame is built. The account may be verified or
  // replaced later, by this very read included: its own choice is then read.
  void _readForCurrentAccount() {
    final userId = widget.controller.profile?.userId;
    if (userId == _readFor) return;
    _readFor = userId;
    if (userId == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) unawaited(widget.controller.refreshDnsFilter());
    });
  }

  @override
  Widget build(BuildContext context) {
    _readForCurrentAccount();
    final controller = widget.controller;
    final settings = controller.dnsFilter;
    final busy = controller.isLoadingDnsFilter || controller.isSavingDnsFilter;
    final error = controller.dnsFilterErrorMessage;
    final muted = Theme.of(context).textTheme.bodyMedium?.copyWith(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SwitchListTile(
          key: const ValueKey('ad-blocker-enabled'),
          secondary: const Icon(Icons.block_outlined),
          title: Text(context.tr('Bloquer la pub et le pistage')),
          subtitle: Text(
            context.tr(
              'Bloque les domaines de publicité et de pistage connus.',
            ),
          ),
          value: controller.adBlockingShown,
          onChanged: settings == null || busy ? null : controller.setAdBlocking,
        ),
        if (settings != null && !settings.available)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 20, 16),
            child: Text(
              context.tr(
                'Le bloqueur de pub est momentanément indisponible. Votre choix est conservé.',
              ),
              style: muted,
            ),
          ),
        if (error != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 12, 12),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                TextButton(
                  key: const ValueKey('ad-blocker-retry'),
                  onPressed: busy ? null : controller.refreshDnsFilter,
                  child: Text(context.tr('Réessayer')),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

class _SplitTunnelPanel extends StatefulWidget {
  const _SplitTunnelPanel({super.key, required this.controller});

  final AppController controller;

  @override
  State<_SplitTunnelPanel> createState() => _SplitTunnelPanelState();
}

class _SplitTunnelPanelState extends State<_SplitTunnelPanel> {
  final _rangeController = TextEditingController();
  String? _rangeError;

  AppController get _controller => widget.controller;

  @override
  void dispose() {
    _rangeController.dispose();
    super.dispose();
  }

  Future<void> _addRange() async {
    final controller = _controller;
    final draft = _rangeController.text;
    String? error;
    final next = controller.splitTunnel.withAddedRange(
      draft,
      error: (value) => error = value,
    );
    setState(() => _rangeError = error);
    if (next == null) return;
    await controller.setSplitTunnel(next);
    // A write can be skipped, fail or complete after another edit.
    if (mounted &&
        controller == _controller &&
        _rangeController.text == draft &&
        controller.splitTunnelSettingsError == null &&
        controller.splitTunnel.mode == next.mode &&
        controller.splitTunnel.ranges.contains(next.ranges.last)) {
      _rangeController.clear();
    }
  }

  void _forgetRangeError() {
    if (_rangeError != null) setState(() => _rangeError = null);
  }

  @override
  Widget build(BuildContext context) {
    final settings = _controller.splitTunnel;
    final editable = _controller.canChangeNetworkProtection;
    final exclude = settings.mode == SplitTunnelMode.exclude;
    final muted = Theme.of(context).textTheme.bodyMedium?.copyWith(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
      height: 1.4,
    );
    void save(SplitTunnelSettings next) {
      _forgetRangeError();
      _controller.setSplitTunnel(next);
    }

    return _SettingsPanel(
      icon: Icons.call_split_outlined,
      title: 'Tunnel fractionné',
      subtitle: 'Choisissez les adresses qui passent par le VPN ou en dehors.',
      edgeToEdge: true,
      children: [
        SwitchListTile(
          key: const ValueKey('split-tunnel-enabled'),
          secondary: const Icon(Icons.call_split_outlined),
          title: Text(context.tr('Activer le tunnel fractionné')),
          subtitle: settings.enabled
              ? null
              : Text(context.tr('Désactivé, tout le trafic passe par le VPN.')),
          value: settings.enabled,
          onChanged: editable
              ? (value) => save(settings.copyWith(enabled: value))
              : null,
        ),
        if (settings.enabled) ...[
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 16, 22, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _SettingsSegmentedControl<SplitTunnelMode>(
                  segments: [
                    ButtonSegment(
                      value: SplitTunnelMode.exclude,
                      label: Text(context.tr('Exclure du VPN')),
                    ),
                    ButtonSegment(
                      value: SplitTunnelMode.include,
                      label: Text(context.tr('Seulement via le VPN')),
                    ),
                  ],
                  selected: {settings.mode},
                  onSelectionChanged: editable
                      ? (value) => save(settings.copyWith(mode: value.first))
                      : null,
                ),
                const SizedBox(height: 12),
                Text(
                  context.tr(
                    exclude
                        ? 'Tout passe par le VPN, sauf les adresses de la liste.'
                        : 'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle.',
                  ),
                  style: muted,
                ),
              ],
            ),
          ),
          if (exclude) ...[
            const Divider(height: 1),
            SwitchListTile(
              key: const ValueKey('split-tunnel-lan'),
              secondary: const Icon(Icons.lan_outlined),
              title: Text(context.tr('Accès au réseau local')),
              subtitle: Text(
                context.tr(
                  'Imprimantes, NAS et appareils de la maison restent joignables hors du VPN.',
                ),
              ),
              value: settings.allowLocalNetwork,
              onChanged: editable
                  ? (value) => save(settings.copyWith(allowLocalNetwork: value))
                  : null,
            ),
          ],
          const Divider(height: 1),
          if (settings.ranges.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 16, 22, 4),
              child: Text(
                context.tr(
                  exclude
                      ? 'Aucune adresse exclue pour l’instant.'
                      : 'Ajoutez au moins une adresse : sinon, tout le trafic passe par le VPN.',
                ),
                style: muted,
              ),
            )
          else
            for (final range in settings.ranges)
              ListTile(
                key: ValueKey('split-tunnel-range-${range.cidr}'),
                leading: const Icon(Icons.router_outlined),
                title: Text(range.toString(), textDirection: TextDirection.ltr),
                // While locked, the list is shown without any edit control.
                trailing: editable
                    ? IconButton(
                        tooltip: context.tr('Retirer'),
                        icon: const Icon(Icons.close),
                        onPressed: () => save(settings.withoutRange(range)),
                      )
                    : null,
              ),
          if (editable)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 12, 22, 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: TextField(
                      key: const ValueKey('split-tunnel-range-field'),
                      controller: _rangeController,
                      textDirection: TextDirection.ltr,
                      decoration: InputDecoration(
                        labelText: context.tr('Adresse IP ou plage CIDR'),
                        hintText: '192.168.1.0/24',
                        errorText: _rangeError == null
                            ? null
                            : context.tr(_rangeError!),
                        errorMaxLines: 3,
                      ),
                      onChanged: (_) => _forgetRangeError(),
                      // Unlike onSubmitted, leaves the focus in the field for
                      // the next range.
                      onEditingComplete: _addRange,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: FilledButton.tonal(
                      key: const ValueKey('split-tunnel-add'),
                      onPressed: _addRange,
                      child: Text(context.tr('Ajouter')),
                    ),
                  ),
                ],
              ),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 8, 22, 16),
            child: Text(
              context.tr(
                exclude
                    ? 'Le DNS passe toujours par le VPN. Avec le kill switch, ces exceptions restent actives si le VPN se coupe.'
                    : 'Le DNS passe toujours par le VPN. Avec le kill switch, les adresses de la liste restent bloquées si le VPN se coupe.',
              ),
              style: muted,
            ),
          ),
        ],
        if (!editable)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(
                'Déconnectez le VPN pour modifier le tunnel fractionné.',
              ),
            ),
          ),
        if (_controller.splitTunnelAppliesAfterDisconnect)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
            child: Text(
              context.tr('Ce changement s’appliquera après une déconnexion.'),
            ),
          ),
        if (_controller.splitTunnelSettingsError case final error?)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(error),
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          ),
      ],
    );
  }
}
