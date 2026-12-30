// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _ConnectionPage extends StatelessWidget {
  const _ConnectionPage({super.key, required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
    final state = controller.runtimeVerificationPending
        ? _ConnectionState(
            label: context.tr('État VPN inconnu'),
            description: context.tr(
              'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.',
            ),
            icon: Icons.help_outline,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          )
        : subscriptionRequired
        ? _ConnectionState(
            label: context.tr(controller.shownRefusal!.title),
            description: controller.shownRefusal!.localizedMessage(context.tr),
            icon: Icons.workspace_premium_outlined,
            color: AppTheme.warningFor(context),
          )
        : _showsLiveConnectionState(controller)
        ? _connectionState(
            // The service announces it: nothing runs in this window.
            controller.connectionPreparedElsewhere
                ? VpnStatus.preparing
                : controller.vpnStatus,
            context,
          )
        : _ConnectionState(
            label: context.tr('Vérification de la protection…'),
            description: context.tr(
              'FuzeVPN vérifie le tunnel et le kill switch avant d’afficher votre état réseau.',
            ),
            icon: Icons.shield_outlined,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          );
    return _PageLayout(
      title: 'Connexion VPN',
      subtitle:
          controller.isInitialized &&
              !subscriptionRequired &&
              controller.vpnStatus == VpnStatus.disconnected &&
              // Linux: a connection prepared elsewhere, or a change of server,
              // leaves nothing to choose until it ends.
              !(PlatformFeatures.isLinux &&
                  controller.requiresExplicitDisconnect)
          ? 'Choisissez un emplacement et activez le VPN.'
          : null,
      maxWidth: 1040,
      centerContent: true,
      child: Column(
        children: [
          _ConnectionHero(
            controller: controller,
            state: state,
            // Another account's protection can only be released, once its
            // owner is away: the button then says Disconnect.
            enabled:
                controller.isInitialized &&
                (!controller.runtimeOwnedByAnotherUser ||
                    controller.runtimeOwnerAway),
          ),
          if (controller.isLocationMigrationActive ||
              controller.isLocationMigrationPaused ||
              controller.moveAwaitsConnection ||
              controller.locationMigrationError != null) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: controller.isLocationMigrationPaused
                  ? Icons.pause_circle_outline
                  : controller.isLocationMigrationActive
                  ? Icons.sync_outlined
                  : Icons.info_outline,
              title: controller.isLocationMigrationActive
                  ? 'Changement de serveur…'
                  : 'Changement de serveur',
              message:
                  controller.localizeMigrationNotice(context.tr) ??
                  context.tr('Le changement de serveur est en cours.'),
              messageLocalized: true,
              detail:
                  controller.migrationReconnectPending &&
                      !controller.isLocationMigrationPaused
                  ? context.tr('Reconnexion automatique')
                  : null,
              actionLabel: controller.canRefreshMigration
                  ? 'Actualiser le suivi'
                  : null,
              onAction:
                  controller.canRefreshMigration &&
                      !controller.migrationRetryPending &&
                      !controller.isPollingLocationMigration &&
                      !controller.isConnectionBusy
                  ? controller.pollLocationMigrationNow
                  : null,
            ),
            if (controller.migrationReconnectPending &&
                !controller.isConnectionBusy)
              TextButton.icon(
                key: const ValueKey('cancel-migration-reconnect'),
                icon: const Icon(Icons.cancel_outlined),
                onPressed: controller.cancelMigrationReconnect,
                label: Text(context.tr('Annuler la reconnexion')),
              ),
          ],
          if (controller.shownRefusal != null &&
              !subscriptionRequired &&
              // Nothing can be done about it while another account uses the
              // VPN, which is said instead.
              !(PlatformFeatures.isLinux &&
                  controller.runtimeOwnedByAnotherUser)) ...[
            const SizedBox(height: 12),
            if (controller.shownRefusal!.refusal?.deadline != null)
              _WaitingRefusalCard(
                controller: controller,
                issue: controller.shownRefusal!,
              )
            else
              _DeviceEnrollmentIssueCard(
                controller: controller,
                issue: controller.shownRefusal!,
              ),
            // The card gives the reason only: what still gets through is said
            // beside it.
            if (controller.incompleteProtectionNotice case final notice?
                when PlatformFeatures.isLinux) ...[
              const SizedBox(height: 12),
              _NoticeCard(
                icon: Icons.shield_outlined,
                title: 'À vérifier',
                message: notice,
              ),
            ],
          ] else if (!subscriptionRequired &&
              controller.errorMessage != null) ...[
            // The card above already gives the reason of a server change, and
            // the state above the connection prepared elsewhere.
            if (!controller.migrationShowsConnectionError &&
                !controller.connectionPreparedElsewhere &&
                !(controller.isLocationMigrationPaused &&
                    _isConnectionProgressMessage(controller))) ...[
              const SizedBox(height: 12),
              _NoticeCard(
                icon: _isConnectionProgressMessage(controller)
                    ? Icons.info_outline
                    : Icons.error_outline,
                title: _isConnectionProgressMessage(controller)
                    ? 'Information'
                    : 'À vérifier',
                message:
                    _isConnectionProgressMessage(controller) &&
                        controller.vpnStatus == VpnStatus.blocked
                    ? 'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.'
                    : controller.runtimeVerificationPending &&
                          controller.runtimeVerificationWindowsError != null
                    ? '${context.tr(controller.errorMessage!)}\n${context.tr('Code Windows : {code}').replaceAll('{code}', controller.runtimeVerificationWindowsError.toString())}'
                    : controller.errorMessage!,
                actionLabel: _isConnectionProgressMessage(controller)
                    ? null
                    : _helpLabel,
                onAction: _isConnectionProgressMessage(controller)
                    ? null
                    : () => controller.selectSection(AppSection.help),
              ),
            ],
          ],
          if (_retriesUnderKillSwitch(controller))
            TextButton.icon(
              key: const ValueKey('retry-under-kill-switch'),
              icon: const Icon(Icons.refresh),
              onPressed: controller.retryConnection,
              label: Text(context.tr('Réessayer')),
            ),
          if (controller.savedSettingsNotice case final notice?
              when controller.isInitialized) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.shield_outlined,
              title: 'À vérifier',
              message: notice,
              actionLabel: 'Réglages',
              onAction: () => controller.selectSection(AppSection.settings),
            ),
          ],
        ],
      ),
    );
  }
}

// The startup resume under a retained kill switch runs before the controller
// is initialized: its real state is shown, with the stop it can be given,
// rather than a verification notice nothing can act on.
bool _showsLiveConnectionState(AppController controller) =>
    controller.isInitialized ||
    controller.isConnectionCommandRunning ||
    controller.isStoppingVpn;

bool _showsSubscriptionRequiredHero(AppController controller) =>
    controller.isInitialized &&
    !controller.runtimeVerificationPending &&
    !controller.runtimeOwnedByAnotherUser &&
    !controller.requiresExplicitDisconnect &&
    !controller.isConnectionBusy &&
    controller.shownRefusal?.kind ==
        DeviceEnrollmentIssueKind.subscriptionRequired;

// Under a retained kill switch the main button only disconnects. This one
// offers the same connection again, the traffic blocked until the tunnel is
// up: after a service restart that keeps no OpenVPN tunnel, or a failed
// connection from the command line. On Linux the state alone decides, never
// the reason shown with it, and the service also keeps the other protections
// of a connection made without the kill switch.
bool _retriesUnderKillSwitch(AppController controller) {
  if (!controller.canRetryConnection) return false;
  final issue = controller.shownRefusal;
  if (PlatformFeatures.isLinux) {
    return controller.retainsBlockingProtection &&
        !_DeviceEnrollmentIssueCard.retries(issue?.kind);
  }
  return controller.vpnStatus == VpnStatus.blocked &&
      issue == null &&
      controller.errorMessage != null &&
      !_isConnectionProgressMessage(controller);
}

// These legacy controller messages describe pending work, not a failed action.
// Do not infer this from `blocked`: an actual failure can also retain protection.
bool _isConnectionProgressMessage(AppController controller) => const {
  'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.',
  'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.',
  'Changement de serveur en cours…',
  'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.',
}.contains(controller.errorMessage);

enum _ConnectionAction {
  retryRuntime,
  cancel,
  disconnect,
  account,
  retryAccount,
  connect,
}

_ConnectionAction _connectionAction(AppController controller) {
  if (controller.runtimeVerificationPending) {
    return _ConnectionAction.retryRuntime;
  }
  if (controller.canCancelConnection &&
      !controller.requiresExplicitDisconnect &&
      (controller.vpnStatus == VpnStatus.preparing ||
          controller.vpnStatus == VpnStatus.connecting)) {
    return _ConnectionAction.cancel;
  }
  if (_showsSubscriptionRequiredHero(controller)) {
    return _ConnectionAction.account;
  }
  if (controller.canCancelConnection ||
      controller.requiresExplicitDisconnect ||
      controller.runtimeOwnerAway) {
    return _ConnectionAction.disconnect;
  }
  if (controller.savedSessionVerificationPending) {
    return _ConnectionAction.retryAccount;
  }
  return _ConnectionAction.connect;
}

class _ConnectionHero extends StatefulWidget {
  const _ConnectionHero({
    required this.controller,
    required this.state,
    required this.enabled,
  });

  final AppController controller;
  final _ConnectionState state;
  final bool enabled;

  @override
  State<_ConnectionHero> createState() => _ConnectionHeroState();
}

class _ConnectionHeroState extends State<_ConnectionHero> {
  // The main button is replaced when its meaning changes and moves when a
  // notice appears: the keyboard focus follows it.
  final _primaryFocus = FocusNode();
  AppController get controller => widget.controller;
  _ConnectionState get state => widget.state;
  bool get enabled => widget.enabled;

  @override
  void dispose() {
    _primaryFocus.dispose();
    super.dispose();
  }

  // Enter held down on Connect must not go on to press Disconnect.
  static KeyEventResult _ignoreRepeatedActivation(
    FocusNode node,
    KeyEvent event,
  ) =>
      event is KeyRepeatEvent &&
          const [
            LogicalKeyboardKey.enter,
            LogicalKeyboardKey.numpadEnter,
            LogicalKeyboardKey.space,
          ].contains(event.logicalKey)
      ? KeyEventResult.handled
      : KeyEventResult.ignored;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final theme = Theme.of(context);
      final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
      final wide = constraints.maxWidth >= 700 * math.max(1, textScale);
      final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
      final hasNotice =
          controller.isLocationMigrationActive ||
          controller.locationMigrationError != null ||
          (controller.shownRefusal != null && !subscriptionRequired) ||
          (controller.errorMessage != null && !subscriptionRequired) ||
          controller.savedSettingsNotice != null;
      final panelPadding = wide && !hasNotice ? 28.0 : 20.0;
      // This panel has a fixed dark surface in both themes. Its status colors
      // therefore follow the dark palette independently of the app theme.
      final statusColor = !_showsLiveConnectionState(controller)
          ? const Color(0xFFB8C4CC)
          : subscriptionRequired
          ? const Color(0xFFFFBE70)
          : switch (controller.vpnStatus) {
              VpnStatus.connected => const Color(0xFF66D9AA),
              VpnStatus.blocked => const Color(0xFFFFBE70),
              VpnStatus.error => const Color(0xFFFF8C85),
              _ => AppTheme.ivory,
            };
      final status = Semantics(
        liveRegion: true,
        excludeSemantics: true,
        label:
            '${context.tr('État VPN : {status}').replaceAll('{status}', state.label)}\n${state.description}',
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(state.icon, color: statusColor, size: 18),
                const SizedBox(width: 9),
                Expanded(
                  child: Text(
                    context.tr('État du tunnel'),
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: AppTheme.ivory.withValues(alpha: 0.76),
                      letterSpacing: AppTheme.tracking(context, 0.5),
                    ),
                  ),
                ),
              ],
            ),
            SizedBox(height: hasNotice ? 10 : 16),
            Text(
              state.label,
              style: theme.textTheme.headlineLarge?.copyWith(
                color: statusColor,
                fontSize: hasNotice ? 30 : (wide ? 38 : 32),
                fontWeight: FontWeight.w800,
                height: AppTheme.headingHeight(context, 1.08),
                letterSpacing: AppTheme.tracking(context, -1.1),
              ),
            ),
            SizedBox(height: hasNotice ? 8 : 12),
            Text(
              state.description,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: AppTheme.ivory.withValues(alpha: 0.8),
                height: 1.5,
              ),
            ),
          ],
        ),
      );
      // The button stops the running command. While it is still preparing
      // or connecting with nothing armed, that only cancels it; in any other
      // case (a location change that begins by disconnecting, a renewal of a
      // tunnel that is up, a retained protection) it disconnects.
      final intent = _connectionAction(controller);
      // Replacing the gesture recognizer cancels any pointer still down
      // when the button changes meaning.
      final button = KeyedSubtree(
        key: ValueKey(intent),
        child: FilledButton.icon(
          key: const ValueKey('connection-primary-action'),
          focusNode: _primaryFocus,
          style: FilledButton.styleFrom(
            backgroundColor: AppTheme.signal,
            foregroundColor: AppTheme.brand,
            disabledBackgroundColor: AppTheme.signal.withValues(alpha: 0.22),
            disabledForegroundColor: AppTheme.ivory.withValues(alpha: 0.58),
            minimumSize: const Size(0, 48),
            padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
            textStyle: theme.textTheme.labelLarge?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          // A running connection, reconnection or renewal can always be
          // stopped, also before the controller is initialized. Any other busy
          // cause (a disconnect in progress included) keeps the button off.
          onPressed:
              controller.canCancelConnection ||
                  (enabled && !controller.isConnectionBusy)
              ? () => _requestConnection(context, controller, intent)
              : null,
          icon: Icon(switch (intent) {
            _ConnectionAction.retryRuntime ||
            _ConnectionAction.retryAccount => Icons.refresh,
            _ConnectionAction.cancel => Icons.close,
            _ConnectionAction.account => Icons.account_circle_outlined,
            _ConnectionAction.disconnect => Icons.lock_open_outlined,
            _ConnectionAction.connect => Icons.power_settings_new,
          }),
          label: Text(
            context.tr(switch (intent) {
              _ConnectionAction.retryRuntime ||
              _ConnectionAction.retryAccount => 'Réessayer',
              _ConnectionAction.cancel => 'Annuler',
              _ConnectionAction.account => 'Mon compte',
              _ConnectionAction.disconnect => 'Déconnecter',
              _ConnectionAction.connect => 'Connexion rapide',
            }),
            textAlign: TextAlign.center,
          ),
        ),
      );
      final action = Focus(
        canRequestFocus: false,
        onKeyEvent: _ignoreRepeatedActivation,
        child: _KeepsFocusWhileDisabled(child: button),
      );
      // The runtime state is unknown: retrying stays passive, and this is
      // the explicit stop of whatever may still be running or blocking.
      final forceDisconnect =
          controller.runtimeVerificationPending && controller.canDisconnectVpn
          ? OutlinedButton.icon(
              key: const ValueKey('connection-force-disconnect'),
              style: OutlinedButton.styleFrom(
                foregroundColor: AppTheme.ivory,
                side: BorderSide(color: AppTheme.ivory.withValues(alpha: 0.6)),
                minimumSize: const Size(0, 48),
                padding: const EdgeInsets.symmetric(
                  horizontal: 22,
                  vertical: 15,
                ),
                textStyle: theme.textTheme.labelLarge?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              onPressed: () => controller.disconnectVpn(),
              icon: const Icon(Icons.lock_open_outlined),
              label: Text(
                context.tr('Déconnecter'),
                textAlign: TextAlign.center,
              ),
            )
          : null;
      return Container(
        key: const ValueKey('connection-control-panel'),
        decoration: BoxDecoration(
          color: theme.colorScheme.surface,
          border: Border.all(color: theme.dividerColor),
          borderRadius: BorderRadius.circular(10),
        ),
        clipBehavior: Clip.antiAlias,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              color: AppTheme.network,
              padding: EdgeInsets.all(panelPadding),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: hasNotice && wide
                        ? status
                        : Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              status,
                              const SizedBox(height: 24),
                              Align(
                                alignment: AlignmentDirectional.centerStart,
                                child: forceDisconnect == null
                                    ? action
                                    : Wrap(
                                        spacing: 12,
                                        runSpacing: 10,
                                        children: [action, forceDisconnect],
                                      ),
                              ),
                            ],
                          ),
                  ),
                  if (hasNotice && wide) ...[
                    const SizedBox(width: 24),
                    SizedBox(
                      width: 194,
                      child: forceDisconnect == null
                          ? action
                          : Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                action,
                                const SizedBox(height: 10),
                                forceDisconnect,
                              ],
                            ),
                    ),
                  ] else if (wide) ...[
                    const SizedBox(width: 28),
                    _TunnelIllustration(
                      icon: state.icon,
                      statusColor: statusColor,
                    ),
                  ],
                ],
              ),
            ),
            // External tunnels may have neither a start time nor a known
            // location. Replace the timer, counters and pending read together.
            _ConnectionSummary(
              key: ValueKey((
                controller.tunnelRevision,
                controller.activeProtocol,
                controller.connectedAt,
                controller.vpnStatus == VpnStatus.connected,
              )),
              controller: controller,
              enabled: enabled,
            ),
          ],
        ),
      );
    },
  );
}

// Abstract network geometry, never a map or a claim about a live endpoint.
// Keeping it static also respects reduced motion and widget-test settling.
class _TunnelIllustration extends StatelessWidget {
  const _TunnelIllustration({required this.icon, required this.statusColor});

  final IconData icon;
  final Color statusColor;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: SizedBox(
      width: 240,
      height: 220,
      child: Stack(
        alignment: Alignment.center,
        children: [
          const Positioned.fill(
            child: CustomPaint(painter: _TunnelNetworkPainter()),
          ),
          Container(
            width: 96,
            height: 112,
            decoration: BoxDecoration(
              color: AppTheme.network,
              border: Border.all(color: AppTheme.ivory.withValues(alpha: 0.2)),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: statusColor, size: 48),
          ),
        ],
      ),
    ),
  );
}

class _TunnelNetworkPainter extends CustomPainter {
  const _TunnelNetworkPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final line = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.11)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1;
    final orbit = Rect.fromCenter(
      center: center,
      width: size.width * 0.89,
      height: size.height * 0.86,
    );
    canvas.drawOval(orbit, line);
    canvas.drawOval(orbit.deflate(25), line);
    final nodes = [
      Offset(size.width * 0.12, size.height * 0.27),
      Offset(size.width * 0.84, size.height * 0.18),
      Offset(size.width * 0.91, size.height * 0.69),
      Offset(size.width * 0.19, size.height * 0.83),
    ];
    for (final node in nodes) {
      canvas.drawLine(node, center, line);
      canvas.drawCircle(node, 9, Paint()..color = AppTheme.network);
      canvas.drawCircle(node, 9, line);
      canvas.drawCircle(
        node,
        3,
        Paint()..color = AppTheme.signal.withValues(alpha: 0.78),
      );
    }
    final crosshair = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.2)
      ..strokeWidth = 1;
    for (final point in [
      Offset(size.width * 0.5, 8),
      Offset(size.width * 0.5, size.height - 8),
    ]) {
      canvas.drawLine(point.translate(-4, 0), point.translate(4, 0), crosshair);
      canvas.drawLine(point.translate(0, -4), point.translate(0, 4), crosshair);
    }
  }

  @override
  bool shouldRepaint(_TunnelNetworkPainter oldDelegate) => false;
}

/// Counts the seconds while the window can be seen. Hidden in the notification
/// area, the interface does not wake up for values that nobody reads; they
/// are read again as soon as the window comes back.
class _VisibleSeconds {
  _VisibleSeconds(this._onSecond) {
    _lifecycle = AppLifecycleListener(
      onHide: () => _timer?.cancel(),
      onShow: () {
        _onSecond(1);
        _count(1);
      },
    );
    if (SchedulerBinding.instance.framesEnabled) _count(0);
  }

  final void Function(int second) _onSecond;
  late final AppLifecycleListener _lifecycle;
  Timer? _timer;

  void _count(int start) {
    _timer?.cancel();
    _timer = Timer.periodic(
      const Duration(seconds: 1),
      (timer) => _onSecond(start + timer.tick),
    );
  }

  void dispose() {
    _lifecycle.dispose();
    _timer?.cancel();
  }
}

/// The card of a refusal that announces a wait. It counts the wait down, and
/// leaves with it.
class _WaitingRefusalCard extends StatefulWidget {
  const _WaitingRefusalCard({required this.controller, required this.issue});

  final AppController controller;
  final DeviceEnrollmentIssue issue;

  @override
  State<_WaitingRefusalCard> createState() => _WaitingRefusalCardState();
}

class _WaitingRefusalCardState extends State<_WaitingRefusalCard> {
  late final _VisibleSeconds _seconds;

  @override
  void initState() {
    super.initState();
    _seconds = _VisibleSeconds((_) {
      setState(() {});
      widget.controller.forgetEndedRefusal();
    });
  }

  @override
  void dispose() {
    _seconds.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => _DeviceEnrollmentIssueCard(
    controller: widget.controller,
    issue: widget.issue,
  );
}

class _ConnectionSummary extends StatefulWidget {
  const _ConnectionSummary({
    super.key,
    required this.controller,
    required this.enabled,
  });

  final AppController controller;
  final bool enabled;

  @override
  State<_ConnectionSummary> createState() => _ConnectionSummaryState();
}

class _ConnectionSummaryState extends State<_ConnectionSummary> {
  _VisibleSeconds? _seconds;
  TrafficStatistics? _traffic;
  bool _trafficReading = false;

  @override
  void initState() {
    super.initState();
    // The summary's key changes on connection and disconnection. Leave no
    // periodic timer running while there is no tunnel to sample.
    if (widget.controller.vpnStatus != VpnStatus.connected) return;
    _seconds = _VisibleSeconds((second) {
      // Counters are read every 2 seconds, only while this page shows a
      // connected tunnel. The connection time counts in _ConnectionDuration:
      // building this summary again lays out and draws the whole page.
      if (second.isOdd) unawaited(_refreshTraffic());
    });
  }

  // What the page shows of the counters, null when it shows none.
  ({String received, String sent})? _trafficLabels(TrafficStatistics? traffic) {
    if (traffic == null) return null;
    final locale = Localizations.localeOf(context);
    return (
      received: formatByteCount(traffic.received, locale, context.tr),
      sent: formatByteCount(traffic.sent, locale, context.tr),
    );
  }

  Future<void> _refreshTraffic() async {
    final controller = widget.controller;
    final revision = controller.tunnelRevision;
    if (_trafficReading || controller.vpnStatus != VpnStatus.connected) {
      return;
    }
    _trafficReading = true;
    try {
      final traffic = await controller.trafficStatistics();
      if (!mounted ||
          controller.tunnelRevision != revision ||
          controller.vpnStatus != VpnStatus.connected) {
        return;
      }
      // Avoid formatting unchanged samples. Different counts can also round
      // to the same labels, but keep the latest values for a locale change.
      if (traffic == _traffic) return;
      if (_trafficLabels(traffic) == _trafficLabels(_traffic)) {
        _traffic = traffic;
        return;
      }
      setState(() => _traffic = traffic);
    } finally {
      _trafficReading = false;
    }
  }

  @override
  void dispose() {
    _seconds?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final connected = controller.vpnStatus == VpnStatus.connected;
    final location = connected
        ? controller.tunnelLocation
        : controller.selectedLocation;
    final stealthName = AppLocalizations.of(context).strings.stealthModeName;
    final protocol = connected
        ? controller.stealthActive
              ? stealthName
              : controller.amneziaWgActive
              ? 'AmneziaWG'
              : controller.tunnelTransportUnknown
              ? context.tr('Indéterminé')
              : (controller.activeProtocol ?? controller.vpnProtocol) ==
                    VpnProtocol.openVpn
              ? 'OpenVPN'
              : 'WireGuard'
        : switch (controller.protocolPreference) {
            VpnProtocolPreference.automatic => context.tr('Automatique'),
            VpnProtocolPreference.openVpn => 'OpenVPN',
            VpnProtocolPreference.wireGuard => 'WireGuard',
            VpnProtocolPreference.stealth => stealthName,
            VpnProtocolPreference.amneziaWg => 'AmneziaWG',
          };
    final traffic = connected ? _trafficLabels(_traffic) : null;
    final locationInfo = Row(
      children: [
        Container(
          width: 52,
          height: 52,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            color: colors.surfaceContainerHighest.withValues(alpha: 0.42),
            border: Border.all(color: theme.dividerColor),
            borderRadius: BorderRadius.circular(8),
          ),
          child: location != null
              ? _CountryFlag(
                  countryCode: location.countryCode,
                  width: 34,
                  height: 23,
                )
              : Icon(
                  Icons.location_on_outlined,
                  color: colors.onSurfaceVariant,
                ),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                context.tr('Emplacement sélectionné'),
                style: theme.textTheme.labelMedium?.copyWith(
                  color: colors.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 5),
              Text(
                location?.displayName ??
                    context.tr(
                      connected
                          ? 'Emplacement du tunnel non confirmé'
                          : 'Aucun emplacement disponible',
                    ),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                  fontSize: 19,
                  letterSpacing: AppTheme.tracking(context, -0.25),
                ),
              ),
            ],
          ),
        ),
      ],
    );
    final chooseLocation = OutlinedButton.icon(
      key: const ValueKey('connection-location-action'),
      onPressed: widget.enabled
          ? () => controller.selectSection(AppSection.locations)
          : null,
      icon: const Icon(Icons.swap_horiz, size: 19),
      label: Text(
        context.tr('Choisir un emplacement'),
        textAlign: TextAlign.center,
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
              final wide = constraints.maxWidth >= 620 * math.max(1, textScale);
              return wide
                  ? Row(
                      children: [
                        Expanded(child: locationInfo),
                        const SizedBox(width: 24),
                        SizedBox(width: 236, child: chooseLocation),
                      ],
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        locationInfo,
                        const SizedBox(height: 16),
                        chooseLocation,
                      ],
                    );
            },
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
          decoration: BoxDecoration(
            color: colors.surfaceContainerHighest.withValues(alpha: 0.22),
            border: Border(top: BorderSide(color: theme.dividerColor)),
          ),
          child: Wrap(
            spacing: 28,
            runSpacing: 10,
            children: [
              _ConnectionDetail(
                icon: Icons.vpn_key_outlined,
                label: context.tr('Protocole VPN'),
                value: protocol,
              ),
              if (connected && controller.connectedAt != null)
                _ConnectionDuration(controller: controller),
              if (traffic != null) ...[
                _ConnectionDetail(
                  key: const ValueKey('connection-traffic-received'),
                  icon: Icons.arrow_downward_rounded,
                  label: context.tr('Reçu'),
                  value: traffic.received,
                ),
                _ConnectionDetail(
                  key: const ValueKey('connection-traffic-sent'),
                  icon: Icons.arrow_upward_rounded,
                  label: context.tr('Envoyé'),
                  value: traffic.sent,
                ),
              ],
            ],
          ),
        ),
      ],
    );
  }
}

// The connection time is the only part of the page that changes while
// nothing happens. It counts here, keeps the place of its value and paints in
// a layer of its own: a new second draws these few characters again instead
// of the whole page, which matters when the interface is rendered in software
// (a virtual machine without 3D acceleration).
class _ConnectionDuration extends StatefulWidget {
  const _ConnectionDuration({required this.controller});

  final AppController controller;

  @override
  State<_ConnectionDuration> createState() => _ConnectionDurationState();
}

class _ConnectionDurationState extends State<_ConnectionDuration> {
  late final _VisibleSeconds _seconds;
  late final ValueNotifier<String> _value = ValueNotifier(_read());

  String _read() => _formatDuration(widget.controller.connectedDuration);

  @override
  void initState() {
    super.initState();
    _seconds = _VisibleSeconds((_) {
      final value = _read();
      // A longer value (the hours appear) needs a larger place.
      if (value.length != _value.value.length) setState(() {});
      _value.value = value;
    });
  }

  @override
  void dispose() {
    _seconds.dispose();
    _value.dispose();
    super.dispose();
  }

  Widget _line(BuildContext context, String value) => _ConnectionDetail(
    icon: Icons.schedule_outlined,
    label: context.tr('Durée de connexion'),
    value: value,
    tabularFigures: true,
  );

  @override
  Widget build(BuildContext context) => Stack(
    children: [
      // Laid out and never shown. Its digits all have the same width, so it
      // has the size of every value of that length: the line shown above it
      // keeps that size whatever the time.
      IndexedStack(
        index: null,
        children: [
          _line(context, _value.value.replaceAll(RegExp('[0-9]'), '0')),
        ],
      ),
      Positioned.fill(
        child: _OwnLayer(
          child: ValueListenableBuilder<String>(
            valueListenable: _value,
            builder: (context, value, _) => _line(context, value),
          ),
        ),
      ),
    ],
  );
}

class _ConnectionDetail extends StatelessWidget {
  const _ConnectionDetail({
    super.key,
    required this.icon,
    required this.label,
    required this.value,
    this.tabularFigures = false,
  });

  final IconData icon;
  final String label;
  final String value;
  final bool tabularFigures;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(
        icon,
        size: 17,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
      const SizedBox(width: 8),
      Flexible(
        child: Text(
          context
              .tr('{label} : {value}')
              .replaceAll('{label}', label)
              .replaceAll('{value}', value),
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
            color: Theme.of(context).colorScheme.onSurfaceVariant,
            fontFeatures: tabularFigures
                ? const [FontFeature.tabularFigures()]
                : null,
          ),
        ),
      ),
    ],
  );
}
