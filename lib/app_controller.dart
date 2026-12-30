// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' show Random, min;

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'brand_config.dart';
import 'core/account_session.dart';
import 'core/amneziawg_models.dart';
import 'core/api_client.dart';
import 'core/automatic_network.dart';
import 'core/browser_auth.dart';
import 'core/browser_sign_in.dart';
import 'core/connection_state_machine.dart';
import 'core/connectivity_probe.dart';
import 'core/daemon_channel.dart';
import 'core/diagnostic_checks.dart';
import 'core/diagnostic_log.dart';
import 'core/diagnostics_bridge.dart';
import 'core/diagnostics_controller.dart';
import 'core/diagnostics_file_store.dart';
import 'core/diagnostics_models.dart';
import 'core/diagnostics_support.dart';
import 'core/dns_filter.dart';
import 'core/dns_filter_controller.dart';
import 'core/experience_preferences.dart';
import 'core/external_browser.dart';
import 'core/local_diagnostic_trace.dart';
import 'core/location_directory.dart';
import 'core/migration_polling.dart';
import 'core/models.dart';
import 'core/native_protection.dart';
import 'core/openvpn_bridge.dart';
import 'core/platform_features.dart';
import 'core/reconnect_schedule.dart';
import 'core/refusal.dart';
import 'core/secure_store.dart';
import 'core/service_event_timeline.dart';
import 'core/service_status.dart';
import 'core/session_renewal.dart';
import 'core/split_tunnel.dart';
import 'core/traffic_statistics.dart';
import 'core/transport_policy.dart';
import 'core/tunnel_bridge.dart';
import 'core/wireguard_bridge.dart';
import 'core/window_bridge.dart';
import 'core/windows_update_controller.dart';
import 'core/windows_update_bridge.dart';
import 'l10n/app_localizations.dart';

export 'core/browser_sign_in.dart' show BrowserSignInStatus;
export 'core/diagnostic_checks.dart' show DiagnosticCheckView;

part 'amneziawg_connection.dart';
part 'app_startup.dart';
part 'automatic_connection.dart';
part 'automatic_recovery.dart';
part 'connection_settings.dart';
part 'device_city.dart';
part 'diagnostic_integration.dart';
part 'launch_connection.dart';
part 'location_migration.dart';
part 'openvpn_connection.dart';
part 'protocol_preparation.dart';
part 'reconnect.dart';
part 'saved_session.dart';
part 'server_change.dart';
part 'service_events.dart';
part 'silent_tunnel.dart';
part 'stealth_connection.dart';
part 'tunnel_monitor.dart';
part 'wireguard_connection.dart';

extension on VpnProtocol {
  String get _diagnosticArea => switch (this) {
    VpnProtocol.wireGuard => 'wireguard',
    VpnProtocol.openVpn => 'openvpn',
  };
}

enum AppSection { connection, locations, devices, settings, help }

enum _SignInPrompt { account, connection }

enum _SignInStage {
  authentication('account_authentication'),
  validation('session_validation'),
  identity('local_identity'),
  storage('saved_session_storage'),
  devices('device_catalogue');

  const _SignInStage(this.trace);
  final String trace;
}

enum _OpenVpnRetryScope { device, creation, renewal }

enum DeviceRevocationResult { revoked, revokedWithLocalCleanupWarning, failed }

enum LocationChangePreparation {
  selectedLocally,
  alreadyOnTarget,
  confirmationRequired,
  saveFailed,
  noLongerPublished,
  unavailable,
  migrationInProgress,
}

enum DeviceEnrollmentIssueKind {
  sessionExpired,
  subscriptionRequired,
  emailVerificationRequired,
  deviceLimit,

  /// The account no longer lists this computer: connecting adds it again.
  deviceRemoved,

  /// The server keeps other keys for this computer: only removing it from
  /// the account lets it enroll again.
  deviceKeysReplaced,

  /// The server ties this computer to a city, but nothing here says which
  /// device of the account it is.
  deviceLocationLocked,
  deviceExists,
  deviceIdentityRevoked,
  localIdentityUnavailable,
  openVpnProfileExists,
  openVpnProfileRevoked,
  openVpnOperationPending,
  openVpnSignerUnavailable,
  nodeUnavailable,
  serverFull,
  capacityUnavailable,
  rateLimited,
  unknown,
}

/// What the settings say of the Stealth mode for this account and device.
enum StealthStatus {
  /// Not known yet: no answer from the service or the API so far.
  unknown,
  available,

  /// Not offered to this account or device (mode off, no entry for it, or
  /// a device the mode does not apply to).
  unavailable,

  /// The engine of the service is older than the API accepts.
  engineOutdated,

  /// An API older than the mode (404).
  unsupportedService,
}

/// Why the API could not be reached the last time the catalogue or the
/// devices were loaded.
enum ApiReachability {
  reachable,

  /// This computer is not connected to the Internet.
  offline,

  /// The Internet works but the API cannot be reached (maybe blocked on
  /// this network).
  unreachable,

  /// The service could not tell.
  unknown,
}

class DeviceEnrollmentIssue {
  const DeviceEnrollmentIssue({
    required this.kind,
    required this.title,
    required this.message,
    this.retryAfterSeconds,
    this.city,
    this.refusal,
  });

  final DeviceEnrollmentIssueKind kind;
  final String title;

  /// May hold a `{city}`, for [city]: see [localizedMessage].
  final String message;
  final int? retryAfterSeconds;

  /// The city this device is tied to.
  final Location? city;

  /// What was refused, when the notice says a refusal. One with a deadline
  /// leaves with it, and [message] then says the wait.
  final Refusal? refusal;

  static String retryIn(int seconds) => 'Réessayez dans $seconds secondes.';

  DeviceEnrollmentIssue about(Refusal refusal) => DeviceEnrollmentIssue(
    kind: kind,
    title: title,
    message: message,
    retryAfterSeconds: retryAfterSeconds,
    city: city,
    refusal: refusal,
  );

  String localizedMessage(String Function(String) translate) {
    final wait = refusal?.deadline;
    final text = translate(wait == null ? message : retryIn(wait.seconds));
    final name = city?.displayName;
    return name == null ? text : text.replaceAll('{city}', name);
  }
}

class AppController extends ChangeNotifier {
  AppController({
    ApiClient? api,
    SecureStore? store,
    WireGuardBridge? wireguard,
    OpenVpnBridge? openVpn,
    WindowBridge? window,
    WindowsUpdateController? updates,
    DiagnosticsController? diagnostics,
    DiagnosticsBridge? diagnosticsBridge,
    BrowserAuth? browserAuth,
    Future<bool> Function(Uri)? browserLauncher,
    DateTime Function()? now,
    Duration Function()? elapsed,
    ConnectivityProbe? connectivity,
    AutomaticNetwork? automaticNetwork,
  }) : _api = api ?? ApiClient(),
       _store = store ?? SecureStore(),
       _sharedTunnelService = wireguard == null && openVpn == null,
       _wireguard = wireguard ?? WireGuardBridge(),
       _connectivity = connectivity ?? const ConnectivityProbe(),
       // A supplied tunnel backend need not use the system daemon. Only
       // query its network when that backend supplies the corresponding API.
       _automaticNetwork =
           automaticNetwork ??
           (wireguard == null ? const AutomaticNetwork() : null),
       _openVpn = openVpn ?? OpenVpnBridge(),
       _window = window ?? const WindowBridge(),
       _browserAuth = browserAuth ?? BrowserAuth(),
       _browserLauncher = browserLauncher ?? ExternalBrowser().open,
       updates = updates ?? WindowsUpdateController(),
       _now = now ?? DateTime.now,
       _elapsed =
           elapsed ?? (now == null ? monotonicClock() : _elapsedOn(now)) {
    this.updates.addListener(_onUpdateChanged);
    if (PlatformFeatures.isLinux) {
      DaemonChannel.addRouteListener(_api.resetConnections);
    }
    _sessions = SessionRenewal(
      api: _api,
      store: _store,
      now: _now,
      elapsed: _elapsed,
    );
    _api.retryTokenAfterUnauthorized = _sessions.retryToken;
    _diagnosticsBridge = diagnosticsBridge ?? DiagnosticsBridge();
    _linuxReports = diagnostics == null && PlatformFeatures.isLinux
        ? DiagnosticsFileStore(now: _now)
        : null;
    this.diagnostics =
        diagnostics ??
        DiagnosticsController(
          api: _api,
          store: _linuxReports,
          collectSnapshot: _collectDiagnosticSnapshot,
          appVersion: BrandConfig.appVersion,
          now: _now,
        );
    this.diagnostics.addListener(_onDiagnosticsChanged);
    _stopDiagnosticObserver = DiagnosticLog.observe(_observeDiagnosticEvent);
  }

  final ApiClient _api;
  // Injected transports need not share the system daemon or each other.
  final bool _sharedTunnelService;
  bool get _usesLinuxService =>
      PlatformFeatures.isLinux && _sharedTunnelService;
  final SecureStore _store;
  // Converts, renews and ends the stored session; it also stores and
  // removes it, so that none of these overlap.
  late final SessionRenewal _sessions;
  late final _account = AccountSession(_sessions, _store, _api);
  String? get _profileSessionToken => _account.token;
  int get _sessionEpoch => _account.epoch;
  final WireGuardBridge _wireguard;
  // Tells an offline computer from an API that cannot be reached although
  // the Internet works (see [_classifyApiFailure]).
  final ConnectivityProbe _connectivity;
  final AutomaticNetwork? _automaticNetwork;
  final _protocolPreparation = _ProtocolPreparation();
  void _notifyProtocolChange() => _notifyIfActive();

  // Private extensions publish through the controller that owns the listeners.
  void _notifyIfActive() {
    if (!_disposed) notifyListeners();
  }

  WireGuardProfileRecord? _wireGuardProfileRecord;
  final OpenVpnBridge _openVpn;

  TunnelBridge _bridge(VpnProtocol protocol) => switch (protocol) {
    VpnProtocol.wireGuard => _wireguard,
    VpnProtocol.openVpn => _openVpn,
  };

  Future<bool> _isTunnelStillConnected(VpnProtocol protocol) =>
      _bridge(protocol).isConnected();

  final WindowBridge _window;
  final BrowserAuth _browserAuth;
  final Future<bool> Function(Uri) _browserLauncher;
  BrowserSignIn? _browserSignIn;
  String get _browserAuthStage =>
      _browserSignIn?.stage ?? 'browser_auth_listener';
  BrowserSignInStatus browserSignInStatus = BrowserSignInStatus.idle;
  String? browserSignInErrorMessage;
  bool get browserSignInBusy => browserSignInStatus != BrowserSignInStatus.idle;
  bool _signInInProgress = false;
  int _signInGeneration = 0;
  final DateTime Function() _now;
  // Time elapsed since this controller was created, on a monotonic clock
  // that wall-clock steps do not move. A caller that supplies only the
  // wall clock (tests that simulate time with it) measures elapsed time
  // with that clock instead.
  final Duration Function() _elapsed;
  static Duration Function() _elapsedOn(DateTime Function() now) {
    DateTime? start;
    return () {
      final current = now();
      return current.difference(start ??= current);
    };
  }

  final WindowsUpdateController updates;
  late final DiagnosticsController diagnostics;
  late final DiagnosticsBridge _diagnosticsBridge;
  // The queue of reports of this window, on Linux.
  DiagnosticsFileStore? _linuxReports;
  late final void Function() _stopDiagnosticObserver;
  DiagnosticChecks _diagnosticChecks = DiagnosticChecks();
  Map<String, Object?>? diagnosticResults;
  FrozenDiagnosticReport? preparedDiagnosticReport;
  bool diagnosticRunning = false;
  bool diagnosticRepairRunning = false;
  bool diagnosticExportRunning = false;
  Map<String, Object?>? _diagnosticSupport;
  Future<String>? _diagnosticExport;
  bool _completeDiagnosticRunning = false;
  bool diagnosticSendRunning = false;
  // A complete diagnostic collected without automatic consent waits here
  // until one explicit send action; any new run replaces or clears it.
  String? _unsentCompleteDiagnosticId;
  String? _unsentCompleteDiagnosticAccount;
  String? diagnosticMessage;
  int _diagnosticGeneration = 0;
  DiagnosticError? _diagnosticCandidate;
  String _diagnosticOperation = 'connect';
  String? _lastDiagnosticUpdateCode;

  void _notifyDiagnosticView() => _notifyIfActive();

  bool _isInstallingUpdate = false;
  bool get isInstallingUpdate => _isInstallingUpdate;
  String? updateInstallationError;

  void _onUpdateChanged() {
    final failure = updates.error;
    if (failure == null) {
      _lastDiagnosticUpdateCode = null;
    } else if (_lastDiagnosticUpdateCode != failure.code) {
      _lastDiagnosticUpdateCode = failure.code;
      unawaited(
        DiagnosticLog.record(
          area: 'update',
          event: updates.requiresManualInstallation
              ? 'manual_installation_required'
              : 'failed',
          code: failure.code,
          stage: failure.stage,
          windowsError: failure.windowsError,
          trustStatus: failure.trustStatus,
          httpStatus: failure.statusCode,
        ),
      );
      _emitDiagnosticFailure(
        _updateReportCode(failure.code),
        operation: 'update',
        stage: 'startup',
        httpStatus: failure.statusCode,
      );
    }
    if (!_disposed) notifyListeners();
  }

  bool get canInstallUpdate =>
      isInitialized &&
      !_disposed &&
      !_isSigningOut &&
      !isConnectionBusy &&
      !_tunnelHealthCheckInProgress &&
      !isLocationMigrationActive &&
      !runtimeOwnedByAnotherUser;

  /// The publication and signed download are checked before this callback
  /// releases the VPN. The MSI repeats its own checks for manual launches.
  Future<void> installPreparedUpdate() async {
    if (!canInstallUpdate) {
      updateInstallationError =
          'Terminez l’opération VPN en cours avant de mettre à jour.';
      if (!_disposed) notifyListeners();
      return;
    }
    _isInstallingUpdate = true;
    updateInstallationError = null;
    _cancelAutomaticReconnect();
    _migrationReconnect = null;
    notifyListeners();
    var launched = false;
    try {
      launched = await updates.installPreparedUpdate(
        beforeInstall: () async {
          var confirmed = false;
          await _runConnectionCommand(
            (operationId) async {
              try {
                await _disconnectActiveTunnel();
                final presence = await _readNativePresence(
                  _nativeProtectionActive,
                );
                if (_disposed ||
                    !presence.idle ||
                    !_markNativeDisconnected(operationId: operationId)) {
                  throw PlatformException(code: 'update_vpn_cleanup_failed');
                }
                confirmed = true;
              } catch (_) {
                await _restoreNetworkStateAfterFailedDisconnect(
                  activeProtocol ?? _retainedProtectionProtocol,
                  operationId: operationId,
                );
                throw PlatformException(code: 'update_vpn_cleanup_failed');
              }
            },
            initialState: VpnStatus.disconnecting,
            allowDuringUpdate: true,
            // This cleanup is itself the stop: nothing may interrupt it.
            cancellable: false,
          );
          if (!confirmed) throw PlatformException(code: 'update_busy');
        },
      );
      if (launched && !_disposed) {
        // Release the executable before either MSI or the portable helper
        // replaces it. Keep reconnect disabled while either updater is waiting.
        try {
          await _window.quit();
        } catch (_) {
          updateInstallationError = updates.isPortable
              ? 'Fermez FuzeVPN pour terminer la mise à jour.'
              : 'L’installateur est ouvert. Fermez FuzeVPN pour continuer.';
        }
      }
    } finally {
      if (!launched) _isInstallingUpdate = false;
      if (!_disposed) notifyListeners();
    }
  }

  AppSection section = AppSection.connection;
  ThemeMode themeMode = ThemeMode.light;
  AppLanguage language = AppLanguage.system;
  // A resumed tunnel may use a different protocol from the user's choice.
  // Before any preference is loaded, callers may supply a concrete protocol.
  VpnProtocolPreference get _defaultProtocol => PlatformFeatures.isLinux
      ? VpnProtocolPreference.automatic
      : VpnProtocolPreference.wireGuard;
  VpnProtocolPreference? _protocolPreference;
  VpnProtocolPreference get protocolPreference =>
      _protocolPreference ??
      (vpnProtocol == VpnProtocol.openVpn
          ? VpnProtocolPreference.openVpn
          : _defaultProtocol);
  set protocolPreference(VpnProtocolPreference value) =>
      _protocolPreference = value;

  VpnProtocol vpnProtocol = VpnProtocol.wireGuard;
  // The saved settings: shown, and used by the next connection. What the
  // connection in progress runs with is [_connectionSettings]' business.
  bool killSwitchEnabled = true;
  bool dnsProtectionEnabled = true;
  bool webRtcProtectionEnabled = true;
  bool automaticReconnectEnabled = true;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  final _connectionSettings = _ConnectionSettings();
  bool launchWithWindows = false;
  bool launchWithWindowsKnown = false;
  bool _readingLaunchAtStartup = false;
  bool get readingLaunchAtStartup => _readingLaunchAtStartup;
  int _launchAtStartupRevision = 0;
  bool autoConnectOnLaunch = false;
  final _launch = _LaunchRequest();
  bool _autoConnectSaved = false;
  bool _notificationsSaved = false;
  bool _themeSaved = false;
  bool _languageSaved = false;
  // The startup read failed: done again once the service answers.
  bool _themeReadPending = false;
  bool _languageReadPending = false;
  bool autoConnectKnown = true;
  bool notificationsEnabledKnown = true;
  bool retryingLaunchPreferences = false;
  bool windowsNotificationsEnabled = true;
  bool isInitialized = false;
  late final _experience = ExperiencePreferences(
    store: _store,
    load: _traceOptionalLoad<List<String>>,
    isDisposed: () => _disposed,
    onChanged: _notifyIfActive,
  );
  Set<String> get favoriteLocationIds => _experience.favorites;
  set favoriteLocationIds(Set<String> ids) => _experience.favorites = ids;
  List<String> get recentLocationIds => _experience.recent;
  set recentLocationIds(List<String> ids) => _experience.recent = ids;
  VpnProtocol? activeProtocol;
  VpnProtocol? _retainedProtectionProtocol;
  final _protection = NativeProtection();
  VpnProtocol? _tunnelWithoutProtection;
  DateTime? _connectedAt;
  final Stopwatch _connectedClock = Stopwatch();
  Duration _connectedOffset = Duration.zero;
  DateTime? get connectedAt => _connectedAt;
  set connectedAt(DateTime? value) {
    _connectedAt = value;
    _connectedClock
      ..stop()
      ..reset();
    _connectedOffset = Duration.zero;
    if (value != null) {
      final elapsed = _now().difference(value);
      _connectedOffset = Duration(
        seconds: elapsed.inSeconds.clamp(0, 365 * 24 * 60 * 60),
      );
      _connectedClock.start();
    }
  }

  Duration get connectedDuration => _connectedOffset + _connectedClock.elapsed;

  /// Traffic counters of the current tunnel, read passively for display.
  /// Null whenever they cannot be read: they never affect the connection.
  Future<TrafficStatistics?> trafficStatistics() async {
    final protocol = activeProtocol;
    if (_disposed || vpnStatus != VpnStatus.connected || protocol == null) {
      return null;
    }
    try {
      return await _bridge(protocol).trafficStatistics();
    } catch (_) {
      return null;
    }
  }

  final VpnConnectionStateMachine _connectionStateMachine =
      VpnConnectionStateMachine();
  VpnCommand? get _command => _connectionStateMachine.running;
  Future<void>? get _connectionCommand => _command?.done;
  bool get _connectionCommandCancellable => _command?.cancellable ?? false;
  int _tunnelRevision = 0;

  /// Invalidates confirmations, menu actions and delayed traffic samples,
  /// including a replacement using the very same protocol and location.
  int get tunnelRevision => _tunnelRevision;
  // The explicit stop in progress: the window, the notification-area menu
  // and the Quit dialog all share it.
  Future<void>? _stopRequest;
  // The user stopped the VPN: until the user connects again, nothing in this
  // session connects or reconnects on its own.
  bool _userStoppedVpn = false;
  late final _serviceTimeline = ServiceEventTimeline(
    now: _now,
    elapsed: _elapsed,
  );
  DateTime? get _lastConnectRequest => _serviceTimeline.lastConnectRequest;
  DateTime _serviceTime() => _serviceTimeline.timestamp();

  bool _legacyConnectEchoPending = false;
  bool _serviceObservationPending = false;
  bool _serviceLocationUnknown = false;

  /// Another client of the service prepares a connection.
  bool _preparedElsewhere = false;
  static const _preparingElsewhereMessage =
      'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';
  static const _preparingMessage = 'Préparation de la connexion';
  static const _interruptedMessage = 'La connexion VPN s’est interrompue.';
  static const _serverSilentMessage = 'Le serveur VPN ne répond plus.';
  static const _serviceReconnectsMessage =
      'Le service rétablit la connexion VPN.';
  static const _detouredMessage =
      'Un autre VPN ou programme prend le trafic de cet ordinateur. Arrêtez-le : la connexion reprendra seule.';
  static const _replacedMessage =
      'Une autre connexion a été préparée. La précédente ne laisse plus passer le trafic.';
  // The text the state of the service gave, which leaves with that state.
  String? _lastServiceStateMessage;
  // The text the last command left with a failure, and its server.
  String? _lastFailureCause;
  String? get _failureCause => _followable(_lastFailureCause);
  set _failureCause(String? value) => _lastFailureCause = value;
  String? _failureLocationId;
  bool _serviceStopPending = false;
  int _idleServiceChecks = 0;
  // Tunnel changes the Linux service announced before startup was done,
  // handled once it is ([_replayStartupTunnelEvents]).
  final List<(ServiceTunnelEvent, List<DateTime>)> _startupTunnelEvents = [];
  // True while [_replayStartupTunnelEvents] hands those changes over.
  bool _replayingStartupTunnelEvents = false;
  bool _networkReturnedDuringStartup = false;
  // The passive runtime observation in flight, which a stop lets finish
  // before it starts its own disconnect.
  Future<void>? _runtimeVerificationRun;
  Future<DeviceRevocationResult>? _deviceRevocationCommand;
  bool _isRevokingCurrentDevice = false;
  int get _experiencePreferenceWritesPending => _experience.pendingWrites;
  int _securityPreferenceWritesPending = 0;
  final Map<VpnProtocol, String> _knownTunnelLocationIds = {};
  _FormerTunnel? _formerTunnel;
  Location? get _requestedLocation =>
      _command != null ? _command!.target : selectedLocation;

  VpnStatus get vpnStatus => _connectionStateMachine.state;
  set vpnStatus(VpnStatus value) => _connectionStateMachine.restore(value);
  bool get isConnectionBusy =>
      _isInstallingUpdate ||
      _runtimeVerificationInProgress ||
      _connectionCommand != null ||
      // Between the command a stop cancelled and its own disconnect.
      _stopRequest != null ||
      _isRevokingCurrentDevice ||
      _experiencePreferenceWritesPending > 0 ||
      _securityPreferenceWritesPending > 0;

  /// A command runs, whatever started it: the startup resume included, which
  /// runs before [isInitialized].
  bool get isConnectionCommandRunning => _connectionCommand != null;

  /// An explicit stop is in progress (see [disconnectVpn]).
  bool get isStoppingVpn => _stopRequest != null;

  /// Remains true after a refused stop until a new connection is requested.
  bool get explicitStopRequested => _userStoppedVpn;

  /// Linux: an automatic attempt runs. Only its result is worth a
  /// notification: the tunnel may never have stopped.
  bool get automaticAttemptRunning =>
      _recovery.attempt == _connectionStateMachine.generation;

  /// A failed observation is not evidence that a connection attempt failed.
  bool get tunnelStatusUnconfirmed =>
      vpnStatus == VpnStatus.error && _disconnectUnconfirmed;

  /// The running command connects, reconnects or renews, and
  /// [disconnectVpn] may interrupt it. Never true for a command that only
  /// disconnects, during an update installation, a sign-out or the
  /// revocation of this device, which stop the VPN themselves.
  bool get canCancelConnection =>
      !_disposed &&
      !_isSigningOut &&
      !_isInstallingUpdate &&
      !_isRevokingCurrentDevice &&
      !runtimeOwnedByAnotherUser &&
      _stopRequest == null &&
      _connectionCommand != null &&
      _connectionCommandCancellable;

  /// [disconnectVpn] has something to stop right now: a running command it
  /// may cancel, or, with nothing else running, a tunnel, a retained
  /// protection, a runtime whose state is unknown, or another account's
  /// protection that this account may release ([runtimeOwnerAway]).
  bool get canDisconnectVpn =>
      canCancelConnection ||
      (!isConnectionBusy &&
          (!runtimeOwnedByAnotherUser || runtimeOwnerAway) &&
          (requiresExplicitDisconnect ||
              _runtimeVerificationPending ||
              runtimeOwnerAway));

  /// Something may still require an explicit release. Its presence alone
  /// does not tell whether the service confirmed a full traffic block.
  bool get retainsBlockingProtection =>
      vpnStatus != VpnStatus.connected &&
      (_retainedProtectionProtocol != null || vpnStatus == VpnStatus.blocked);

  /// Linux: another client prepares a connection.
  bool get anotherClientConnects =>
      PlatformFeatures.isLinux &&
      (errorMessage == _preparingElsewhereMessage ||
          errorMessage == _preparingMessage);

  /// The refusal on screen. The one of an earlier attempt waits for the end
  /// of the connection that another client prepares.
  DeviceEnrollmentIssue? get shownRefusal =>
      anotherClientConnects ? null : deviceEnrollmentIssue;

  /// Linux: another client prepares a connection, and nothing blocks the
  /// traffic meanwhile.
  bool get connectionPreparedElsewhere =>
      vpnStatus == VpnStatus.disconnected && errorMessage == _preparingMessage;

  /// The same partial or unknown status as the connection page. A failed
  /// status read keeps Disconnect available without promising a full block.
  String? get incompleteProtectionNotice =>
      vpnStatus == VpnStatus.error &&
          _retainedProtectionProtocol != null &&
          !_retainedProtectionBlocksTraffic
      ? _partialProtectionMessage
      : null;

  /// Linux: the same text whatever the state, for a protection confirmed to
  /// let traffic through (a server change, another attempt, a connection that
  /// another client prepares).
  String? get partialProtectionInPlace {
    final status = _protection[_retainedProtectionProtocol];
    return PlatformFeatures.isLinux &&
            status != null &&
            status.active &&
            !status.blocksTraffic
        ? _partialProtectionMessage
        : null;
  }

  bool get runtimeOwnedByAnotherUser => _protection.ownedByAnotherUser;

  /// Linux: the VPN in place is another account's, and this window runs no
  /// command of its own.
  bool get _onlyAnotherAccountProtects =>
      PlatformFeatures.isLinux &&
      runtimeOwnedByAnotherUser &&
      _connectionCommand == null;

  /// Whether signing out also stops a VPN, which the user confirms first.
  /// The one of another account stays.
  bool get signOutStopsVpn =>
      isConnectionBusy ||
      (requiresExplicitDisconnect && !_onlyAnotherAccountProtects);

  /// Linux: the protection belongs to another account that has no active
  /// session left. fuzevpnd lets this account release it with a disconnect
  /// ([disconnectVpn], from the window, the notification-area menu or the
  /// Quit dialog), and nothing else: signing in and connecting stay refused
  /// until it is released.
  bool get runtimeOwnerAway =>
      PlatformFeatures.isLinux && _protection.ownerAway;

  /// No privileged runtime process exists, and the protection one persisted
  /// before it stopped is still applied by Windows (after a reboot before
  /// the installed service has started, a portable relaunch, a stopped
  /// service). Only an explicit Disconnect starts a runtime to release it:
  /// nothing automatic may, so every automatic reconnect waits until a
  /// runtime is observed again.
  bool get _retainedProtectionRuntimeAbsent =>
      _retainedProtectionProtocol != null && _protection.runtimeAbsent;

  /// On Linux the service lets the protection owner's own processes reach
  /// the API, through its resolver, while the kill switch blocks everything
  /// else (the Windows filters block this window as well). The account and
  /// the catalogue are then loaded under a retained protection of this
  /// account, so that Retry can rebuild the tunnel without lifting the kill
  /// switch first.
  bool get _apiReachableUnderRetainedProtection =>
      PlatformFeatures.isLinux &&
      _retainedProtectionProtocol != null &&
      !_retainedProtectionRuntimeAbsent &&
      !runtimeOwnedByAnotherUser &&
      !_runtimeVerificationPending &&
      !_disconnectUnconfirmed;
  // On Linux, while the owner still has an active session, only that
  // account or an administrator (root acts for the owner) may release the
  // VPN. Once the owner has none left, fuzevpnd reports ownerAway and this
  // account's Disconnect releases it.
  String get _otherSessionMessage => !PlatformFeatures.isLinux
      ? 'Le VPN est utilisé par une autre session Windows. Fermez-le depuis cette session pour continuer.'
      : runtimeOwnerAway
      ? _linuxOwnerAwayMessage
      : _linuxOtherAccountMessage;
  static const _linuxOtherAccountMessage =
      'Le VPN est utilisé par un autre compte de cet ordinateur. Ce compte peut l’arrêter depuis sa session, ou un administrateur peut exécuter « sudo fuzevpn disconnect ».';
  static const _linuxOwnerAwayMessage =
      'Le VPN est retenu par un autre compte de cet ordinateur, qui n’a plus de session active. « Déconnecter » le libère.';
  // fuzevpnd refuses a caller outside the fuzevpn group without an active
  // local session (polkit); its permission_denied, store included, says so.
  static const _linuxPermissionDeniedMessage =
      'Ce compte Linux n’est pas autorisé à piloter le VPN. Ouvrez une session locale sur l’ordinateur, ou demandez à un administrateur de vous ajouter au groupe fuzevpn.';
  // Reopening the interface does not start the systemd unit, and a kill
  // switch left by a stopped service is only released by the recovery.
  static const _linuxServiceUnavailableMessage =
      'Le service FuzeVPN ne répond pas. Démarrez-le avec « sudo systemctl enable --now fuzevpnd ». S’il ne démarre pas et que le réseau reste bloqué, exécutez « sudo systemctl stop fuzevpnd », puis « sudo fuzevpnd --recover-network ».';
  static const _linuxServiceBusyMessage =
      'Le service FuzeVPN redémarre ou est occupé. Réessayez dans un instant.';
  static const _linuxServiceErrorMessage =
      'Le service FuzeVPN a rencontré une erreur. Réessayez, puis contactez l’assistance si le problème persiste.';
  // OpenVPN is only recommended by the Linux packages.
  static const _linuxOpenVpnMissingMessage =
      'OpenVPN n’est pas installé sur cet ordinateur. Installez le paquet openvpn (version 2.5 ou plus récente), puis réessayez.';
  static const _handshakeTimeoutMessage =
      'Le serveur VPN n’a pas confirmé la connexion. Le réseau bloque peut-être WireGuard : choisissez un autre emplacement ou le protocole OpenVPN.';
  // fuzevpnd probed a captive portal while the protection blocks the
  // network: only lifting it lets the sign-in page load.
  static const _captivePortalMessage =
      'Ce réseau semble exiger une page de connexion. Déconnectez le VPN pour lever la protection, connectez-vous sur cette page, puis reconnectez le VPN.';
  // fuzevpnd found the clock suspect after a handshake that timed out (or
  // OpenVPN refused a certificate outside its validity): the protection
  // keeps the time service from correcting it, so only lifting it helps.
  static const _clockUnsynchronizedMessage =
      'Le serveur VPN n’a pas confirmé la connexion, et l’horloge de cet ordinateur ne semble pas à l’heure. Déconnectez le VPN pour laisser l’horloge se synchroniser, ou corrigez la date et l’heure, puis reconnectez-vous.';
  // fuzevpnd released the protection but could not remove its firewall
  // table yet; its watchdog keeps retrying while the network stays blocked.
  // The recovery refuses to run while the service holds its instance lock,
  // so the advice stops the service first.
  static const _releasePendingMessage =
      'La protection n’a pas pu être retirée : le réseau reste bloqué. Le service réessaie ; si le blocage dure, arrêtez le service avec « sudo systemctl stop fuzevpnd », puis exécutez « sudo fuzevpnd --recover-network ».';
  // The tunnel and the protection are gone, but fuzevpnd could not put the
  // DNS settings of the computer back yet; its watchdog keeps retrying.
  static const _resolverPendingMessage =
      'Le VPN est arrêté, mais les réglages DNS de cet ordinateur ne sont pas encore rétablis : certains sites peuvent ne pas s’ouvrir. Le service réessaie ; si cela dure, redémarrez-le avec « sudo systemctl restart fuzevpnd ».';

  /// What the advice to disconnect first becomes when nothing is left to
  /// disconnect.
  static const _adviceWithoutProtection = {
    _captivePortalMessage:
        'Ce réseau semble exiger une page de connexion. Connectez-vous sur cette page, puis réessayez.',
    _clockUnsynchronizedMessage:
        'Le serveur VPN n’a pas confirmé la connexion, et l’horloge de cet ordinateur ne semble pas à l’heure. Corrigez la date et l’heure, puis réessayez.',
    _excludedRangeMessage:
        'L’adresse du VPN fait partie d’une plage exclue par le tunnel fractionné. Retirez cette plage, puis réessayez.',
  };

  /// [text] with the advice that can be followed now. The protection may be
  /// armed or lifted while the text is on screen.
  String? _followable(String? text) {
    if (text == null) return null;
    final retained = requiresExplicitDisconnect;
    return _adviceWithoutProtection.entries.fold<String>(
      text,
      (text, advice) => retained
          ? text.replaceAll(advice.value, advice.key)
          : text.replaceAll(advice.key, advice.value),
    );
  }

  /// The advice for a service code that only lifting the protection cures:
  /// a captive portal (C7) or a clock it keeps from synchronizing (C8).
  /// Null for every other code. Neither is ever retried with the other
  /// protocol, which would fail the same way.
  static String? _liftProtectionMessage(String? code) => switch (code) {
    'captive_portal_suspected' => _captivePortalMessage,
    'clock_unsynchronized' => _clockUnsynchronizedMessage,
    _ => null,
  };
  static const _clockMessage =
      'La date ou l’heure de cet ordinateur semble incorrecte, et la connexion sécurisée au service a été refusée. Corrigez l’horloge, puis réessayez.';
  // Only fuzevpnd reports it. Another server or protocol fails the same way,
  // so it also ends the automatic chain.
  static const _wireGuardDnsFailedMessage =
      'Le DNS du VPN n’a pas pu être écrit dans le fichier /etc/resolv.conf. Vérifiez que ce fichier n’est pas verrouillé, puis réessayez.';
  static const _signInUnavailable =
      'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
  static const _apiUnreachableMessage =
      'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';
  // fuzevpnd found no usable link or default route, or no check URL
  // answered: the API is not at fault.
  static const _offlineMessage =
      'Aucune connexion Internet. Vérifiez votre Wi-Fi ou votre câble réseau, puis réessayez.';
  // The Internet works, the API does not answer: censorship or a filtering
  // network, which the Stealth mode may get through.
  static const _apiBlockedMessage =
      'Votre connexion Internet fonctionne, mais le service FuzeVPN est injoignable. Il est peut-être bloqué sur ce réseau.';
  static const _stealthSuggestion =
      'Essayez le protocole Stealth dans les réglages de connexion.';
  static const _stealthUnavailableMessage =
      'Le mode Stealth n’est pas disponible pour ce compte ou cet appareil.';
  static const _stealthUpdateMessage =
      'Une mise à jour de FuzeVPN est nécessaire pour utiliser le mode Stealth.';
  static const _stealthEntriesFailedMessage =
      'Aucune entrée Stealth n’a pu être jointe. Réessayez plus tard ou choisissez un autre protocole.';
  static const _stealthEntriesExpiredMessage =
      'Les accès Stealth enregistrés ont expiré et le service FuzeVPN est injoignable pour les renouveler.';
  static const _stealthRateLimitedMessage =
      'Trop de demandes Stealth. Réessayez dans quelques instants.';
  // AmneziaWG goes straight to the node over UDP: a network that blocks it
  // makes the handshake time out, and another protocol may get through.
  static const _amneziaWgBlockedMessage =
      'Le serveur AmneziaWG n’a pas confirmé la connexion. Ce réseau bloque peut-être UDP : choisissez un autre emplacement ou un autre protocole.';
  static const _protocolNotOnServerMessage =
      'Ce protocole n’est pas disponible sur cet emplacement.';
  static const _openVpnNotOnServerMessage =
      'OpenVPN n’est pas encore disponible sur cet emplacement.';
  static const _noProtocolOnServerMessage =
      'Aucun protocole compatible n’est disponible sur cet emplacement.';
  static const _serverIncompatibleMessage =
      'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';
  static const _serverUnavailableMessage =
      'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';

  /// The refusals of the chosen server that are only a text.
  static const _serverMessages = {
    _protocolNotOnServerMessage,
    _openVpnNotOnServerMessage,
    _noProtocolOnServerMessage,
    _serverIncompatibleMessage,
    _serverUnavailableMessage,
  };
  static const _amneziaWgUnavailableMessage = _protocolNotOnServerMessage;
  static const _amneziaWgUpdateMessage =
      'Une mise à jour de FuzeVPN est nécessaire pour utiliser AmneziaWG.';
  // A profile this version does not understand: a newer one does.
  static const _amneziaWgInvalidProfileMessage = _amneziaWgUpdateMessage;
  // The profile received names another device or another server: unlike one
  // that cannot be read, it says that this computer is not where it is
  // expected, and no other protocol is tried on that ground.
  static const _amneziaWgMismatchCode = 'amneziawg_profile_mismatch';
  static const _amneziaWgBlockedFailureCode = 'amneziawg_handshake_timeout';
  static const _allProtocolsFailedMessage =
      'Aucun protocole n’a pu établir la connexion, Stealth compris.';
  // Markers kept on the command for an enrollment that never
  // reached the API, so that restoring the protection keeps the cause.
  static const _apiClockFailureCode = 'api_clock_rejected';
  static const _apiUnreachableFailureCode = 'api_unreachable';
  // The connectivity check classified an API transport failure: offline
  // (fuzevpnd's own code) or blocked although the Internet works.
  static const _offlineFailureCode = 'network_unavailable';
  static const _apiBlockedFailureCode = 'api_blocked';
  // Stealth failures whose text a retained kill switch keeps, and the end of
  // the end of the automatic chain.
  static const _stealthUnavailableFailureCode = 'stealth_unavailable';
  static const _stealthUpdateFailureCode = 'stealth_engine_outdated';
  static const _stealthRateLimitedFailureCode = 'stealth_rate_limited';
  static const _automaticChainFailureCode = 'automatic_chain_exhausted';

  /// Failures of the automatic chain's Stealth step that say nothing of the
  /// direct protocols.
  static const _stealthOnlyFailures = {
    _automaticChainFailureCode,
    _stealthUnavailableFailureCode,
    _stealthUpdateFailureCode,
    _stealthRateLimitedFailureCode,
    'stealth_entries_expired',
    _apiBlockedFailureCode,
    _apiUnreachableFailureCode,
  };

  /// The text a retained kill switch keeps for the marker or native code of
  /// the failed connection, or null for its own notice.
  String? _keptFailureMessage(String? code) => switch (code) {
    _apiClockFailureCode => _clockMessage,
    _apiUnreachableFailureCode => _apiUnreachableMessage,
    'tunnel_handshake_timeout' => _handshakeTimeoutMessage,
    'wireguard_dns_configuration_failed' => _wireGuardDnsFailedMessage,
    _offlineFailureCode => _offlineMessage,
    _apiBlockedFailureCode => _apiBlockedNotice,
    _deviceChangedCode => _deviceChangedMessage,
    _stealthUnavailableFailureCode => _stealthUnavailableMessage,
    _stealthUpdateFailureCode => _stealthUpdateMessage,
    _stealthRateLimitedFailureCode => _stealthRateLimitedMessage,
    'stealth_entries_failed' => _stealthEntriesFailedMessage,
    'stealth_entries_expired' => _stealthEntriesExpiredMessage,
    _automaticChainFailureCode => _allProtocolsFailedMessage,
    _amneziaWgBlockedFailureCode => _amneziaWgBlockedMessage,
    _ => _addressRefusalMessage(code),
  };

  static const _excludedRangeFailureCode = 'excluded_range';
  static const _networkConflictFailureCode = 'network_conflict';
  static const _excludedRangeMessage =
      'L’adresse du VPN fait partie d’une plage exclue par le tunnel fractionné. Déconnectez le VPN, retirez cette plage, puis réessayez.';
  static const _networkConflictMessage =
      'Le réseau local de cet ordinateur utilise l’adresse du VPN. Changez de réseau, puis réessayez.';

  /// The code of a refused connection, or the reason the Linux service adds
  /// when this computer, and not the profile, is what refuses an address.
  static String _connectionFailureCode(PlatformException error) {
    if (error.code != 'invalid_configuration' &&
        error.code != 'openvpn_profile_rejected') {
      return error.code;
    }
    final details = error.details;
    return switch (details is Map ? details['reason'] : null) {
      _excludedRangeFailureCode => _excludedRangeFailureCode,
      _networkConflictFailureCode => _networkConflictFailureCode,
      _ => error.code,
    };
  }

  static String? _addressRefusalMessage(String? code) => switch (code) {
    _excludedRangeFailureCode => _excludedRangeMessage,
    _networkConflictFailureCode => _networkConflictMessage,
    _ => null,
  };

  /// The API blocked notice, with the Stealth suggestion when the mode is
  /// offered and was not the one just used. One catalogued sentence per
  /// line, each translated on its own.
  String get _apiBlockedNotice =>
      stealthOffered &&
          protocolPreference != VpnProtocolPreference.stealth &&
          !stealthActive &&
          !_stealthAttemptRunning
      ? '$_apiBlockedMessage\n$_stealthSuggestion'
      : _apiBlockedMessage;

  /// The Linux text of a service authorization or availability code, or
  /// null (other codes, and Windows, keep their shared texts).
  static String? _linuxServiceMessage(String code) {
    if (!PlatformFeatures.isLinux) return null;
    return switch (code) {
      'permission_denied' => _linuxPermissionDeniedMessage,
      'broker_unavailable' => _linuxServiceUnavailableMessage,
      'service_stopping' || 'broker_busy' => _linuxServiceBusyMessage,
      'internal_error' => _linuxServiceErrorMessage,
      _ => null,
    };
  }

  static const _localIdentityUnavailableMessage =
      'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.';
  // The native store cannot read the key of this protocol, or the account
  // binding: only a new key lets it connect again.
  static DeviceEnrollmentIssue _localIdentityUnavailable(
    VpnProtocolPreference step,
  ) => DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.localIdentityUnavailable,
    title: 'Identité VPN à renouveler',
    message: _localIdentityUnavailableMessage,
    refusal: Refusal(code: 'key_unavailable', step: step),
  );
  static const _openVpnPreparationProgressMessage =
      'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
  bool get requiresExplicitDisconnect =>
      vpnStatus == VpnStatus.connected ||
      vpnStatus == VpnStatus.blocked ||
      _retainedProtectionProtocol != null ||
      _disconnectUnconfirmed;
  bool get runtimeVerificationPending => _runtimeVerificationPending;
  String? get runtimeVerificationErrorCode => _runtimeVerificationFailureCode;
  int? get runtimeVerificationWindowsError => _runtimeVerificationWindowsError;
  List<Location> locations = const [];
  Location? selectedLocation;
  bool _locationSelectionUnavailable = false;
  String? _suggestedLocationId;
  String? _savedLocationId;
  String? _unavailableLocationId;
  bool _sharedConnectionPreferences = false;
  int _connectionPreferencesRevision = 0;
  // Another client wrote a preference since the last read, and reading it
  // again waits for startup or a command to end. The protocol and the
  // location also wait for a server change, the settings do not.
  bool _sharedPreferencesChanged = false;
  bool _sharedSettingsChanged = false;
  Future<void>? _sharedPreferencesReload;
  VpnProtocolPreference? _savedProtocol;
  bool _unknownProtocol = false;
  bool _protocolReadPending = false;
  bool get protocolSelectionPending => _protocolReadPending;
  bool _locationReadPending = false;
  bool get _connectionPreferencesPending =>
      _protocolReadPending ||
      _locationReadPending ||
      (_savedLocationId == null && _experience.recentReadPending);
  static const _protectedStorageError =
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
  static const _protocolChoiceRequired = 'Choisissez le moteur VPN utilisé.';
  String get _connectionPreferenceError =>
      _unknownProtocol ? _protocolChoiceRequired : _protectedStorageError;
  UserProfile? _profile;
  UserProfile? get profile => _profile;
  set profile(UserProfile? value) {
    if (_profile?.userId != value?.userId) {
      _releasedDevice = null;
      _clearSubscriptionState();
      _clearDnsFilterState();
      _clearStealthAccountState();
      _protocolPreparation.reset();
      _wireGuardProfileRecord = null;
      _amneziaWgProfileRecord = null;
      _resetVerificationEmailNotice(value?.userId);
    }
    _profile = value;
  }

  Subscription? subscription;
  bool isLoadingSubscription = false;
  String? _subscriptionErrorMessage;
  String? get subscriptionErrorMessage =>
      _followable(_subscriptionErrorMessage);
  set subscriptionErrorMessage(String? value) =>
      _subscriptionErrorMessage = value;
  Future<void>? _subscriptionRequest;
  int _subscriptionGeneration = 0;

  /// The account's ad blocker, read when its settings panel appears.
  late final _dnsFilter = DnsFilterController(
    accessToken: _accessToken,
    exchange: _exchangeDnsFilter,
    onFailure: _dnsFilterFailure,
    notify: _notifyIfActive,
  );
  DnsFilterSettings? get dnsFilter => _dnsFilter.settings;
  set dnsFilter(DnsFilterSettings? value) => _dnsFilter.settings = value;
  bool get isLoadingDnsFilter => _dnsFilter.isLoading;
  set isLoadingDnsFilter(bool value) => _dnsFilter.isLoading = value;
  String? get dnsFilterErrorMessage => _followable(_dnsFilter.errorMessage);
  set dnsFilterErrorMessage(String? value) => _dnsFilter.errorMessage = value;
  bool get adBlockingShown => _dnsFilter.adBlockingShown;
  bool get isSavingDnsFilter => _dnsFilter.isSaving;

  List<VpnDevice> devices = const [];
  int deviceLimit = 2;
  _DeviceBinding _binding = _DeviceBinding(null);
  // What may have moved this device since its city was last confirmed: see
  // [_DeviceCity]. Equal counts mean that nothing did.
  int _deviceCityDoubts = 0;
  int _deviceCityChecks = 0;
  Future<void>? _deviceCityReading;
  // The account this computer was removed from, as far as this window saw:
  // the store keeps it for the next ones ([_keepDeviceRemoval]).
  String? _deviceRemovedFrom;
  // The running connection command, when the user asked for it. Only that one
  // may register this computer again after its removal.
  int? get _userOperation =>
      _command?.userConnect == true ? _command!.id : null;
  String? get currentDeviceId => _binding.id;
  set currentDeviceId(String? value) {
    if (currentDeviceId != value) {
      _binding = _DeviceBinding(value);
      _protocolPreparation.deviceChanged(value);
      _amneziaWgBound = false;
      _wireGuardProfileRecord = null;
      _amneziaWgProfileRecord = null;
      if (value != null) {
        _deviceRemovedFrom = null;
        if (deviceEnrollmentIssue?.kind ==
            DeviceEnrollmentIssueKind.deviceRemoved) {
          deviceEnrollmentIssue = null;
        }
        // A pre-registration GET can no longer populate the Devices page.
        _devicesRefreshEpoch++;
        isLoadingDevices = false;
      }
    }
    _invalidateDeviceSnapshots();
    // Another device can never replay this one's pending renewal.
    final requested = _openVpnRenewalRequestedDeviceId;
    if (value != null && requested != null && requested != value) {
      unawaited(_forgetOpenVpnRenewalRequest());
    }
  }

  /// Location saved as the active user choice. It only changes after ready.
  Location? realDeviceLocation;

  /// Location used by the currently connected tunnel, if any.
  String? tunnelLocationId;
  Location? get tunnelLocation =>
      locations
          .where((location) => location.id == tunnelLocationId)
          .firstOrNull ??
      (realDeviceLocation?.id == tunnelLocationId
          ? realDeviceLocation
          : null) ??
      (_currentDevice?.location?.id == tunnelLocationId
          ? _currentDevice?.location
          : null);

  /// Public destination selected for the pending migration, never active early.
  Location? pendingTargetLocation;
  LocationMigration? locationMigration;
  // Keep the server name out of the translation key and the line separators
  // between progress and warnings. Expose the original message for comparisons.
  String? _migrationMessageTemplate;
  String? _migrationMessageLocation;
  String? get locationMigrationMessage => _migrationMessage((text) => text);
  set locationMigrationMessage(String? value) {
    _migrationMessageTemplate = value;
    _migrationMessageLocation = null;
  }

  String? _locationMigrationError;
  String? get locationMigrationError => _followable(_locationMigrationError);
  set locationMigrationError(String? value) => _locationMigrationError = value;
  bool isPollingLocationMigration = false;
  bool isLoadingLocations = true;
  bool _locationsRefreshFailed = false;
  String? _locationsFailureMessage;
  // Both the settings page and the directory read /v1/locations. A directory
  // refresh supersedes older reads immediately (e.g. after server_full).
  // An optional settings refresh supersedes them only when it succeeds.
  int _catalogRequest = 0;
  int _catalogBarrier = 0;
  bool isLoadingDevices = false;
  int _devicesRefreshEpoch = 0;
  int _devicesMutationEpoch = 0;
  bool apiReachable = true;

  /// Why the last catalogue or device refresh failed, from the service's
  /// connectivity check ([ApiReachability.reachable] after a success).
  ApiReachability apiReachability = ApiReachability.reachable;
  bool openVpnRuntimeAvailable = false;
  bool _openVpnAvailabilityUnknown = false;
  int _serviceCapabilitiesEpoch = 0;
  bool devicesReachable = true;

  /// Why the last device refresh failed, as [apiReachability] for the
  /// catalogue: each page's card says what happened to its own list.
  ApiReachability devicesReachability = ApiReachability.reachable;

  /// The last list of the devices never got an answer.
  bool _deviceListUnreachable = false;

  // Stealth mode: WireGuard whose packets fuzevpnd wraps in its Xray engine
  // towards a stealth entry. The tunnel, its protection owner and the
  // server vocabulary stay WireGuard; these only say how it is carried.
  //
  // The engine fuzevpnd embeds (system.hello): null on Windows, with an
  // older service, or while it could not be read ([_stealthEngineRead]).
  StealthEngineInfo? _stealthEngine;
  bool _stealthEngineRead = false;
  Future<StealthEngineInfo?>? _stealthEngineReading;
  // GET /v1/me/stealth, null until it answered for this account.
  StealthAvailability? _stealthAvailability;
  Duration _stealthAvailabilityAt = Duration.zero;
  (StealthAvailability, String?, String?)? _stealthLocationInputs;
  Set<String>? _stealthLocations;
  Future<void>? _stealthAvailabilityRequest;
  // The API is older than the mode (only a 404 says so).
  bool _stealthServiceUnsupported = false;
  // The cache record of this account's current device, as last read or
  // written (null: not read yet, or none).
  StealthCacheRecord? _stealthCache;
  // An engine version the API refused (stealth_engine_outdated): never
  // declared again, and the mode asks for an update while it runs.
  String? _stealthEngineOutdatedVersion;
  // The API gave no entry for this device and location (stealth_unavailable
  // or device_not_wireguard without a usable cache): the automatic chain
  // does not try the mode there; an explicit connection asks again.
  ({String deviceId, String locationId})? _stealthRefused;
  // A request the API refused as malformed is never repeated as it was.
  ({String deviceId, String engineVersion})? _stealthBadRequest;
  // Entries requested again after they all failed came back with the same
  // credentials: no new request for that device before this instant.
  ({String deviceId, DateTime until})? _stealthRefreshHeld;
  // The API answered 429 to an entries request: its limit is shared by
  // every device of the account, so none is sent before this instant
  // (Retry-After).
  RetryDeadline? _stealthRequestsNotBefore;
  // The same for the availability of the mode.
  RetryDeadline? _stealthAvailabilityNotBefore;
  // The renewal of the entries through the open tunnel in flight, and the
  // earliest instant of the next one: a renewal that did not succeed is not
  // repeated on every tunnel check.
  bool _stealthRenewalRunning = false;
  RetryDeadline? _stealthRenewalNotBefore;
  static const _stealthRenewalRetryDelay = Duration(minutes: 30);
  // A transport belongs to one observed WireGuard tunnel only. A missing
  // reading on its replacement is different from a confirmed direct link.
  StealthTunnelState? _tunnelTransport;
  int? _transportReadEpoch;
  bool get _stealthActive => _tunnelTransport?.stealth ?? false;
  bool get tunnelTransportUnknown =>
      activeProtocol == VpnProtocol.wireGuard && _tunnelTransport == null;

  // AmneziaWG direct: a WireGuard tunnel run by fuzevpnd's amneziawg-go
  // engine, with a key pair of its own and a profile from the AmneziaWG
  // routes, attached to this computer's logical device. Chosen explicitly
  // only: the automatic chain never tries it.
  //
  // The engine fuzevpnd embeds (system.hello): null on Windows, with an
  // older service, or while it could not be read ([_amneziaWgEngineRead]).
  AmneziaWgEngineInfo? _amneziaWgEngine;
  bool _amneziaWgEngineRead = false;
  // The AmneziaWG part of GET /v1/locations, null until it answered.
  AmneziaWgCatalog? _amneziaWgCatalog;
  Object? _amneziaWgCatalogFailure;
  // Includes a 202 the device list has not yet reflected.
  bool _amneziaWgBound = false;
  bool _amneziaWgHintReadPending = false;
  bool get _hasAmneziaWgProfile =>
      currentDeviceId != null &&
      (_amneziaWgBound || _currentDevice?.hasAmneziaWgProfile == true);
  Set<String>? _amneziaWgLocations;
  Future<void>? _amneziaWgRefresh;
  // The profile of this account's current device, as last read or written.
  AmneziaWgProfileRecord? _amneziaWgProfileRecord;
  // Whether the current WireGuard tunnel runs on the AmneziaWG engine.
  bool get _amneziaWgActive => _tunnelTransport?.amneziaWg ?? false;
  static const _amneziaWgActivationTimeout = Duration(seconds: 60);
  int _tunnelTransportEpoch = 0;
  // The connection command that tried the mode: the API blocked notice then
  // no longer suggests it.
  int? _stealthAttemptOperation;

  /// The attempt that used a profile received a moment ago instead of asking
  /// for one: only a request would have told that the device is elsewhere.
  int? _unaskedProfileOperation;
  bool get _stealthAttemptRunning {
    final operation = _stealthAttemptOperation;
    return operation != null && _acceptConnectionOperation(operation);
  }

  // The connectivity check in flight, shared by concurrent failures, and
  // the answer kept for the connection command that asked: one check per
  // operation.
  Future<ConnectivityState>? _connectivityCheck;
  ({int operationId, Future<ConnectivityState> state})? _operationConnectivity;

  /// The current WireGuard tunnel goes through the stealth engine.
  bool get stealthActive =>
      _stealthActive && activeProtocol == VpnProtocol.wireGuard;

  /// The Stealth choice is shown: the service has an engine, and the mode is
  /// offered to this account (or still usable from this device's cache).
  /// It stays shown while it is the preference, so that its note can say
  /// why it does not work.
  bool get stealthOffered {
    final engine = _stealthEngine;
    if (engine == null || engine.supportedTransports.isEmpty) return false;
    if (protocolPreference == VpnProtocolPreference.stealth) return true;
    if (!_stealthEngineUsable || _stealthServiceUnsupported) return false;
    return (_stealthAvailability?.available ?? false) ||
        _usableStealthCacheFor(null) != null;
  }

  StealthStatus get stealthStatus {
    if (_stealthServiceUnsupported) return StealthStatus.unsupportedService;
    if (_stealthEngine == null) {
      // fuzevpnd answered without an engine: it predates the mode, which
      // an update brings. Unread, or on Windows, nothing is known.
      return _stealthEngineRead && PlatformFeatures.isLinux
          ? StealthStatus.engineOutdated
          : StealthStatus.unknown;
    }
    if (!_stealthEngineUsable) return StealthStatus.engineOutdated;
    final location = _requestedLocation;
    final refused = _stealthRefused;
    final refusedHere =
        refused != null &&
        refused.deviceId == currentDeviceId &&
        (location == null || refused.locationId == location.id);
    if (_usableStealthCacheFor(null) != null ||
        ((_stealthAvailability?.available ?? false) && !refusedHere)) {
      return StealthStatus.available;
    }
    if (_stealthAvailability != null || refusedHere) {
      return StealthStatus.unavailable;
    }
    return StealthStatus.unknown;
  }

  /// The locations the Stealth preference may use, or null when it does not
  /// restrict them (not known yet). For [preferredLocationForGroup].
  ///
  /// location_ids only lists the locations open to a new enrollment right
  /// now (a full node or a late traffic report removes one): the location
  /// this device is already enrolled on stays offered while the mode is,
  /// and only `POST /v1/devices/{id}/stealth` decides there (contract).
  Set<String>? get stealthLocationIds {
    final availability = _stealthAvailability;
    if (availability == null) return null;
    // The enrolment and the expiring cached entry can change independently
    // of the catalogue. Re-evaluate those inputs before reusing a set.
    final enrolled = _enrolledLocationId;
    final cached = _usableStealthCacheFor(null)?.locationId;
    final inputs = (availability, enrolled, cached);
    if (_stealthLocationInputs == inputs) return _stealthLocations;
    _stealthLocationInputs = inputs;
    return _stealthLocations = Set.unmodifiable({
      if (availability.available) ...availability.locationIds,
      if (availability.available) ?enrolled,
      ?cached,
    });
  }

  /// The current WireGuard tunnel runs on fuzevpnd's AmneziaWG engine.
  bool get amneziaWgActive =>
      _amneziaWgActive && activeProtocol == VpnProtocol.wireGuard;

  /// The locations AmneziaWG is offered on with the service's engine, or
  /// null while the engine or the catalog is not known.
  Set<String>? get amneziaWgLocationIds {
    final engine = _amneziaWgEngine;
    final catalog = _amneziaWgCatalog;
    if (engine == null || catalog == null) return null;
    return _amneziaWgLocations ??= Set.unmodifiable(
      catalog.locationIdsFor(engine.protocolVersions),
    );
  }

  /// The AmneziaWG choice is shown: the service has the engine and the API
  /// offers it on a location. It stays shown while it is the preference,
  /// so that its note can say why it does not work.
  bool get amneziaWgOffered {
    if (protocolPreference == VpnProtocolPreference.amneziaWg) return true;
    return amneziaWgLocationIds?.isNotEmpty ?? false;
  }

  AmneziaWgStatus get amneziaWgStatus {
    if (_amneziaWgEngineRead &&
        _amneziaWgEngine == null &&
        PlatformFeatures.isLinux) {
      return AmneziaWgStatus.engineMissing;
    }
    final ids = amneziaWgLocationIds;
    if (ids == null) return AmneziaWgStatus.unknown;
    return ids.isEmpty
        ? AmneziaWgStatus.unavailable
        : AmneziaWgStatus.available;
  }

  /// AmneziaWG has its own capability and does not require WireGuard.
  bool _locationOffersAmneziaWg(Location location) =>
      location.offersAmneziaWg(amneziaWgLocationIds);

  /// The location the current device is enrolled on, when known.
  String? get _enrolledLocationId => currentDeviceId == null
      ? null
      : realDeviceLocation?.id ?? _currentDevice?.location?.id;

  bool get _stealthEngineUsable {
    final engine = _stealthEngine;
    if (engine == null || engine.supportedTransports.isEmpty) return false;
    if (engine.version == _stealthEngineOutdatedVersion) return false;
    final minimum = _stealthAvailability?.engineMinVersion;
    try {
      return minimum == null ||
          compareEngineVersions(engine.version, minimum) >= 0;
    } on FormatException {
      return false;
    }
  }

  /// The cache record of this account's current device while its entries
  /// are valid, for [locationId] when given. Never reads the store.
  StealthCacheRecord? _usableStealthCacheFor(String? locationId) {
    final record = _stealthCache;
    final userId = profile?.userId;
    if (record == null ||
        userId == null ||
        record.userId != userId ||
        record.deviceId != currentDeviceId ||
        (PlatformFeatures.isLinux &&
            (_currentDevice?.hasWireGuardProfile == false ||
                (_enrolledLocationId != null &&
                    record.locationId != _enrolledLocationId))) ||
        (locationId != null && record.locationId != locationId) ||
        !record.usableAt(_now())) {
      return null;
    }
    return record;
  }

  /// This account's current device held entries for [locationId] that
  /// expired.
  bool _expiredStealthCacheFor(String? locationId) {
    final record = _stealthCache;
    return locationId != null &&
        record != null &&
        record.userId == profile?.userId &&
        record.deviceId == currentDeviceId &&
        record.locationId == locationId &&
        !record.usableAt(_now());
  }

  /// Whether [location] offers the Stealth mode: listed by the API, the
  /// one this device is enrolled on, or reachable with this device's
  /// cached entries. Unknown availability lets the entries request decide.
  bool _locationOffersStealth(Location location) =>
      TransportPolicy.offersStealth(location, stealthLocationIds);

  String? revokingDeviceId;
  String? _errorMessage;
  String? get errorMessage => _followable(_errorMessage);
  set errorMessage(String? value) => _errorMessage = value;
  String? _deviceErrorMessage;
  String? get deviceErrorMessage => _followable(_deviceErrorMessage);
  set deviceErrorMessage(String? value) => _deviceErrorMessage = value;
  String? securitySettingsError;
  String? splitTunnelSettingsError;
  String? get experienceSettingsError =>
      _experience.writeError ??
      (!autoConnectKnown || !notificationsEnabledKnown
          ? _protectedStorageError
          : null);
  DeviceEnrollmentIssue? _deviceEnrollmentIssue;
  Timer? _refusalTimer;
  DeviceEnrollmentIssue? get deviceEnrollmentIssue => _deviceEnrollmentIssue;
  set deviceEnrollmentIssue(DeviceEnrollmentIssue? value) {
    _deviceEnrollmentIssue = value;
    _awaitRefusalEnd();
  }

  void _awaitRefusalEnd() {
    _refusalTimer?.cancel();
    final wait = deviceEnrollmentIssue?.refusal?.deadline;
    _refusalTimer = wait == null || _disposed
        ? null
        : Timer(Duration(seconds: wait.seconds), forgetEndedRefusal);
  }

  final _verificationEmailRequests = <String>{};
  final _verificationEmailCooldowns =
      <String, ({DateTime started, int seconds, Timer timer})>{};
  bool get isResendingVerificationEmail =>
      _verificationEmailRequests.contains(profile?.userId);
  bool get canResendVerificationEmail =>
      !_disposed &&
      !_isSigningOut &&
      profile != null &&
      !isResendingVerificationEmail &&
      verificationEmailRetryAfterSeconds == null;

  /// Source text shown on the e-mail confirmation card after a resend.
  /// [verificationEmailRetryAfterSeconds] fills its `{seconds}` placeholder.
  String? verificationEmailNotice;
  int? verificationEmailRetryAfterSeconds;

  String? get diagnosticLogPath => DiagnosticLog.filePath;
  _SignInPrompt? _pendingSignInPrompt;
  late final _migrationPolling = MigrationPolling(now: _now, elapsed: _elapsed);
  StoredLocationMigration? _trackedMigration;
  bool _keepNewerSelection = false;
  String? _migrationSaveWarning;
  String? _migrationConflictLocationId;
  _MigrationReconnect? _migrationReconnect;
  // The user gave up that connection, or another client opened a tunnel,
  // since the last command of this window.
  bool _moveReconnectReplaced = false;
  _ServerChange? _preparedChange;
  // This device while its AmneziaWG profile is given back, then until a list
  // of the account tells what is left of it. [confirmed] once the API said
  // that the profile is gone.
  bool _releasingAmneziaWg = false;
  ({String id, bool confirmed})? _releasedDevice;
  late final _reconnect = ReconnectSchedule(
    linux: PlatformFeatures.isLinux,
    elapsed: _elapsed,
  );
  bool _automaticReconnectInProgress = false;
  bool _sessionValidationPending = false;
  bool _sessionStorageUnavailable = false;
  // The code of the failure that left the saved session unread.
  String? _sessionStorageFailureCode;
  String? _savedSessionVerificationErrorMessage;
  bool _sessionRecoveryInProgress = false;
  Timer? _savedSessionVerificationTimer;
  int _savedSessionVerificationRetries = 0;
  static const _savedSessionVerificationDelays = [500, 1500, 3000];
  bool get savedSessionVerificationPending =>
      _sessionValidationPending || _sessionStorageUnavailable;
  bool get sessionStorageUnavailable => _sessionStorageUnavailable;

  /// Linux keeps the saved session in fuzevpnd: while the service is not
  /// running, whether any session is saved at all is unknown. The session
  /// is read again once the service answers ([retryRuntimeVerification]).
  bool get savedSessionAwaitsService =>
      _sessionStorageUnavailable &&
      PlatformFeatures.isLinux &&
      _sessionStorageFailureCode == 'broker_unavailable';

  /// The account notice says a saved session is retained: not while the
  /// service that keeps it is not running, which the unknown VPN state and
  /// its remedy already report.
  bool get showsSavedSessionNotice =>
      savedSessionVerificationPending && !savedSessionAwaitsService;
  bool get isVerifyingSavedSession => _sessionRecoveryInProgress;
  String? get savedSessionVerificationErrorMessage =>
      _followable(_savedSessionVerificationErrorMessage);
  bool _windowListenerStarted = false;
  Future<String>? _deviceNameFuture;
  final _recovery = _Recovery();
  WireGuardTransport get _observedTransport =>
      activeProtocol == VpnProtocol.wireGuard
      ? WireGuardTransport.observed(_tunnelTransport)
      : WireGuardTransport.direct;
  Future<void> _securitySettingsWriteQueue = Future.value();
  Future<void> get _experienceSettingsWriteQueue => _experience.writes;
  bool _disposed = false;
  bool _disconnectUnconfirmed = false;
  bool _runtimeVerificationPending = false;
  bool _runtimeVerificationInProgress = false;
  bool _collectingStartupState = false;
  // Linux: the window only looks at the service again. It then writes and
  // announces what changed since [_tracedStates], and nothing else.
  bool _passiveObservation = false;
  final _tracedStates = <String, String>{};
  bool _runtimeInteractionStarted = false;
  String? _runtimeVerificationFailureCode;
  int? _runtimeVerificationWindowsError;
  // The code of the last native state read that failed, at any time (the
  // startup trace keeps its own, above).
  String? _lastNativeReadFailureCode;
  Timer? _runtimeVerificationTimer;
  int _runtimeVerificationRetries = 0;
  static const _runtimeVerificationDelays = [250, 1000, 2000];
  // Windows starts the installed service with delayed auto-start. Keep passive
  // observations alive for about five minutes instead of abandoning it before
  // SCM has started the service. Other observation failures remain short-lived.
  static const _serviceStartupVerificationDelays = [
    250,
    1000,
    2000,
    5000,
    10000,
    15000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
  ];
  static const _runtimeVerificationMessage =
      'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.';
  bool _isSigningOut = false;
  bool _isExpiringSession = false;
  Timer? _tunnelHealthTimer;
  bool _tunnelHealthCheckInProgress = false;
  int _consecutiveDisconnectedChecks = 0;
  int _consecutiveHealthFailures = 0;
  bool _tunnelHealthUnconfirmed = false;
  _AutomaticRefusals? _automaticRefusals;
  // An attempt that must not touch the tunnel in place any more: it only ends
  // the requests it has begun.
  int? _refusedAttempt;

  // Until it expires, creating the OpenVPN profile again returns the same
  // certificate, and the servers re-verify it at every TLS renegotiation, so
  // expiry also ends an established tunnel. A connection renews it first
  // when it expires within this window.
  static const _openVpnRenewalWindow = Duration(days: 14);
  // Native codes for a server that refused this device's certificate, and
  // the renewal trigger each one gives the next attempt. The last one is no
  // proof: the server stopped answering once it had the certificate, which a
  // refusal during the TLS negotiation and a network cut both look like. Its
  // renewal keeps the current certificate when the API cannot renew it, and
  // an automatic reconnection the API leaves unanswered replays the profile
  // the service holds ([_openVpnCertificateOnlySuspected]).
  static const _openVpnCertificateRefusals = {
    'openvpn_certificate_expired': 'openvpn_certificate_expired',
    'openvpn_client_certificate_rejected': 'certificate_invalid',
    'openvpn_client_certificate_unconfirmed': 'automatic',
  };
  // Dates only: the certificate itself never enters Dart memory beyond
  // import. Known from the last activation the control plane returned.
  ({String deviceId, DateTime notAfter})? _openVpnCertificate;
  // The server refused that certificate when a tunnel used it.
  ({String deviceId, String trigger})? _openVpnCertificateRefusal;
  // The connection attempt that ended because the API could say nothing of
  // the certificate, neither for nor against it.
  int? _openVpnCertificateUnansweredOperation;
  // The device whose renewal was requested and whose renewed certificate has
  // not connected yet, with the SHA-256 of the pending CSR it was requested
  // for. Persisted before /renew: the server may issue the certificate (and
  // revoke the previous one) without its answer ever arriving, and replaying
  // the same pending CSR is free.
  String? _openVpnRenewalRequestedDeviceId;
  String? _openVpnRenewalCsrSha256;
  // An earlier run of the window requested that renewal, and the server never
  // said that it stored it: it may still replay the current certificate, whose
  // date this run has not read yet.
  bool _openVpnCertificateUnread = false;
  // Keep the server's deadline across connection commands. A rate limit
  // applies to the device, a readiness or IPv6 delay to one operation on the
  // server where the device is: it does not follow the device to another one.
  final _openVpnRefusals =
      <
        ({String deviceId, _OpenVpnRetryScope scope, String? locationId}),
        Refusal
      >{};

  /// [cancellable] is false for a command that only disconnects: an explicit
  /// stop joins it instead of interrupting it. It cannot be derived from
  /// [initialState], since a location change starts by disconnecting and
  /// then reconnects. [fromStop] marks the disconnect of an explicit stop,
  /// the only command that may start while that stop is in progress or while
  /// the runtime state is unknown. [userConnect] marks a connection the user
  /// asked for, which ends what an earlier explicit stop suspended.
  /// [fromLaunch] marks the command that serves the launch request: any other
  /// one cancels it.
  Future<void> _runConnectionCommand(
    Future<void> Function(int operationId) action, {
    VpnStatus? initialState,
    bool allowDuringUpdate = false,
    bool cancellable = true,
    bool fromStop = false,
    bool userConnect = false,
    bool fromLaunch = false,
  }) {
    if (_disposed ||
        (_isInstallingUpdate && !allowDuringUpdate) ||
        _isSigningOut ||
        _isRevokingCurrentDevice ||
        _experiencePreferenceWritesPending > 0 ||
        _securityPreferenceWritesPending > 0) {
      return Future<void>.value();
    }
    // Nothing else may start between the command a stop cancelled and the
    // disconnect of that stop.
    final stopping = _stopRequest;
    if (stopping != null && !fromStop) return stopping;
    // Another account's protection: only the disconnect of an explicit stop
    // may run, and only once its owner is away (fuzevpnd refuses it before).
    if (runtimeOwnedByAnotherUser && !(fromStop && runtimeOwnerAway)) {
      errorMessage = _otherSessionMessage;
      notifyListeners();
      return Future<void>.value();
    }
    if (!fromLaunch) _cancelLaunchIntent();
    if (_runtimeVerificationPending && !fromStop) {
      return retryRuntimeVerification();
    }
    final running = _connectionCommand;
    if (running != null) return running;

    if (userConnect || fromStop) _forgetEndedChangeNotice();
    // The user connects again: automatic connections resume with it.
    if (userConnect) {
      _userStoppedVpn = false;
      _serviceTimeline.recordConnectRequest();
      _serviceStopPending = false;
      _serviceTimeline.clearDisconnects();
      // The answer to this connection replaces the one to the last.
      if (PlatformFeatures.isLinux) {
        errorMessage = null;
        deviceEnrollmentIssue = null;
      }
    }
    final firstState =
        initialState ??
        (requiresExplicitDisconnect
            ? VpnStatus.disconnecting
            : VpnStatus.preparing);
    final command = _connectionStateMachine.beginCommand(
      firstState,
      target: selectedLocation,
      userConnect: userConnect,
      fromLaunch: fromLaunch,
      cancellable: cancellable,
    );
    _tunnelRevision++;
    _runtimeInteractionStarted = true;
    _diagnosticGeneration++;
    _diagnosticCandidate = null;
    _diagnosticOperation = firstState == VpnStatus.disconnecting
        ? 'disconnect'
        : 'connect';
    _moveReconnectReplaced = false;
    notifyListeners();
    unawaited(_executeConnectionCommand(command, action));
    return command.done;
  }

  /// Snapshot the Linux service before the first API/storage await. Otherwise
  /// an external stop during that await would precede our first preparation
  /// and the command would incorrectly look newer than the stop.
  Future<void> _runGuardedLinuxCommand(
    int operationId,
    Future<void> Function(int operationId) action,
  ) async {
    if (_sharedTunnelService && _connectionCommandCancellable) {
      try {
        await DaemonChannel.trackStopWithoutPreparation();
      } on PlatformException catch (error) {
        if (error.code != 'not_implemented') {
          if (_transitionConnection(operationId, VpnStatus.error)) {
            errorMessage = _wireGuardPlatformErrorMessage(error.code);
          }
          return;
        }
      }
    }
    if (_connectionCommandCancellable &&
        _acceptConnectionOperation(operationId)) {
      await _awaitPendingProfileWrite();
      // The settings saved at this moment, not those of the last read.
      if (_sharedConnectionPreferences &&
          _acceptConnectionOperation(operationId)) {
        await _reloadSavedSettings();
      }
    }
    if (_acceptConnectionOperation(operationId)) await action(operationId);
  }

  void _cancelCommandFromService(VpnCommand? command, {bool replaced = false}) {
    if (_disposed ||
        command == null ||
        !_connectionStateMachine.cancelFromService(
          command,
          replaced: replaced,
        )) {
      return;
    }
    if (!replaced) {
      _noteServiceStop();
    } else if (_recovery.attempt == command.id) {
      _recovery.attempt = command.cancellation!.generation;
    }
  }

  Future<void> _executeConnectionCommand(
    VpnCommand command,
    Future<void> Function(int operationId) action,
  ) async {
    final operationId = command.id;
    final recovers = _recovery.attempt == operationId;
    // Only a failure lasts: the service says its own state again.
    final cause = _showsFailure
        ? _failureCause
        : errorMessage == _lastServiceStateMessage
        ? null
        : errorMessage;
    var deviceChanged = false;
    Object? failure;
    StackTrace? trace;
    try {
      try {
        if (PlatformFeatures.isLinux) {
          await DaemonChannel.runConnectionCommand(
            () => _runGuardedLinuxCommand(operationId, action),
            onCancelled: () => _cancelCommandFromService(
              command,
              replaced: recovers || command.fromLaunch,
            ),
            onDeviceChanged: () => deviceChanged = true,
            expectedDeviceId: () => _sharedDeviceBinding && !_binding.unsaved
                ? currentDeviceId ?? ''
                : null,
          );
        } else {
          await action(operationId);
        }
      } finally {
        if (command.cancellation == null) {
          await _leavePassingState(operationId);
          if (PlatformFeatures.isLinux) {
            await _keepBlockedStateShown(operationId);
          }
          if (deviceChanged || command.failure == _deviceChangedCode) {
            await _endAfterDeviceChange(
              operationId,
              userAsked: command.userConnect,
            );
          }
        }
        // A service event can also have arrived during reconciliation.
        final cancelled = command.cancellation;
        if (cancelled != null &&
            _isCurrentConnectionGeneration(cancelled.generation)) {
          await (cancelled.replaced
              ? _observeReplacedAttempt(
                  cancelled.generation,
                  cause: cause,
                  fromLaunch: command.fromLaunch,
                )
              : _observeCompletedServiceStop(cancelled.generation));
        }
      }
    } catch (error, stackTrace) {
      failure = error;
      trace = stackTrace;
    } finally {
      try {
        _failureCause =
            (vpnStatus == VpnStatus.blocked || vpnStatus == VpnStatus.error) &&
                errorMessage != _lastServiceStateMessage
            ? errorMessage
            : null;
        _failureLocationId = command.target?.id;
        _forgetUnusedOptions();
        _finishDiagnosticOperation(operationId);
        // A successful explicit connection supersedes an earlier service stop.
        if (command.userConnect &&
            _acceptConnectionOperation(operationId) &&
            vpnStatus == VpnStatus.connected) {
          _userStoppedVpn = false;
          unawaited(_endDeviceRemoval(operationId));
        }
      } finally {
        _connectionStateMachine.finishCommand(
          command,
          error: failure,
          stackTrace: trace,
        );
      }
      // A connect or disconnect changes the route to the API. This also
      // refreshes addresses after connectivity hints seen meanwhile.
      if (!_disposed) _api.resetConnections();
      _refreshMissingDevice();
      if (vpnStatus == VpnStatus.connected && command.userConnect) {
        _forgetPreparationFailures();
        _prepareProtocolsIfPossible();
      }
      unawaited(_reloadChangedSharedPreferences());
      _notifyIfActive();
    }
  }

  /// No command may begin from a passing state. A command that still owns
  /// the state machine and ends in preparing, connecting or disconnecting
  /// therefore gives way to the native truth, read once more. The message
  /// the command left, if any, is kept.
  Future<void> _leavePassingState(int operationId) async {
    if (_disposed || !_acceptConnectionOperation(operationId)) return;
    if (vpnStatus != VpnStatus.preparing &&
        vpnStatus != VpnStatus.connecting &&
        vpnStatus != VpnStatus.disconnecting) {
      return;
    }
    final message = errorMessage;
    try {
      await _restoreNetworkStateAfterFailedDisconnect(
        activeProtocol ?? _retainedProtectionProtocol,
        operationId: operationId,
      );
      if (message != null && _acceptConnectionOperation(operationId)) {
        errorMessage = message;
      }
    } catch (_) {
      // The state stays as the command left it.
    }
  }

  bool _acceptConnectionOperation(int? operationId) =>
      _connectionStateMachine.owns(operationId);

  bool _isCurrentConnectionGeneration(int generation) =>
      !_disposed && _connectionStateMachine.generation == generation;

  bool _transitionConnection(int? operationId, VpnStatus state) =>
      _connectionStateMachine.transition(operationId, state);

  Future<void>? _invalidateConnectionOperation({VpnStatus? state}) {
    _connectionStateMachine.invalidate(state: state);
    return _connectionCommand;
  }

  void _recordNativeConnectionFailure(int? operationId, String? code) =>
      _connectionStateMachine.recordFailure(operationId, code);

  /// Rises with every explicit stop, wherever it was asked for, and with
  /// every tunnel opened elsewhere. Both are later decisions than a
  /// connection that waits for a sign-in, which resumes only if none came.
  /// On Windows it always resumes: the kill switch has to be released before
  /// the sign-in, by a disconnect the application itself asks for.
  int get connectionDecisions => _connectionDecisions;
  int _connectionDecisions = 0;

  void _endWaitingConnection() {
    if (!PlatformFeatures.isLinux) return;
    _connectionDecisions++;
    if (_pendingSignInPrompt == _SignInPrompt.connection) {
      _pendingSignInPrompt = _SignInPrompt.account;
    }
  }

  _SignInPrompt? _takeSignInPrompt() {
    final prompt = _pendingSignInPrompt;
    _pendingSignInPrompt = null;
    return prompt;
  }

  bool takeSignInPrompt() => _takeSignInPrompt() != null;

  /// The shell always asks for the missing account. Only a VPN request
  /// interrupted by sign-in carries an instruction to start a tunnel.
  bool takeSignInConnectionRequest() =>
      _takeSignInPrompt() == _SignInPrompt.connection;

  VpnDevice? get penultimateDevice {
    if (devices.length < 2) return null;
    final ordered = [...devices]
      ..sort((first, second) {
        final firstDate =
            first.createdAt ?? DateTime.fromMillisecondsSinceEpoch(0);
        final secondDate =
            second.createdAt ?? DateTime.fromMillisecondsSinceEpoch(0);
        return firstDate.compareTo(secondDate);
      });
    return ordered[ordered.length - 2];
  }

  VpnDevice? get _currentDevice =>
      devices.where((device) => device.deviceId == currentDeviceId).firstOrNull;

  bool get isLocationMigrationActive =>
      locationMigration != null &&
      locationMigration!.status != LocationMigrationStatus.blocked;

  bool get migrationReconnectPending =>
      _migrationReconnect != null &&
      (isLocationMigrationActive || _trackedMigration != null);

  bool get isLocationMigrationPaused => _migrationPolling.paused;

  /// Linux: the traffic stays blocked for a change of server that is still
  /// followed and connects at its end, or whose connection was given up here
  /// or replaced by the tunnel of another client. None of them is a failure.
  bool get blockedByServerChange =>
      PlatformFeatures.isLinux &&
      (_moveReconnectReplaced ||
          (migrationReconnectPending && _followsServerChange));

  /// Until it completes, or until it is paused, blocked or interrupted.
  bool get _followsServerChange =>
      !isLocationMigrationPaused &&
      (isPollingLocationMigration || _migrationPolling.scheduled);

  bool get migrationRetryPending => _migrationPolling.retryPending;

  bool get canRefreshMigration =>
      (locationMigration != null || _trackedMigration != null) &&
      (locationMigrationError != null || isLocationMigrationPaused);

  static const _moveDoneMessage =
      'Serveur modifié. Vous pouvez maintenant vous connecter.';

  /// Linux: the change of server ended, and nothing connects after it (one
  /// resumed when the window opened, for example).
  bool get moveAwaitsConnection =>
      PlatformFeatures.isLinux &&
      locationMigrationMessage == _moveDoneMessage &&
      vpnStatus != VpnStatus.connected &&
      errorMessage == null &&
      deviceEnrollmentIssue == null &&
      !isConnectionBusy;

  bool get migrationShowsConnectionError =>
      errorMessage != null &&
      (errorMessage == locationMigrationMessage ||
          errorMessage == locationMigrationError ||
          errorMessage == _migrationSaveWarning);

  String? _migrationMessage(String Function(String) translate) {
    final template = _migrationMessageTemplate;
    if (template == null) return null;
    final text = translate(template);
    final name = _migrationMessageLocation;
    return name == null ? text : text.replaceAll('{location}', name);
  }

  String? get locationMigrationNotice =>
      localizeMigrationNotice((text) => text);

  String? localizeMigrationNotice(String Function(String) translate) {
    final lines = {
      ?_migrationMessage(translate),
      for (final warning in {locationMigrationError, _migrationSaveWarning})
        if (warning != null) translate(warning),
    };
    return lines.isEmpty ? null : lines.join('\n');
  }

  /// Why the change just confirmed did not lead to its city, if so.
  String? localizeLocationChangeFailure(String Function(String) translate) {
    final error = locationMigrationError;
    if (error != null) return translate(error);
    if (!PlatformFeatures.isLinux || isLocationMigrationActive) return null;
    final issue = deviceEnrollmentIssue;
    if (issue != null) return issue.localizedMessage(translate);
    final message = errorMessage;
    return message == null ? null : translate(message);
  }

  /// The city of a device that the API does not move, when connecting there
  /// is a way out.
  Location? get returnableDeviceCity {
    final city = deviceEnrollmentIssue?.city;
    return city == null || !canRetryConnection
        ? null
        : locations.where((item) => item.id == city.id).firstOrNull;
  }

  /// Chooses that city again and connects there, under the protection in
  /// place.
  Future<void> returnToDeviceCity() async {
    final city = returnableDeviceCity;
    if (city == null) return;
    if (selectedLocation?.id != city.id) {
      final result = await _selectLocation(city);
      if (result != LocationChangePreparation.selectedLocally) {
        deviceEnrollmentIssue = null;
        _failureLocationId = city.id;
        errorMessage = result == LocationChangePreparation.noLongerPublished
            ? _serverUnavailableMessage
            : experienceSettingsError;
        notifyListeners();
        return;
      }
    }
    await retryConnection();
  }

  /// Cancels the local request to connect, not the accepted server move.
  void cancelMigrationReconnect() {
    if (!migrationReconnectPending) return;
    _dropMigrationReconnect();
    notifyListeners();
  }

  void _dropMigrationReconnect() {
    if (_migrationReconnect == null) return;
    _migrationReconnect = null;
    _moveReconnectReplaced = true;
    _showProtectionLeftByMove();
  }

  void _migrationSelectionChanged(String id) {
    final target =
        _trackedMigration?.targetLocationId ??
        locationMigration?.targetLocationId;
    if (target == null) return;
    _keepNewerSelection = target != id;
    if (_keepNewerSelection) _dropMigrationReconnect();
  }

  bool isFavoriteLocation(Location location) =>
      favoriteLocationIds.contains(location.id);

  bool isRecentLocation(Location location) =>
      recentLocationIds.contains(location.id);

  List<Location> get orderedLocations {
    final result = [...locations];
    result.sort((first, second) {
      final firstFavorite = favoriteLocationIds.contains(first.id);
      final secondFavorite = favoriteLocationIds.contains(second.id);
      if (firstFavorite != secondFavorite) return firstFavorite ? -1 : 1;
      final firstRecent = recentLocationIds.indexOf(first.id);
      final secondRecent = recentLocationIds.indexOf(second.id);
      if (firstRecent != secondRecent) {
        if (firstRecent < 0) return 1;
        if (secondRecent < 0) return -1;
        return firstRecent.compareTo(secondRecent);
      }
      return first.displayName.compareTo(second.displayName);
    });
    return result;
  }

  Future<void> initialize() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('startup', 'initialize', 'begin');
    try {
      await _initialize();
      if (_linuxReports != null && !_disposed) unawaited(_resumeDiagnostics());
      _traceControllerPhase(
        'startup',
        'initialize',
        'completed',
        code: _disposed ? 'cancelled' : 'initialized',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'startup',
        'initialize',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    }
  }

  Future<void> retryLaunchPreferences({bool notificationsOnly = false}) async {
    if (_disposed || !isInitialized || retryingLaunchPreferences) return;
    // Retrying the notification switch must not trigger a VPN connection.
    final pendingLaunch = !notificationsOnly && !autoConnectKnown;
    final epoch = _sessionEpoch;
    retryingLaunchPreferences = true;
    notifyListeners();
    try {
      await _readLaunchPreferences(
        retry: true,
        notificationsOnly: notificationsOnly,
      );
      if (!_disposed &&
          pendingLaunch &&
          epoch == _sessionEpoch &&
          _launch.connects &&
          !_isSigningOut) {
        _launch.deferred = true;
        await _resumeLaunchRequest();
      }
    } finally {
      retryingLaunchPreferences = false;
      if (!_disposed) notifyListeners();
    }
  }

  /// The service may have been upgraded or rolled back while the window
  /// stayed open. Forget only its capabilities and derived selections.
  /// The public catalogue and the account's entries remain valid.
  Future<void> _refreshServiceCapabilities() async {
    if (_disposed) return;
    final epoch = ++_serviceCapabilitiesEpoch;
    _wireguard.invalidateServiceHello();
    openVpnRuntimeAvailable = false;
    _openVpnAvailabilityUnknown = true;
    _stealthEngine = null;
    _stealthEngineRead = false;
    _stealthEngineReading = null;
    _stealthAvailabilityRequest = null;
    _amneziaWgEngine = null;
    _amneziaWgEngineRead = false;
    _amneziaWgLocations = null;
    _amneziaWgRefresh = null;
    _amneziaWgProfileRecord = null;
    await Future.wait([
      _loadOpenVpnRuntime(),
      _readStealthEngine(),
      _readAmneziaWgEngine(),
    ]);
    if (_disposed || epoch != _serviceCapabilitiesEpoch) return;
    notifyListeners();
    // Keep service event delivery independent of the remote API.
    if (_stealthEngine != null) {
      _handStealthEntriesToService();
      unawaited(refreshStealthAvailability());
    }
    if (_amneziaWgEngine != null && _amneziaWgCatalog == null) {
      unawaited(refreshAmneziaWg());
    }
  }

  Future<void> _loadOpenVpnRuntime() async {
    final epoch = _serviceCapabilitiesEpoch;
    final clock = Stopwatch()..start();
    _traceControllerPhase('runtime_state', 'openvpn_availability', 'begin');
    try {
      final available = await _openVpn.isAvailable();
      if (_disposed || epoch != _serviceCapabilitiesEpoch) return;
      openVpnRuntimeAvailable = available;
      _openVpnAvailabilityUnknown = false;
      _traceControllerPhase(
        'runtime_state',
        'openvpn_availability',
        'completed',
        code: openVpnRuntimeAvailable ? 'available' : 'unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      if (_disposed || epoch != _serviceCapabilitiesEpoch) return;
      _traceControllerFailure(
        'runtime_state',
        'openvpn_availability',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      openVpnRuntimeAvailable = false;
      _openVpnAvailabilityUnknown = true;
    }
    if (!_disposed) notifyListeners();
  }

  // An isolated failure of isAvailable does not trigger a retry of the
  // whole startup snapshot. Retry it when this command can use OpenVPN. On
  // Linux the package may be installed after any refusal: its absence is
  // never a lasting answer.
  bool get _shouldRetryOpenVpnAvailability => PlatformFeatures.isLinux
      ? !openVpnRuntimeAvailable &&
            protocolPreference == VpnProtocolPreference.openVpn
      : _openVpnAvailabilityUnknown &&
            (protocolPreference == VpnProtocolPreference.openVpn ||
                protocolPreference == VpnProtocolPreference.automatic);

  String get _linuxOpenVpnUnavailableMessage => _openVpnAvailabilityUnknown
      ? _linuxServiceUnavailableMessage
      : _linuxOpenVpnMissingMessage;

  String? _openVpnRefusalFor(Location? target) {
    if (!PlatformFeatures.isLinux || openVpnRuntimeAvailable) return null;
    final supported = target?.supportedProtocols;
    if (supported != null && !supported.contains(VpnProtocol.openVpn)) {
      return null;
    }
    if (protocolPreference == VpnProtocolPreference.openVpn) {
      return _linuxOpenVpnUnavailableMessage;
    }
    return null;
  }

  Future<T?> _safe<T>(Future<T> action) async {
    try {
      return await action;
    } catch (_) {
      return null;
    }
  }

  // Tracing is best-effort and records fixed phase names and bounded metadata.
  // It must not change the optional-load fallback or persist returned values.
  Future<T?> _traceOptionalLoad<T>(
    Future<T> action, {
    required String stage,
    String area = 'startup',
    void Function()? onFailure,
  }) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase(area, stage, 'begin');
    try {
      final value = await action;
      _traceControllerPhase(
        area,
        stage,
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
      return value;
    } catch (error) {
      onFailure?.call();
      _traceControllerFailure(
        area,
        stage,
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      return null;
    }
  }

  void _traceControllerPhase(
    String area,
    String stage,
    String event, {
    String? code,
    int? durationMs,
  }) {
    unawaited(
      DiagnosticLog.record(
        area: area,
        event: event,
        stage: stage,
        code: code,
        durationMs: durationMs,
      ),
    );
  }

  void _traceControllerFailure(
    String area,
    String stage,
    Object error, {
    String event = 'failed',
    int? durationMs,
  }) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: area,
        event: event,
        error: error,
        stage: stage,
        durationMs: durationMs,
      ),
    );
  }

  // Only a profile verified against the shared Linux store can consume a
  // binding written by another client. Never infer it from a device name.
  bool get _sharedDeviceBinding =>
      PlatformFeatures.isLinux && _profileSessionToken != null;

  Future<bool> _deviceBindingUnchanged(String? expected) async {
    if (expected != currentDeviceId) return false;
    if (!_sharedDeviceBinding) return true;
    try {
      final stored = await _store.currentDeviceId();
      return currentDeviceId == expected &&
          (stored == expected ||
              (stored == null && expected == _binding.unsavedId));
    } catch (error) {
      _traceControllerFailure('storage', 'device_binding_storage', error);
      return false;
    }
  }

  /// [removed]: the account no longer has this device.
  Future<bool> _forgetCurrentDeviceBinding({bool removed = false}) async {
    final session = _sessionEpoch;
    final stored = _binding.storedId;
    currentDeviceId = null;
    final binding = _binding;
    realDeviceLocation = null;
    if (_sharedDeviceBinding) {
      if ((removed || stored != null) &&
          await _safe(
                removed
                    ? _keepDeviceRemoval(stored)
                    : _store.compareAndSetCurrentDeviceId(stored, null),
              ) !=
              true) {
        return false;
      }
    } else {
      await _safe<void>(_store.clearCurrentDeviceId());
    }
    if (_disposed || _sessionEpoch != session || _binding != binding) {
      return false;
    }
    // The device is gone or its identity replaced: its stealth entries and
    // configuration are of no use to the next one.
    await _clearStealthCache();
    return true;
  }

  // Keep the server delay across card rebuilds and account switches. Timer
  // ticks count elapsed periods even after a busy frame, while the wall clock
  // catches up immediately on returning from suspend.
  int? _remainingVerificationEmailDelay(String? userId) {
    final hold = _verificationEmailCooldowns[userId];
    if (hold == null) return null;
    final elapsed = _now().difference(hold.started).inSeconds;
    final ticks = hold.timer.tick;
    final remaining = hold.seconds - (elapsed > ticks ? elapsed : ticks);
    if (remaining > 0) return remaining;
    hold.timer.cancel();
    _verificationEmailCooldowns.remove(userId);
    return null;
  }

  void _resetVerificationEmailNotice(String? userId) {
    verificationEmailRetryAfterSeconds = _remainingVerificationEmailDelay(
      userId,
    );
    verificationEmailNotice = verificationEmailRetryAfterSeconds == null
        ? null
        : 'Un e-mail vient d’être envoyé. Vous pourrez en demander un autre dans {seconds} s.';
  }

  void _updateVerificationEmailCooldown(String? userId) {
    if (!_verificationEmailCooldowns.containsKey(userId)) return;
    if (profile?.userId != userId) {
      _remainingVerificationEmailDelay(userId);
      return;
    }
    final previous = verificationEmailRetryAfterSeconds;
    _resetVerificationEmailNotice(userId);
    if (previous != verificationEmailRetryAfterSeconds &&
        deviceEnrollmentIssue?.kind ==
            DeviceEnrollmentIssueKind.emailVerificationRequired) {
      notifyListeners();
    }
  }

  /// Requests a new confirmation e-mail from the e-mail confirmation card.
  Future<void> resendVerificationEmail() async {
    final userId = profile?.userId;
    if (userId == null || _disposed) return;
    _updateVerificationEmailCooldown(userId);
    if (!canResendVerificationEmail || profile?.userId != userId) return;
    final sessionEpoch = _sessionEpoch;
    _verificationEmailRequests.add(userId);
    verificationEmailNotice = null;
    notifyListeners();
    const failed = 'L’e-mail n’a pas pu être envoyé. Réessayez plus tard.';
    String notice;
    int? retryAfter;
    try {
      final token = await _accessToken();
      if (token == null || !_isCurrentSession(sessionEpoch, userId)) {
        notice = 'Connectez-vous à votre compte avant de vous connecter.';
      } else if (_isUnconfirmed(token)) {
        notice = failed;
      } else {
        await _api.resendVerificationEmail(token);
        notice =
            'E-mail envoyé. Ouvrez le lien qu’il contient, puis réessayez de vous connecter.';
      }
    } on ApiException catch (error) {
      retryAfter = error.errorCode == 'verification_email_cooldown'
          ? error.retryAfterSeconds
          : null;
      notice = failed;
    } on PlatformException catch (error) {
      notice = _linuxServiceMessage(error.code) ?? failed;
    } catch (_) {
      notice = failed;
    }
    if (_disposed) return;
    _verificationEmailRequests.remove(userId);
    if (retryAfter != null && retryAfter > 0) {
      _verificationEmailCooldowns[userId] = (
        started: _now(),
        seconds: retryAfter,
        timer: Timer.periodic(
          const Duration(seconds: 1),
          (_) => _updateVerificationEmailCooldown(userId),
        ),
      );
      if (profile?.userId == userId) _resetVerificationEmailNotice(userId);
    } else if (_isCurrentSession(sessionEpoch, userId)) {
      verificationEmailNotice = notice;
    }
    notifyListeners();
  }

  /// Best effort: if the server cannot retire the old device now, the new
  /// enrollment still runs and reports the device limit when it is reached.
  Future<void> _retireUnreadableDevice(String token) async {
    final deviceId = currentDeviceId;
    if (deviceId == null) return;
    try {
      _invalidateDeviceSnapshots();
      await _api.revokeDevice(token: token, deviceId: deviceId);
      devices = devices
          .where((item) => item.deviceId != deviceId)
          .toList(growable: false);
    } catch (_) {
      // The old device then stays listed in Devices, where it can be removed.
    }
  }

  Future<String> _deviceName() async {
    final cached = _deviceNameFuture;
    if (cached != null) return cached;
    final future = _loadDeviceName();
    _deviceNameFuture = future;
    return future;
  }

  Future<String> _loadDeviceName() async {
    try {
      final name = (await _window.deviceName()).trim();
      if (name.isNotEmpty) return name;
    } catch (_) {
      // The native version bridge is informative; enrollment keeps a safe
      // fallback if an older runner or a test double does not expose it.
    }
    return PlatformFeatures.isLinux
        ? 'FuzeVPN ${BrandConfig.appVersion} -- Linux'
        : 'FuzeVPN ${BrandConfig.appVersion} -- Windows';
  }

  /// Both protocols must describe one observation. Prefer the complete Linux
  /// report. Older services and injected transports still need separate reads.
  Future<VpnProtocol?> _networkProtectionOwner({
    String? tracePrefix,
    TunnelSnapshot? snapshot,
    int? expectedSessionEpoch,
  }) async {
    final generation = _connectionStateMachine.generation;
    // A login supersedes an account observation. It does not release the
    // computer's filters during a health check or an explicit VPN command.
    bool stale() =>
        !_isCurrentConnectionGeneration(generation) ||
        (expectedSessionEpoch != null && expectedSessionEpoch != _sessionEpoch);
    final wg = await _readProtection(
      VpnProtocol.wireGuard,
      status: snapshot?.protection?[VpnProtocol.wireGuard],
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_wireguard_protection',
    );
    if (stale()) return null;
    final ovpn = await _readProtection(
      VpnProtocol.openVpn,
      status: snapshot?.protection?[VpnProtocol.openVpn],
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_openvpn_protection',
    );
    if (stale()) return null;
    final presence = (wireGuard: wg.active, openVpn: ovpn.active);
    final owner = presence.retaining(_retainedProtectionProtocol);
    // A silent Linux tunnel can still require an explicit stop without filters.
    final tunnel = PlatformFeatures.isLinux && owner == null
        ? _unprotectedTunnel(snapshot?.service ?? await _readTunnelInPlace())
        : null;
    if (stale()) return null;
    _recordProtection(VpnProtocol.wireGuard, wg);
    _recordProtection(VpnProtocol.openVpn, ovpn);
    _tunnelWithoutProtection = tunnel;
    return owner ?? tunnel;
  }

  Future<ProtectionReading> _readProtection(
    VpnProtocol protocol, {
    NetworkProtectionStatus? status,
    String? tracePrefix,
  }) async {
    final stage = tracePrefix == null ? null : '${tracePrefix}_snapshot';
    if (status != null) {
      if (stage != null) {
        _traceNativeReadStart(stage);
        _traceNativeState(stage, status.active);
      }
      return (status: status, active: status.active);
    }
    final generation = _connectionStateMachine.generation;
    final bridge = _bridge(protocol);
    status = await _readNativeState<NetworkProtectionStatus>(
      bridge.networkProtectionStatus(),
      traceStage: stage,
    );
    if (status != null || !_isCurrentConnectionGeneration(generation)) {
      return (status: status, active: status?.active);
    }
    final active = await _readNativeState<bool>(
      bridge.isNetworkProtectionActive(),
      traceStage: tracePrefix == null ? null : '${tracePrefix}_fallback',
    );
    return (status: null, active: active);
  }

  void _recordProtection(VpnProtocol protocol, ProtectionReading reading) {
    _protection.record(protocol, reading, linux: PlatformFeatures.isLinux);
    if (reading.active == true) _runtimeInteractionStarted = true;
  }

  Future<bool?> _nativeProtectionActive(VpnProtocol protocol) async {
    final generation = _connectionStateMachine.generation;
    final reading = await _readProtection(protocol);
    if (!_isCurrentConnectionGeneration(generation)) return null;
    _recordProtection(protocol, reading);
    return reading.active;
  }

  // These local traces deliberately use a separate area from automatic report
  // hooks. Only fixed stages, tri-state values and platform error codes enter
  // the log; exception messages/details and native payloads never do.
  void _traceNativeState(String stage, bool? value, {int? durationMs}) {
    final code = value == null
        ? 'unknown'
        : value
        ? 'true'
        : 'false';
    final former = _tracedStates[stage];
    _tracedStates[stage] = code;
    if (_passiveObservation && former == code) return;
    unawaited(
      DiagnosticLog.record(
        area: 'runtime_state',
        event: stage,
        stage: stage,
        durationMs: durationMs,
        code: code,
      ),
    );
  }

  void _traceNativeReadStart(String stage) {
    if (_passiveObservation) return;
    _traceControllerPhase('runtime_state', stage, 'begin');
  }

  void _traceNativeStateFailure(String stage, Object error, {int? durationMs}) {
    _tracedStates.remove(stage);
    if (_collectingStartupState) {
      _runtimeVerificationFailureCode ??= switch (error) {
        PlatformException() => error.code,
        MissingPluginException() => 'missing_plugin',
        FormatException() => 'invalid_response',
        _ => 'unknown_error',
      };
      if (error is PlatformException && error.details is Map) {
        final code = (error.details as Map)['win32_error'];
        if (code is int && code >= 0 && code <= 0xffffffff) {
          _runtimeVerificationWindowsError ??= code;
        }
      }
    }
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: '${stage}_failed',
        stage: stage,
        error: error,
        durationMs: durationMs,
      ),
    );
  }

  Future<T?> _readNativeState<T>(Future<T> action, {String? traceStage}) async {
    final clock = Stopwatch()..start();
    if (traceStage != null) _traceNativeReadStart(traceStage);
    try {
      final value = await action;
      if (traceStage != null) {
        _traceNativeState(traceStage, switch (value) {
          bool() => value,
          NetworkProtectionStatus() => value.active,
          _ => null,
        }, durationMs: clock.elapsedMilliseconds);
      }
      return value;
    } catch (error) {
      _lastNativeReadFailureCode = error is PlatformException
          ? error.code
          : null;
      if (traceStage != null) {
        _traceNativeStateFailure(
          traceStage,
          error,
          durationMs: clock.elapsedMilliseconds,
        );
        _traceNativeState(traceStage, null);
      }
      return null;
    }
  }

  bool get _retainedProtectionBlocksTraffic =>
      _protection[_retainedProtectionProtocol]?.blocksTraffic ?? false;

  static const _partialProtectionMessages = [
    'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.',
    'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
  ];

  String get _partialProtectionMessage => _retainsTunnelOnly
      ? _replacedMessage
      : _protection[_retainedProtectionProtocol] == null
      ? _partialProtectionMessages.first
      : _partialProtectionMessages.last;

  /// Linux: what is retained is only a tunnel that carries nothing any more.
  bool get _retainsTunnelOnly =>
      _tunnelWithoutProtection != null &&
      _tunnelWithoutProtection == _retainedProtectionProtocol;

  /// A server change keeps protections that do not block the traffic, and
  /// will bring the tunnel back by itself: nothing failed. Disconnect stays
  /// available through [_retainedProtectionProtocol].
  bool get _movesUnderPartialProtection =>
      migrationReconnectPending && _partialProtectionConfirmed;

  bool get _partialProtectionConfirmed =>
      PlatformFeatures.isLinux &&
      !runtimeOwnedByAnotherUser &&
      _retainedProtectionProtocol != null &&
      !_retainsTunnelOnly &&
      _protection[_retainedProtectionProtocol] != null &&
      !_retainedProtectionBlocksTraffic;

  /// No tunnel will follow the server change any more: the protections that
  /// it left are shown again. A running command restores them itself.
  void _showProtectionLeftByMove() {
    if (_connectionCommand != null || activeProtocol != null) return;
    if (vpnStatus == VpnStatus.blocked && !isLocationMigrationActive) {
      if (errorMessage == null ||
          _moveProgressMessages.contains(errorMessage)) {
        errorMessage = _interruptedUnderKillSwitch;
      }
      return;
    }
    if (vpnStatus != VpnStatus.disconnected || !_partialProtectionConfirmed) {
      return;
    }
    vpnStatus = VpnStatus.error;
    errorMessage = _partialProtectionMessage;
  }

  static const _accountRefusals = {
    DeviceEnrollmentIssueKind.deviceLimit,
    DeviceEnrollmentIssueKind.subscriptionRequired,
    DeviceEnrollmentIssueKind.emailVerificationRequired,
  };

  /// The account refused this device before any tunnel was tried (device
  /// limit, subscription, e-mail address to confirm): the same attempt would
  /// be refused again, and the protection this command armed would only cut
  /// the network until an explicit disconnection. Linux releases it. A
  /// protection found in place, or one a tried tunnel left, stays; the
  /// service refuses the stop if another client acted since.
  Future<void> _releaseProtectionAfterAccountRefusal(int? operationId) async {
    if (!PlatformFeatures.isLinux ||
        !_accountRefusals.contains(deviceEnrollmentIssue?.kind) ||
        !DaemonChannel.currentPreparationArmedWithoutTunnel) {
      return;
    }
    try {
      await _sendOwnDisconnect(_wireguard.disconnectAll);
    } catch (_) {
      // Kept: the restoration that follows shows it.
      return;
    }
    if (_acceptConnectionOperation(operationId)) {
      _retainedProtectionProtocol = null;
    }
  }

  /// Linux: what the running attempt already failed for. The blocked state is
  /// shown beside it, and does not replace it.
  String? _attemptFailure(int? operationId) {
    if (!PlatformFeatures.isLinux ||
        operationId == null ||
        (vpnStatus != VpnStatus.error && vpnStatus != VpnStatus.blocked)) {
      return null;
    }
    return _reasonIn(errorMessage);
  }

  /// Linux: why the service refused to open or to bring back a tunnel of
  /// [protocol].
  String? _platformFailureMessage(VpnProtocol protocol, String? code) =>
      !PlatformFeatures.isLinux || code == null
      ? null
      : _tunnelErrorMessage(protocol, code);

  /// Under a full block, [message] replaces the failure of the attempt, and
  /// [fallback] is said when there is none.
  Future<bool> _restoreRetainedNetworkProtection({
    int? operationId,
    int? expectedGeneration,
    String? message,
    String? fallback,
  }) async {
    final endpointResolutionFailed =
        operationId != null &&
        _command?.id == operationId &&
        _command?.failure == 'endpoint_resolution_failed';
    final owner = await _networkProtectionOwner();
    if (expectedGeneration != null &&
        !_isCurrentConnectionGeneration(expectedGeneration)) {
      return false;
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    _retainedProtectionProtocol = owner;
    if (owner == null) return false;
    final fullyBlocked = _retainedProtectionBlocksTraffic;
    final moving = _movesUnderPartialProtection;
    final cause = _attemptFailure(operationId);
    if (!_transitionConnection(
      operationId,
      fullyBlocked
          ? VpnStatus.blocked
          : moving
          ? VpnStatus.disconnected
          : VpnStatus.error,
    )) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    if (moving) {
      errorMessage = null;
      return true;
    }
    errorMessage = runtimeOwnedByAnotherUser
        ? _otherSessionMessage
        : fullyBlocked
        ? message ??
              (cause == _failedUnderKillSwitch ? null : cause) ??
              fallback ??
              _failedUnderKillSwitch
        : [?cause, _partialProtectionMessage].join('\n');
    if (endpointResolutionFailed && !runtimeOwnedByAnotherUser) {
      errorMessage = fullyBlocked
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. Le kill switch bloque toujours le trafic réseau. Réessayez lorsque le réseau est disponible.'
          : _protection[owner] == null
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'Le nom du serveur WireGuard n’a pas pu être résolu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
    }
    final failure = _command?.id == operationId ? _command?.failure : null;
    // Retrying behind a captive portal, or with a clock the protection keeps
    // from synchronizing, fails the same way: the kill switch text is
    // replaced by the only step that works, lifting the protection.
    final liftProtection = _liftProtectionMessage(failure);
    if (!runtimeOwnedByAnotherUser && liftProtection != null) {
      errorMessage = _besidePartialProtection(liftProtection);
    }
    // The API was not reached (network, clock), or the server never
    // confirmed the WireGuard handshake: the blocked state already says that
    // the protection holds, so the cause stays visible. A partial protection
    // keeps its own text, which says what is not blocked.
    if (!runtimeOwnedByAnotherUser && fullyBlocked && failure != null) {
      // Also offline, the API blocked, and the Stealth mode's own causes.
      errorMessage = _keptFailureMessage(failure) ?? errorMessage;
    }
    // What only this computer can change is said with it, or every retry
    // would fail the same way without a reason.
    final addressRefusal = _addressRefusalMessage(failure);
    if (!runtimeOwnedByAnotherUser && !fullyBlocked && addressRefusal != null) {
      errorMessage = '$addressRefusal\n$_partialProtectionMessage';
    }
    if (!runtimeOwnedByAnotherUser &&
        failure != null &&
        const {
          'installation_required',
          'openvpn_driver_restart_required',
          'openvpn_cleanup_failed',
          'openvpn_dns_configuration_failed',
          'openvpn_network_configuration_failed',
        }.contains(failure)) {
      final reason = _openVpnPlatformErrorMessage(failure);
      errorMessage = PlatformFeatures.isLinux
          ? _besidePartialProtection(reason)
          : reason;
    }
    return true;
  }

  void _resolveLocationSelection() {
    // Recompute a suggestion that was never chosen or used. A real choice
    // or last success must survive catalog reordering and, when removed,
    // require a new explicit choice.
    final selectedId = selectedLocation?.id;
    final preferredId =
        (selectedId != _suggestedLocationId ? selectedId : null) ??
        _unavailableLocationId ??
        _savedLocationId ??
        (_locationReadPending ? null : recentLocationIds.firstOrNull);
    selectedLocation = preferredId != null
        ? locations.where((item) => item.id == preferredId).firstOrNull
        : _connectionPreferencesPending
        ? null
        : preferredLocationForGroup(
            locations,
            protocolPreference: protocolPreference,
            openVpnRuntimeAvailable: openVpnRuntimeAvailable,
            stealthLocationIds: stealthLocationIds,
            amneziaWgLocationIds: amneziaWgLocationIds,
          );
    _suggestedLocationId = preferredId == null ? selectedLocation?.id : null;
    _locationSelectionUnavailable =
        preferredId != null && selectedLocation == null;
    _unavailableLocationId = _locationSelectionUnavailable ? preferredId : null;
  }

  void _replaceLocationDirectory(List<Location> refreshed) {
    final catalog = AmneziaWgCatalog.fromLocations(refreshed);
    locations = refreshed;
    _amneziaWgCatalog = catalog;
    _amneziaWgCatalogFailure = null;
    _amneziaWgLocations = null;
  }

  bool _publishLocationCatalog(int request, List<Location> refreshed) {
    if (request < _catalogBarrier) return false;
    _replaceLocationDirectory(refreshed);
    _catalogBarrier = request;
    _locationsRefreshFailed = false;
    isLoadingLocations = false;
    apiReachable = true;
    apiReachability = ApiReachability.reachable;
    _resolveLocationSelection();
    _scheduleCatalogueResume();
    return true;
  }

  Future<void> refreshLocations([String? savedLocation]) async {
    if (_disposed) return;
    // A retry from the page does not pass the stored choice again.
    if (selectedLocation == null && savedLocation != null) {
      _unavailableLocationId = savedLocation;
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('locations', 'catalogue_refresh', 'begin');
    final request = ++_catalogRequest;
    _catalogBarrier = request;
    final sessionEpoch = _sessionEpoch;
    bool current() =>
        !_disposed &&
        request == _catalogBarrier &&
        sessionEpoch == _sessionEpoch;
    isLoadingLocations = true;
    notifyListeners();
    try {
      final refreshed = await _api.locations();
      if (!current() || !_publishLocationCatalog(request, refreshed)) {
        _traceControllerPhase(
          'locations',
          'catalogue_refresh',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      _traceControllerPhase(
        'locations',
        'catalogue_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'locations',
        'catalogue_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        _locationsRefreshFailed = true;
        apiReachable = false;
        // Offline or blocked: the page says which, from the service.
        final connectivity = await _classifyApiFailure(error);
        if (current()) {
          apiReachability = _apiReachabilityOf(connectivity);
          _locationsFailureMessage =
              _connectivityMessage(connectivity) ??
              (error is ApiException ? _localApiFailureMessage(error) : null);
        }
      }
    } finally {
      if (!_disposed && request == _catalogBarrier) {
        isLoadingLocations = false;
        notifyListeners();
        if (apiReachable) _prepareProtocolsIfPossible();
      }
    }
  }

  /// Linux: a catalogue that failed to load says nothing about the chosen
  /// location. It is read once more before an attempt concludes from it.
  /// False when the attempt ended there.
  Future<bool> _loadMissingCatalogue(int operationId) async {
    if (!PlatformFeatures.isLinux ||
        !_locationsRefreshFailed ||
        locations.isNotEmpty) {
      return true;
    }
    if (!await _withReachableApi(
          operationId,
          () => refreshLocations(_savedLocationId),
        ) ||
        !_acceptConnectionOperation(operationId)) {
      return false;
    }
    if (_locationsRefreshFailed && locations.isEmpty) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _locationsFailureMessage ?? _apiUnreachableMessage;
      await _keepBlockedStateShown(operationId);
      notifyListeners();
      return false;
    }
    _connectionStateMachine.retarget(operationId, selectedLocation);
    return true;
  }

  DeviceEnrollmentIssue? _locationCapacityIssue(ApiException error) => switch ((
    error.statusCode,
    error.errorCode,
  )) {
    (409, 'server_full') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.serverFull,
      title: 'Serveur complet',
      message: 'Ce serveur n’a plus de place. Choisissez un autre emplacement.',
    ),
    (503, 'capacity_unavailable') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.capacityUnavailable,
      title: 'Disponibilité non confirmée',
      message:
          'La disponibilité de ce serveur ne peut pas être confirmée pour le moment. Choisissez un autre emplacement ou réessayez plus tard.',
    ),
    _ => null,
  };

  void _refreshAfterCapacityRejection(
    DeviceEnrollmentIssue issue,
    Location? rejectedLocation,
  ) {
    if (_disposed) return;
    if (issue.kind == DeviceEnrollmentIssueKind.serverFull &&
        rejectedLocation != null) {
      _replaceLocationDirectory(
        locations.where((item) => item.id != rejectedLocation.id).toList(),
      );
      if (selectedLocation?.id == rejectedLocation.id) {
        selectedLocation = null;
        _locationSelectionUnavailable = true;
        _unavailableLocationId = rejectedLocation.id;
      }
    }
    // Fetch a catalogue newer than the rejection. It must not delay native
    // cleanup or let an earlier, still pending GET reintroduce the full node.
    // Unknown capacity is not evidence that a server is full.
    unawaited(refreshLocations());
  }

  void _invalidateDeviceSnapshots() {
    // The same account and logical id can acquire a newer location or access
    // state. Session validation alone cannot attest an older GET snapshot.
    _devicesMutationEpoch++;
  }

  Future<void> refreshDevices() => _refreshDevices();

  // Keep the last known rows visible but read-only until the account and
  // the local binding have both been reconciled with a fresh device list.
  void _markDeviceListUncertain() {
    devicesReachable = false;
    devicesReachability = ApiReachability.unknown;
    deviceErrorMessage =
        'La liste de vos appareils ne peut pas être chargée pour le moment.';
  }

  Future<void> _refreshDevices({bool background = false}) async {
    // The local removal owns the binding until its cleanup finishes. A GET
    // could already observe the deletion before DELETE itself replies.
    if (_disposed || _isSigningOut || _isRevokingCurrentDevice) return;
    final clock = Stopwatch()..start();
    _traceControllerPhase('devices', 'device_catalogue_refresh', 'begin');
    var confirmed = false;
    var refreshEpoch = ++_devicesRefreshEpoch;
    var mutationEpoch = _devicesMutationEpoch;
    final cityDoubts = _deviceCityDoubts;
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        refreshEpoch == _devicesRefreshEpoch &&
        mutationEpoch == _devicesMutationEpoch;
    void finishLoading() {
      if (_isCurrentSession(sessionEpoch, userId) &&
          refreshEpoch == _devicesRefreshEpoch) {
        isLoadingDevices = false;
        notifyListeners();
      }
    }

    if (!background && profile != null) {
      isLoadingDevices = true;
      deviceErrorMessage = null;
      notifyListeners();
    }
    final token = await _traceOptionalLoad(
      _accessToken(),
      stage: 'device_catalogue_session_storage',
      area: 'storage',
    );
    if (!current()) {
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'discarded',
        code: 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      finishLoading();
      return;
    }
    if (token == null ||
        token.isEmpty ||
        profile == null ||
        (_sharedDeviceBinding && token != _profileSessionToken)) {
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'skipped',
        code: 'session_unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
      if (profile == null) {
        devices = const [];
        deviceErrorMessage = null;
      } else {
        // A failed local read tells us nothing about the account's quota.
        _markDeviceListUncertain();
      }
      finishLoading();
      return;
    }

    try {
      // Take matching snapshots around the GET. If the CLI changed the
      // binding meanwhile, its device may be newer than the returned list.
      final shared = _sharedDeviceBinding;
      final binding = shared ? await _store.currentDeviceId() : currentDeviceId;
      if (!current()) return;
      final deviceList = await _api.devices(token);
      if (!current()) return;
      if (shared) {
        final verified = await _accessToken();
        if (!current()) return;
        final latest = await _store.currentDeviceId();
        if (!current()) return;
        if (binding != latest || verified != _profileSessionToken) {
          _markDeviceListUncertain();
          return;
        }
        // A failed write after registration keeps the server's binding in
        // memory until the next attempt, unless another client replaced it.
        final effective = latest ?? _binding.unsavedId;
        if (effective != currentDeviceId) {
          currentDeviceId = effective;
          realDeviceLocation = null;
          refreshEpoch = _devicesRefreshEpoch;
          mutationEpoch = _devicesMutationEpoch;
        }
      }
      deviceLimit = deviceList.limit;
      devices = deviceList.devices;
      if (currentDeviceId != null && _currentDevice == null) {
        // The device may have been removed from another client while this
        // application was still open. Do not keep using its revoked logical
        // id for OpenVPN enrollment or location checks.
        final forgettingBinding = _forgetCurrentDeviceBinding(
          // Nobody removed a device that left with the only profile it had,
          // which this window gave back.
          removed:
              PlatformFeatures.isLinux &&
              currentDeviceId != _releasedDevice?.id,
        );
        // This accepted snapshot owns its own removal. Later mutations still
        // invalidate it while protected storage is being cleared.
        mutationEpoch = _devicesMutationEpoch;
        final forgotten = await forgettingBinding;
        if (!current()) return;
        if (!forgotten) {
          _markDeviceListUncertain();
          return;
        }
        _clearLocationMigrationState();
        await _safe<void>(_store.clearLocationMigration());
        if (!current()) return;
      } else if (currentDeviceId != null) {
        await _endDeviceRemoval(_userOperation);
        if (!current()) return;
      }
      if (_releasedDevice != null && !_releasingAmneziaWg) {
        await _settleAmneziaWgRelease();
        if (!current()) return;
      }
      if (_deviceRemoved) _noticeDeviceRemoved();
      if (PlatformFeatures.isLinux &&
          currentDeviceId == null &&
          devices.any((device) => device.hasAmneziaWgProfile == true)) {
        // Sign-out clears session data but the service retains the two
        // identities. Never select a device by name or by account quota.
        String? hint;
        try {
          hint = await _store.amneziaWgDeviceId();
          if (!current()) return;
          _amneziaWgHintReadPending = false;
        } catch (error) {
          if (!current()) return;
          _amneziaWgHintReadPending = true;
          _traceControllerFailure('storage', 'device_binding_storage', error);
        }
        if (!current()) return;
        if (hint != null &&
            hint.isNotEmpty &&
            devices.any(
              (device) =>
                  device.deviceId == hint && device.hasAmneziaWgProfile == true,
            )) {
          currentDeviceId = hint;
          _binding.unsaved = true;
          refreshEpoch = _devicesRefreshEpoch;
          mutationEpoch = _devicesMutationEpoch;
          try {
            final saved = await _binding.save(_store, shared: shared);
            if (!current()) return;
            if (!saved) {
              currentDeviceId = null;
              _markDeviceListUncertain();
              return;
            }
            _binding.unsaved = false;
          } catch (error) {
            if (!current()) return;
            // Enrollment retries this write before starting any tunnel.
            _traceControllerFailure('storage', 'device_binding_storage', error);
          }
        }
      }
      // A move of a device that is no longer the one of this computer has
      // nothing to bring back here.
      final followed =
          locationMigration?.deviceId ?? _trackedMigration?.deviceId;
      if (followed != null && followed != currentDeviceId) {
        _clearLocationMigrationState();
        await _safe<void>(_store.clearLocationMigration());
        if (!current()) return;
      }
      // The list can lag a successful attachment, including a 202. Only
      // forgetting or replacing this device may discard that evidence.
      if (_currentDevice?.hasAmneziaWgProfile == true) _amneziaWgBound = true;
      final currentLocation = _currentDevice?.location;
      if (currentLocation != null) {
        realDeviceLocation = currentLocation;
      } else if (_deviceCityDoubtful) {
        realDeviceLocation = null;
      }
      _settleDeviceCity(cityDoubts);
      devicesReachable = true;
      devicesReachability = ApiReachability.reachable;
      _deviceListUnreachable = false;
      deviceErrorMessage = null;
      confirmed = true;
      // On Linux an attempt that has just been refused still ends on its
      // reason: the next reading removes it.
      if (devices.length < deviceLimit &&
          !(PlatformFeatures.isLinux && _connectionCommand != null) &&
          deviceEnrollmentIssue?.kind ==
              DeviceEnrollmentIssueKind.deviceLimit) {
        deviceEnrollmentIssue = null;
        if (PlatformFeatures.isLinux) _leaveResolvedFailure();
      }
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'devices',
        'device_catalogue_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (error is ApiException && error.rejectsSession) {
        // A refusal belongs to the account that made the request. A CLI
        // login, token renewal or temporary store failure can supersede it.
        if (await _expireRefusedSession(token) || !current()) return;
      }
      devicesReachable = false;
      _deviceListUnreachable = _isApiTransportError(error);
      deviceErrorMessage =
          'La liste de vos appareils ne peut pas être chargée pour le moment.';
      final connectivity = await _classifyApiFailure(error);
      if (!current()) return;
      devicesReachability = _apiReachabilityOf(connectivity);
      deviceErrorMessage = connectivity == ConnectivityState.offline
          ? 'Cet ordinateur n’est pas connecté à Internet. Vos appareils se chargeront au retour de la connexion.'
          : _connectivityMessage(connectivity) ?? deviceErrorMessage;
    } finally {
      finishLoading();
      if (current() && confirmed) {
        _prepareProtocolsIfPossible(devicesConfirmed: true);
      }
    }
  }

  /// Reads the AmneziaWG engine and the full public location catalogue,
  /// including its capabilities. Nothing is asked while the service has no
  /// engine. A transient failure keeps what was known, and the next refresh
  /// asks again. Concurrent calls share one request.
  Future<void> refreshAmneziaWg() {
    if (_disposed) return Future.value();
    final running = _amneziaWgRefresh;
    if (running != null) return running;
    final request = () async {
      final epoch = _sessionEpoch;
      final serviceEpoch = _serviceCapabilitiesEpoch;
      bool current() =>
          !_disposed &&
          epoch == _sessionEpoch &&
          serviceEpoch == _serviceCapabilitiesEpoch;
      var changed = false;
      try {
        final wasRead = _amneziaWgEngineRead;
        final engine = await _readAmneziaWgEngine();
        changed = !wasRead && _amneziaWgEngineRead;
        if (engine == null || !current()) return;
        // Under a protection that keeps this window from the API, nothing
        // is sent.
        if (vpnStatus == VpnStatus.blocked &&
            !_apiReachableUnderRetainedProtection) {
          return;
        }
        final catalogRequest = ++_catalogRequest;
        final refreshed = await _api.locations();
        if (!current()) return;
        changed = _publishLocationCatalog(catalogRequest, refreshed) || changed;
      } catch (error) {
        if (current() && _amneziaWgCatalog == null) {
          _amneziaWgCatalogFailure = error;
        }
        _traceControllerFailure('locations', 'catalogue_refresh', error);
      } finally {
        if (changed && current()) notifyListeners();
      }
    }();
    _amneziaWgRefresh = request;
    unawaited(
      request.whenComplete(() {
        if (identical(_amneziaWgRefresh, request)) _amneziaWgRefresh = null;
      }),
    );
    return request;
  }

  /// Reads `GET /v1/me/stealth` for the signed-in account, after its
  /// profile is loaded and when the connection settings open. Only a 404
  /// says that the API predates the mode; a transient failure (429, 5xx,
  /// no answer) keeps what was known. Nothing is asked while the service
  /// has no engine. Concurrent calls share one request.
  Future<void> refreshStealthAvailability() {
    if (_disposed || _isSigningOut) return Future.value();
    if (profile == null) {
      // Signed out, only the engine can be known: read again if startup
      // could not, so that the settings show what a saved preference has.
      if (_stealthEngineRead) return Future.value();
      return _readStealthEngine().then((engine) {
        if (engine != null && !_disposed) notifyListeners();
      });
    }
    final running = _stealthAvailabilityRequest;
    if (running != null) return running;
    final request = _refreshStealthAvailability(_sessionEpoch, profile!.userId);
    _stealthAvailabilityRequest = request;
    // It never fails: every error is caught inside.
    unawaited(
      request.whenComplete(() {
        if (identical(_stealthAvailabilityRequest, request)) {
          _stealthAvailabilityRequest = null;
          _prepareProtocolsIfPossible();
        }
      }),
    );
    return request;
  }

  void _observeTunnelTransport(
    VpnProtocol? protocol, [
    StealthTunnelState? transport,
  ]) {
    _tunnelTransportEpoch++;
    _tunnelTransport = protocol == VpnProtocol.wireGuard ? transport : null;
    if (protocol == VpnProtocol.wireGuard && transport == null) {
      unawaited(_readTunnelTransport());
    }
  }

  /// Older services and cached activations require a separate observation.
  /// Retry failed reads from the health check, never across replacements.
  Future<void> _readTunnelTransport() async {
    final epoch = _tunnelTransportEpoch;
    if (_transportReadEpoch == epoch) return;
    _transportReadEpoch = epoch;
    try {
      final transport = await _wireguard.tunnelTransport();
      if (_disposed ||
          epoch != _tunnelTransportEpoch ||
          activeProtocol != VpnProtocol.wireGuard) {
        return;
      }
      _tunnelTransport = transport;
      notifyListeners();
    } catch (_) {
      // The display stays indeterminate until a read succeeds.
    } finally {
      if (_transportReadEpoch == epoch) _transportReadEpoch = null;
    }
  }

  /// Asks fuzevpnd whether this computer is online. Concurrent failures
  /// share one check, and a connection command asks once.
  Future<ConnectivityState> _checkConnectivity({int? operationId}) {
    final memo = _operationConnectivity;
    if (operationId != null &&
        memo != null &&
        memo.operationId == operationId) {
      return memo.state;
    }
    var state = _connectivityCheck;
    if (state == null) {
      final started = _connectivity.check().catchError(
        (Object _) => ConnectivityState.unknown,
      );
      state = started;
      _connectivityCheck = started;
      unawaited(
        started.whenComplete(() {
          if (identical(_connectivityCheck, started)) {
            _connectivityCheck = null;
          }
        }),
      );
    }
    if (operationId != null) {
      _operationConnectivity = (operationId: operationId, state: state);
    }
    return state;
  }

  /// An API request that failed on the way: no answer, a timeout, or a
  /// resolution that failed for the network (not a portal, nor the local
  /// service). A clock that made the TLS certificate look invalid is not
  /// one: its own text tells the cause.
  static bool _isApiTransportError(Object error) => switch (error) {
    ApiException(observedHttpStatus: null, errorCode: 'request_timeout') =>
      true,
    ApiException(
      observedHttpStatus: null,
      errorCode: 'api_resolution_unavailable',
      :final localErrorCode,
    ) =>
      const {
        'api_bootstrap_unavailable',
        'network_timeout',
        'network_unavailable',
      }.contains(localErrorCode),
    ApiException() => false,
    _ =>
      _isApiTransportFailure(error) &&
          _apiTransportFailureCode(error) != _apiClockFailureCode,
  };

  /// What an API failure says of this computer's connection: offline,
  /// online (the API is blocked), behind a captive portal, or unknown (the
  /// existing texts then stay). Null when [error] is not a transport
  /// failure. fuzevpnd's network_unavailable needs no check.
  Future<ConnectivityState?> _classifyApiFailure(
    Object error, {
    int? operationId,
  }) async {
    if (ConnectivityProbe.reportsOffline(error)) {
      return ConnectivityState.offline;
    }
    if (!_isApiTransportError(error)) return null;
    return _checkConnectivity(operationId: operationId);
  }

  /// The text of a classified API failure, or null to keep the existing
  /// one.
  String? _connectivityMessage(ConnectivityState? state) => switch (state) {
    ConnectivityState.offline => _offlineMessage,
    ConnectivityState.online => _apiBlockedNotice,
    ConnectivityState.captivePortal => _captivePortalMessage,
    _ => null,
  };

  static ApiReachability _apiReachabilityOf(ConnectivityState? state) =>
      switch (state) {
        ConnectivityState.offline => ApiReachability.offline,
        ConnectivityState.online ||
        ConnectivityState.captivePortal => ApiReachability.unreachable,
        _ => ApiReachability.unknown,
      };

  RetryDeadline _deadline(Duration wait) =>
      RetryDeadline(wait, now: _now, elapsed: _elapsed);

  bool _isCurrentSessionEpoch(int epoch) =>
      !_disposed && !_isSigningOut && epoch == _sessionEpoch;

  bool _isCurrentSession(int epoch, String? userId) =>
      _isCurrentSessionEpoch(epoch) && userId == profile?.userId;

  void _clearSubscriptionState() {
    _subscriptionGeneration++;
    _subscriptionRequest = null;
    subscription = null;
    isLoadingSubscription = false;
    subscriptionErrorMessage = null;
  }

  /// What the API said of the Stealth mode belongs to one account. The
  /// engine, and a version the API refused, belong to the service.
  void _clearStealthAccountState() {
    _stealthAvailability = null;
    _stealthAvailabilityRequest = null;
    _stealthServiceUnsupported = false;
    _stealthCache = null;
    _stealthRefused = null;
    _stealthBadRequest = null;
    _stealthRefreshHeld = null;
    _stealthRequestsNotBefore = null;
    _stealthAvailabilityNotBefore = null;
    _stealthRenewalNotBefore = null;
  }

  void _clearDnsFilterState() => _dnsFilter.clear();

  /// Reads the account's ad blocker. Called by its settings panel when it
  /// appears or on retry, never by startup. Concurrent calls share a request.
  Future<void> refreshDnsFilter() => _startDnsFilterRequest(null);

  /// Saves the account's choice. It applies to every device within seconds,
  /// connected or not. Ignored until the current value is known.
  Future<void> setAdBlocking(bool value) => _startDnsFilterRequest(value);

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _isSigningOut) return Future.value();
    final userId = profile?.userId;
    final epoch = _sessionEpoch;
    return _dnsFilter.request(
      hasAccount: userId != null,
      isCurrentSession: () => _isCurrentSession(epoch, userId),
      blockedMessage: _subscriptionApiBlocked
          ? _subscriptionApiBlockedMessage
          : null,
      adBlocking: adBlocking,
    );
  }

  Future<DnsFilterSettings> _exchangeDnsFilter(String token, bool? adBlocking) {
    _requireConfirmed(token);
    return adBlocking == null
        ? _api.dnsFilter(token)
        : _api.setAdBlocking(token: token, enabled: adBlocking);
  }

  Future<String?> _dnsFilterFailure(Object error, String? token) async {
    if (error is ApiException && error.rejectsSession) {
      await _expireRefusedSession(token);
      return null;
    }
    final connectivity = await _classifyApiFailure(error);
    return _connectivityMessage(connectivity) ??
        (error is ApiException ? _localApiFailureMessage(error) : null);
  }

  bool get _subscriptionApiBlocked =>
      runtimeOwnedByAnotherUser ||
      _runtimeVerificationPending ||
      _disconnectUnconfirmed;

  String get _subscriptionApiBlockedMessage => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : runtimeOwnedByAnotherUser
      ? _otherSessionMessage
      : 'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';

  /// Called by the account panel on opening or retry, never by startup.
  /// Concurrent refreshes share a request; only the owning account/session can
  /// publish its result. The previous same-account value survives a failed retry.
  Future<void> refreshSubscription() {
    if (_disposed || _isSigningOut) return Future.value();
    if (profile == null) {
      _clearSubscriptionState();
      notifyListeners();
      return Future.value();
    }
    final running = _subscriptionRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      subscriptionErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _sessionEpoch;
    final userId = profile!.userId;
    final generation = ++_subscriptionGeneration;
    // Reserve before notifying: a listener can synchronously request the same
    // refresh, and must share this request rather than start another one.
    final completion = Completer<void>();
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    notifyListeners();
    unawaited(
      _refreshSubscription(epoch, userId, generation).then(
        (_) => completion.complete(),
        onError: (Object error, StackTrace stack) =>
            completion.completeError(error, stack),
      ),
    );
    return completion.future;
  }

  Future<void> _refreshSubscription(
    int epoch,
    String userId,
    int generation,
  ) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_refresh', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration;
    String? token;
    try {
      token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'skipped',
          code: 'session_unavailable',
          durationMs: clock.elapsedMilliseconds,
        );
        _clearSubscriptionState();
        notifyListeners();
        return;
      }
      // The native state can change while protected storage is being read.
      if (_subscriptionApiBlocked) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'deferred',
          code: 'runtime_not_ready',
          durationMs: clock.elapsedMilliseconds,
        );
        subscriptionErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      _requireConfirmed(token);
      final loaded = await _api.subscription(token);
      if (!current()) return;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (error.rejectsSession) {
        // The in-memory cache is invalidated before any protected-store work.
        // Storage failures must not escape into the account dialog's callback.
        if (!await _expireRefusedSession(token) && current()) {
          subscriptionErrorMessage =
              'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
        }
        if (!_disposed) notifyListeners();
      } else {
        final connectivity = await _classifyApiFailure(error);
        if (!current()) return;
        subscriptionErrorMessage =
            _connectivityMessage(connectivity) ??
            _localApiFailureMessage(error) ??
            'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      final connectivity = await _classifyApiFailure(error);
      if (!current()) return;
      subscriptionErrorMessage =
          _connectivityMessage(connectivity) ??
          'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
    }
  }

  /// Re-read access before preparing WFP. Cached billing cannot decide a new
  /// connection: the user may have subscribed since the previous refusal.
  /// Failed or unrecognized billing responses leave enrollment authoritative.
  Future<bool> _checkSubscriptionBeforeConnection(
    String token, {
    int? operationId,
  }) async {
    final userId = profile?.userId;
    if (userId == null || !_acceptConnectionOperation(operationId)) {
      return false;
    }
    final epoch = _sessionEpoch;
    final generation = ++_subscriptionGeneration;
    final completion = Completer<void>();
    // Supersede older panel responses and let an account panel opened during
    // this check join it without issuing a competing request.
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_preflight', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration &&
        _acceptConnectionOperation(operationId);
    notifyListeners();
    try {
      _requireConfirmed(token);
      final loaded = await _api.subscription(token);
      if (!current()) return false;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      final denied =
          loaded.status != SubscriptionStatus.unknown && !loaded.hasAccess;
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'completed',
        code: denied
            ? 'access_denied'
            : loaded.status == SubscriptionStatus.unknown
            ? 'access_unknown'
            : 'access_allowed',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!denied) return true;
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      errorMessage = null;
      _setSubscriptionRequiredIssue();
      _diagnosticCandidate = DiagnosticError(
        code: 'subscription_required',
        domain: 'api',
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
      return false;
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      if (!error.hasLocalCause &&
          (error.isUnauthorized ||
              (error.statusCode == HttpStatus.forbidden &&
                  error.observedHttpStatus == HttpStatus.forbidden &&
                  error.errorCode == 'subscription_required'))) {
        await _handleDeviceEnrollmentError(
          error,
          token: token,
          identityWasReset: false,
          operationId: operationId,
        );
        return false;
      }
      subscriptionErrorMessage =
          _localApiFailureMessage(error) ??
          'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      return true;
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      subscriptionErrorMessage =
          'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      return true;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (_isCurrentSession(epoch, userId) &&
          generation == _subscriptionGeneration) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
      completion.complete();
    }
  }

  void _finishAbandonedSubscriptionPreflight(int? operationId) {
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return;
    }
    if (requiresExplicitDisconnect) {
      _transitionConnection(
        operationId,
        _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
      );
      return;
    }
    _transitionConnection(
      operationId,
      activeProtocol == null &&
              !_runtimeVerificationPending &&
              !runtimeOwnedByAnotherUser
          ? VpnStatus.disconnected
          : VpnStatus.error,
    );
  }

  String? _localApiFailureMessage(ApiException error) {
    if (!error.hasLocalCause) return null;
    // Not diagnostic vocabulary codes: matched before normalization.
    final liftProtection = _liftProtectionMessage(error.diagnosticErrorCode);
    if (liftProtection != null) return liftProtection;
    final code = localDiagnosticCode(error.diagnosticErrorCode)!;
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return _protectedStorageError;
    }
    final linux = _linuxServiceMessage(code);
    if (linux != null) return linux;
    return switch (code) {
      // fuzevpnd could not resolve the API and found this computer offline.
      _offlineFailureCode => _offlineMessage,
      'api_bootstrap_unavailable' ||
      'api_resolution_unavailable' ||
      'api_resolver_invalid_response' ||
      'endpoint_resolution_failed' =>
        'FuzeVPN ne peut pas résoudre l’adresse du service de connexion.',
      'broker_unavailable' || 'service_unavailable' =>
        'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
      'broker_write_failed' ||
      'broker_response_timeout' ||
      'broker_protocol_error' => _wireGuardPlatformErrorMessage(code),
      'runtime_owned_by_another_user' => _otherSessionMessage,
      'runtime_detection_failed' =>
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération WireGuard demandée.',
      'native_bridge_unavailable' ||
      'native_operation_failed' ||
      'broker_busy' ||
      'runtime_status_unavailable' ||
      'runtime_unavailable' ||
      'service_configuration_mismatch' ||
      'maintenance_in_progress' =>
        'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.',
      'network_timeout' || 'request_timeout' =>
        'La tentative de connexion réseau a échoué. Cela ne permet pas de déterminer si le service est indisponible.',
      _ =>
        'La vérification n’a pas abouti. La cause n’est pas encore identifiée.',
    };
  }

  DiagnosticError _apiFailureDiagnostic(
    ApiException error, {
    required String operation,
    required String stage,
  }) {
    final code = error.diagnosticErrorCode;
    final local = error.hasLocalCause;
    final domain = error.observedHttpStatus != null
        ? 'api'
        : local &&
              (code.startsWith('storage_') ||
                  code.startsWith('secure_storage_'))
        ? 'storage'
        : local &&
              const {
                'broker_unavailable',
                'broker_write_failed',
                'broker_response_timeout',
                'broker_protocol_error',
                'broker_busy',
                'runtime_owned_by_another_user',
                'runtime_detection_failed',
                'runtime_status_unavailable',
                'runtime_unavailable',
                'native_bridge_unavailable',
                'native_operation_failed',
                'service_configuration_mismatch',
                'service_unavailable',
                'maintenance_in_progress',
                'permission_denied',
              }.contains(code)
        ? 'system'
        : 'client';
    final native = error.windowsError;
    final windowsError =
        native != null && native >= -0x80000000 && native <= 0xffffffff
        ? native
        : null;
    return DiagnosticError(
      code: code,
      domain: domain,
      operation: operation,
      stage: stage,
      httpStatus: error.observedHttpStatus,
      nativeDomain: windowsError == null
          ? null
          : PlatformFeatures.isLinux
          ? 'errno'
          : 'win32',
      nativeCode: windowsError,
    );
  }

  /// The window is back in the foreground: renew the session now if its
  /// access expires within five minutes, as before an authenticated call.
  /// On Linux, also follow what the user did meanwhile in a terminal or in
  /// the browser.
  void renewSessionIfDue() {
    _updateVerificationEmailCooldown(profile?.userId);
    if (_disposed || _isSigningOut) return;
    if (profile == null) {
      unawaited(_safe<void>(_takeStoredSession()));
      return;
    }
    if (vpnStatus == VpnStatus.blocked || _subscriptionApiBlocked) return;
    unawaited(_safe<void>(_renewAndConfirmSession()));
  }

  Future<TunnelSnapshot?> _linuxTunnelSnapshot() async {
    if (!_serviceHoldsOptions) return null;
    final status = await _safe(
      _systemService.invokeMapMethod<Object?, Object?>('status'),
    );
    return tunnelSnapshot(status);
  }

  // Keep the cause of the transition through the recovery reads as well.
  // Publish this passing state in the same turn as the observed outcome.
  void _announceServiceStop() {
    if (vpnStatus != VpnStatus.connected && !tunnelStatusUnconfirmed) return;
    vpnStatus = VpnStatus.disconnecting;
    notifyListeners();
  }

  Future<void> _loadTunnelState({
    bool observationOnly = false,
    int? expectedGeneration,
    bool announceStop = false,
    bool unconfirmedLocation = false,
    bool routeAnnounced = false,
    _MissedEvents? missed,
  }) async {
    final sessionEpoch = _sessionEpoch;
    final generation = expectedGeneration ?? _connectionStateMachine.generation;
    bool superseded() =>
        sessionEpoch != _sessionEpoch ||
        !_isCurrentConnectionGeneration(generation);
    _collectingStartupState = true;
    final passive = PlatformFeatures.isLinux && isInitialized;
    _passiveObservation = passive;
    final before = _observedState;
    // A protection that kept this window away from the API: its own
    // retained kill switch, or another account's tunnel.
    final heldBeforeObservation =
        vpnStatus == VpnStatus.blocked ||
        _retainedProtectionProtocol != null ||
        runtimeOwnedByAnotherUser ||
        protectionReleasePending;
    var stage = 'startup_wireguard_connected';
    final queryClock = Stopwatch()..start();
    var disconnectAttempted = false;
    var assumedProtocol = activeProtocol;
    try {
      _traceNativeReadStart(stage);
      final previousProtocol = activeProtocol;
      final shown = _shownTunnel;
      final split = splitTunnel;
      final snapshot = await _linuxTunnelSnapshot();
      if (superseded()) return;
      var wireGuardConnected =
          snapshot?.wireGuard ?? await _wireguard.isConnected();
      _traceNativeState(
        stage,
        wireGuardConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      if (wireGuardConnected) assumedProtocol = VpnProtocol.wireGuard;
      stage = 'startup_openvpn_connected';
      queryClock.reset();
      _traceNativeReadStart(stage);
      final openVpnConnected =
          snapshot?.openVpn ?? await _openVpn.isConnected();
      _traceNativeState(
        stage,
        openVpnConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      if (openVpnConnected) assumedProtocol ??= VpnProtocol.openVpn;
      if (wireGuardConnected && openVpnConnected && PlatformFeatures.isLinux) {
        // A switch can complete between the two legacy reads. Never stop
        // a real tunnel to resolve a contradiction in passive observations.
        wireGuardConnected = await _wireguard.isConnected();
      } else if (wireGuardConnected && openVpnConnected && !observationOnly) {
        // Never leave two tunnels active after a stale or interrupted switch.
        stage = 'startup_duplicate_openvpn_disconnect';
        disconnectAttempted = true;
        await _sendOwnDisconnect(_openVpn.disconnect);
      }
      if (superseded()) return;
      final connections = (
        wireGuard: wireGuardConnected,
        openVpn: openVpnConnected,
      );
      assumedProtocol = connections.active;
      stage = 'startup_protection_owner';
      final protectionOwner = await _networkProtectionOwner(
        tracePrefix: 'startup',
        snapshot: snapshot,
        expectedSessionEpoch: sessionEpoch,
      );
      if (superseded()) return;
      // Until these reads agree, keep showing the preceding observation.
      if (snapshot != null) _noteOptionsInForce(snapshot.inForce, split);
      activeProtocol = connections.active;
      if (activeProtocol != null) _runtimeInteractionStarted = true;
      if (activeProtocol == null &&
          protectionOwner == null &&
          _protection.presence.unknown) {
        // A stopped tunnel does not prove that its persistent filters are
        // absent. Retry the snapshot and retain a stop action if still unknown.
        await _restoreNetworkStateAfterFailedDisconnect(
          null,
          expectedSessionEpoch: sessionEpoch,
          expectedGeneration: generation,
          unconfirmedLocation: unconfirmedLocation,
          restoringStartupState: true,
          announceStop: announceStop,
        );
        if (!_disposed) notifyListeners();
        return;
      }
      stage = 'startup_state_commit';
      if (announceStop && activeProtocol == null) {
        _announceServiceStop();
        if (superseded()) return;
      }
      if (_runtimeVerificationPending || _disconnectUnconfirmed) {
        errorMessage = null;
      }
      _clearRuntimeVerification();
      // Passive verification cannot resolve duplicate tunnels by stopping one.
      // Preserve the explicit stop-both path until the user requests it.
      _disconnectUnconfirmed =
          (observationOnly || PlatformFeatures.isLinux) &&
          connections.duplicate;
      _tunnelHealthUnconfirmed = false;
      _retainedProtectionProtocol = activeProtocol == null
          ? protectionOwner
          : null;
      _forgetServiceAway();
      // An initial subscription or an idle poll can discover a missed
      // connect or disconnect. Drop the old sockets before the UI or the
      // account recovery starts a request on the newly observed route.
      if (PlatformFeatures.isLinux &&
          isInitialized &&
          !routeAnnounced &&
          _connectionCommand == null &&
          previousProtocol != activeProtocol) {
        _api.resetConnections();
      }
      final lost = activeProtocol == null && !announceStop && !_userStoppedVpn
          ? shown
          : null;
      if (lost != null) _noteTunnelLost(lost);
      final former = shown ?? _formerTunnel;
      final restarted = missed == _MissedEvents.serviceRestarted;
      final same = _isFormerTunnel(
        former,
        snapshot?.transport,
        serviceRestarted: restarted,
      );
      final switched =
          observationOnly &&
          activeProtocol != null &&
          previousProtocol != activeProtocol;
      if (switched) {
        _cancelAutomaticReconnect();
        _migrationReconnect = null;
        // An older service may never announce the replacement.
        if (!same) _tunnelRevision++;
      }
      if (activeProtocol != null && !same && (restarted || switched)) {
        unconfirmedLocation = true;
      }
      final unknownCity = unconfirmedLocation || runtimeOwnedByAnotherUser;
      if (activeProtocol == null ||
          previousProtocol != activeProtocol ||
          unknownCity) {
        connectedAt = null;
      }
      if (unknownCity) {
        _knownTunnelLocationIds.remove(activeProtocol);
      } else if (same && former?.cityId != null) {
        // Never lost, or just brought back by the service.
        _knownTunnelLocationIds[activeProtocol!] = former!.cityId!;
        connectedAt ??= _now();
      }
      if (activeProtocol != null) _formerTunnel = null;
      _applyObservedProtection(
        snapshot,
        observationOnly: observationOnly,
        announceStop: announceStop,
        unconfirmedLocation: unconfirmedLocation,
        interrupted: lost != null && missed != _MissedEvents.historyLost,
      );
      if (!passive ||
          routeAnnounced ||
          announceStop ||
          before != _observedState) {
        notifyListeners();
      }
      if (heldBeforeObservation &&
          vpnStatus == VpnStatus.disconnected &&
          _retainedProtectionProtocol == null &&
          isInitialized) {
        unawaited(_reloadRemoteDataAfterRelease());
      }
    } catch (error) {
      if (superseded()) return;
      _traceNativeStateFailure(
        stage,
        error,
        durationMs: queryClock.elapsedMilliseconds,
      );
      // A failed observation cannot confirm absence. Initial uncertainty is
      // distinct from a previous tunnel/protection that needs to be stopped.
      if (assumedProtocol != null) _runtimeInteractionStarted = true;
      await _restoreNetworkStateAfterFailedDisconnect(
        assumedProtocol,
        expectedSessionEpoch: sessionEpoch,
        expectedGeneration: generation,
        unconfirmedLocation: unconfirmedLocation,
        restoringStartupState: !disconnectAttempted,
        announceStop: announceStop,
      );
      if (!_disposed) notifyListeners();
    } finally {
      _collectingStartupState = false;
      _passiveObservation = false;
    }
  }

  /// Derive the visible status and its notice together. Partial protection
  /// during a move is expected, while a retained kill switch blocks traffic.
  void _applyObservedProtection(
    TunnelSnapshot? snapshot, {
    required bool observationOnly,
    required bool announceStop,
    required bool unconfirmedLocation,
    required bool interrupted,
  }) {
    final service = snapshot?.service;
    if (service != null && service.preparing != _preparedElsewhere) {
      // That client may move this device before it connects, and nothing
      // else announces it if its connection then fails.
      _preparedElsewhere = service.preparing;
      _doubtDeviceCity();
    }
    final preparingElsewhere = PlatformFeatures.isLinux
        ? service != null && _preparesConnection(service)
        : observationOnly &&
              (vpnStatus == VpnStatus.disconnected ||
                  errorMessage == _preparingElsewhereMessage) &&
              _protection[_retainedProtectionProtocol]?.phase == 'prepared';
    final moving = _movesUnderPartialProtection;
    final observed = _protection.observedStatus(
      connected: activeProtocol,
      retained: _retainedProtectionProtocol,
      preparing: preparingElsewhere || moving,
    );
    // Nothing changed since a command failed: its reason stays. After a
    // stop, only the table left to remove is still true.
    final kept =
        observationOnly &&
            !announceStop &&
            _retainedProtectionProtocol != null &&
            ((vpnStatus == observed && _showsFailure) || _hidesFailure)
        ? _failureBeside(service)
        : null;
    if (PlatformFeatures.isLinux &&
        observationOnly &&
        activeProtocol != null &&
        (vpnStatus != VpnStatus.connected || unconfirmedLocation)) {
      // The interruption is over with the tunnel's return, and so is the
      // failure of the last attempt. Another client may also have connected
      // after a refusal here.
      if (errorMessage == _interruptedMessage || _showsFailure) {
        errorMessage = null;
      }
      // The tunnel of another account answers none of them.
      if (!runtimeOwnedByAnotherUser) deviceEnrollmentIssue = null;
    }
    if (PlatformFeatures.isLinux && (activeProtocol != null || announceStop)) {
      _failureCause = null;
    }
    vpnStatus = observed;
    if (vpnStatus == VpnStatus.disconnected &&
        _retainedProtectionProtocol == null) {
      _runtimeInteractionStarted = false;
      _connectionSettings.released();
    }
    _observeTunnelTransport(activeProtocol, snapshot?.transport);
    if (activeProtocol != null) {
      _ignoreConnectivityEvents(const Duration(seconds: 10));
    }
    // Another account's tunnel goes wherever that account chose: the last
    // location this window connected to says nothing about it.
    // Nor does it say anything about a tunnel this window did not start.
    tunnelLocationId = unconfirmedLocation || runtimeOwnedByAnotherUser
        ? null
        : _knownTunnelLocationIds[activeProtocol];
    if (kept != null) {
      errorMessage = kept;
    } else if (_retainedProtectionProtocol != null && !moving) {
      errorMessage = _lastServiceStateMessage = switch (vpnStatus) {
        _ when PlatformFeatures.isLinux => _withoutTunnelMessage(service),
        VpnStatus.blocked when preparingElsewhere => _preparingElsewhereMessage,
        VpnStatus.blocked => _interruptedUnderKillSwitch,
        _ => _partialProtectionMessage,
      };
    } else if (activeProtocol == null && _protection.releasePending) {
      errorMessage = _releasePendingMessage;
    } else if (errorMessage == _releasePendingMessage ||
        errorMessage == _resolverPendingMessage ||
        errorMessage == _lastServiceStateMessage ||
        // The other account released the VPN.
        errorMessage == _linuxOtherAccountMessage ||
        errorMessage == _linuxOwnerAwayMessage ||
        // An explicit stop sent elsewhere clears what the window said
        // about the tunnel or its kill switch, as Disconnect does here.
        (announceStop && vpnStatus == VpnStatus.disconnected)) {
      errorMessage = null;
    }
    if (PlatformFeatures.isLinux &&
        announceStop &&
        vpnStatus == VpnStatus.disconnected) {
      deviceEnrollmentIssue = null;
    }
    if (interrupted && vpnStatus == VpnStatus.disconnected) {
      errorMessage ??= _interruptedMessage;
    }
    if (_retainedProtectionProtocol == null) _lastServiceStateMessage = null;
    _notePendingResolver();
    if (runtimeOwnedByAnotherUser) errorMessage = _otherSessionMessage;
  }

  /// All that [_loadTunnelState] may change on screen.
  Object get _observedState => (
    vpnStatus,
    activeProtocol,
    _tunnelTransport,
    (securityAppliesAfterDisconnect, splitTunnelAppliesAfterDisconnect),
    tunnelLocationId,
    connectedAt,
    errorMessage,
    deviceEnrollmentIssue,
    _retainedProtectionProtocol,
    _retainedProtectionBlocksTraffic,
    _retainedProtectionRuntimeAbsent,
    _partialProtectionMessage,
    runtimeOwnedByAnotherUser,
    runtimeOwnerAway,
    _protection.releasePending,
    _disconnectUnconfirmed,
    _tunnelHealthUnconfirmed,
    _runtimeVerificationPending,
  );

  /// The protection that kept this window away from the API is gone. What
  /// was deferred under it is loaded now: the catalogue, without which a
  /// quick connection finds no location, and the saved session.
  Future<void> _reloadRemoteDataAfterRelease() async {
    final epoch = _sessionEpoch;
    if (!apiReachable || locations.isEmpty) {
      final saved = await _safe(_store.selectedLocation());
      if (_disposed || epoch != _sessionEpoch) return;
      await refreshLocations(saved);
    }
    if (_disposed || epoch != _sessionEpoch) return;
    _scheduleSavedSessionVerificationRetry();
  }

  String get _runtimeVerificationFailureMessage =>
      switch (_runtimeVerificationFailureCode) {
        'runtime_detection_failed' =>
          'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
        'broker_unavailable' =>
          _linuxServiceMessage('broker_unavailable') ??
              'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
        'broker_write_failed' ||
        'broker_response_timeout' ||
        'broker_protocol_error' => _wireGuardPlatformErrorMessage(
          _runtimeVerificationFailureCode!,
        ),
        _ => _runtimeVerificationMessage,
      };

  void _clearRuntimeVerification() {
    _runtimeVerificationPending = false;
    _runtimeVerificationFailureCode = null;
    _runtimeVerificationWindowsError = null;
    _runtimeVerificationRetries = 0;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
  }

  void _scheduleRuntimeVerificationRetry() {
    final delays = _runtimeVerificationFailureCode == 'broker_unavailable'
        ? _serviceStartupVerificationDelays
        : _runtimeVerificationDelays;
    if (_disposed ||
        _isSigningOut ||
        !isInitialized ||
        !_runtimeVerificationPending ||
        _runtimeVerificationTimer != null ||
        _runtimeVerificationRetries >= delays.length) {
      return;
    }
    final epoch = _sessionEpoch;
    final delay = delays[_runtimeVerificationRetries++];
    _runtimeVerificationTimer = Timer(Duration(milliseconds: delay), () {
      _runtimeVerificationTimer = null;
      if (!_disposed && epoch == _sessionEpoch) {
        unawaited(retryRuntimeVerification(automatic: true));
      }
    });
  }

  /// Repeats passive observations without stopping a tunnel or releasing
  /// filters. An automatic retry may resume a deferred launch connection only
  /// after confirming that both tunnels and their filters are absent. Explicit
  /// retries cancel that launch request and remain passive.
  Future<void> retryRuntimeVerification({bool automatic = false}) async {
    if (!automatic) _cancelLaunchIntent();
    if (_disposed ||
        _isSigningOut ||
        !_runtimeVerificationPending ||
        _runtimeVerificationInProgress ||
        // An explicit stop is disconnecting and will confirm the state by
        // itself: an observation must not write in the middle of it.
        _stopRequest != null) {
      return;
    }
    if (!automatic) {
      _runtimeVerificationTimer?.cancel();
      _runtimeVerificationTimer = null;
      _runtimeVerificationRetries = 0;
    }
    final epoch = _sessionEpoch;
    _runtimeVerificationInProgress = true;
    notifyListeners();
    // Only the observation itself is kept: an explicit stop waits for its
    // unscoped state writes, never for the requests that follow it.
    // This reading settles whether the city of a tunnel is known.
    final unconfirmedLocation = _serviceLocationUnknown;
    _serviceLocationUnknown = false;
    final observation = _loadTunnelState(
      observationOnly: true,
      unconfirmedLocation: unconfirmedLocation,
    );
    _runtimeVerificationRun = observation;
    try {
      await observation;
    } finally {
      if (unconfirmedLocation && _runtimeVerificationPending) {
        _serviceLocationUnknown = true;
      }
      if (identical(_runtimeVerificationRun, observation)) {
        _runtimeVerificationRun = null;
      }
      _runtimeVerificationInProgress = false;
      if (!_disposed && epoch == _sessionEpoch) {
        _scheduleRuntimeVerificationRetry();
        notifyListeners();
      }
    }
    if (_disposed || epoch != _sessionEpoch || _runtimeVerificationPending) {
      return;
    }
    await _loadOpenVpnRuntime();
    if (_disposed || epoch != _sessionEpoch) return;
    // On Linux fuzevpnd also keeps the chosen location, the protocol and the
    // settings: a service that was not running could not answer for them
    // either.
    if (_sharedConnectionPreferences) {
      await _reloadSavedSettings();
      if (_disposed || epoch != _sessionEpoch) return;
      notifyListeners();
    }
    if (_connectionPreferencesPending) {
      await _readConnectionPreferences();
      if (_disposed || epoch != _sessionEpoch) return;
    }
    await _retryStartupPreferences();
    if (_disposed || epoch != _sessionEpoch) return;
    final recovering = _sessionValidationPending;
    if (recovering) {
      await _recoverSavedSession(allowAutoConnect: false);
      if (_disposed || epoch != _sessionEpoch) return;
    }
    // A recovered account has read the catalogue. Without one (none saved,
    // or one still unverified), the catalogue deferred with the VPN state
    // is read now, as at startup.
    final catalogueRead =
        recovering && profile != null && !savedSessionVerificationPending;
    if (!catalogueRead && !requiresExplicitDisconnect) {
      final saved = await _safe(_store.selectedLocation());
      if (!_disposed && epoch == _sessionEpoch) await refreshLocations(saved);
    }
    if (automatic && !_disposed && epoch == _sessionEpoch) {
      await _resumeLaunchRequest();
    }
  }

  void selectSection(AppSection value) {
    section = value;
    if (value == AppSection.locations &&
        protocolPreference == VpnProtocolPreference.stealth &&
        _stealthAvailabilityOutdated) {
      unawaited(refreshStealthAvailability());
    }
    _refreshMissingDevice();
    notifyListeners();
  }

  // Registration returns the binding, not the new quota or device list. The
  // user can also open Devices before a command has finished registering it.
  void _refreshMissingDevice() {
    if (!_disposed &&
        section == AppSection.devices &&
        _connectionCommand == null &&
        profile != null &&
        !isLoadingDevices &&
        currentDeviceId != null &&
        _currentDevice == null) {
      unawaited(refreshDevices());
    }
  }

  Future<void> selectLocation(Location value) async {
    if (isConnectionBusy) return;
    await _selectLocation(value);
  }

  Future<LocationChangePreparation> _selectLocation(
    Location value, {
    int? operationId,
  }) async {
    // A disconnected selection authorizes only a preference write. Cancel
    // the old timer before awaiting storage. Under retained protection the
    // native cache can still restore the original tunnel (never the new city).
    if (operationId == null &&
        activeProtocol == null &&
        _retainedProtectionProtocol == null &&
        selectedLocation?.id != value.id) {
      _cancelAutomaticReconnect();
    }
    final saved = await _persistExperiencePreference(
      () => _store.saveSelectedLocation(value.id),
      () {
        // The catalog may have changed during the write. Keep the saved id
        // if absent, never the stale metadata that initiated the write.
        final current = locations
            .where((item) => item.id == value.id)
            .firstOrNull;
        selectedLocation = current;
        _connectionPreferencesRevision++;
        _savedLocationId = value.id;
        _suggestedLocationId = null;
        _locationReadPending = false;
        _locationSelectionUnavailable = current == null;
        _unavailableLocationId = current == null ? value.id : null;
        _migrationSelectionChanged(value.id);
        _cancelLaunchIntent();
        if (!_connectionPreferencesPending &&
            errorMessage == _protectedStorageError) {
          errorMessage = null;
        }
        _forgetRefusalOfOtherServer(value.id);
        if (operationId != null && _acceptConnectionOperation(operationId)) {
          _connectionStateMachine.retarget(operationId, current);
        }
      },
      'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
    );
    if (!saved) return LocationChangePreparation.saveFailed;
    if (operationId == null) {
      _forgetPreparationFailures();
      _prepareProtocolsIfPossible();
    }
    return selectedLocation?.id == value.id
        ? LocationChangePreparation.selectedLocally
        : LocationChangePreparation.noLongerPublished;
  }

  Future<bool> _persistExperiencePreference(
    Future<void> Function() write,
    void Function() commit,
    String failureMessage,
  ) => _experience.persist(write, commit, failureMessage);

  /// False when the change could not be saved.
  Future<bool> toggleFavoriteLocation(Location location) =>
      _experience.toggleFavorite(location.id);

  Future<void> readLaunchAtStartup() async {
    if (_disposed || _readingLaunchAtStartup) return;
    _readingLaunchAtStartup = true;
    if (isInitialized) notifyListeners();
    final revision = ++_launchAtStartupRevision;
    final enabled = await _traceOptionalLoad<bool>(
      Future.sync(_window.isLaunchAtStartupEnabled),
      stage: 'windows_startup_preference',
    );
    _readingLaunchAtStartup = false;
    if (_disposed || revision != _launchAtStartupRevision) return;
    launchWithWindowsKnown = enabled != null;
    if (enabled != null) launchWithWindows = enabled;
    if (isInitialized) notifyListeners();
  }

  Future<void> setLaunchWithWindows(bool value) async {
    await _persistExperiencePreference(
      () => _window.setLaunchAtStartup(value),
      () {
        // A successful write supersedes a pending startup snapshot.
        _launchAtStartupRevision++;
        launchWithWindows = value;
        launchWithWindowsKnown = true;
      },
      'Le lancement avec Windows n’a pas pu être modifié.',
    );
  }

  Future<void> setAutoConnectOnLaunch(bool value) async {
    // A change during startup can cancel this launch, never arm it.
    if (!value) _cancelLaunchIntent();
    await _persistExperiencePreference(
      () => _store.saveAutoConnectOnLaunch(value),
      () {
        _autoConnectSaved = true;
        autoConnectKnown = true;
        autoConnectOnLaunch = value;
      },
      'La connexion automatique n’a pas pu être enregistrée.',
    );
  }

  Future<void> setWindowsNotifications(bool value) async {
    await _persistExperiencePreference(
      () => _store.saveWindowsNotifications(value),
      () {
        _notificationsSaved = true;
        notificationsEnabledKnown = true;
        windowsNotificationsEnabled = value;
      },
      'La préférence de notification n’a pas pu être enregistrée.',
    );
  }

  void _recordRecentLocation(String? locationId) {
    if (locationId == null || locationId.isEmpty) return;
    if (locationId == _suggestedLocationId) _suggestedLocationId = null;
    unawaited(_experience.recordRecent(locationId));
  }

  @visibleForTesting
  Future<void> checkTunnelHealthNow() => _monitorTunnel();

  @visibleForTesting
  Future<void> loadOpenVpnRenewalMarkerNow() => _loadOpenVpnRenewalRequest();

  /// Resolves the real server location before the UI asks the user to confirm
  /// an asynchronous move. It never makes the target appear active early.
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async {
    if (isConnectionBusy) return LocationChangePreparation.unavailable;
    if (isLocationMigrationActive) {
      return LocationChangePreparation.migrationInProgress;
    }
    _preparedChange = null;
    // Another account's tunnel is not the one that a choice made here moves.
    if (vpnStatus == VpnStatus.connected && !runtimeOwnedByAnotherUser) {
      final activeLocationId = tunnelLocationId;
      if (activeLocationId == target.id) {
        // The user stays here: another city chosen meanwhile is forgotten.
        final result = selectedLocation?.id == target.id
            ? LocationChangePreparation.selectedLocally
            : await _selectLocation(target);
        return result == LocationChangePreparation.selectedLocally
            ? LocationChangePreparation.alreadyOnTarget
            : result;
      }
      // The marker's next GET can update pendingTargetLocation while the
      // dialog is open. The consent belongs to the original target only.
      _preparedChange = _ServerChange(
        targetId: target.id,
        deviceId: currentDeviceId,
        userId: profile?.userId,
        protocol: activeProtocol,
        preference: _protocolReadPending ? null : protocolPreference,
        tunnel: tunnelRevision,
        session: _sessionEpoch,
        epoch: _migrationPolling.epoch,
        migration: locationMigration,
        source: tunnelLocation ?? realDeviceLocation,
        transport: _observedTransport,
      );
      pendingTargetLocation = target;
      locationMigrationError = null;
      notifyListeners();
      return LocationChangePreparation.confirmationRequired;
    }
    // Disconnected selection is local. Only Connect starts a migration.
    final result = await _selectLocation(target);
    if (result == LocationChangePreparation.selectedLocally &&
        vpnProtocol == VpnProtocol.openVpn) {
      pendingTargetLocation = selectedLocation;
      locationMigrationError = null;
      notifyListeners();
    }
    return result;
  }

  /// The user did not confirm the change to [target].
  void cancelPreparedLocationChange(Location target) {
    if (_preparedChange?.targetId != target.id || isConnectionBusy) return;
    _preparedChange = null;
    if (pendingTargetLocation?.id == target.id &&
        locationMigration == null &&
        _trackedMigration == null) {
      pendingTargetLocation = null;
    }
    notifyListeners();
  }

  bool isPreparedTargetCurrent(Location target) {
    final change = _preparedChange;
    if (pendingTargetLocation?.id != target.id || isLocationMigrationActive) {
      return false;
    }
    if (change == null) return true;
    // Beginning this very command advances the local tunnel revision once.
    final running = isConnectionCommandRunning;
    return change.targetId == target.id &&
        change.deviceId == currentDeviceId &&
        change.userId == profile?.userId &&
        change.protocol == activeProtocol &&
        (change.preference == null ||
            change.preference == protocolPreference) &&
        change.tunnel + (running ? 1 : 0) == tunnelRevision &&
        change.session == _sessionEpoch &&
        change.epoch == _migrationPolling.epoch &&
        identical(change.migration, locationMigration) &&
        (running || vpnStatus == VpnStatus.connected);
  }

  /// Applies the single confirmation shared by WireGuard and OpenVPN.
  Future<void> confirmPreparedLocationChange() {
    final target = pendingTargetLocation;
    if (target == null || !isPreparedTargetCurrent(target)) {
      return Future<void>.value();
    }
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      (operationId) => _confirmPreparedLocationChange(operationId),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> startPreparedLocationMigration({bool connectWhenReady = false}) {
    if (pendingTargetLocation == null || isLocationMigrationActive) {
      return Future<void>.value();
    }
    final wasConnected = vpnStatus == VpnStatus.connected;
    final reconnectProtocol = wasConnected ? activeProtocol : null;
    return _runConnectionCommand(
      (operationId) => _startPreparedLocationMigration(
        connectWhenReady: connectWhenReady,
        operationId: operationId,
        reconnectProtocol: reconnectProtocol,
      ),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  static const _moveContinuesUnderKillSwitch =
      'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.';
  static const _moveInProgressMessage =
      'Le changement de serveur est en cours. Réessayez dans quelques instants.';
  static const _moveRunningMessage = 'Changement de serveur en cours…';

  /// What the connection says while a move goes on, false once it ended.
  static const _moveProgressMessages = {
    _moveContinuesUnderKillSwitch,
    _moveInProgressMessage,
    _moveRunningMessage,
  };
  static const _failedUnderKillSwitch =
      'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';
  static const _interruptedUnderKillSwitch =
      'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
  static const _moveAbandonedMessage =
      'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.';

  /// Used by the interface and tests to retry a persisted migration without
  /// creating a second migration request.
  Future<void> pollLocationMigrationNow() {
    if (migrationRetryPending) return Future<void>.value();
    if (isLocationMigrationPaused) _restartMigrationPollingWindow();
    return _pollLocationMigration();
  }

  /// Follow the current move or restore it from the signed-in account's marker.
  Future<void> resumeLocationMigration() => locationMigration != null
      ? pollLocationMigrationNow()
      : _resumeStoredLocationMigration();

  Future<void> setTheme(ThemeMode value) async {
    await _persistExperiencePreference(
      () => _store.saveThemeMode(value.name),
      () {
        _themeSaved = true;
        themeMode = value;
      },
      'Le thème n’a pas pu être enregistré sur cet ordinateur.',
    );
  }

  Future<void> setLanguage(AppLanguage value) async {
    await _persistExperiencePreference(
      () => _store.saveAppLanguage(value.storageValue),
      () {
        _languageSaved = true;
        language = value;
      },
      'La langue n’a pas pu être enregistrée sur cet ordinateur.',
    );
  }

  Future<void> setVpnProtocol(VpnProtocol value) async {
    await setProtocolPreference(
      value == VpnProtocol.openVpn
          ? VpnProtocolPreference.openVpn
          : VpnProtocolPreference.wireGuard,
    );
  }

  Future<void> setProtocolPreference(VpnProtocolPreference value) async {
    if (!canChangeNetworkProtection) {
      errorMessage = 'Déconnectez-vous avant de modifier le protocole VPN.';
      notifyListeners();
      return;
    }
    await _persistExperiencePreference(
      () => _store.saveVpnProtocol(switch (value) {
        VpnProtocolPreference.automatic => 'auto',
        VpnProtocolPreference.wireGuard => 'wireguard',
        VpnProtocolPreference.openVpn => 'openvpn',
        VpnProtocolPreference.stealth => 'stealth',
        VpnProtocolPreference.amneziaWg => 'amneziawg',
      }),
      () {
        final changed = value != protocolPreference;
        if (changed) {
          _migrationReconnect = null;
          _dropReconnectAfterProtocolChange();
        }
        _connectionPreferencesRevision++;
        _savedProtocol = value;
        _unknownProtocol = false;
        protocolPreference = value;
        _protocolReadPending = false;
        _cancelLaunchIntent();
        vpnProtocol = value == VpnProtocolPreference.openVpn
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard;
        _resolveLocationSelection();
        // The network stays blocked whatever the protocol.
        if (!protectionReleasePending) errorMessage = null;
        if (changed) _forgetRefusalOfOtherProtocol();
        if (PlatformFeatures.isLinux) _leaveResolvedFailure();
      },
      'Le protocole VPN n’a pas pu être enregistré sur cet ordinateur.',
    );
    if (value == VpnProtocolPreference.amneziaWg) {
      unawaited(refreshAmneziaWg());
    }
  }

  void _configureNativeNetworkProtection() {
    // A running Linux attempt keeps the options it was prepared with: the
    // service refuses to connect with others.
    if (!_serviceHoldsOptions || _connectionCommand == null) {
      _sendNetworkProtection(_securitySettings, splitTunnel);
    }
    _wireguard.configureAutomaticReconnect(automaticReconnectEnabled);
    _openVpn.configureAutomaticReconnect(automaticReconnectEnabled);
  }

  /// On Linux the options in force decide with the saved ones: a protection
  /// in place stays until the new tunnel is up, whatever was saved since.
  /// [suspends]: this command is about to stop the tunnel itself, which the
  /// service accepts from the command that prepared the protection only.
  Future<bool> _prepareConnectionNetworkProtection(
    VpnProtocol protocol, {
    int? operationId,
    bool suspends = false,
  }) async {
    if (operationId != null && operationId == _refusedAttempt) return false;
    if (!killSwitchEnabled && !_serviceHoldsOptions) return true;
    final area = protocol._diagnosticArea;
    try {
      if (_serviceHoldsOptions) {
        final needed = await _chooseConnectionOptions();
        if (!_acceptConnectionOperation(operationId)) return false;
        if (!needed && !suspends) {
          await DaemonChannel.trackStopWithoutPreparation();
          return _acceptConnectionOperation(operationId);
        }
      }
      await DiagnosticLog.record(
        area: area,
        event: 'network_protection_prepare_started',
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      await _bridge(protocol).prepareNetworkProtection();
      if (!_acceptConnectionOperation(operationId)) return false;
      _retainedProtectionProtocol = protocol;
      _tunnelWithoutProtection = null;
      await DiagnosticLog.record(
        area: area,
        event: 'network_protection_prepare_succeeded',
      );
      return true;
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      if (error.code == 'permission_denied' &&
          await _keepTunnelAfterRefusedPreparation(
            protocol,
            operationId: operationId,
          )) {
        notifyListeners();
        return false;
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      if (_liftProtectionMessage(error.code) != null) {
        // Keeps the portal or clock advice over the retained kill switch
        // text.
        _recordNativeConnectionFailure(operationId, error.code);
      }
      final reason = _tunnelErrorMessage(protocol, error.code);
      // Linux says it over a retained protection too.
      if (PlatformFeatures.isLinux &&
          _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = reason;
      }
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
      );
      if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = reason;
      }
      notifyListeners();
      return false;
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
      );
      if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage =
            'Windows n’a pas pu préparer le kill switch avant la connexion VPN.';
      }
      notifyListeners();
      return false;
    }
  }

  /// The Linux service refuses every change from a session that is no
  /// longer the active one (another user switched in), before changing
  /// anything: a tunnel that was up still carries the traffic. When an
  /// automatic resume of this window's own tunnel is refused, that tunnel
  /// stays shown as connected, and the refusal is not a tunnel failure.
  ///
  /// Only then: a connection the user requested reports the refusal, and a
  /// live tunnel of another protocol, or of another account, is never taken
  /// for this window's.
  Future<bool> _keepTunnelAfterRefusedPreparation(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    if (!_automaticReconnectInProgress) return false;
    final connected = await _safe(_isTunnelStillConnected(protocol));
    if (!_acceptConnectionOperation(operationId) || connected != true) {
      return false;
    }
    // The owner read now, not the last observation's.
    await _nativeProtectionActive(protocol);
    if (!_acceptConnectionOperation(operationId) || runtimeOwnedByAnotherUser) {
      return false;
    }
    // A command starts in `preparing`, which only leads to `connected`
    // through `connecting`.
    if (vpnStatus == VpnStatus.preparing &&
        !_transitionConnection(operationId, VpnStatus.connecting)) {
      return false;
    }
    return _markNativeConnected(
      protocol,
      operationId: operationId,
      cached: true,
      since: connectedAt,
    );
  }

  /// A preference still being written does not count: the next change waits
  /// for it in the same queue.
  bool get canChangeNetworkProtection =>
      _canSaveDisconnectedSecuritySettings &&
      !_runtimeVerificationInProgress &&
      _stopRequest == null;

  /// Linux: a protection in force was switched off since, from the `fuzevpn`
  /// command, and stays until a disconnection.
  bool get securityAppliesAfterDisconnect {
    final held = _heldOptions;
    return held != null &&
        ((held.killSwitch && !killSwitchEnabled) ||
            (held.dnsProtection && !dnsProtectionEnabled) ||
            (held.webRtcProtection && !webRtcProtectionEnabled));
  }

  /// The same for another split tunnel. Switching it off needs no
  /// disconnection: the next connection sends everything to the VPN.
  bool get splitTunnelAppliesAfterDisconnect {
    final held = _heldOptions;
    if (held == null || !splitTunnel.isActive) return false;
    final known = _connectionSettings.splitTunnelInForce;
    return splitTunnel.effectiveMode != held.splitTunnelMode ||
        (known != null &&
            jsonEncode(known.channelArguments) !=
                jsonEncode(splitTunnel.channelArguments));
  }

  OptionsInForce? get _heldOptions =>
      _serviceHoldsOptions &&
          !runtimeOwnedByAnotherUser &&
          (requiresExplicitDisconnect || activeProtocol != null)
      ? _connectionSettings.inForce
      : null;

  /// Linux: the saved settings could not be read, and these are the ones the
  /// connection uses instead. One catalogued sentence per line.
  String? get savedSettingsNotice {
    if (!PlatformFeatures.isLinux || _runtimeVerificationPending) return null;
    final lines = {
      ?_connectionSettings.securityReadError,
      ?_connectionSettings.splitTunnelReadError,
    }..remove(errorMessage);
    return lines.isEmpty ? null : lines.join('\n');
  }

  SecuritySettings get _securitySettings => SecuritySettings(
    killSwitch: killSwitchEnabled,
    dnsProtection: dnsProtectionEnabled,
    webRtcProtection: webRtcProtectionEnabled,
    automaticReconnect: automaticReconnectEnabled,
  );

  void _applySecuritySettings(SecuritySettings value) {
    killSwitchEnabled = value.killSwitch;
    dnsProtectionEnabled = value.dnsProtection;
    webRtcProtectionEnabled = value.webRtcProtection;
    automaticReconnectEnabled = value.automaticReconnect;
  }

  bool get _canSaveDisconnectedSecuritySettings =>
      !requiresExplicitDisconnect &&
      !_isInstallingUpdate &&
      !_isSigningOut &&
      _connectionCommand == null &&
      !_isRevokingCurrentDevice;

  Future<void> _persistSecuritySettingsChange({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? automaticReconnect,
    bool requiresDisconnectedTunnel = false,
  }) {
    if (_disposed || _isSigningOut || _isInstallingUpdate) {
      return Future<void>.value();
    }
    // Reserve before the queue's first microtask: neither a tray action nor a
    // connection button can capture preferences that are not durable yet.
    _securityPreferenceWritesPending++;
    final operation = _securitySettingsWriteQueue.then((_) async {
      try {
        if (_disposed ||
            _isSigningOut ||
            _isInstallingUpdate ||
            (requiresDisconnectedTunnel &&
                !_canSaveDisconnectedSecuritySettings)) {
          return;
        }
        SecuritySettings change(SecuritySettings saved) => saved.copyWith(
          killSwitch: killSwitch,
          dnsProtection: dnsProtection,
          webRtcProtection: webRtcProtection,
          automaticReconnect: automaticReconnect,
        );
        securitySettingsError = null;
        notifyListeners();
        final SecuritySettings next;
        if (PlatformFeatures.isLinux) {
          // The `fuzevpn` command shares the record: only the field asked for
          // changes, whatever this window read last.
          next = await _store.updateSecuritySettings(change);
        } else {
          next = change(_securitySettings);
          await _store.saveSecuritySettings(next);
        }
        if (_disposed ||
            (!PlatformFeatures.isLinux &&
                requiresDisconnectedTunnel &&
                !_canSaveDisconnectedSecuritySettings)) {
          return;
        }
        _applySecuritySettings(next);
        _connectionSettings
          ..securityRead = true
          ..securityReadError = null;
        _configureNativeNetworkProtection();
        if (!automaticReconnectEnabled) _cancelAutomaticReconnect();
      } catch (error) {
        if (_disposed) return;
        securitySettingsError =
            _securityWriteFailureMessage(error) ??
            'Les réglages de sécurité n’ont pas pu être enregistrés.';
      } finally {
        _securityPreferenceWritesPending--;
        if (!_disposed) notifyListeners();
      }
    });
    _securitySettingsWriteQueue = operation;
    notifyListeners();
    return operation;
  }

  static String? _securityWriteFailureMessage(Object error) {
    if (!PlatformFeatures.isLinux || error is! PlatformException) return null;
    return switch (error.code) {
      // An older service cannot compare this record before it replaces it.
      'invalid_argument' || 'not_implemented' => _settingNeedsUpdateMessage,
      _ => _linuxServiceMessage(error.code),
    };
  }

  static String? _splitTunnelWriteFailureMessage(Object error) {
    if (error is PlatformException) return _linuxServiceMessage(error.code);
    // An unreadable list is never replaced from here: the window cannot say
    // what the reset gives up.
    return PlatformFeatures.isLinux &&
            error is FormatException &&
            error.message != SplitTunnelRange.limitError
        ? 'Les réglages du tunnel fractionné enregistrés sont illisibles. Pour les réinitialiser, exécutez « fuzevpn split reset --confirm » dans un terminal.'
        : null;
  }

  static const _settingNeedsUpdateMessage =
      'Pour modifier ce réglage, mettez FuzeVPN à jour, puis redémarrez l’ordinateur.';

  Future<void> setKillSwitch(bool value) => _persistSecuritySettingsChange(
    killSwitch: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setDnsProtection(bool value) => _persistSecuritySettingsChange(
    dnsProtection: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setWebRtcProtection(bool value) =>
      _persistSecuritySettingsChange(
        webRtcProtection: value,
        requiresDisconnectedTunnel: true,
      );

  Future<void> setAutomaticReconnect(bool value) =>
      _persistSecuritySettingsChange(automaticReconnect: value);

  /// Saves the split-tunnel preferences, only while disconnected like the
  /// other network protections. They take effect at the next connection.
  Future<void> setSplitTunnel(SplitTunnelSettings value) {
    if (_disposed || _isSigningOut || _isInstallingUpdate) {
      return Future<void>.value();
    }
    final before = splitTunnel;
    // Shares the security queue: a connection never starts with split
    // preferences that are not durable yet.
    _securityPreferenceWritesPending++;
    final operation = _securitySettingsWriteQueue.then((_) async {
      try {
        if (_disposed ||
            _isSigningOut ||
            _isInstallingUpdate ||
            !_canSaveDisconnectedSecuritySettings) {
          return;
        }
        splitTunnelSettingsError = null;
        notifyListeners();
        final saved = await _store.updateSplitTunnelSettings(before, value);
        if (_disposed ||
            (!PlatformFeatures.isLinux &&
                !_canSaveDisconnectedSecuritySettings)) {
          return;
        }
        splitTunnel = saved;
        _connectionSettings
          ..splitTunnelRead = true
          ..splitTunnelReadError = null;
        _configureNativeNetworkProtection();
      } catch (error) {
        if (_disposed) return;
        splitTunnelSettingsError =
            _splitTunnelWriteFailureMessage(error) ??
            'Le tunnel fractionné n’a pas pu être enregistré.';
      } finally {
        _securityPreferenceWritesPending--;
        if (!_disposed) notifyListeners();
      }
    });
    _securitySettingsWriteQueue = operation;
    notifyListeners();
    return operation;
  }

  bool get canRetrySavedSessionVerification =>
      savedSessionVerificationPending && _mayVerifySavedSession;

  bool get _mayVerifySavedSession =>
      !isVerifyingSavedSession &&
      isInitialized &&
      !_disposed &&
      !_isSigningOut &&
      !_signInInProgress &&
      !isConnectionBusy &&
      !runtimeVerificationPending &&
      (!requiresExplicitDisconnect ||
          vpnStatus == VpnStatus.connected ||
          _apiReachableUnderRetainedProtection) &&
      !runtimeOwnedByAnotherUser;

  /// Validates the saved account without login, native identity work, cached
  /// tunnel reconnection or a location migration. Only confirmed authentication
  /// rejection may remove the saved credential.
  Future<void> retrySavedSessionVerification() {
    _cancelLaunchIntent();
    _cancelSavedSessionVerificationRetry();
    _api.invalidateBootstrapCache();
    return _recoverSavedSession(allowAutoConnect: false);
  }

  Future<bool> signIn({required String email, required String password}) =>
      _performSignIn(() => _api.login(email: email, password: password));

  bool get _signInBlocked =>
      _signInInProgress ||
      browserSignInBusy ||
      _isSigningOut ||
      _isExpiringSession ||
      _disposed;

  Future<bool> signInWithBrowser() async {
    if (_signInBlocked) return false;
    browserSignInErrorMessage = null;
    final flow = BrowserSignIn(
      auth: _browserAuth,
      launch: _browserLauncher,
      exchange: _api.exchangeWindowsBrowserCode,
      showWindow: _window.show,
      onStatus: (status) {
        browserSignInStatus = status;
        _notifyIfActive();
      },
    );
    _browserSignIn = flow;
    try {
      final succeeded = await _performSignIn(
        () => _authenticateWithBrowser(flow),
        browser: true,
      );
      if (!succeeded && !flow.canceled && !_disposed) {
        browserSignInErrorMessage = errorMessage;
      }
      return succeeded;
    } finally {
      if (identical(_browserSignIn, flow)) {
        _browserSignIn = null;
        await flow.dispose();
      }
    }
  }

  Future<AuthSession> _authenticateWithBrowser(BrowserSignIn flow) {
    errorMessage = null;
    return flow.authenticate(
      AppStrings.forLanguage(language.resolved).browserAuthPageTexts,
    );
  }

  Future<bool> reopenBrowserSignIn() async {
    final flow = _browserSignIn;
    if (flow == null || _disposed) return false;
    return flow.reopen((opened) {
      if (opened) {
        browserSignInErrorMessage = null;
      } else {
        const code = 'browser_auth_launch_failed';
        browserSignInErrorMessage = _browserSignInFailureMessage(code);
        _traceControllerPhase(
          'account',
          'browser_auth_open',
          'failed',
          code: code,
        );
      }
      _notifyIfActive();
    });
  }

  void cancelBrowserSignIn() {
    if (_browserSignIn?.cancel() != true) return;
    _signInGeneration++;
    browserSignInErrorMessage = null;
    errorMessage = null;
    _traceControllerPhase('account', 'account_authentication', 'cancelled');
    _notifyIfActive();
  }

  static String _browserSignInFailureMessage(String code) => switch (code) {
    'browser_auth_timeout' =>
      'La demande de connexion a expiré. Ouvrez à nouveau le navigateur depuis FuzeVPN.',
    'browser_auth_denied' => 'La connexion a été annulée dans le navigateur.',
    'browser_auth_launch_failed' =>
      'Le navigateur n’a pas pu être ouvert. Vérifiez votre navigateur par défaut puis réessayez.',
    'browser_auth_callback_unavailable' =>
      'FuzeVPN ne peut pas recevoir la connexion du navigateur sur cet appareil. Réessayez ou utilisez votre adresse e-mail et votre mot de passe.',
    _ =>
      'La réponse de connexion du navigateur est invalide. Recommencez depuis FuzeVPN.',
  };

  Future<bool> _performSignIn(
    Future<AuthSession> Function() authenticate, {
    bool browser = false,
  }) async {
    if (_signInBlocked) return false;
    if (runtimeOwnedByAnotherUser) {
      errorMessage = _otherSessionMessage;
      notifyListeners();
      return false;
    }
    if (_runtimeVerificationPending) {
      errorMessage = _runtimeVerificationFailureMessage;
      notifyListeners();
      return false;
    }
    // The kill switch of this account lets the window reach the API, never
    // the browser.
    final reachable = _apiReachableUnderRetainedProtection;
    if (_disconnectUnconfirmed ||
        (vpnStatus == VpnStatus.blocked && (browser || !reachable))) {
      errorMessage = browser && reachable
          ? 'Le kill switch bloque le navigateur. Utilisez votre adresse e-mail et votre mot de passe, ou déconnectez d’abord le VPN.'
          : 'Déconnectez le VPN avant de vous connecter à votre compte.';
      notifyListeners();
      return false;
    }
    _signInInProgress = true;
    final generation = ++_signInGeneration;
    // An older saved-session validation must not overwrite this new account.
    final sessionEpoch = _account.advance();
    _cancelSavedSessionVerificationRetry();
    bool current() =>
        _isCurrentSessionEpoch(sessionEpoch) && generation == _signInGeneration;
    var stage = _SignInStage.authentication;
    try {
      final session = await authenticate();
      if (!current()) return false;
      stage = _SignInStage.validation;
      final nextProfile = await _api.me(session.accessToken);
      if (!current()) return false;
      stage = _SignInStage.identity;

      // On Linux a different account stops the previous tunnel during
      // preparation, even if a later step fails. Do not wait for a health
      // check to discover that change or reconnect the old account.
      final identityClock = Stopwatch()..start();
      _traceControllerPhase('account', 'local_identity', 'begin');
      final observeActiveTunnel =
          PlatformFeatures.isLinux &&
          (vpnStatus == VpnStatus.connected ||
              vpnStatus == VpnStatus.blocked ||
              activeProtocol != null);
      final vpnGeneration = _connectionStateMachine.generation;
      try {
        await _wireguard.prepareIdentityForAccount(nextProfile.userId);
      } finally {
        if (observeActiveTunnel &&
            current() &&
            _isCurrentConnectionGeneration(vpnGeneration) &&
            _connectionCommand == null) {
          await _loadTunnelState(
            observationOnly: true,
            expectedGeneration: vpnGeneration,
          );
          if (current() &&
              _isCurrentConnectionGeneration(vpnGeneration) &&
              vpnStatus != VpnStatus.connected) {
            _cancelAutomaticReconnect();
          }
        }
      }
      _traceControllerPhase(
        'account',
        'local_identity',
        'completed',
        durationMs: identityClock.elapsedMilliseconds,
      );
      if (!current()) return false;
      _clearSubscriptionState();
      _clearDnsFilterState();
      stage = _SignInStage.storage;
      await _account.save(session.accessToken);
      if (!current()) return false;
      _acceptVerifiedProfile(nextProfile, session.accessToken);
      stage = _SignInStage.devices;
      await refreshDevices();
      if (!current()) return false;
      // The catalogue may never have loaded: deferred under a protection
      // released since, or unreachable at startup.
      if (!apiReachable || locations.isEmpty) {
        final saved = await _safe<String?>(_store.selectedLocation());
        if (!current()) return false;
        await refreshLocations(saved);
        if (!current()) return false;
      }
      // Only a successful refresh can confirm a missing device. It already
      // clears the binding, unlike a failed or superseded refresh.
      if (vpnStatus != VpnStatus.blocked) {
        await _resumeStoredLocationMigration();
      }
      if (!current()) return false;
      if (!observeActiveTunnel ||
          vpnStatus == VpnStatus.connected ||
          vpnStatus == VpnStatus.disconnected) {
        errorMessage = null;
      }
      deviceEnrollmentIssue = null;
      notifyListeners();
      // The completed sign-in converts its session into a renewable one.
      if (current()) _prepareVerifiedAccount(session.accessToken);
      return true;
    } catch (error) {
      if (!current()) return false;
      final browserFailure =
          error is BrowserAuthException ||
          (browser && stage == _SignInStage.authentication);
      _traceControllerFailure(
        'account',
        browserFailure ? _browserAuthStage : stage.trace,
        error,
      );
      if (error is BrowserAuthException) {
        errorMessage = _browserSignInFailureMessage(error.code);
      } else if (error is PlatformException) {
        errorMessage = _identityFailureMessage(error.code);
      } else {
        final connectivity = await _classifyApiFailure(error);
        if (!current()) return false;
        errorMessage =
            _connectivityMessage(connectivity) ??
            _signInFailureMessage(error, stage, browser: browser);
      }
      notifyListeners();
      return false;
    } finally {
      _signInInProgress = false;
      _scheduleSavedSessionVerificationRetry();
    }
  }

  String _identityFailureMessage(String code) {
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return _protectedStorageError;
    }
    if (code == 'runtime_owned_by_another_user') return _otherSessionMessage;
    return _linuxServiceMessage(code) ??
        'Impossible de préparer l’identité VPN sécurisée de cet appareil.';
  }

  String _signInFailureMessage(
    Object error,
    _SignInStage stage, {
    required bool browser,
  }) {
    final authenticating = stage == _SignInStage.authentication;
    if (error is ApiException) {
      final local = _localApiFailureMessage(error);
      if (local != null) return local;
      if (browser) {
        switch (error.errorCode) {
          case 'desktop_auth_invalid_grant':
            return 'Cette demande de connexion a expiré ou a déjà été utilisée. Recommencez depuis FuzeVPN.';
          case 'desktop_auth_unavailable':
            return 'La connexion par navigateur est momentanément indisponible. Utilisez votre adresse e-mail et votre mot de passe, ou réessayez plus tard.';
          case 'account_login_required' when authenticating:
          case 'unauthorized' when authenticating && error.isUnauthorized:
            return 'Reconnectez-vous à votre compte dans le navigateur, puis réessayez depuis FuzeVPN.';
          case 'desktop_auth_invalid_request' ||
              'invalid_json' ||
              'browser_auth_invalid_response':
            return _browserSignInFailureMessage(
              'browser_auth_invalid_response',
            );
        }
      }
      if (error.isUnauthorized) {
        return 'Votre session a expiré. Connectez-vous de nouveau.';
      }
      switch ((error.statusCode, error.errorCode)) {
        case (HttpStatus.unauthorized, 'invalid_credentials')
            when authenticating:
          return 'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
        case (HttpStatus.tooManyRequests, 'rate_limited'):
          return 'Trop de tentatives de connexion. Réessayez dans quelques instants.';
      }
    }
    if (stage == _SignInStage.validation) {
      return 'Votre connexion a été acceptée, mais les informations du compte ne peuvent pas être chargées pour le moment. Réessayez plus tard.';
    }
    if (!authenticating) {
      return 'Impossible de finaliser la connexion à ce compte. Réessayez.';
    }
    return switch (error) {
      ApiException(
        statusCode: HttpStatus.requestTimeout,
        errorCode: 'request_timeout',
      ) ||
      ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        errorCode: 'api_resolution_unavailable',
      ) ||
      SocketException() ||
      HttpException() ||
      HandshakeException() ||
      TimeoutException() => _apiUnreachableMessage,
      _ => _signInUnavailable,
    };
  }

  Future<void> toggleConnection() => _toggleConnection(
    quick: _sharedConnectionPreferences || _shouldRetryOpenVpnAvailability,
  );

  // Choose the action before the command changes the displayed status.
  Future<void> _toggleConnection({required bool quick}) {
    if (requiresExplicitDisconnect) {
      return _runConnectionCommand(
        (id) {
          _beginExplicitStop();
          return _explicitDisconnect(id);
        },
        initialState: VpnStatus.disconnecting,
        cancellable: false,
      );
    }
    return _runConnectionCommand(
      quick ? _quickConnect : _connectSelected,
      initialState: VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _connectSelected(int operationId) {
    if (_connectionPreferencesPending) return _quickConnect(operationId);
    _cancelAutomaticReconnect();
    return _startDeviceConnection(operationId: operationId);
  }

  void _beginExplicitStop() {
    _noteServiceStop();
    _endWaitingConnection();
  }

  /// The explicit Disconnect: the only path that releases the protections.
  /// After cancellation or a previous inconclusive stop, both tunnels and
  /// both protections must be confirmed absent before publishing idle.
  ///
  /// It leaves an OpenVPN renewal as it stands: the marker and its CSR
  /// fingerprint, the known certificate date and any server refusal are
  /// kept, so the next connection replays the same pending CSR or renews as
  /// needed.
  Future<void> _explicitDisconnect(
    int operationId, {
    bool legacyOnly = false,
  }) async {
    try {
      await _disconnectActiveTunnel(legacyOnly: legacyOnly);
      if (_disconnectUnconfirmed || _usesLinuxService) {
        final presence = await _readNativePresence(_nativeProtectionActive);
        if (_usesLinuxService && presence.tunnels.active != null) {
          // A confirmed global release followed by an active tunnel is a
          // replacement, not a reason to invite the user to stop it again.
          await _restoreNetworkStateAfterFailedDisconnect(
            null,
            operationId: operationId,
            unconfirmedLocation: true,
            restoringStartupState: true,
          );
          if (!_acceptConnectionOperation(operationId)) return;
          if (vpnStatus == VpnStatus.connected && !runtimeOwnedByAnotherUser) {
            _userStoppedVpn = false;
          }
          notifyListeners();
          return;
        }
        if (!presence.idle) {
          throw PlatformException(code: 'vpn_cleanup_unconfirmed');
        }
      } else {
        await _readPendingRelease();
      }
      _markNativeDisconnected(operationId: operationId);
    } catch (error) {
      await _restoreNetworkStateAfterFailedDisconnect(
        activeProtocol ?? _retainedProtectionProtocol,
        operationId: operationId,
      );
      if (error is PlatformException &&
          error.code == 'openvpn_cleanup_failed' &&
          _acceptConnectionOperation(operationId) &&
          requiresExplicitDisconnect &&
          !runtimeOwnedByAnotherUser) {
        errorMessage = _openVpnPlatformErrorMessage(error.code);
      }
    }
    if (_disposed || !_acceptConnectionOperation(operationId)) return;
    notifyListeners();
  }

  /// Stops the VPN on the user's request, from the window, the
  /// notification-area menu or the Quit dialog: a running connection,
  /// reconnection or renewal is cancelled, then both tunnels are stopped and
  /// the protections released, exactly as Disconnect does.
  ///
  /// The shared Linux service invalidates a pending activation immediately.
  /// The cancelled command ends at its next checkpoint. Until then the
  /// state is `disconnecting`. Legacy bridges stop only after a native call
  /// in flight has completed.
  /// After a cancellation, or from an unknown runtime state, the
  /// disconnected state is shown only once native reads confirm it; a
  /// failure leaves the native truth and the protections in place.
  ///
  /// Requests are single-flight. A command that already only disconnects is
  /// joined. Nothing happens during an update installation, a sign-out or
  /// the revocation of this device, which stop the VPN themselves, nor
  /// while another Windows session owns the runtime. On Linux, another
  /// account's protection is released once its owner is away
  /// ([runtimeOwnerAway]), as fuzevpnd allows.
  Future<void> disconnectVpn() {
    if (_disposed ||
        _isSigningOut ||
        _isInstallingUpdate ||
        _isRevokingCurrentDevice ||
        (runtimeOwnedByAnotherUser && !runtimeOwnerAway)) {
      return Future<void>.value();
    }
    final stopping = _stopRequest;
    if (stopping != null) return stopping;
    final running = _connectionCommand;
    final cancelRunning = running != null && _connectionCommandCancellable;
    if (running != null && !cancelRunning) return running;
    if (!cancelRunning &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending &&
        !runtimeOwnerAway) {
      // The service can already be idle while launch is still waiting for
      // its catalogue. A stop also cancels that pending local request.
      _cancelLaunchIntent();
      cancelMigrationReconnect();
      return Future<void>.value();
    }
    final completion = Completer<void>();
    _stopRequest = completion.future;
    unawaited(() async {
      var confirmed = false;
      try {
        confirmed = await _stopVpn(cancelRunning: cancelRunning);
      } catch (_) {
        // The state already tells the outcome; a stop never throws.
      } finally {
        _stopRequest = null;
        completion.complete();
        if (!_disposed) notifyListeners();
      }
      // The saved session could not be validated under the protection just
      // released. It is now, without the launch connection.
      if (confirmed &&
          !_disposed &&
          !_isSigningOut &&
          savedSessionVerificationPending) {
        unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
      }
    }());
    return completion.future;
  }

  void _noteServiceStop() {
    _userStoppedVpn = true;
    _formerTunnel = null;
    _cancelAutomaticReconnect();
    _migrationReconnect = null;
  }

  /// The service answers no more to an automatic attempt. Unless the user
  /// stopped the VPN, the attempt is made again once nobody else is at work.
  Future<void> _observeReplacedAttempt(
    int generation, {
    required String? cause,
    required bool fromLaunch,
  }) async {
    final service = await _readServiceState();
    if (!_isCurrentConnectionGeneration(generation)) return;
    final missed = _recovery.missed ?? _MissedEvents.generationChanged;
    if (_launchWasStopped ||
        (service != null &&
            // Not the stop that this launch came after.
            !(fromLaunch && _launch.followsStop) &&
            _mayHideStop(missed, service))) {
      _noteServiceStop();
      return _observeCompletedServiceStop(generation);
    }
    // Without an answer, the next reading settles it.
    if (service == null) _recovery.missed = missed;
    if (fromLaunch) _launch.tryAgain();
    _serviceObservationPending = true;
    await _loadTunnelState(
      observationOnly: true,
      expectedGeneration: generation,
      unconfirmedLocation: _serviceLocationUnknown,
    );
    if (_isCurrentConnectionGeneration(generation) &&
        activeProtocol == null &&
        cause != null &&
        (_retainedProtectionProtocol == null ||
            service == null ||
            !_preparesConnection(service))) {
      errorMessage = cause;
    }
  }

  /// A newer connection may already have followed a confirmed stop.
  /// Observe it without sending a second disconnect or assuming its city.
  Future<void> _observeCompletedServiceStop(int generation) async {
    if (!_isCurrentConnectionGeneration(generation)) return;
    _resetTunnelHealth();
    await _loadTunnelState(
      observationOnly: true,
      expectedGeneration: generation,
      announceStop: true,
      unconfirmedLocation: true,
    );
    if (_isCurrentConnectionGeneration(generation) &&
        vpnStatus == VpnStatus.connected &&
        !runtimeOwnedByAnotherUser) {
      _userStoppedVpn = false;
    }
  }

  /// How every explicit stop begins (Disconnect, a sign-out, the removal of
  /// this computer): the service hears of it at once, and only then does the
  /// window wait for [running], the command it cancelled. An activation could
  /// otherwise go on for minutes, and the CLI could replace it meanwhile. A
  /// command that only disconnects is never interrupted ([cancellable]).
  Future<_Interruption> _interruptCommand(
    Future<void>? running, {
    required bool ownOnly,
    bool cancellable = true,
  }) async {
    if (running == null) return _Interruption.notSent;
    var result = _Interruption.notSent;
    if (cancellable && _usesLinuxService) {
      _ignoreConnectivityEvents(const Duration(seconds: 12));
      try {
        await _sendStop(ownOnly: ownOnly);
        result = _Interruption.answered;
      } catch (error) {
        // Only an explicit refusal of the method permits another stop later.
        result = error is PlatformException && error.code == 'not_implemented'
            ? _Interruption.unsupported
            : _Interruption.unanswered;
      }
    }
    await _safe<void>(running);
    return result;
  }

  /// The service has received the only stop allowed for this gesture. Never
  /// send another one, even after a lost reply: only read what it left.
  Future<void> _observeInterruption(_Interruption stop) {
    final generation = _connectionStateMachine.generation;
    return stop == _Interruption.answered
        ? _observeCompletedServiceStop(generation)
        : _restoreNetworkStateAfterFailedDisconnect(
            activeProtocol ?? _retainedProtectionProtocol,
            expectedGeneration: generation,
            unconfirmedLocation: true,
          );
  }

  /// Sends one stop to the Linux service, outside any command. [ownOnly]: a
  /// sign-out or the removal of this computer, which leaves the VPN of another
  /// account in place. False when that is what the service holds, or may hold.
  Future<bool> _sendStop({required bool ownOnly}) async {
    final limited = ownOnly && await _wireguard.stopsOwnOnly();
    if (ownOnly && !limited) {
      final inPlace = await _readTunnelInPlace();
      if (inPlace?.ownedByAnotherUser ?? false) return false;
      // An earlier service lets root stop the VPN of any account, and does
      // not tell root whose it is.
      if (PlatformFeatures.runsAsRoot &&
          (inPlace == null || inPlace.protected || inPlace.protocol != null)) {
        return false;
      }
    }
    try {
      await _sendOwnDisconnect(
        () => DaemonChannel.interruptConnection(ownOnly: limited),
      );
      return true;
    } on PlatformException catch (error) {
      if (!ownOnly || error.code != 'runtime_owned_by_another_user') rethrow;
      return false;
    }
  }

  /// Returns whether the disconnected state was confirmed.
  Future<bool> _stopVpn({required bool cancelRunning}) async {
    final confirmIdle = cancelRunning || _runtimeVerificationPending;
    _cancelLaunchIntent();
    // Invalidate every reconnect intent before cancelling the command.
    _beginExplicitStop();
    if (confirmIdle) _disconnectUnconfirmed = true;
    final running = cancelRunning
        ? _invalidateConnectionOperation(state: VpnStatus.disconnecting)
        : null;
    notifyListeners();
    final stop = await _interruptCommand(running, ownOnly: false);
    // A passive observation writes its state outside any command.
    final observation = _runtimeVerificationRun;
    if (observation != null) await _safe<void>(observation);
    // A preference being saved refuses every command for that short write.
    await _safe<void>(_securitySettingsWriteQueue);
    await _safe<void>(_experienceSettingsWriteQueue);
    // A sign-out performs its own stop.
    if (_disposed || _isSigningOut) return false;
    // So does the removal of this device, but only once the server has
    // accepted it: when that request fails, the stop asked for here is
    // still owed, and the cancelled state must not be left behind.
    final revocation = _deviceRevocationCommand;
    if (_isRevokingCurrentDevice && revocation != null) {
      await _safe<DeviceRevocationResult>(revocation);
      if (_disposed || _isSigningOut) return false;
    }
    // Linux: another account's protection whose owner is away. This window
    // never recorded the protocol that holds it, so the disconnect
    // addresses both, and the release is shown only once confirmed.
    if (confirmIdle || runtimeOwnerAway) _disconnectUnconfirmed = true;
    if (stop.received) {
      await _observeInterruption(stop);
    } else {
      await _safe<void>(
        _runConnectionCommand(
          (operationId) => _explicitDisconnect(
            operationId,
            legacyOnly: stop == _Interruption.unsupported,
          ),
          initialState: VpnStatus.disconnecting,
          cancellable: false,
          fromStop: true,
        ),
      );
    }
    if (_disposed || _isSigningOut || _isRevokingCurrentDevice) return false;
    if (_connectionCommand == null && vpnStatus == VpnStatus.disconnecting) {
      // The disconnect could not even start: never leave the transient
      // state behind, and never claim a release. The native truth decides.
      await _restoreNetworkStateAfterFailedDisconnect(null);
      if (_disposed) return false;
    }
    return vpnStatus == VpnStatus.disconnected &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending;
  }

  /// Connects with the selected compatible location. A first compatible
  /// location is chosen only when the user has never selected one; an
  /// incompatible existing selection is never replaced silently.
  Future<void> quickConnect() => _toggleConnection(quick: true);

  Future<void> _quickConnect(int operationId, {bool fromLaunch = false}) async {
    if (profile == null) {
      _pendingSignInPrompt = _SignInPrompt.connection;
      _transitionConnection(operationId, VpnStatus.disconnected);
      errorMessage = null;
      notifyListeners();
      return;
    }
    if (_connectionPreferencesPending || _sharedConnectionPreferences) {
      final launchChoice = (_savedLocationId, _savedProtocol);
      await _readConnectionPreferences(
        syncShared: _sharedConnectionPreferences,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      if (_connectionPreferencesPending) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _connectionPreferenceError;
        notifyListeners();
        return;
      }
      if (fromLaunch && launchChoice != (_savedLocationId, _savedProtocol)) {
        // Another client made a choice while this window was waiting.
        // Display that choice without turning it into a launch command.
        _transitionConnection(operationId, VpnStatus.disconnected);
        notifyListeners();
        return;
      }
      _connectionStateMachine.retarget(operationId, selectedLocation);
    }
    if (!await _loadMissingCatalogue(operationId)) return;
    if (_shouldRetryOpenVpnAvailability) {
      await _loadOpenVpnRuntime();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (protocolPreference == VpnProtocolPreference.stealth &&
        selectedLocation != null &&
        !_locationOffersStealth(selectedLocation!)) {
      if (!await _withReachableApi(
        operationId,
        _refreshOutdatedStealthRefusal,
      )) {
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final refusal = _openVpnRefusalFor(selectedLocation);
    if (refusal != null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = refusal;
      notifyListeners();
      return;
    }
    if (selectedLocation != null &&
        !_locationSupportsPreference(selectedLocation!)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _serverIncompatibleMessage;
      section = AppSection.locations;
      notifyListeners();
      return;
    }
    if (selectedLocation == null) {
      if (_locationSelectionUnavailable) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _serverUnavailableMessage;
        section = AppSection.locations;
        notifyListeners();
        return;
      }
      final fallback = _transportPolicy.preferredLocation(locations);
      if (fallback == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage =
            'Aucun emplacement compatible n’est disponible pour ce protocole.';
        notifyListeners();
        return;
      }
      LocationChangePreparation? result;
      // Nothing is saved for an attempt that another account's tunnel ends.
      if (!await _withReachableApi(operationId, () async {
        result = await _selectLocation(fallback, operationId: operationId);
      })) {
        return;
      }
      if (result != LocationChangePreparation.selectedLocally) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = result == LocationChangePreparation.noLongerPublished
            ? _serverUnavailableMessage
            : experienceSettingsError;
        return;
      }
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _connectSelected(operationId);
  }

  // A directory can suggest a node before the service has an engine.
  // Connecting automatically requires that the engine is not known absent.
  TransportPolicy get _transportPolicy {
    final preference = protocolPreference;
    final linux = PlatformFeatures.isLinux;
    final automatic = linux && preference == VpnProtocolPreference.automatic;
    return TransportPolicy(
      preference: preference,
      linux: linux,
      openVpnRuntimeAvailable: openVpnRuntimeAvailable,
      stealthLocationIds: preference == VpnProtocolPreference.stealth
          ? stealthLocationIds
          : null,
      amneziaWgLocationIds:
          automatic || preference == VpnProtocolPreference.amneziaWg
          ? amneziaWgLocationIds
          : null,
      amneziaWgEngineMissing:
          automatic && amneziaWgStatus == AmneziaWgStatus.engineMissing,
    );
  }

  bool _locationSupportsPreference(Location location) =>
      _protocolForLocation(location) != null;

  VpnProtocol? _protocolForLocation(Location location) =>
      _transportPolicy.compatibleProtocol(location);

  VpnProtocol? _protocolForConnection({VpnProtocol? forcedProtocol}) =>
      _transportPolicy.requestedProtocol(
        _requestedLocation,
        forced: forcedProtocol,
      );

  /// False when nothing was stopped: with [ownOnly], the VPN in place is the
  /// one of another account.
  Future<bool> _disconnectActiveTunnel({
    bool ownOnly = false,
    bool legacyOnly = false,
    VpnProtocol? legacyProtocol,
  }) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (_usesLinuxService && !legacyOnly) {
      // The service chooses the active owner under its lock. Never follow
      // this with a second stop, even if a new owner is already visible.
      try {
        if (!ownOnly) {
          await _sendOwnDisconnect(_wireguard.disconnectAll);
        } else if (!await _sendStop(ownOnly: true)) {
          return false;
        }
        _retainedProtectionProtocol = null;
        return true;
      } on PlatformException catch (error) {
        // Only a definitive "method absent" from a legacy service permits
        // the old protocol-specific requests. A missing reply does not.
        if (error.code != 'not_implemented') rethrow;
      }
    }
    await _disconnectLegacyTunnel(legacyProtocol);
    return true;
  }

  Future<void> _disconnectLegacyTunnel(VpnProtocol? observed) async {
    if (_disconnectUnconfirmed) {
      Object? failure;
      StackTrace? failureStack;
      for (final protocol in VpnProtocol.values) {
        try {
          await _disconnectProtocol(protocol);
        } catch (error, stackTrace) {
          failure ??= error;
          failureStack ??= stackTrace;
        }
      }
      if (failure != null) Error.throwWithStackTrace(failure, failureStack!);
      return;
    }
    final protocol =
        observed ??
        activeProtocol ??
        _retainedProtectionProtocol ??
        VpnProtocol.wireGuard;
    await _disconnectProtocol(protocol);
    await _releaseRemainingProtectionOwner(protocol);
  }

  /// Preparation can transfer the filters before the displayed protocol
  /// changes. If no owner is visible and the other read failed, its
  /// idempotent disconnect is still needed.
  Future<void> _releaseRemainingProtectionOwner(VpnProtocol stopped) async {
    final other = stopped == VpnProtocol.wireGuard
        ? VpnProtocol.openVpn
        : VpnProtocol.wireGuard;
    final owner = (await _readFilterBits()).retaining(other);
    if (owner != null) await _disconnectProtocol(owner);
  }

  Future<bool?> _protectionBit(VpnProtocol protocol) =>
      _safe(_bridge(protocol).isNetworkProtectionActive());

  Future<ProtocolReadings> _readFilterBits() async {
    final (wg, ovpn) = await (
      _protectionBit(VpnProtocol.wireGuard),
      _protectionBit(VpnProtocol.openVpn),
    ).wait;
    return (wireGuard: wg, openVpn: ovpn);
  }

  /// Read both protocols concurrently. Each caller chooses the evidence
  /// required for its action (presence bit, recorded status or strict status).
  Future<NativePresence> _readNativePresence(
    Future<bool?> Function(VpnProtocol) protection,
  ) async {
    final (wg, ovpn, wgFilters, ovpnFilters) = await (
      _safe(_wireguard.isConnected()),
      _safe(_openVpn.isConnected()),
      protection(VpnProtocol.wireGuard),
      protection(VpnProtocol.openVpn),
    ).wait;
    return (
      tunnels: (wireGuard: wg, openVpn: ovpn),
      filters: (wireGuard: wgFilters, openVpn: ovpnFilters),
    );
  }

  Future<VpnProtocol?> _protocolRequiringDisconnect() async {
    final presence = await _readNativePresence(_protectionBit);
    _disconnectUnconfirmed = _disconnectUnconfirmed || presence.unknown;
    return presence.protocolToStop(
      active: activeProtocol,
      retained: _retainedProtectionProtocol,
      unconfirmed: _disconnectUnconfirmed,
    );
  }

  /// Sends one disconnect of this window, so that the service's
  /// announcement of it is not taken for a stop requested elsewhere.
  Future<void> _sendOwnDisconnect(Future<void> Function() disconnect) {
    _legacyConnectEchoPending = false;
    return _serviceTimeline.sendDisconnect(disconnect);
  }

  Future<void> _disconnectProtocol(VpnProtocol protocol) async {
    final area = protocol._diagnosticArea;
    await DiagnosticLog.record(area: area, event: 'disconnect_started');
    try {
      await _sendOwnDisconnect(_bridge(protocol).disconnect);
      if (_retainedProtectionProtocol == protocol) {
        _retainedProtectionProtocol = null;
      }
      await DiagnosticLog.record(area: area, event: 'disconnect_acknowledged');
    } on PlatformException catch (error) {
      // An obsolete request has no right to continue a protocol switch
      // even if the old tunnel happens to be gone.
      if (error.code == 'operation_cancelled') rethrow;
      // The broker publishes its status before writing the IPC response. A
      // lost response must not turn a completed disconnection into a GUI
      // error.
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: error.code,
      );
      rethrow;
    } catch (_) {
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: 'unexpected_error',
      );
      rethrow;
    }
  }

  static const _deviceUnverifiedMessage =
      'Impossible de vérifier l’emplacement de cet appareil.';

  /// Refuses to request a tunnel configuration for a location that the API has
  /// not yet confirmed for this logical device.
  Future<bool> _ensureSelectedLocationMatchesDevice({int? operationId}) async {
    final desired = _requestedLocation;
    if (desired == null || currentDeviceId == null || profile == null) {
      return false;
    }
    // Linux read the list before arming the protection ([_verifyDevice]).
    if (!PlatformFeatures.isLinux) {
      await refreshDevices();
      if (!_acceptConnectionOperation(operationId)) return true;
    }
    if (!devicesReachable ||
        isLoadingDevices ||
        (currentDeviceId != null && _currentDevice == null)) {
      _openVpnCertificateUnansweredOperation = operationId;
      errorMessage = _deviceUnverifiedMessage;
      notifyListeners();
      return true;
    }
    final listed = _currentDevice;
    if (listed == null) return false;
    if (!PlatformFeatures.isLinux &&
        listed.location?.id == desired.id &&
        _trackedMigration == null) {
      realDeviceLocation = listed.location;
      return false;
    }
    // The list can show the new city before the end of a move, or still the
    // former one: it decides only once no accepted move is left to follow.
    if (await _followAcceptedMove(desired, VpnProtocol.openVpn, operationId)) {
      notifyListeners();
      return true;
    }
    final deviceLocation = _currentDevice?.location;
    if (deviceLocation == null) {
      // A profile request identifies the device, not the desired city.
      // Never label the returned profile with an unconfirmed destination.
      errorMessage = _deviceUnverifiedMessage;
      notifyListeners();
      return true;
    }
    realDeviceLocation = deviceLocation;
    if (deviceLocation.id == desired.id) return false;
    // Another protocol's tunnel may still stand under the protection that a
    // command prepared for this one.
    final inPlace = await _readTunnelInPlace();
    if (!_acceptConnectionOperation(operationId)) return true;
    _preparedChange = null;
    pendingTargetLocation = desired;
    errorMessage = null;
    await _startPreparedLocationMigration(
      connectWhenReady: true,
      operationId: operationId,
      reconnectProtocol: VpnProtocol.openVpn,
      suspends: inPlace?.protocol,
    );
    notifyListeners();
    return true;
  }

  /// A retry is offered only when it cannot hide a state that needs an
  /// explicit Disconnect: an unconfirmed or foreign runtime, a live tunnel or
  /// a server migration in progress. A partial or unknown protection needs
  /// one on Windows; the Linux service keeps it until the new tunnel is up.
  bool get canRetryConnection =>
      profile != null &&
      !isConnectionBusy &&
      (PlatformFeatures.isLinux || activeProtocol == null) &&
      vpnStatus != VpnStatus.connected &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      _retainedProtectionAllowsConnection;

  bool get _retainedProtectionAllowsConnection =>
      PlatformFeatures.isLinux ||
      _retainedProtectionProtocol == null ||
      _retainedProtectionBlocksTraffic;

  /// Re-runs the same connection. Unlike [toggleConnection], it never
  /// releases a retained kill switch: the native prepare rebuilds the same
  /// policy candidate-first, so traffic stays blocked until the tunnel is up.
  Future<void> retryConnection() {
    if (!canRetryConnection) return Future<void>.value();
    return _runConnectionCommand(
      _retryConnection,
      initialState: VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _retryConnection(int operationId) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (_sharedConnectionPreferences) {
      // Another client may have chosen a location or a protocol since.
      await _readConnectionPreferences(syncShared: true);
      if (!_acceptConnectionOperation(operationId)) return;
      if (_connectionPreferencesPending) {
        await _restoreRetainedNetworkProtection(operationId: operationId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (vpnStatus == VpnStatus.preparing) {
          _transitionConnection(operationId, VpnStatus.error);
        }
        errorMessage = _connectionPreferenceError;
        notifyListeners();
        return;
      }
      _connectionStateMachine.retarget(operationId, selectedLocation);
    }
    if (!await _loadMissingCatalogue(operationId)) return;
    if (_shouldRetryOpenVpnAvailability) {
      await _loadOpenVpnRuntime();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await _startDeviceConnection(operationId: operationId);
    await _keepBlockedStateShown(operationId);
  }

  /// [replaceCurrentDevice] retires this PC's device on the server first: an
  /// unreadable local key leaves a live device that would otherwise keep
  /// counting against the account's device limit.
  ///
  /// Only the key the notice on screen is about is renewed.
  Future<void> retryAfterIdentityReset({bool replaceCurrentDevice = false}) {
    final key =
        deviceEnrollmentIssue?.refusal?.key ??
        (protocolPreference == VpnProtocolPreference.amneziaWg
            ? DeviceKey.amneziaWg
            : DeviceKey.wireGuard);
    return _runConnectionCommand(
      (operationId) => _retryAfterIdentityReset(
        operationId,
        key: key,
        replaceCurrentDevice: replaceCurrentDevice,
      ),
      initialState: VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _retryAfterIdentityReset(
    int operationId, {
    required DeviceKey key,
    required bool replaceCurrentDevice,
  }) async {
    if (vpnProtocol != VpnProtocol.wireGuard) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          'Sélectionnez WireGuard pour renouveler une identité WireGuard.';
      notifyListeners();
      return;
    }
    await _withReachableApi(
      operationId,
      () => _resetIdentityAndConnect(
        operationId,
        key: key,
        replaceCurrentDevice: replaceCurrentDevice,
      ),
      forcedProtocol: VpnProtocol.wireGuard,
    );
  }

  Future<void> _resetIdentityAndConnect(
    int operationId, {
    required DeviceKey key,
    required bool replaceCurrentDevice,
  }) async {
    final activeProfile = profile;
    final token = await _safe(_accessToken());
    if (activeProfile == null || token == null || _requestedLocation == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous à votre compte avant de vous connecter.';
      notifyListeners();
      return;
    }

    if (_isUnconfirmed(token) ||
        !await _verifyDevice(always: false, operationId: operationId)) {
      await _endUnverifiedAttempt(operationId);
      return;
    }
    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.wireGuard,
      operationId: operationId,
    )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
    );
    // Replacing an unreadable key on a shared device must not implicitly
    // retire its other profiles or release the entire account slot.
    if (replaceCurrentDevice &&
        !_hasAmneziaWgProfile &&
        key == DeviceKey.wireGuard) {
      await _retireUnreadableDevice(token);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    try {
      // Only renew the key the API rejected. Both protocols may share the
      // same device, but neither may replace the other's identity.
      final automatic =
          PlatformFeatures.isLinux &&
          protocolPreference == VpnProtocolPreference.automatic;
      if (key == DeviceKey.amneziaWg) {
        await _wireguard.recreateAmneziaWgIdentity(
          accountId: activeProfile.userId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        await _clearAmneziaWgProfile();
      } else {
        await _wireguard.recreateIdentityForAccount(activeProfile.userId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (!_hasAmneziaWgProfile) await _forgetCurrentDeviceBinding();
      }
      if (!_acceptConnectionOperation(operationId)) return;
      if (automatic) {
        await _connectAutomatic(token, resetKey: key, operationId: operationId);
      } else if (key == DeviceKey.wireGuard) {
        await _enrollAndConnect(
          token,
          identityWasReset: true,
          operationId: operationId,
          stealth: protocolPreference == VpnProtocolPreference.stealth,
        );
      } else if (await _amneziaWgConnectionAllowed(operationId)) {
        await _enrollAndConnectAmneziaWg(
          token,
          identityWasReset: true,
          operationId: operationId,
        );
      }
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(operationId: operationId);
      }
    } on PlatformException catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: error.code,
      );
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
    } catch (_) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
    } finally {
      notifyListeners();
    }
  }

  /// [resume] keeps an earlier engine on a reconnect. [restored] overrides
  /// even a newer preference when a refused server change is rolled back.
  Future<void> _startDeviceConnection({
    bool skipLocationMigrationCheck = false,
    VpnProtocol? forcedProtocol,
    WireGuardTransport resume = WireGuardTransport.direct,
    WireGuardTransport? restored,
    required int? operationId,
  }) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    await _withReachableApi(
      operationId,
      () => _connectDevice(
        skipLocationMigrationCheck: skipLocationMigrationCheck,
        forcedProtocol: forcedProtocol,
        resume: resume,
        restored: restored,
        operationId: operationId,
      ),
      forcedProtocol: forcedProtocol,
    );
  }

  Future<void> _connectDevice({
    required bool skipLocationMigrationCheck,
    required VpnProtocol? forcedProtocol,
    required WireGuardTransport resume,
    required WireGuardTransport? restored,
    required int? operationId,
  }) async {
    final token = await _verifyConnectionDevice(
      operationId,
      forcedProtocol: forcedProtocol,
      skipLocationMigrationCheck: skipLocationMigrationCheck,
    );
    if (token == null || !_acceptConnectionOperation(operationId)) return;

    // Checking a device may refresh the catalogue. Resolve again, and keep
    // the original city for the legacy fallback even if enrollment moves it.
    final enrolledLocationId = _enrolledLocationId;
    final plan = _transportPolicy.planFor(
      _requestedLocation,
      forced: forcedProtocol,
      resume: resume,
      restored: restored,
    );
    if (plan == null) {
      _rejectConnection(operationId, _noProtocolOnServerMessage);
      return;
    }
    vpnProtocol = plan.protocol;
    if (isLocationMigrationActive) {
      _waitForOngoingMove(operationId);
      return;
    }
    if (!plan.supportedBy(_requestedLocation!)) {
      _rejectConnection(
        operationId,
        plan == ConnectionPlan.openVpn
            ? _openVpnNotOnServerMessage
            : _protocolNotOnServerMessage,
      );
      return;
    }
    if (!await _prepareTransport(plan, token, operationId) ||
        !_acceptConnectionOperation(operationId)) {
      return;
    }
    if (!skipLocationMigrationCheck &&
        await _handleMoveBeforeConnection(
          plan,
          enrolledLocationId,
          operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _startPlannedTunnel(plan, token, enrolledLocationId, operationId);
  }

  void _rejectConnection(int? operationId, String message) {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = message;
    _notifyIfActive();
  }

  Future<String?> _verifyConnectionDevice(
    int? operationId, {
    required VpnProtocol? forcedProtocol,
    required bool skipLocationMigrationCheck,
  }) async {
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId)) return null;
    // A location switch may begin by stopping the previous tunnel. Its
    // enrollment/recovery result belongs to the new connection attempt.
    if (_diagnosticOperation != 'renew') _diagnosticOperation = 'connect';
    if (profile == null || token == null) {
      _rejectConnection(
        operationId,
        'Connectez-vous à votre compte avant de vous connecter.',
      );
      return null;
    }
    if (PlatformFeatures.isLinux &&
        currentDeviceId == null &&
        (!devicesReachable || isLoadingDevices || _amneziaWgHintReadPending)) {
      // The first list after sign-in may have failed or still be in flight.
      // A retained identity must not silently consume a second quota slot.
      String? hint;
      try {
        hint = await _store.amneziaWgDeviceId();
      } catch (error) {
        if (!_acceptConnectionOperation(operationId)) return null;
        _amneziaWgHintReadPending = true;
        _traceControllerFailure('storage', 'device_binding_storage', error);
        _rejectConnection(
          operationId,
          _wireGuardPlatformErrorMessage('storage_error'),
        );
        return null;
      }
      if (!_acceptConnectionOperation(operationId)) return null;
      _amneziaWgHintReadPending = false;
      if (hint != null && hint.isNotEmpty && currentDeviceId == null) {
        await refreshDevices();
        if (!_acceptConnectionOperation(operationId)) return null;
        if (!devicesReachable ||
            isLoadingDevices ||
            _amneziaWgHintReadPending) {
          _rejectConnection(
            operationId,
            'La liste de vos appareils ne peut pas être chargée pour le moment.',
          );
          return null;
        }
      }
    }
    if (_requestedLocation == null) {
      _rejectConnection(
        operationId,
        'Choisissez un emplacement avant de vous connecter.',
      );
      return null;
    }
    // Once, before anything relies on the device or on its city, and before
    // the protection cuts the network. A running move reads them at its end.
    final asked = _protocolForConnection(forcedProtocol: forcedProtocol);
    if (!isLocationMigrationActive &&
        !await _verifyDevice(
          always: !skipLocationMigrationCheck && asked == VpnProtocol.openVpn,
          operationId: operationId,
        ) &&
        !await _keptProfileRemains(asked, operationId)) {
      await _endUnverifiedAttempt(operationId);
      return null;
    }
    // Before the protection is armed for an attempt that would end anyway.
    if (!await _mayRegister(operationId)) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
      notifyListeners();
      return null;
    }
    return token;
  }

  void _waitForOngoingMove(int? operationId) {
    // The user connects again before the end: the tunnel follows it.
    if (PlatformFeatures.isLinux
        ? _userAsked(operationId) &&
              activeProtocol == null &&
              !_keepNewerSelection
        : vpnProtocol == VpnProtocol.openVpn &&
              vpnStatus == VpnStatus.disconnected) {
      _requestMigrationReconnect(vpnProtocol);
    }
    errorMessage = locationMigrationMessage ?? _moveRunningMessage;
    _transitionConnection(operationId, VpnStatus.disconnected);
    notifyListeners();
  }

  /// Refuse a missing engine or subscription before arming protection.
  Future<bool> _prepareTransport(
    ConnectionPlan plan,
    String token,
    int? operationId,
  ) async {
    if (plan == ConnectionPlan.stealth &&
        !await _stealthConnectionAllowed(operationId)) {
      return false;
    }
    if (plan == ConnectionPlan.amneziaWg &&
        !await _amneziaWgConnectionAllowed(operationId)) {
      return false;
    }
    if (plan == ConnectionPlan.openVpn && !openVpnRuntimeAvailable) {
      if (PlatformFeatures.isLinux) {
        await _loadOpenVpnRuntime();
        if (!_acceptConnectionOperation(operationId)) return false;
      }
      if (!openVpnRuntimeAvailable) {
        _transitionConnection(operationId, VpnStatus.error);
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          PlatformFeatures.isLinux
              ? _linuxOpenVpnUnavailableMessage
              : 'Le composant OpenVPN intégré n’a pas pu être préparé sur cet ordinateur. Fermez puis rouvrez FuzeVPN et acceptez la demande Windows.',
        );
        notifyListeners();
        return false;
      }
    }
    final session = _sessionEpoch;
    final userId = profile?.userId;
    if (!await _checkSubscriptionBeforeConnection(
          token,
          operationId: operationId,
        ) ||
        !_isCurrentSession(session, userId) ||
        !_acceptConnectionOperation(operationId)) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return false;
    }
    return _prepareConnectionNetworkProtection(
      plan.protocol,
      operationId: operationId,
    );
  }

  /// True if migration has taken over, including a refusal or cancellation.
  Future<bool> _handleMoveBeforeConnection(
    ConnectionPlan plan,
    String? enrolledLocationId,
    int? operationId,
  ) async {
    final moving = plan == ConnectionPlan.openVpn
        ? await _ensureSelectedLocationMatchesDevice(operationId: operationId)
        : PlatformFeatures.isLinux &&
              await _followAcceptedMove(
                _requestedLocation!,
                plan.protocol,
                operationId,
              );
    if (!_acceptConnectionOperation(operationId)) return true;
    if (moving) {
      if (vpnStatus != VpnStatus.connected &&
          !await _restoreRetainedNetworkProtection(
            operationId: operationId,
            message:
                locationMigrationError ??
                errorMessage ??
                (deviceEnrollmentIssue != null
                    ? null
                    : _openVpnPreparationProgressMessage),
          ) &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      _notifyIfActive();
      return true;
    }
    final movedFrom = PlatformFeatures.isLinux
        ? _enrolledLocationId
        : enrolledLocationId;
    if (plan.protocol == VpnProtocol.openVpn ||
        movedFrom == null ||
        movedFrom == _requestedLocation!.id ||
        !(plan == ConnectionPlan.amneziaWg ||
            _hasAmneziaWgProfile ||
            _needsAmneziaWg(_requestedLocation!))) {
      return false;
    }

    final inPlace = await _readTunnelInPlace();
    if (!_acceptConnectionOperation(operationId)) return true;
    // The user asked for this connection, not for the change of a dialog
    // closed earlier.
    if (_preparedChange?.suspended != true) _preparedChange = null;
    pendingTargetLocation = _requestedLocation;
    await _startPreparedLocationMigration(
      operationId: operationId,
      destinationProtocol: plan.protocol,
      suspends: inPlace?.protocol,
    );
    return true;
  }

  Future<void> _startPlannedTunnel(
    ConnectionPlan plan,
    String token,
    String? enrolledLocationId,
    int? operationId,
  ) async {
    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    final diagnosticArea = vpnProtocol._diagnosticArea;
    await DiagnosticLog.record(
      area: diagnosticArea,
      event: 'connection_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final accountId = profile?.userId;
      if (PlatformFeatures.isLinux && accountId != null) {
        // `fuzevpn login` shares this account's session storage and may have
        // stored another FuzeVPN account since the service identity was
        // bound. Bind it to this profile first, as the command does before
        // connecting; nothing changes for the same account.
        await _wireguard.prepareIdentityForAccount(accountId);
        if (!_acceptConnectionOperation(operationId)) return;
      }
      // Only the active engine may need to stop. A second stop can hold up
      // the new connection after an ordinary disconnect.
      final previous = activeProtocol;
      if (previous != null && previous != plan.protocol) {
        await _disconnectProtocol(previous);
        if (!_acceptConnectionOperation(operationId)) return;
      }
      if (plan == ConnectionPlan.openVpn) {
        await _enrollAndConnectOpenVpn(token, operationId: operationId);
      } else {
        final fallback = await _startWireGuardPlan(plan, token, operationId);
        if (plan == ConnectionPlan.windowsAutomatic &&
            fallback != null &&
            !await _tryWindowsFallbacks(
              token,
              enrolledLocationId,
              operationId,
              fallback,
            )) {
          return;
        }
      }
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _releaseProtectionAfterAccountRefusal(operationId);
        await _restoreRetainedNetworkProtection(operationId: operationId);
      }
    } on PlatformException catch (error) {
      // Stopping the other native tunnel is part of every protocol switch. If
      // that privileged operation fails, never leave the UI in a permanent
      // `connecting` state: the next user attempt must start from a clean,
      // explicit error state.
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: diagnosticArea,
        event: 'connection_failed',
        error: error,
      );
      errorMessage = _tunnelErrorMessage(vpnProtocol, error.code);
      if (vpnProtocol == VpnProtocol.wireGuard &&
          error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailable(
          plan.manualStep ?? VpnProtocolPreference.wireGuard,
        );
      }
      await _restoreRetainedNetworkProtection(operationId: operationId);
    } catch (_) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: diagnosticArea,
        event: 'connection_failed',
        code: 'unexpected_error',
      );
      errorMessage = vpnProtocol == VpnProtocol.openVpn
          ? 'Le tunnel OpenVPN n’a pas pu être démarré.'
          : _wireGuardPlatformErrorMessage('unexpected_error');
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
    _notifyIfActive();
  }

  Future<ConnectionFallback?> _startWireGuardPlan(
    ConnectionPlan plan,
    String token,
    int? operationId,
  ) async {
    if (plan == ConnectionPlan.linuxAutomatic) {
      await _connectAutomatic(token, operationId: operationId);
      return null;
    }

    ConnectionFallback? fallback;
    final step = plan.manualStep;
    final network = PlatformFeatures.isLinux && step != null
        ? await _automaticNetwork?.forLocation(_requestedLocation!.id)
        : null;
    if (!_acceptConnectionOperation(operationId)) return null;
    if (plan == ConnectionPlan.amneziaWg) {
      await _enrollAndConnectAmneziaWg(
        token,
        identityWasReset: false,
        operationId: operationId,
      );
    } else {
      Future<ConnectionFallback?> attempt() => _enrollAndConnect(
        token,
        identityWasReset: false,
        operationId: operationId,
        stealth: plan == ConnectionPlan.stealth,
      );
      fallback = await attempt();
      if (await _movedSinceProfile(operationId) &&
          _transitionConnection(operationId, VpnStatus.preparing)) {
        errorMessage = null;
        notifyListeners();
        fallback = await attempt();
      }
    }
    if (network != null &&
        step != null &&
        _acceptConnectionOperation(operationId)) {
      await _reportHandshake(network, step);
    }
    return fallback;
  }

  /// Only a real handshake result updates the network hint. Other failures
  /// don't start an asynchronous update while an error is being published.
  Future<void>? _reportHandshake(
    AutomaticNetworkPlan network,
    VpnProtocolPreference step,
  ) {
    if (vpnStatus == VpnStatus.connected) return network.markWorking(step);
    final timeout = step == VpnProtocolPreference.amneziaWg
        ? _amneziaWgBlockedFailureCode
        : 'tunnel_handshake_timeout';
    return _command?.failure == timeout ? network.markBlocked(step) : null;
  }

  bool _prepareFallback(int? operationId, VpnProtocol protocol) {
    // All callers still own the command. A listener can stop it synchronously.
    vpnProtocol = protocol;
    _transitionConnection(operationId, VpnStatus.preparing);
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _notifyIfActive();
    return _acceptConnectionOperation(operationId);
  }

  /// A failed transfer of protection ends the entire attempt. Its handler
  /// has already reconciled the retained protection.
  Future<bool> _tryWindowsFallbacks(
    String token,
    String? enrolledLocationId,
    int? operationId,
    ConnectionFallback fallback,
  ) async {
    bool pending() =>
        _acceptConnectionOperation(operationId) &&
        vpnStatus != VpnStatus.connected;

    if (!pending()) return true;
    if (fallback == ConnectionFallback.nextTransport &&
        _transportPolicy.offersOpenVpn(_requestedLocation!)) {
      if (!_prepareFallback(operationId, VpnProtocol.openVpn)) return false;
      final next = await _enrollAndConnectOpenVpn(
        token,
        operationId: operationId,
        automaticChain: true,
      );
      if (next == null || !pending()) return true;
      fallback = next;
    }

    final cacheOnly = fallback == ConnectionFallback.cachedStealth;
    if (!await _stealthFallbackUsable(
          cacheOnly: cacheOnly,
          enrolledLocationId: enrolledLocationId,
          operationId: operationId,
        ) ||
        !pending()) {
      return true;
    }

    if (!_prepareFallback(operationId, VpnProtocol.wireGuard)) return false;
    // Keep traffic blocked while WireGuard takes protection back from OpenVPN.
    if (killSwitchEnabled &&
        _retainedProtectionProtocol != VpnProtocol.wireGuard &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.wireGuard,
          operationId: operationId,
        )) {
      return false;
    }
    await _enrollAndConnect(
      token,
      identityWasReset: false,
      operationId: operationId,
      stealth: true,
      cachedStealthOnly: cacheOnly,
      automaticChain: true,
    );
    return true;
  }

  /// Whether [error] leaves a profile or entries received earlier usable:
  /// the API was not reached (but this computer is not offline), or it only
  /// refuses more requests for now. A tunnel still up is not replaced for the
  /// latter.
  bool _cachedProfileAllowedAfter(Object error) =>
      (PlatformFeatures.isLinux &&
          _isRateLimit(error) &&
          activeProtocol == null) ||
      (_isApiTransportError(error) && !ConnectivityProbe.reportsOffline(error));

  static bool _isRateLimit(Object error) =>
      error is ApiException && error.statusCode == HttpStatus.tooManyRequests;

  /// The Internet works, or the service cannot tell under an armed
  /// protection. An API that answered [error] proves it.
  Future<bool> _internetReachableAfter(Object error, {int? operationId}) async {
    if (_isRateLimit(error)) return true;
    final connectivity = await _checkConnectivity(operationId: operationId);
    return _acceptConnectionOperation(operationId) &&
        (connectivity == ConnectivityState.online ||
            (connectivity == ConnectivityState.unknown &&
                _retainedProtectionProtocol != null));
  }

  /// No answer from the API, and the service cannot tell whether the Internet
  /// works: the cause is kept, and the automatic chain goes on from the cache.
  Future<void> _recordUnexplainedSilence(
    ApiException error,
    int? operationId,
  ) async {
    if (!_acceptConnectionOperation(operationId)) return;
    if (await _classifyApiFailure(error, operationId: operationId) ==
        ConnectivityState.unknown) {
      _recordNativeConnectionFailure(operationId, _apiUnreachableFailureCode);
    }
  }

  static const _cancelledOperationCode = 'operation_cancelled';
  static const _deviceChangedCode = 'device_changed';
  static const _deviceChangedMessage =
      'L’appareil enregistré sur cet ordinateur a changé pendant la connexion. Réessayez.';

  /// The service refuses to go on with this attempt: whatever tunnel is up
  /// is not its own.
  static const _endedAttemptCodes = {
    _cancelledOperationCode,
    _deviceChangedCode,
  };

  Future<bool> _recreateWireGuardIdentityForRecovery({
    int? operationId,
    bool clearOpenVpnProfile = false,
  }) async {
    final userId = profile?.userId;
    if (!_acceptConnectionOperation(operationId) || userId == null) {
      return false;
    }
    final session = _sessionEpoch;
    final binding = _binding;
    bool current() =>
        _isCurrentSession(session, userId) &&
        binding == _binding &&
        _acceptConnectionOperation(operationId);
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
      code: 'automatic_revocation_recovery',
    );
    try {
      if (!current()) return false;
      await _wireguard.recreateIdentityForAccount(userId);
      if (!current()) return false;
      // The Linux service only deletes the profile of the bound device: the
      // binding is therefore forgotten afterwards. Once the device list has
      // removed it, there is nothing left to name, and the certificate
      // request of the next device replaces the former identity.
      if (clearOpenVpnProfile &&
          (!PlatformFeatures.isLinux || currentDeviceId != null)) {
        await _openVpn.deleteProfile();
        if (!current()) return false;
      }
      if (!_hasAmneziaWgProfile && !await _forgetCurrentDeviceBinding()) {
        return false;
      }
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_completed',
      );
      return true;
    } on PlatformException catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'identity_reset_failed',
        error: error,
      );
      return false;
    } catch (_) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: 'unexpected_error',
      );
      return false;
    }
  }

  /// The API keeps a logical device count of one, but an old OpenVPN
  /// credential must be revoked before WireGuard can use its fast direct node
  /// update. This never resets or exposes the WireGuard identity and retries
  /// enrollment at most once.
  Future<bool> _releaseOpenVpnProfileForWireGuard(
    String token, {
    required int? operationId,
  }) async {
    final deviceId = currentDeviceId;
    if (deviceId == null || deviceId.isEmpty) return false;
    final binding = _binding;
    final session = _sessionEpoch;
    final userId = profile?.userId;
    bool sameDevice() =>
        _isCurrentSession(session, userId) && binding == _binding;
    bool current() =>
        sameDevice() &&
        _acceptConnectionOperation(operationId) &&
        !_hasAmneziaWgProfile;
    Future<bool> stillAuthorized() async {
      if (_sharedDeviceBinding) {
        if (!current() || await _accessToken() != token) return false;
        if (_profileSessionToken != token) return false;
        if (!current() || await _store.amneziaWgDeviceId() == deviceId) {
          return false;
        }
      }
      if (!current() || !await _deviceBindingUnchanged(deviceId)) return false;
      if (!current()) return false;
      await DaemonChannel.validateStopGeneration();
      return current();
    }

    if (!current()) return false;
    final clock = Stopwatch()..start();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_started',
    );
    try {
      if (!await stillAuthorized()) return false;
      if (_sharedDeviceBinding) {
        // A conflict alone does not say which profile locks the device.
        // Check the server again and retain local proof of a recent
        // AmneziaWG attachment even when the list is behind.
        final list = await _api.devices(token);
        if (!current()) return false;
        final device = list.devices
            .where((item) => item.deviceId == deviceId)
            .firstOrNull;
        if (device?.hasAmneziaWgProfile == true) {
          _amneziaWgBound = true;
          realDeviceLocation = device!.location;
        }
        if (device == null ||
            device.hasWireGuardProfile != true ||
            device.hasOpenVpnProfile != true ||
            device.hasAmneziaWgProfile != false ||
            device.location == null ||
            device.location!.id == _requestedLocation?.id) {
          return false;
        }
        if (!await stillAuthorized()) return false;
      }
      await _disconnectProtocol(VpnProtocol.openVpn);
      if (!await stillAuthorized()) return false;
      if (_sharedDeviceBinding) {
        // The summary only exposes active profiles. An attachment still
        // activating on the server must also veto a destructive switch.
        final profiles = await _api.deviceProfiles(
          token: token,
          deviceId: deviceId,
        );
        if (!profiles.hasWireGuardProfile ||
            !profiles.hasOpenVpnProfile ||
            profiles.profiles.any(
              (p) => p.protocol == DeviceProfileProtocol.amneziaWg,
            ) ||
            !await stillAuthorized()) {
          return false;
        }
      }
      await _api.revokeOpenVpnProfile(token: token, deviceId: deviceId);
      // Stop cannot undo a revocation accepted by the API. Invalidate the
      // old certificate without deleting another command's local profile.
      if (sameDevice()) {
        _invalidateDeviceSnapshots();
        _forgetOpenVpnCertificate();
      }
      if (!await stillAuthorized()) return false;
      await _openVpn.deleteProfile();
      if (!await stillAuthorized()) return false;
      // The pending key goes with the profile: nothing remains to replay.
      await _forgetOpenVpnRenewalRequest();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'openvpn_profile_release_completed',
        durationMs: clock.elapsedMilliseconds,
      );
      return await stillAuthorized();
    } on ApiException catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      // Stopping the tunnel does not make a refusal of this session stale.
      if (error.isUnauthorized && _isCurrentSession(session, userId)) {
        await _expireRefusedSession(token, connectionRequest: true);
      }
      return false;
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      return false;
    }
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerDevice({
    required String token,
    required String publicKey,
    required VpnProtocol protocol,
    int? operationId,
  }) async {
    final epoch = _sessionEpoch;
    final userId = profile?.userId;
    final binding = _binding;
    final id = binding.id;
    bool sameOwner() => _isCurrentSession(epoch, userId) && binding == _binding;
    bool current() => sameOwner() && _acceptConnectionOperation(operationId);
    if (!current()) return null;
    _requireConfirmed(token);
    final target = _requestedLocation!;
    // At startup a connection can race the first device list. If the
    // service supports AmneziaWG, resolve a missing snapshot first.
    if (id != null &&
        id.isNotEmpty &&
        !_hasAmneziaWgProfile &&
        _currentDevice == null &&
        _amneziaWgEngine != null) {
      final list = await _api.devices(token);
      if (!current()) return null;
      final device = list.devices
          .where((item) => item.deviceId == id)
          .firstOrNull;
      if (device == null) {
        throw const ApiException(
          statusCode: HttpStatus.notFound,
          errorCode: 'not_found',
        );
      }
      _amneziaWgBound = device.hasAmneziaWgProfile == true;
      if (_amneziaWgBound) realDeviceLocation = device.location;
    }
    // Even when both profiles exist, a POST by id is idempotent and can
    // never register a second device when a different key is presented.
    final attach = id != null && id.isNotEmpty && _hasAmneziaWgProfile;
    const elsewhere = ApiException(
      statusCode: HttpStatus.conflict,
      errorCode: 'device_location_locked',
    );
    if (attach) {
      if (_enrolledLocationId != target.id) throw elsewhere;
      final here = await _deviceIsIn(target, token: token, deviceId: id);
      if (!current()) return null;
      if (!here) throw elsewhere;
    }
    final requestDualStack =
        target.supportsIpv6 &&
        (id == null ||
            id.isEmpty ||
            (attach && _currentDevice?.hasWireGuardProfile != true));
    final name = attach ? null : await _deviceName();
    if (!current()) return null;
    Future<({DeviceConfiguration answer, int doubts})?> request(bool dual) =>
        _requestWireGuardProfile(
          token: token,
          target: target,
          publicKey: publicKey,
          attachTo: attach ? id : null,
          name: name,
          dual: dual,
          current: current,
        );
    var dual = requestDualStack;
    ({DeviceConfiguration answer, int doubts})? accepted;
    try {
      accepted = await request(dual);
    } on ApiException catch (error) {
      if (!current()) return null;
      if (!requestDualStack || !error.canRetryWithIpv4) rethrow;
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current()) return null;
      dual = false;
      accepted = await request(dual);
    }
    if (accepted == null) return null;
    final configuration = accepted.answer;

    // Stop cancels activation, not an already accepted first registration.
    // The logical device and its quota belong to the originating account.
    bool canCommit() => id == null ? sameOwner() : current();
    if (!canCommit()) return null;
    if (protocol == VpnProtocol.wireGuard) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'api_configuration_received',
      );
      if (!canCommit()) return null;
    }
    if (attach) {
      // The device may have been moved while its key was being attached.
      final here = await _deviceIsIn(target, token: token, deviceId: id);
      if (!current()) return null;
      if (!here) throw elsewhere;
    }
    if (!await _enrollmentSessionUnchanged(operationId) || !canCommit()) {
      return null;
    }
    final expected = binding.storedId;
    _bindEnrolledDevice(configuration.deviceId, operationId);
    final enrolled = _binding;
    if (!attach && PlatformFeatures.isLinux) {
      realDeviceLocation = target;
      _settleDeviceCity(accepted.doubts);
    }
    final saved = await _saveDeviceBinding(
      expected: expected,
      protocol: protocol,
      operationId: operationId,
    );
    if (!saved ||
        !_isCurrentSession(epoch, userId) ||
        !_acceptConnectionOperation(operationId) ||
        enrolled != _binding) {
      return null;
    }
    return (configuration: configuration, requestedDualStack: dual);
  }

  /// The API has already bound this device to the computer, so memory keeps
  /// the server's value for the next attempt. Fail closed: no tunnel starts
  /// while the protected store cannot persist that binding.
  Future<bool> _saveDeviceBinding({
    required VpnProtocol protocol,
    String? expected,
    int? operationId,
  }) async {
    final session = _sessionEpoch;
    final owner = profile?.userId;
    final binding = _binding;
    final deviceId = binding.id;
    if (deviceId == null) return false;
    bool current() => _isCurrentSession(session, owner) && binding == _binding;
    try {
      final saved = await binding.save(
        _store,
        shared: _sharedDeviceBinding,
        expected: expected,
      );
      if (!current()) return false;
      if (!saved) {
        // A different client may have bound a device while this request was
        // in flight. Never restore the previous id over that client's choice.
        final latest = await _store.currentDeviceId();
        if (!current()) return false;
        if (latest != deviceId) {
          currentDeviceId = latest;
          realDeviceLocation = null;
          if (_transitionConnection(operationId, VpnStatus.error)) {
            errorMessage =
                'La liste de vos appareils ne peut pas être chargée pour le moment.';
          }
          unawaited(refreshDevices());
          return false;
        }
      }
      binding.unsaved = false;
      await _endDeviceRemoval(operationId);
      return current();
    } catch (error) {
      if (!current()) return false;
      binding.unsaved = true;
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: protocol._diagnosticArea,
        event: 'device_binding_failed',
        stage: 'device_binding_storage',
        error: error,
      );
      if (!current() || !_acceptConnectionOperation(operationId)) return false;
      // The tunnel observer cannot tell this local write from an engine
      // failure; the incident must name the protected store instead.
      final details = error is PlatformException ? error.details : null;
      final native = details is Map ? details['win32_error'] : null;
      final windowsError = native is int && native >= 0 && native <= 0xffffffff
          ? native
          : null;
      _diagnosticCandidate = DiagnosticError(
        code: 'storage_error',
        domain: 'storage',
        operation: _diagnosticOperation,
        stage: 'storage',
        // SHGetKnownFolderPath and DPAPI failures arrive as HRESULTs.
        nativeDomain: windowsError == null
            ? null
            : PlatformFeatures.isLinux
            ? 'errno'
            : windowsError >= 0x80000000
            ? 'hresult'
            : 'win32',
        nativeCode: windowsError,
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _protectedStorageError;
      // A retained kill switch replaces errorMessage with its own notice. The
      // card keeps naming the store and offers a retry that keeps WFP armed.
      deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.unknown,
        title: 'Connexion impossible',
        message: _protectedStorageError,
      );
      return false;
    }
  }

  /// A dart:io failure on the way to the API: it never reached the native
  /// tunnel, whose failures arrive as [PlatformException]s.
  static bool _isApiTransportFailure(Object error) =>
      error is IOException || error is TimeoutException;

  /// The local marker of an API transport failure: the clock one when the
  /// API certificate was refused as expired or not yet valid (a clock running
  /// behind or ahead), the network one otherwise.
  static String _apiTransportFailureCode(Object error) {
    final reason = error is TlsException
        ? DiagnosticLog.tlsFailureReason(error)
        : null;
    return reason == 'certificate_not_yet_valid' ||
            reason == 'certificate_expired'
        ? _apiClockFailureCode
        : _apiUnreachableFailureCode;
  }

  /// The marker an API transport failure of a connection records. On
  /// Linux, when the network is unreachable under a protection this window
  /// retains, fuzevpnd is asked once whether a captive portal explains it
  /// (contract C10): a portal may let DNS through and block or intercept
  /// the API connection, which its own probes, run only when resolving
  /// fails, never see. Its captive_portal_suspected then replaces the
  /// marker: the portal advice is shown, kept over the kill switch text,
  /// and the other protocol is not tried.
  ///
  /// Otherwise the service's connectivity check, asked once per operation,
  /// tells an offline computer (network_unavailable) from an API blocked
  /// while the Internet works; when it cannot tell, the marker stays.
  Future<String> _apiTransportFailureMarker(
    Object error, {
    int? operationId,
  }) async {
    final code = _apiTransportFailureCode(error);
    if (code != _apiUnreachableFailureCode) return code;
    if (PlatformFeatures.isLinux &&
        _retainedProtectionProtocol != null &&
        !runtimeOwnedByAnotherUser &&
        await _wireguard.apiUnreachableSuggestsCaptivePortal()) {
      return 'captive_portal_suspected';
    }
    return switch (await _checkConnectivity(operationId: operationId)) {
      ConnectivityState.offline => _offlineFailureCode,
      ConnectivityState.online => _apiBlockedFailureCode,
      ConnectivityState.captivePortal => 'captive_portal_suspected',
      ConnectivityState.unknown => code,
    };
  }

  /// A refusal ends the chain. An unreachable API on a working network
  /// leaves the cached Stealth configuration usable.
  Future<ConnectionFallback?> _fallbackAfterApiFailure(
    ApiException error,
    int? operationId,
  ) async {
    if (!_acceptConnectionOperation(operationId)) return null;
    final connectivity = await _classifyApiFailure(
      error,
      operationId: operationId,
    );
    return connectivity == ConnectivityState.online ||
            connectivity == ConnectivityState.unknown
        ? ConnectionFallback.cachedStealth
        : null;
  }

  /// A lost native reply may hide a working tunnel. Confirm that outcome
  /// before recording a refusal or authorizing another engine.
  Future<ConnectionFallback?> _nativeConnectionFailure(
    PlatformException error,
    ConnectionPlan transport, {
    required bool nativeConnectAttempted,
    required int? operationId,
    bool automaticChain = false,
  }) async {
    final protocol = transport.protocol;
    if (nativeConnectAttempted &&
        await _recoverNativeConnection(
          protocol,
          operationId: operationId,
          failureCode: error.code,
        )) {
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    if (transport == ConnectionPlan.openVpn) {
      _rememberOpenVpnCertificateRefusal(error.code);
    }
    final code = _connectionFailureCode(error);
    final (failure, message) = switch (transport) {
      ConnectionPlan.stealth
          when automaticChain && ConnectionFallback.exhaustedBy(error.code) =>
        (_automaticChainFailureCode, _allProtocolsFailedMessage),
      ConnectionPlan.amneziaWg
          when nativeConnectAttempted &&
              error.code == 'tunnel_handshake_timeout' =>
        (_amneziaWgBlockedFailureCode, _amneziaWgBlockedMessage),
      ConnectionPlan.amneziaWg when code == 'invalid_configuration' => (
        code,
        _amneziaWgInvalidProfileMessage,
      ),
      _ => (code, null),
    };
    _recordNativeConnectionFailure(operationId, failure);
    await DiagnosticLog.recordFailure(
      area: protocol._diagnosticArea,
      event: 'native_connect_failed',
      error: error,
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return null;
    errorMessage = message ?? _tunnelErrorMessage(protocol, code);
    if (protocol == VpnProtocol.wireGuard && error.code == 'key_unavailable') {
      deviceEnrollmentIssue = _localIdentityUnavailable(
        transport.manualStep ?? VpnProtocolPreference.wireGuard,
      );
    }
    // A key or storage error before native startup cannot justify a re-enrollment.
    if (!nativeConnectAttempted || transport == ConnectionPlan.stealth) {
      return null;
    }
    return ConnectionFallback.afterNative(
      protocol,
      error.code,
      linux: PlatformFeatures.isLinux,
    );
  }

  /// An I/O error before activation came from the API. A lost native reply
  /// instead requires checking the tunnel before reporting a startup failure.
  Future<ConnectionFallback?> _unexpectedConnectionFailure(
    Object error,
    ConnectionPlan transport, {
    required bool nativeConnectAttempted,
    required int? operationId,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return null;
    final protocol = transport.protocol;
    final area = protocol._diagnosticArea;
    if (!nativeConnectAttempted && _isApiTransportFailure(error)) {
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      final marker = await _apiTransportFailureMarker(
        error,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return null;
      final unreachable =
          marker == _apiBlockedFailureCode ||
          marker == _apiUnreachableFailureCode;
      final stealth = transport == ConnectionPlan.stealth;
      final code =
          stealth &&
              unreachable &&
              _expiredStealthCacheFor(_requestedLocation?.id)
          ? 'stealth_entries_expired'
          : marker;
      _recordNativeConnectionFailure(operationId, code);
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _apiTransportFailureMarkerMessage(code);
      return !stealth && unreachable ? ConnectionFallback.cachedStealth : null;
    }

    if (nativeConnectAttempted &&
        await _recoverNativeConnection(
          protocol,
          operationId: operationId,
          failureCode: 'unexpected_error',
        )) {
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(
      area: area,
      event: 'native_connect_failed',
      code: 'unexpected_error',
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return null;
    errorMessage = protocol == VpnProtocol.openVpn
        ? 'Le tunnel OpenVPN n’a pas pu être démarré.'
        : _wireGuardPlatformErrorMessage('unexpected_error');
    return null;
  }

  /// The text of a marker [_apiTransportFailureMarker] returned.
  String _apiTransportFailureMarkerMessage(String marker) =>
      _keptFailureMessage(marker) ??
      _liftProtectionMessage(marker) ??
      _apiUnreachableMessage;

  Future<void> renewOpenVpnProfile() {
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      (operationId) => _withReachableApi(
        operationId,
        () => _renewOpenVpnProfile(operationId),
        forcedProtocol: VpnProtocol.openVpn,
      ),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  /// Renewal is offered under the same conditions as a retry, except that a
  /// connected tunnel is acceptable: the renewal suspends it under its kill
  /// switch before connecting with the new certificate.
  bool get canRenewOpenVpnProfile =>
      profile != null &&
      currentDeviceId != null &&
      !isConnectionBusy &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      _retainedProtectionAllowsConnection;

  /// Answers a revoked OpenVPN profile, which the server refuses to renew:
  /// the local identity (active and pending keys) is deleted and a new one
  /// enrolls through a normal connection, as after a device identity
  /// revocation.
  Future<void> replaceRevokedOpenVpnProfile() {
    if (!canRenewOpenVpnProfile) return Future<void>.value();
    return _runConnectionCommand(
      _replaceRevokedOpenVpnProfile,
      initialState: vpnStatus == VpnStatus.connected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  /// [stealth]: a WireGuard tunnel this window brought up through the
  /// stealth engine. A [cached] one (fuzevpnd's reconnect, a recovered
  /// state) says nothing of its transport, which is read from the service.
  bool _markNativeConnected(
    VpnProtocol protocol, {
    int? operationId,
    DateTime? since,
    bool cached = false,
    bool stealth = false,
    bool amneziaWg = false,
  }) {
    final alreadyConnected = vpnStatus == VpnStatus.connected;
    if (!_transitionConnection(operationId, VpnStatus.connected)) return false;
    if (!alreadyConnected) _forgetEndedChangeNotice();
    _observeTunnelTransport(
      protocol,
      cached
          ? null
          : StealthTunnelState(stealth: stealth, amneziaWg: amneziaWg),
    );
    _runtimeInteractionStarted = true;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = false;
    _protection.tunnelConnected();
    activeProtocol = protocol;
    _retainedProtectionProtocol = null;
    final missed = _recovery.missed;
    final locationUnknown =
        _serviceLocationUnknown ||
        (missed != null &&
            // Nobody connected between the restart and this very tunnel.
            !(missed == _MissedEvents.serviceRestarted &&
                !cached &&
                DaemonChannel.currentActivationVerified));
    if (locationUnknown) {
      // A replacement may have arrived after activation but before its
      // acknowledgement. A late reply cannot confirm the current city.
      _knownTunnelLocationIds.remove(protocol);
    } else if (!cached && _requestedLocation != null) {
      _knownTunnelLocationIds[protocol] = _requestedLocation!.id;
    } else if (_formerTunnel case final former?
        when former.protocol == protocol && former.cityId != null) {
      // The service replays the former tunnel.
      _knownTunnelLocationIds[protocol] = former.cityId!;
    }
    _formerTunnel = null;
    tunnelLocationId = _knownTunnelLocationIds[protocol];
    _resetTunnelHealth();
    _reconnect.resetRestartLimit();
    connectedAt = since ?? _now();
    _legacyConnectEchoPending = !locationUnknown;
    _recordRecentLocation(tunnelLocationId);
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    return true;
  }

  String _tunnelErrorMessage(VpnProtocol protocol, String code) =>
      protocol == VpnProtocol.openVpn
      ? _openVpnPlatformErrorMessage(code)
      : _wireGuardPlatformErrorMessage(code);

  String? _sharedTunnelError(String code) => switch (code) {
    'installation_required' =>
      'Installez FuzeVPN dans un dossier protégé pour activer le VPN.',
    'runtime_owned_by_another_user' => _otherSessionMessage,
    _deviceChangedCode => _deviceChangedMessage,
    'captive_portal_suspected' => _captivePortalMessage,
    'clock_unsynchronized' => _clockUnsynchronizedMessage,
    _offlineFailureCode => _offlineMessage,
    'storage_error' => _protectedStorageError,
    'broker_unavailable' =>
      _linuxServiceMessage(code) ??
          'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
    _ => _addressRefusalMessage(code) ?? _linuxServiceMessage(code),
  };

  String _wireGuardPlatformErrorMessage(String code) => switch (code) {
    'tunnel_handshake_timeout' => _handshakeTimeoutMessage,
    'stealth_entries_failed' => _stealthEntriesFailedMessage,
    'stealth_entries_expired' => _stealthEntriesExpiredMessage,
    'key_unavailable' => _localIdentityUnavailableMessage,
    'storage_failure' =>
      'Windows n’a pas pu ouvrir le stockage protégé de WireGuard.',
    'permission_denied' =>
      _linuxServiceMessage(code) ??
          'Windows n’a pas autorisé l’opération WireGuard demandée.',
    'broker_write_failed' =>
      'La commande WireGuard n’a pas pu être transmise au service VPN local.',
    'broker_response_timeout' =>
      'Le service WireGuard local n’a pas confirmé l’opération dans le délai prévu.',
    'broker_protocol_error' =>
      'La réponse du service WireGuard local était invalide.',
    'invalid_configuration' =>
      'La configuration WireGuard reçue de l’API est invalide.',
    'endpoint_resolution_failed' =>
      'Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.',
    'network_protection_failed' =>
      'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
    'wireguard_dns_configuration_failed' => _wireGuardDnsFailedMessage,
    'tunnel_failure' || 'wireguard_start_failed' =>
      'Le service de tunnel WireGuard n’a pas atteint l’état actif.',
    _ =>
      _sharedTunnelError(code) ??
          'Une erreur WireGuard non identifiée est survenue. Consultez le journal de diagnostic local.',
  };

  String _openVpnPlatformErrorMessage(String code) => switch (code) {
    'openvpn_dns_configuration_failed' =>
      'Windows n’a pas pu configurer le DNS du tunnel OpenVPN.',
    'openvpn_network_configuration_failed' =>
      'Windows n’a pas pu finaliser la configuration réseau du tunnel OpenVPN.',
    'openvpn_cleanup_failed' =>
      'Le nettoyage du tunnel OpenVPN n’a pas pu être confirmé. Réessayez la déconnexion.',
    'openvpn_stop_timeout' =>
      'L’arrêt du tunnel OpenVPN n’a pas pu être confirmé. La protection reste active. Réessayez la déconnexion.',
    'openvpn_driver_restart_required' =>
      'La mise à niveau du pilote OpenVPN nécessite un redémarrage de Windows. Redémarrez lorsque vous serez prêt.',
    'openvpn_profile_rejected' =>
      'Le profil OpenVPN reçu est invalide sur cet ordinateur.',
    'openvpn_certificate_validation_failed' =>
      'Le certificat du serveur OpenVPN n’a pas pu être vérifié.',
    // All concern this device's certificate, never the server's: no renewal
    // has been tried yet, and the next attempt, which this message asks for,
    // renews it.
    'openvpn_certificate_expired' ||
    'openvpn_client_certificate_rejected' ||
    'openvpn_client_certificate_unconfirmed' =>
      'Le certificat VPN n’est pas confirmé. Réessayez la connexion VPN, puis contactez l’assistance si le problème persiste.',
    'openvpn_tls_handshake_failed' =>
      'La négociation sécurisée avec le serveur OpenVPN a échoué.',
    'openvpn_no_server_response' =>
      'Le transport OpenVPN a démarré, mais le serveur n’a pas répondu.',
    'openvpn_dco_peer_failed' =>
      'L’adaptateur DCO est ouvert, mais le serveur n’a pas pu être configuré dans le pilote.',
    'openvpn_core_stalled' =>
      'OpenVPN Core s’est arrêté avant l’ouverture de la connexion réseau.',
    'openvpn_connection_timeout' =>
      'Le serveur OpenVPN n’a pas répondu à temps.',
    'openvpn_adapter_failed' =>
      'L’adaptateur OpenVPN DCO n’a pas pu être utilisé.',
    'openvpn_dco_profile_incompatible' =>
      'Le profil reçu n’est pas compatible avec OpenVPN DCO.',
    'openvpn_client_config_failed' =>
      'OpenVPN Core a refusé la configuration du client.',
    'openvpn_profile_crypto_failed' =>
      'Le matériel de protection du profil OpenVPN est invalide.',
    'openvpn_local_identity_mismatch' =>
      'Le certificat OpenVPN ne correspond pas à l’identité locale de cet appareil.',
    'openvpn_transport_failed' =>
      'OpenVPN n’a pas pu préparer le transport UDP sur cet ordinateur.',
    'openvpn_local_identity_failed' =>
      'L’identité OpenVPN locale n’a pas pu être lue.',
    'openvpn_signer_unavailable' =>
      'Le composant OpenVPN sécurisé n’est pas disponible.',
    'storage_failure' when PlatformFeatures.isLinux => _protectedStorageError,
    'network_protection_failed' =>
      'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.',
    'permission_denied' =>
      _linuxServiceMessage(code) ??
          'Windows n’a pas autorisé l’opération OpenVPN demandée.',
    'broker_write_failed' =>
      'La commande OpenVPN n’a pas pu être transmise au service VPN local.',
    'broker_response_timeout' =>
      'Le service OpenVPN local n’a pas confirmé l’opération dans le délai prévu.',
    'broker_protocol_error' =>
      'La réponse du service OpenVPN local était invalide.',
    _ =>
      _sharedTunnelError(code) ??
          'Une erreur OpenVPN non identifiée est survenue. Consultez le journal de diagnostic local.',
  };

  void _resetTunnelHealth() {
    _tunnelHealthUnconfirmed = false;
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
  }

  bool _markNativeDisconnected({int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _clearRuntimeVerification();
    _runtimeInteractionStarted = false;
    _observeTunnelTransport(null);
    activeProtocol = null;
    _retainedProtectionProtocol = null;
    _connectionSettings.released();
    _protection.tunnelDisconnected();
    _disconnectUnconfirmed = false;
    _resetTunnelHealth();
    tunnelLocationId = null;
    connectedAt = null;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _holdPendingRelease(operationId: operationId);
    _notePendingResolver();
    return true;
  }

  /// Linux: the last answered status said that fuzevpnd released the
  /// protection but has not removed its firewall table yet (releasePending).
  /// The network stays blocked until its watchdog succeeds, so the
  /// disconnected state, which says the connection is free, becomes an
  /// error that says so. The tunnel monitor clears it once the service
  /// reports the table removed.
  void _holdPendingRelease({int? operationId}) {
    if (!_protection.releasePending ||
        vpnStatus != VpnStatus.disconnected ||
        !_transitionConnection(operationId, VpnStatus.error)) {
      return;
    }
    errorMessage = _releasePendingMessage;
  }

  /// Linux: says that the tunnel and its protection are gone while fuzevpnd
  /// still has to put the DNS settings back, and stops once it has. The
  /// reason of a failure is not replaced.
  void _notePendingResolver() {
    if (errorMessage == _resolverPendingMessage) errorMessage = null;
    if (_protection.resolverPending &&
        vpnStatus == VpnStatus.disconnected &&
        _retainedProtectionProtocol == null) {
      errorMessage ??= _resolverPendingMessage;
    }
  }

  /// Linux: the network stays blocked by a protection already released.
  bool get protectionReleasePending =>
      _protection.releasePending &&
      vpnStatus == VpnStatus.error &&
      _retainedProtectionProtocol == null;

  bool get _pendingResolverShown =>
      vpnStatus == VpnStatus.disconnected &&
      errorMessage == _resolverPendingMessage;

  /// Linux: reads what a stop left to do, from the WireGuard status (fuzevpnd
  /// reports the same values in both protocols' statuses). An acknowledged
  /// release does not say whether the table could be removed or the DNS
  /// settings restored. A failed read, or one a newer command overtook,
  /// changes nothing.
  Future<void> _readPendingRelease() async {
    if (!PlatformFeatures.isLinux) return;
    final generation = _connectionStateMachine.generation;
    final status = await _readNativeState<NetworkProtectionStatus>(
      _wireguard.networkProtectionStatus(),
    );
    if (status != null && _isCurrentConnectionGeneration(generation)) {
      _protection.noteRelease(status);
    }
  }

  /// A privileged tunnel command may complete after its IPC response is lost.
  /// The native broker publishes one non-sensitive status bit per protocol, so
  /// recover that confirmed state instead of displaying a false failure.
  Future<bool> _recoverNativeConnection(
    VpnProtocol protocol, {
    int? operationId,
    String? failureCode,
  }) async {
    if (failureCode == 'runtime_owned_by_another_user' ||
        _endedAttemptCodes.contains(failureCode)) {
      return false;
    }
    for (var attempt = 0; attempt < 8; attempt++) {
      if (!_acceptConnectionOperation(operationId)) return false;
      var connected = false;
      try {
        connected = await _isTunnelStillConnected(protocol);
      } catch (_) {
        // The broker can be rotating its pipe/status handles. Retry briefly.
      }
      if (connected) {
        if (!_markNativeConnected(
          protocol,
          operationId: operationId,
          cached: true,
        )) {
          return false;
        }
        if (failureCode != null) {
          await DiagnosticLog.record(
            area: protocol._diagnosticArea,
            event: 'native_state_recovered',
            code: failureCode,
          );
        }
        return true;
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<bool> _recoverNativeDisconnection(VpnProtocol protocol) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      try {
        final bridge = _bridge(protocol);
        final connected = await bridge.isConnected();
        final protectionActive = await bridge.isNetworkProtectionActive();
        if (!connected && !protectionActive) {
          if (_retainedProtectionProtocol == protocol) {
            _retainedProtectionProtocol = null;
          }
          return true;
        }
      } catch (_) {
        // The status event can be recreated while the broker is stopping.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<void> _handleOpenVpnError(
    ApiException error, {
    required String token,
    bool identityWasReset = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = null;
    switch (error.errorCode) {
      case 'openvpn_profile_exists':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileExists,
          'Un profil OpenVPN existe déjà pour cet appareil.',
        );
        return;
      case 'openvpn_profile_revoked':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileRevoked,
          'Le profil OpenVPN a été révoqué. Renouvelez-le pour continuer.',
        );
        return;
      case 'openvpn_operation_pending':
        final seconds = error.retryAfterSeconds;
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnOperationPending,
          (seconds ?? 0) > 0
              ? DeviceEnrollmentIssue.retryIn(seconds!)
              : 'La création du profil OpenVPN est en cours. Réessayez dans quelques instants.',
          retryAfterSeconds: seconds,
          refusal: _waitingRefusal(error, VpnProtocolPreference.openVpn),
        );
        return;
      case 'openvpn_signer_unavailable':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          'Le service OpenVPN est momentanément indisponible. Réessayez plus tard.',
        );
        return;
      case 'node_unavailable':
        await _handleDeviceEnrollmentError(
          error,
          token: token,
          identityWasReset: identityWasReset,
          step: VpnProtocolPreference.openVpn,
          operationId: operationId,
        );
        return;
      default:
        await _handleDeviceEnrollmentError(
          error,
          token: token,
          identityWasReset: identityWasReset,
          step: VpnProtocolPreference.openVpn,
          operationId: operationId,
        );
        return;
    }
  }

  void _setOpenVpnIssue(
    DeviceEnrollmentIssueKind kind,
    String message, {
    int? retryAfterSeconds,
    Refusal? refusal,
  }) {
    deviceEnrollmentIssue = DeviceEnrollmentIssue(
      kind: kind,
      title: 'OpenVPN indisponible',
      message: message,
      retryAfterSeconds: retryAfterSeconds,
      refusal: refusal,
    );
  }

  void _setSubscriptionRequiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.subscriptionRequired,
      title: 'Abonnement requis',
      message:
          'Le service demande un abonnement pour autoriser cette connexion VPN. Consultez « Mon compte » pour vérifier l’état de votre abonnement.',
    );
  }

  void _clearResolvedSubscriptionIssue(Subscription loaded) {
    if (loaded.status == SubscriptionStatus.unknown ||
        !loaded.hasAccess ||
        deviceEnrollmentIssue?.kind !=
            DeviceEnrollmentIssueKind.subscriptionRequired) {
      return;
    }
    deviceEnrollmentIssue = null;
    if (_diagnosticCandidate?.code == 'subscription_required') {
      _diagnosticCandidate = null;
    }
    if (!isConnectionBusy) _leaveResolvedFailure();
  }

  /// Nothing on screen explains an error any more, and nothing needs a stop.
  void _leaveResolvedFailure() {
    if (vpnStatus == VpnStatus.error &&
        errorMessage == null &&
        deviceEnrollmentIssue == null &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending &&
        !_protection.releasePending &&
        _connectionCommand == null &&
        _stopRequest == null) {
      _transitionConnection(null, VpnStatus.disconnected);
    }
  }

  /// Linux: the server refused what this window no longer asks for.
  void _forgetRefusal(bool Function(DeviceEnrollmentIssue issue) concerned) {
    final issue = deviceEnrollmentIssue;
    if (!PlatformFeatures.isLinux || issue == null || !concerned(issue)) return;
    deviceEnrollmentIssue = null;
    _leaveResolvedFailure();
  }

  /// Once the wait that the refusal on screen announced is over, another
  /// attempt is accepted: nothing is left to say. The card asks for it too,
  /// since a timer does not count the time spent asleep.
  void forgetEndedRefusal() {
    final wait = deviceEnrollmentIssue?.refusal?.deadline;
    if (_disposed || wait == null) return;
    if (wait.passed) {
      _forgetRefusal((_) => true);
      notifyListeners();
    } else if (_refusalTimer?.isActive != true) {
      _awaitRefusalEnd();
    }
  }

  /// Linux: the refusal that a card shows with the wait that [error]
  /// announces, if any. The card counts it down.
  Refusal? _waitingRefusal(ApiException error, VpnProtocolPreference? step) {
    final seconds = error.retryAfterSeconds ?? 0;
    return !PlatformFeatures.isLinux || seconds <= 0
        ? null
        : Refusal.of(
            error,
            step: step,
            locationId: _requestedLocation?.id,
            deadline: _deadline(Duration(seconds: seconds)),
          );
  }

  /// A refusal of one server, once another one is chosen.
  void _forgetRefusalOfOtherServer(String? locationId) {
    _forgetRefusal(
      (issue) =>
          issue.refusal?.locationId != null &&
          issue.refusal?.locationId != locationId,
    );
    if (locationId != _failureLocationId) {
      _forgetServerMessage(_serverMessages.contains);
    }
  }

  /// What was said of the profile or of the requests of one protocol, once
  /// another one is chosen.
  void _forgetRefusalOfOtherProtocol() {
    _forgetRefusal((issue) => _protocolRefusals.contains(issue.kind));
    _forgetServerMessage(
      (line) =>
          line != _serverUnavailableMessage && _serverMessages.contains(line),
    );
  }

  /// The same for a refusal that is only a text. A protection in place keeps
  /// its own.
  void _forgetServerMessage(bool Function(String line) concerned) {
    final lines = errorMessage?.split('\n') ?? const [];
    if (!PlatformFeatures.isLinux || !lines.any(concerned)) return;
    final others = lines
        .where((line) => !concerned(line) && line != _serviceReconnectsMessage)
        .join('\n');
    errorMessage = _failureCause = others.isNotEmpty
        ? others
        : vpnStatus == VpnStatus.blocked
        ? _failedUnderKillSwitch
        : incompleteProtectionNotice;
    _leaveResolvedFailure();
  }

  static const _serviceAwayMessages = {
    _linuxServiceUnavailableMessage,
    _linuxServiceBusyMessage,
  };

  /// Linux: a text still says that the service cannot answer.
  bool get _saysServiceAway => [
    errorMessage,
    _failureCause,
  ].nonNulls.any((text) => text.split('\n').any(_serviceAwayMessages.contains));

  /// It just did.
  void _forgetServiceAway() {
    if (!PlatformFeatures.isLinux || !_saysServiceAway) return;
    _forgetServerMessage(_serviceAwayMessages.contains);
    // Kept behind the connection that another client prepares.
    if (_saysServiceAway) _failureCause = null;
  }

  /// Linux: the network came back, and the text that said it was missing
  /// leaves. It stays while the service does not say so.
  Future<void> _forgetOfflineMessage() async {
    bool offline(String line) => line == _offlineMessage;
    bool says(String? text) => text?.split('\n').any(offline) ?? false;
    bool said() =>
        !isConnectionBusy &&
        (says(errorMessage) ||
            says(_failureCause) ||
            says(locationMigrationError));
    if (!PlatformFeatures.isLinux || !said()) return;
    final revision = _connectionStateMachine.generation;
    final state = await _checkConnectivity();
    if (_disposed ||
        !_isCurrentConnectionGeneration(revision) ||
        !said() ||
        (state != ConnectivityState.online &&
            state != ConnectivityState.captivePortal)) {
      return;
    }
    // The text of a change still followed goes with its next answer.
    if (says(locationMigrationError) &&
        locationMigration == null &&
        _trackedMigration == null) {
      locationMigrationError = null;
    }
    // Kept behind the connection that another client prepares.
    if (!says(errorMessage) && says(_failureCause)) _failureCause = null;
    _forgetServerMessage(offline);
    notifyListeners();
  }

  static const _protocolRefusals = {
    DeviceEnrollmentIssueKind.openVpnProfileExists,
    DeviceEnrollmentIssueKind.openVpnProfileRevoked,
    DeviceEnrollmentIssueKind.openVpnOperationPending,
    DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
    DeviceEnrollmentIssueKind.deviceIdentityRevoked,
    DeviceEnrollmentIssueKind.localIdentityUnavailable,
    DeviceEnrollmentIssueKind.deviceExists,
    DeviceEnrollmentIssueKind.rateLimited,
    DeviceEnrollmentIssueKind.unknown,
  };

  static const _deviceLocationLockedMessage =
      'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';

  /// [step]: the protocol whose request the server refused. [token]: the
  /// session it was made with.
  Future<void> _handleDeviceEnrollmentError(
    ApiException error, {
    required String token,
    required bool identityWasReset,
    VpnProtocolPreference? step,
    int? operationId,
  }) async {
    final refusal = Refusal.of(
      error,
      step: step,
      locationId: _requestedLocation?.id,
    );
    await _showDeviceEnrollmentError(
      error,
      refusal,
      token: token,
      identityWasReset: identityWasReset,
      operationId: operationId,
    );
    final issue = deviceEnrollmentIssue;
    if (issue != null &&
        issue.refusal == null &&
        _acceptConnectionOperation(operationId)) {
      deviceEnrollmentIssue = issue.about(refusal);
    }
  }

  /// The server refused the profile of one protocol, for now or for good,
  /// and nothing else.
  static bool _refusesProfileOnly(ApiException error) =>
      error.statusCode >= HttpStatus.internalServerError ||
      error.statusCode == HttpStatus.tooManyRequests ||
      error.statusCode == HttpStatus.badRequest ||
      error.errorCode == 'server_full';

  Future<void> _showDeviceEnrollmentError(
    ApiException error,
    Refusal refusal, {
    required String token,
    required bool identityWasReset,
    int? operationId,
  }) async {
    // A request that never got an answer: offline, or blocked although the
    // Internet works, as the service tells (asked once per operation).
    final connectivity = _isApiTransportError(error)
        ? await _classifyApiFailure(error, operationId: operationId)
        : null;
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _diagnosticCandidate = _apiFailureDiagnostic(
      error,
      operation: _diagnosticOperation,
      stage: _diagnosticOperation == 'renew'
          ? 'certificate_renewal'
          : 'enrollment',
    );
    errorMessage = null;
    final connectivityMessage = _connectivityMessage(connectivity);
    if (connectivityMessage != null) {
      deviceEnrollmentIssue = null;
      errorMessage = connectivityMessage;
      // Restoring a retained kill switch keeps this text.
      _recordNativeConnectionFailure(operationId, switch (connectivity) {
        ConnectivityState.offline => _offlineFailureCode,
        ConnectivityState.online => _apiBlockedFailureCode,
        _ => 'captive_portal_suspected',
      });
      return;
    }
    final localMessage = _localApiFailureMessage(error);
    if (localMessage != null) {
      deviceEnrollmentIssue = null;
      errorMessage = localMessage;
      // fuzevpnd reports a portal only while the protection is retained:
      // recorded so that restoring it keeps this text, not the kill switch's.
      final code = error.diagnosticErrorCode;
      if (_liftProtectionMessage(code) != null) {
        _recordNativeConnectionFailure(operationId, code);
      }
      return;
    }
    if (_refusesProfileOnly(error)) _automaticRefusals?.profile = refusal;
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      deviceEnrollmentIssue = capacityIssue;
      // Renewal addresses the existing device, not a newly selected destination.
      final rejectedLocation = _diagnosticOperation == 'renew'
          ? realDeviceLocation ?? _currentDevice?.location
          : _requestedLocation;
      final chain = _automaticRefusals;
      if (chain != null &&
          operationId != null &&
          operationId == chain.operationId) {
        chain.capacity ??= (issue: capacityIssue, location: rejectedLocation);
      } else {
        _refreshAfterCapacityRejection(capacityIssue, rejectedLocation);
      }
      return;
    }
    if (error.isUnauthorized) {
      if (await _expireRefusedSession(token, connectionRequest: true)) {
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.sessionExpired,
          title: 'Session expirée',
          message: 'Votre session a expiré. Connectez-vous de nouveau.',
        );
        return;
      }
      // The session stored meanwhile was not refused: Retry uses it.
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (error.statusCode == HttpStatus.notFound) {
      if (await _currentDeviceRemoved(operationId)) return;
      if (!_acceptConnectionOperation(operationId)) return;
      // The device is still there: only this profile is unknown.
      if (currentDeviceId != null && devicesReachable) {
        _automaticRefusals?.profile = refusal;
      }
    }
    if (error.errorCode == 'device_identity_revoked' &&
        !_userAsked(operationId)) {
      if (await _currentDeviceRemoved(operationId, keyRevoked: true)) return;
      if (!_acceptConnectionOperation(operationId)) return;
    }
    switch (error.errorCode) {
      case 'subscription_required'
          when error.statusCode == HttpStatus.forbidden &&
              error.observedHttpStatus == HttpStatus.forbidden:
        _setSubscriptionRequiredIssue();
        return;
      case 'email_verification_required':
        _resetVerificationEmailNotice(profile?.userId);
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
          title: 'Adresse e-mail à confirmer',
          message:
              'Confirmez votre adresse e-mail avant d’ajouter cet appareil VPN.',
        );
        return;
      case 'device_limit':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceLimit,
          title: 'Retirez un appareil existant',
          // Connecting this computer adds a device: the account stays
          // signed in.
          message:
              'Limite atteinte. Retirez un appareil avant d’en ajouter un autre.',
        );
        await refreshDevices();
        return;
      case 'device_location_locked'
          when PlatformFeatures.isLinux && !_hasAmneziaWgProfile:
        // Trying again gives the same answer.
        deviceEnrollmentIssue = _deviceLocationLockedIssue();
        return;
      case 'device_location_locked':
        deviceEnrollmentIssue = null;
        errorMessage = _deviceLocationLockedMessage;
        return;
      case 'amneziawg_profile_exists' || 'wireguard_profile_exists'
          when PlatformFeatures.isLinux && currentDeviceId != null:
        if (await _currentDeviceRemoved(operationId)) return;
        if (!_acceptConnectionOperation(operationId)) return;
        _automaticRefusals?.profile = refusal;
        // Never replaced without the user's agreement.
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceKeysReplaced,
          title: 'Clés VPN remplacées',
          message:
              'Les clés VPN de cet ordinateur ont été remplacées. Retirez cet appareil dans la page Appareils, puis reconnectez-vous.',
        );
        return;
      case 'amneziawg_profile_exists':
      case 'wireguard_profile_exists':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceExists,
          title: 'Identité VPN déjà utilisée',
          message:
              'Impossible de préparer l’identité VPN sécurisée de cet appareil.',
        );
        return;
      case 'device_exists':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceExists,
          title: 'Identité VPN déjà utilisée',
          message: 'L’identité VPN de ce PC est déjà liée à un autre compte.',
        );
        return;
      case 'device_identity_revoked':
        deviceEnrollmentIssue = identityWasReset
            ? const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.unknown,
                title: 'Connexion impossible',
                message:
                    'La nouvelle identité VPN n’a pas pu être inscrite. Réessayez plus tard.',
              )
            : const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.deviceIdentityRevoked,
                title: 'Identité VPN à renouveler',
                message:
                    'Cette identité VPN a été retirée. Créez-en une nouvelle pour continuer.',
              );
        return;
      case 'node_unavailable':
      case 'ipv6_unavailable':
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.nodeUnavailable,
          title: 'Emplacement indisponible',
          retryAfterSeconds: error.retryAfterSeconds,
          message: (error.retryAfterSeconds ?? 0) > 0
              ? DeviceEnrollmentIssue.retryIn(error.retryAfterSeconds!)
              : 'Cet emplacement est momentanément indisponible. Choisissez un autre emplacement ou réessayez plus tard.',
          refusal: _waitingRefusal(error, refusal.step),
        );
        return;
      case 'rate_limited':
        final retryMessage = (error.retryAfterSeconds ?? 0) > 0
            ? DeviceEnrollmentIssue.retryIn(error.retryAfterSeconds!)
            : 'Réessayez dans quelques instants.';
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.rateLimited,
          title: 'Trop de tentatives',
          message: retryMessage,
          retryAfterSeconds: error.retryAfterSeconds,
          refusal: _waitingRefusal(error, refusal.step),
        );
        return;
      default:
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message:
              'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.',
        );
        return;
    }
  }

  /// The server refused the session of [token]. On Linux `fuzevpn login` may
  /// have stored another one while the request was in flight: that one was not
  /// refused, and stays. False when nothing was ended.
  Future<bool> _expireRefusedSession(
    String? token, {
    bool connectionRequest = false,
  }) async {
    if (PlatformFeatures.isLinux && token != null) {
      final epoch = _sessionEpoch;
      final stored = await _safe(_accessToken(renew: false));
      if (_disposed ||
          epoch != _sessionEpoch ||
          !_sessions.isSameSession(token, stored)) {
        return false;
      }
    }
    await _safe<void>(
      _expireLocalSession(
        connectionRequest: connectionRequest,
        refused: PlatformFeatures.isLinux ? token : null,
      ),
    );
    return true;
  }

  // Expiry and a CLI replacement abandon the old account without stopping
  // a tunnel. An explicit sign-out must first try to stop its own VPN and
  // keep the profile and migration if deleting the session fails.
  int _detachAccount({required bool purge}) {
    _cancelLaunchIntent();
    _suspendDiagnostics(purge: purge);
    final epoch = _account.advance();
    final running = _connectionCommand;
    if (running != null) {
      // Work already sent can still finish. Observe only after it drains.
      _disconnectUnconfirmed = true;
      _invalidateConnectionOperation(state: VpnStatus.error);
      unawaited(_observeConnectionAfterSessionExpiry(running, epoch));
    }
    currentDeviceId = null;
    return epoch;
  }

  void _resetDeviceCatalogue({bool loading = false}) {
    realDeviceLocation = null;
    devices = const [];
    isLoadingDevices = loading;
    deviceEnrollmentIssue = null;
    deviceErrorMessage = null;
  }

  void _forgetProfile() {
    profile = null;
    _account.bind(null);
    _resetDeviceCatalogue();
  }

  static const _sessionClearError =
      'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';

  Future<void> _expireLocalSession({
    bool connectionRequest = false,
    bool externallyEnded = false,
    String? refused,
  }) async {
    if (_disposed || _isExpiringSession) return;
    final shared = _sharedDeviceBinding;
    final deviceId = currentDeviceId;
    final resumeConnection =
        connectionRequest &&
        canCancelConnection &&
        !_automaticReconnectInProgress &&
        !_userStoppedVpn;
    _isExpiringSession = true;
    try {
      final expiringEpoch = _detachAccount(purge: externallyEnded);
      _cancelAutomaticReconnect();
      _clearLocationMigrationState();
      if (profile == null) {
        _clearSubscriptionState();
        _clearDnsFilterState();
      }
      _resetSavedSessionVerification();
      _forgetProfile();
      section = AppSection.connection;
      _pendingSignInPrompt = resumeConnection
          ? _SignInPrompt.connection
          : _SignInPrompt.account;
      notifyListeners();
      // An external sign-out already changed the store. A new login may
      // now be writing its own records, which must be left alone.
      if (externallyEnded) return;
      var cleanupFailed = false;
      try {
        if (_account.writing) await _account.waitForWrite();
        await _sessions.clear(refused: refused);
      } catch (_) {
        cleanupFailed = true;
      }
      try {
        await _account.clearStoredBinding(deviceId, shared: shared);
      } catch (_) {
        cleanupFailed = true;
      }
      if (cleanupFailed && !_disposed && expiringEpoch == _sessionEpoch) {
        errorMessage = _sessionClearError;
        notifyListeners();
      }
    } finally {
      _isExpiringSession = false;
    }
  }

  Future<void> _observeConnectionAfterSessionExpiry(
    Future<void> running,
    int expectedEpoch,
  ) async {
    await _safe<void>(running);
    // An explicit stop in progress disconnects and confirms on its own: the
    // observation reads what it leaves, never a state in the middle of it.
    final stopping = _stopRequest;
    if (stopping != null) await _safe<void>(stopping);
    if (_disposed || _isSigningOut || expectedEpoch != _sessionEpoch) return;
    await _loadTunnelState(observationOnly: true);
    if (!_disposed && expectedEpoch == _sessionEpoch) notifyListeners();
  }

  bool isCurrentDevice(VpnDevice device) => device.deviceId == currentDeviceId;

  /// Refresh when the terminal changed which computer a confirmation names.
  /// The UI must ask again if the local cleanup warning changed.
  Future<bool> verifyDeviceBinding() async {
    if (!_sharedDeviceBinding) return true;
    final epoch = _sessionEpoch;
    final owner = profile?.userId;
    if (!await _deviceBindingUnchanged(currentDeviceId)) {
      if (!_isCurrentSession(epoch, owner)) return false;
      // Keep the initiating row mounted so a new warning can be displayed
      // when a device became local while its dialog was open.
      await _refreshDevices(background: true);
    }
    return _isCurrentSession(epoch, owner) &&
        devicesReachable &&
        !isLoadingDevices;
  }

  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) {
    final running = _deviceRevocationCommand;
    if (running != null) {
      return revokingDeviceId == device.deviceId
          ? running
          : Future.value(DeviceRevocationResult.failed);
    }
    if (_disposed ||
        _isSigningOut ||
        _isInstallingUpdate ||
        (_sharedDeviceBinding &&
            (!devicesReachable ||
                isLoadingDevices ||
                !devices.any((item) => item.deviceId == device.deviceId)))) {
      return Future.value(DeviceRevocationResult.failed);
    }
    // Reserve the native lifecycle before reading the token or issuing DELETE.
    _isRevokingCurrentDevice = isCurrentDevice(device);
    revokingDeviceId = device.deviceId;
    _invalidateDeviceSnapshots();
    final completion = Completer<DeviceRevocationResult>();
    _deviceRevocationCommand = completion.future;
    unawaited(() async {
      try {
        completion.complete(await _revokeDevice(device));
      } catch (error, stackTrace) {
        completion.completeError(error, stackTrace);
      } finally {
        _isRevokingCurrentDevice = false;
        _deviceRevocationCommand = null;
        revokingDeviceId = null;
        if (!_disposed) notifyListeners();
      }
    }());
    return completion.future;
  }

  Future<DeviceRevocationResult> _revokeDevice(VpnDevice device) async {
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    final binding = _binding;
    final removeLocal = _isRevokingCurrentDevice;
    bool sameBinding() =>
        _isCurrentSession(sessionEpoch, userId) &&
        binding == _binding &&
        isCurrentDevice(device);
    DeviceRevocationResult incompleteCleanup() {
      if (_isCurrentSession(sessionEpoch, userId)) {
        deviceErrorMessage =
            'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.';
      }
      return DeviceRevocationResult.revokedWithLocalCleanupWarning;
    }

    notifyListeners();
    final token = await _safe(_accessToken());
    if (!_isCurrentSession(sessionEpoch, userId) ||
        (removeLocal && !sameBinding())) {
      return DeviceRevocationResult.failed;
    }
    if (profile == null || token == null) {
      deviceErrorMessage =
          'Connectez-vous à votre compte pour gérer vos appareils.';
      notifyListeners();
      return DeviceRevocationResult.failed;
    }

    if ((_sharedDeviceBinding && token != _profileSessionToken) ||
        !await _deviceBindingUnchanged(currentDeviceId) ||
        !_isCurrentSession(sessionEpoch, userId) ||
        binding != _binding) {
      if (_isCurrentSession(sessionEpoch, userId)) {
        _markDeviceListUncertain();
      }
      return DeviceRevocationResult.failed;
    }
    deviceErrorMessage = null;
    deviceEnrollmentIssue = null;
    _pendingSignInPrompt = null;
    notifyListeners();
    var remoteRevoked = false;
    try {
      try {
        await _api.revokeDevice(token: token, deviceId: device.deviceId);
      } on ApiException catch (error) {
        // Already removed, elsewhere or by a request whose answer was lost.
        // Only the list of the account proves it.
        if (error.observedHttpStatus != HttpStatus.notFound ||
            !_isCurrentSession(sessionEpoch, userId) ||
            (await _api.devices(
              token,
            )).devices.any((item) => item.deviceId == device.deviceId)) {
          rethrow;
        }
      }
      remoteRevoked = true;
      if (!_isCurrentSession(sessionEpoch, userId)) {
        return DeviceRevocationResult.revoked;
      }
      var localCleanupFailed = false;
      _invalidateDeviceSnapshots();
      // The server's confirmed outcome cannot be undone by a disk or native
      // cleanup failure. Update the visible account list immediately.
      devices = devices
          .where((item) => item.deviceId != device.deviceId)
          .toList(growable: false);

      Future<void> cleanup(Future<void> Function() action) async {
        try {
          await action();
        } catch (_) {
          localCleanupFailed = true;
        }
      }

      if (removeLocal) {
        if (!sameBinding() ||
            !await _deviceBindingUnchanged(device.deviceId) ||
            !sameBinding()) {
          return incompleteCleanup();
        }
        _cancelAutomaticReconnect();
        final cancellable = _connectionCommandCancellable;
        final running = _invalidateConnectionOperation(
          state: VpnStatus.disconnecting,
        );
        final stop = await _interruptCommand(
          running,
          ownOnly: true,
          cancellable: cancellable,
        );
        // A new binding or account supersedes the whole remaining cleanup,
        // including the separate AmneziaWG identity and profile.
        for (final action in <Future<void> Function()>[
          if (!stop.received)
            () => _disconnectActiveTunnel(
              ownOnly: true,
              legacyOnly: stop == _Interruption.unsupported,
            ),
          _wireguard.resetIdentity,
          _resetAmneziaWgIdentity,
          _clearAmneziaWgProfile,
          _openVpn.deleteProfile,
        ]) {
          if (!sameBinding() ||
              !await _deviceBindingUnchanged(device.deviceId) ||
              !sameBinding()) {
            localCleanupFailed = true;
            break;
          }
          await cleanup(action);
        }
        // Even a superseded cleanup must leave the transient disconnecting
        // state if the same session now owns a different binding.
        if (!_isCurrentSession(sessionEpoch, userId)) {
          return incompleteCleanup();
        }
        await _restoreNetworkStateAfterFailedDisconnect(
          activeProtocol,
          expectedSessionEpoch: sessionEpoch,
        );
        if (!sameBinding()) return incompleteCleanup();
        // A stop whose reply was lost counts by what it left in place.
        if (stop == _Interruption.unanswered &&
            requiresExplicitDisconnect &&
            !runtimeOwnedByAnotherUser) {
          localCleanupFailed = true;
        }
        if (_sharedDeviceBinding) {
          final cleared = await _keepDeviceRemoval(_binding.storedId);
          if (!cleared || !sameBinding()) return incompleteCleanup();
        } else {
          await cleanup(_store.clearCurrentDeviceId);
          if (!sameBinding()) return incompleteCleanup();
        }
        currentDeviceId = null;
        realDeviceLocation = null;
        _clearLocationMigrationState();
        if (PlatformFeatures.isLinux) {
          await _safe<void>(_store.clearAmneziaWgDeviceId());
        }
        await cleanup(_store.clearLocationMigration);
        await _clearStealthCache();
      }
      if (localCleanupFailed) return incompleteCleanup();
      return DeviceRevocationResult.revoked;
    } catch (error) {
      if (remoteRevoked) return incompleteCleanup();
      if (!_isCurrentSession(sessionEpoch, userId)) {
        return DeviceRevocationResult.failed;
      }
      final refused = error is ApiException && !error.hasLocalCause;
      if (refused &&
          error.isUnauthorized &&
          await _expireRefusedSession(token)) {
        return DeviceRevocationResult.failed;
      }
      final connectivity = await _classifyApiFailure(error);
      if (_isCurrentSession(sessionEpoch, userId)) {
        deviceErrorMessage =
            _connectivityMessage(connectivity) ??
            (error is ApiException ? _localApiFailureMessage(error) : null) ??
            (_isApiTransportError(error)
                ? 'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.'
                : 'Cet appareil n’a pas pu être retiré.');
      }
      return DeviceRevocationResult.failed;
    }
  }

  // The CLI can replace the account while the confirmation is open, even
  // without a focus change. Never apply the previous user's choice to it.
  Future<String?> signOutAccount(String userId) async {
    final epoch = _sessionEpoch;
    if (!_isCurrentSession(epoch, userId)) return null;
    if (_sharedDeviceBinding) {
      // Check for a CLI replacement without renewing the session to end it.
      final known = _profileSessionToken;
      final token = await _safe(_accessToken(renew: false));
      if (!_isCurrentSession(epoch, userId)) return null;
      // Confirm a changed token is still stored after the /me round trip.
      // A newer login may already own the tunnel we would stop.
      final current = token == known ? token : await _safe(_store.token());
      if (!_isCurrentSession(epoch, userId)) return null;
      if (token == null || token != current || token != _profileSessionToken) {
        // Keep this notice local to the account action. A transient lookup
        // failure must not overwrite an independent connection error.
        return _sessionClearError;
      }
    }
    await signOut();
    return profile?.userId == userId ? errorMessage : null;
  }

  Future<void> signOut() async {
    if (_isSigningOut || _disposed || _isInstallingUpdate) return;
    // Let this device's removal finish against its original account. Once
    // sign-out starts it invalidates every operation of that session.
    final removing = _deviceRevocationCommand;
    if (_isRevokingCurrentDevice && removing != null) {
      final epoch = _sessionEpoch;
      final userId = profile?.userId;
      await _safe<DeviceRevocationResult>(removing);
      if (!_isCurrentSession(epoch, userId) || _isInstallingUpdate) return;
    }
    _isSigningOut = true;
    final interruptedRefresh = isLoadingDevices;
    final interruptedMove = _trackedMigration;
    try {
      _suspendAccountForSignOut();
      await _stopAccountVpn();
      if (!await _account.signOut(linux: PlatformFeatures.isLinux)) {
        errorMessage = _sessionClearError;
        return;
      }

      // Only a committed sign-out gives up the account's boot connection,
      // device binding, cached profiles and reconnect data.
      if (PlatformFeatures.isLinux) await _forgetServiceAccount();
      final deviceId = currentDeviceId;
      currentDeviceId = null;
      await _safe(
        _account.clearStoredBinding(deviceId, shared: _sharedDeviceBinding),
      );
      await _clearStealthCache();
      _forgetProfile();
      revokingDeviceId = null;
      _pendingSignInPrompt = null;
    } finally {
      _isSigningOut = false;
      _settleInterruptedMigration(interruptedMove);
      if (interruptedRefresh && profile != null && !_disposed) {
        // An aborted sign-out keeps the account. Don't block Retry on its old GET.
        unawaited(_refreshDevices(background: true));
      }
      if (PlatformFeatures.isLinux) _bindDiagnosticSession();
      _notifyIfActive();
    }
  }

  void _suspendAccountForSignOut() {
    _devicesRefreshEpoch++;
    isLoadingDevices = false;
    _cancelLaunchIntent();
    cancelBrowserSignIn();
    _suspendDiagnostics(purge: true);
    _account.advance();
    _releasedDevice = null;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _clearSubscriptionState();
    _clearDnsFilterState();
    _resetSavedSessionVerification();
    _cancelAutomaticReconnect();
    _cancelLocationMigrationPolling();
    _migrationReconnect = null;
    _preparedChange = null;
    _formerTunnel = null;
  }

  /// Invalidate the command even if another user owns the tunnel. Only the
  /// calling account's VPN may be stopped as part of a sign-out.
  Future<void> _stopAccountVpn() async {
    final elsewhere = _onlyAnotherAccountProtects;
    final stopping =
        !elsewhere &&
        (requiresExplicitDisconnect ||
            activeProtocol != null ||
            _connectionCommand != null);
    final cancellable = _connectionCommandCancellable;
    final running = _invalidateConnectionOperation(
      state: _runtimeVerificationPending
          ? VpnStatus.error
          : elsewhere
          ? null
          : stopping
          ? VpnStatus.disconnecting
          : VpnStatus.disconnected,
    );
    if (stopping && !_runtimeVerificationPending) {
      _userStoppedVpn = true;
      _notifyIfActive();
    }
    final stop = await _interruptCommand(
      running,
      ownOnly: true,
      cancellable: cancellable,
    );
    final revocation = _deviceRevocationCommand;
    if (revocation != null) await _safe(revocation);
    if (stop.received) {
      await _observeInterruption(stop);
    } else if (!_runtimeVerificationPending) {
      await _releaseAccountTunnel(stop);
    }
    if (stopping) _notifyIfActive();
  }

  Future<void> _releaseAccountTunnel(_Interruption stop) async {
    final protocol = await _protocolRequiringDisconnect();
    try {
      if (protocol == null ||
          !await _disconnectActiveTunnel(
            ownOnly: true,
            legacyOnly: stop == _Interruption.unsupported,
            legacyProtocol: protocol,
          )) {
        return _restoreNetworkStateAfterFailedDisconnect(null);
      }
      // A replacement may already be active. Observe it without sending
      // another stop or attributing the previous tunnel's city to it.
      if (_usesLinuxService) {
        return _observeCompletedServiceStop(_connectionStateMachine.generation);
      }
      if (_disconnectUnconfirmed) {
        return _restoreNetworkStateAfterFailedDisconnect(protocol);
      }
      await _readPendingRelease();
      _markNativeDisconnected();
    } catch (_) {
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        unconfirmedLocation: _usesLinuxService,
      );
    }
  }

  static const _systemService = DaemonChannel('system');

  /// Linux: fuzevpnd keeps per-account state that would outlive the sign-out
  /// (the boot connection of this account, its last WireGuard configuration
  /// and reconnect data). system.forgetAccount drops it for the calling
  /// account only, without touching the protection or a running tunnel.
  /// Best effort: an older service without the method answers
  /// not_implemented, and the sign-out goes on whatever the answer.
  Future<void> _forgetServiceAccount() async {
    try {
      await _systemService.invokeMethod<void>('forgetAccount');
    } catch (error) {
      if (error is PlatformException && error.code == 'not_implemented') {
        return;
      }
      if (error is MissingPluginException) return;
      _traceControllerFailure('account', 'local_identity', error);
    }
  }

  Future<void> _restoreNetworkStateAfterFailedDisconnect(
    VpnProtocol? assumedProtocol, {
    int? operationId,
    int? expectedSessionEpoch,
    int? expectedGeneration,
    bool unconfirmedLocation = false,
    bool restoringStartupState = false,
    bool announceStop = false,
  }) async {
    _lastNativeReadFailureCode = null;
    final (wg, ovpn, wgProtection, ovpnProtection) = await (
      _readNativeState<bool>(
        _wireguard.isConnected(),
        traceStage: 'recovery_wireguard_connected',
      ),
      _readNativeState<bool>(
        _openVpn.isConnected(),
        traceStage: 'recovery_openvpn_connected',
      ),
      _readProtection(
        VpnProtocol.wireGuard,
        tracePrefix: 'recovery_wireguard_protection',
      ),
      _readProtection(
        VpnProtocol.openVpn,
        tracePrefix: 'recovery_openvpn_protection',
      ),
    ).wait;
    final connections = (wireGuard: wg, openVpn: ovpn);
    final filters = (
      wireGuard: wgProtection.active,
      openVpn: ovpnProtection.active,
    );
    final released = connections.absent && filters.absent;
    final tunnel = PlatformFeatures.isLinux && released
        ? _unprotectedTunnel(await _readTunnelInPlace())
        : null;
    if (_disposed ||
        !_acceptConnectionOperation(operationId) ||
        (expectedGeneration != null &&
            !_isCurrentConnectionGeneration(expectedGeneration)) ||
        (expectedSessionEpoch != null &&
            expectedSessionEpoch != _sessionEpoch)) {
      return;
    }
    _recordProtection(VpnProtocol.wireGuard, wgProtection);
    _recordProtection(VpnProtocol.openVpn, ovpnProtection);
    final connected = connections.active;
    final protectionOwner = filters.active ?? tunnel;
    _tunnelWithoutProtection = tunnel;
    if (connected != null || protectionOwner != null) {
      _runtimeInteractionStarted = true;
    }
    if (announceStop && connected == null) _announceServiceStop();
    if (released && tunnel == null) {
      _markNativeDisconnected(operationId: operationId);
      return;
    }
    // Linux: no read was answered because fuzevpnd does not respond (a
    // stopped or failed unit). Only starting it, or the recovery, helps.
    final serviceUnavailable =
        PlatformFeatures.isLinux &&
        wg == null &&
        ovpn == null &&
        wgProtection.active == null &&
        ovpnProtection.active == null &&
        _lastNativeReadFailureCode == 'broker_unavailable';
    _retainedProtectionProtocol =
        tunnel ?? filters.retaining(_retainedProtectionProtocol);
    _runtimeVerificationPending =
        restoringStartupState &&
        !_runtimeInteractionStarted &&
        connected == null &&
        protectionOwner == null;
    if (!_runtimeVerificationPending) _clearRuntimeVerification();
    _disconnectUnconfirmed =
        connections.duplicate ||
        (connected == null &&
            protectionOwner == null &&
            !_runtimeVerificationPending);
    activeProtocol =
        connected ?? (_disconnectUnconfirmed ? assumedProtocol : null);
    vpnStatus = connected != null
        ? VpnStatus.connected
        : protectionOwner != null && _retainedProtectionBlocksTraffic
        ? VpnStatus.blocked
        : VpnStatus.error;
    if (PlatformFeatures.isLinux && _disconnectUnconfirmed) {
      deviceEnrollmentIssue = null;
    }
    // Linux: a tunnel that cannot be read is still the same one.
    if (!PlatformFeatures.isLinux ||
        activeProtocol == null ||
        connected != null) {
      _observeTunnelTransport(connected);
    }
    if (connected == null || unconfirmedLocation || runtimeOwnedByAnotherUser) {
      tunnelLocationId = null;
      connectedAt = null;
      if (unconfirmedLocation || runtimeOwnedByAnotherUser) {
        _knownTunnelLocationIds.remove(connected);
      }
    }
    // A failed stop and a startup observation have the same possible native
    // outcomes. Only the instruction shown for each outcome differs.
    if (runtimeOwnedByAnotherUser) {
      errorMessage = _otherSessionMessage;
    } else if (_runtimeVerificationPending) {
      errorMessage = _runtimeVerificationFailureMessage;
    } else if (connected != null) {
      errorMessage = restoringStartupState
          ? null
          : 'Le tunnel VPN est toujours actif. Réessayez la déconnexion.';
    } else if (protectionOwner != null && !_retainedProtectionBlocksTraffic) {
      errorMessage = _partialProtectionMessage;
    } else if (protectionOwner != null) {
      errorMessage = restoringStartupState
          ? 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.'
          : 'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.';
    } else if (serviceUnavailable) {
      errorMessage = _linuxServiceUnavailableMessage;
    } else {
      errorMessage = restoringStartupState
          ? 'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    }
  }

  @override
  void dispose() {
    _disposed = true;
    DaemonChannel.removeRouteListener(_api.resetConnections);
    _protocolPreparation.dispose();
    for (final hold in _verificationEmailCooldowns.values) {
      hold.timer.cancel();
    }
    _verificationEmailCooldowns.clear();
    _refusalTimer?.cancel();
    _cancelLaunchIntent();
    cancelBrowserSignIn();
    _cancelSavedSessionVerificationRetry();
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _diagnosticGeneration++;
    _stopDiagnosticObserver();
    diagnostics.removeListener(_onDiagnosticsChanged);
    diagnostics.dispose();
    updates.removeListener(_onUpdateChanged);
    updates.dispose();
    _sessions.close();
    _account.advance();
    _api.close();
    _invalidateConnectionOperation(state: VpnStatus.disconnected);
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = null;
    _cancelLocationMigrationPolling();
    _cancelAutomaticReconnect();
    if (_windowListenerStarted) {
      _window.stopConnectivityListener();
      _window.setServiceTunnelEventHandler(null);
      _window.setServicePreferencesHandler(null);
      _windowListenerStarted = false;
    }
    super.dispose();
  }
}

/// What became of the stop that interrupts a running command.
enum _Interruption {
  /// No command to interrupt: the caller sends its own stop.
  notSent,

  /// An earlier service without a stop for both protocols.
  unsupported,

  /// The reply was lost: the service may have stopped everything.
  unanswered,
  answered;

  bool get received => this == unanswered || this == answered;
}

extension FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
