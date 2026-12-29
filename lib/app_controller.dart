// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' show Random, min;

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'brand_config.dart';
import 'core/amneziawg_models.dart';
import 'core/api_client.dart';
import 'core/automatic_network.dart';
import 'core/browser_auth.dart';
import 'core/connection_state_machine.dart';
import 'core/connectivity_probe.dart';
import 'core/daemon_channel.dart';
import 'core/diagnostic_log.dart';
import 'core/diagnostics_bridge.dart';
import 'core/diagnostics_controller.dart';
import 'core/diagnostics_file_store.dart';
import 'core/diagnostics_models.dart';
import 'core/diagnostics_support.dart';
import 'core/dns_filter.dart';
import 'core/external_browser.dart';
import 'core/local_diagnostic_trace.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/openvpn_bridge.dart';
import 'core/platform_features.dart';
import 'core/refusal.dart';
import 'core/secure_store.dart';
import 'core/session_renewal.dart';
import 'core/split_tunnel.dart';
import 'core/traffic_statistics.dart';
import 'core/wireguard_bridge.dart';
import 'core/window_bridge.dart';
import 'core/windows_update_controller.dart';
import 'core/windows_update_bridge.dart';
import 'l10n/app_localizations.dart';

part 'automatic_connection.dart';
part 'automatic_recovery.dart';
part 'connection_settings.dart';
part 'device_city.dart';
part 'diagnostic_integration.dart';
part 'launch_connection.dart';
part 'protocol_preparation.dart';
part 'server_change.dart';
part 'silent_tunnel.dart';

enum AppSection { connection, locations, devices, settings, help }

enum _SignInPrompt { account, connection }

enum _OpenVpnRetryScope { device, creation, renewal }

enum DeviceRevocationResult { revoked, revokedWithLocalCleanupWarning, failed }

enum BrowserSignInStatus {
  idle,
  openingBrowser,
  waitingForBrowser,
  completingSignIn,
}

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
  final SecureStore _store;
  // Converts, renews and ends the stored session; it also stores and
  // removes it, so that none of these overlap.
  late final SessionRenewal _sessions;
  // Linux: the access token [profile] was confirmed with, and the check of
  // a stored token that differs from it (see [_accessToken]).
  String? _profileSessionToken;
  Future<String?>? _sessionAccountCheck;
  // Why the last of these checks said nothing.
  Object? _accountCheckFailure;
  final WireGuardBridge _wireguard;
  // Tells an offline computer from an API that cannot be reached although
  // the Internet works (see [_classifyApiFailure]).
  final ConnectivityProbe _connectivity;
  final AutomaticNetwork? _automaticNetwork;
  final _protocolPreparation = _ProtocolPreparation();
  void _notifyProtocolChange() {
    if (!_disposed) notifyListeners();
  }

  WireGuardProfileRecord? _wireGuardProfileRecord;
  final OpenVpnBridge _openVpn;
  final WindowBridge _window;
  final BrowserAuth _browserAuth;
  final Future<bool> Function(Uri) _browserLauncher;
  BrowserAuthAttempt? _browserAuthAttempt;
  Uri? _browserAuthorizationUri;
  Completer<void>? _browserCancellation;
  String _browserAuthStage = 'browser_auth_listener';
  BrowserSignInStatus browserSignInStatus = BrowserSignInStatus.idle;
  String? browserSignInErrorMessage;
  bool get browserSignInBusy => browserSignInStatus != BrowserSignInStatus.idle;
  bool _signInInProgress = false;
  int _signInGeneration = 0;
  Future<void>? _sessionTokenWrite;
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

  void _notifyDiagnosticView() {
    if (!_disposed) notifyListeners();
  }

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
    _migrationReconnectProtocol = null;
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
                final states = await Future.wait([
                  _safe<bool>(_wireguard.isConnected()),
                  _safe<bool>(_openVpn.isConnected()),
                  _nativeProtectionActive(VpnProtocol.wireGuard),
                  _nativeProtectionActive(VpnProtocol.openVpn),
                ]);
                if (_disposed ||
                    !states.every((value) => value == false) ||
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
  Set<String> favoriteLocationIds = <String>{};
  List<String> recentLocationIds = <String>[];
  VpnProtocol? activeProtocol;
  VpnProtocol? _retainedProtectionProtocol;
  final Map<VpnProtocol, NetworkProtectionStatus?> _nativeProtectionStates = {};
  final Map<VpnProtocol, bool?> _nativeProtectionPresence = {};
  VpnProtocol? _tunnelWithoutProtection;
  // The last protection status that answered was the interface's own reading
  // of the persisted policy: no privileged runtime process existed. A read
  // that fails afterwards proves nothing, so this holds until a runtime
  // answers or a tunnel state is confirmed.
  bool _runtimeAbsentObserved = false;
  // Linux: the last protection status that answered said that fuzevpnd
  // released the protection but has not removed its firewall table yet
  // (releasePending): the network is still blocked. Only an answered read,
  // or a tunnel coming up under an armed protection, changes it.
  bool _releasePending = false;
  // The same for the DNS settings of the computer (resolverPending), which
  // block nothing.
  bool _resolverPending = false;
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
      return await switch (protocol) {
        VpnProtocol.wireGuard => _wireguard.trafficStatistics(),
        VpnProtocol.openVpn => _openVpn.trafficStatistics(),
      };
    } catch (_) {
      return null;
    }
  }

  final VpnConnectionStateMachine _connectionStateMachine =
      VpnConnectionStateMachine();
  Future<void>? _connectionCommand;
  // Whether an explicit stop may interrupt the running command. A command
  // that only disconnects is joined instead.
  bool _connectionCommandCancellable = false;
  // Only the active command can be cancelled by a service announcement.
  void Function()? _cancelCommandFromService;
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
  DateTime? _lastConnectRequest;
  // Use one monotonic timeline across the socket reader and user commands.
  // A wall-clock correction must not reorder a stop and a later request.
  late final DateTime _serviceClockOrigin = _now().subtract(_elapsed());
  DateTime? _lastServiceTime;

  DateTime _serviceTime() {
    final previous = _lastServiceTime;
    final now = _serviceClockOrigin.add(_elapsed());
    return _lastServiceTime = previous != null && !now.isAfter(previous)
        ? previous.add(const Duration(microseconds: 1))
        : now;
  }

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
  // The recent disconnects this window sent, from when each was sent to
  // when it returned (null while it runs). The Linux service announces every
  // explicit disconnect (tunnelDisconnected), this window's own included.
  final List<_OwnDisconnect> _ownDisconnects = [];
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
  int _experiencePreferenceWritesPending = 0;
  int _securityPreferenceWritesPending = 0;
  Location? _connectionTargetLocation;
  final Map<VpnProtocol, String> _knownTunnelLocationIds = {};
  _FormerTunnel? _formerTunnel;
  Location? get _requestedLocation =>
      _connectionCommand != null ? _connectionTargetLocation : selectedLocation;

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
    final status = _nativeProtectionStates[_retainedProtectionProtocol];
    return PlatformFeatures.isLinux &&
            status != null &&
            status.active &&
            !status.blocksTraffic
        ? _partialProtectionMessage
        : null;
  }

  bool get runtimeOwnedByAnotherUser => _nativeProtectionStates.values.any(
    (status) => status?.ownedByAnotherUser ?? false,
  );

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
      PlatformFeatures.isLinux &&
      _nativeProtectionStates.values.any(
        (status) =>
            status != null && status.ownedByAnotherUser && status.ownerAway,
      );

  /// No privileged runtime process exists, and the protection one persisted
  /// before it stopped is still applied by Windows (after a reboot before
  /// the installed service has started, a portable relaunch, a stopped
  /// service). Only an explicit Disconnect starts a runtime to release it:
  /// nothing automatic may, so every automatic reconnect waits until a
  /// runtime is observed again.
  bool get _retainedProtectionRuntimeAbsent =>
      _retainedProtectionProtocol != null && _runtimeAbsentObserved;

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
  // Markers kept in _nativeConnectionFailure for an enrollment that never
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
  bool _favoritesReadPending = false;
  bool _recentReadPending = false;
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
      (_savedLocationId == null && _recentReadPending);
  static const _preferenceReadError =
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
  static const _protocolChoiceRequired = 'Choisissez le moteur VPN utilisé.';
  String get _connectionPreferenceError =>
      _unknownProtocol ? _protocolChoiceRequired : _preferenceReadError;
  UserProfile? _profile;
  UserProfile? get profile => _profile;
  set profile(UserProfile? value) {
    if (_profile?.userId != value?.userId) {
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
  DnsFilterSettings? dnsFilter;
  bool isLoadingDnsFilter = false;
  String? _dnsFilterErrorMessage;
  String? get dnsFilterErrorMessage => _followable(_dnsFilterErrorMessage);
  set dnsFilterErrorMessage(String? value) => _dnsFilterErrorMessage = value;
  bool? _requestedAdBlocking;
  Future<void>? _dnsFilterRequest;
  int _dnsFilterGeneration = 0;

  /// The switch position: the requested value while it is being saved.
  bool get adBlockingShown =>
      _requestedAdBlocking ?? dnsFilter?.adBlocking ?? false;
  bool get isSavingDnsFilter => _requestedAdBlocking != null;
  List<VpnDevice> devices = const [];
  int deviceLimit = 2;
  String? _currentDeviceId;
  // Unlike the catalogue epoch, this changes only when the local binding
  // changes. A delayed removal must never reset a replacement device.
  int _deviceBindingEpoch = 0;
  // A server binding kept in memory after the protected store refused it.
  String? _unsavedDeviceId;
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
  int? _userOperation;
  // The binding the running command obtained from the API itself, unlike
  // one another client wrote meanwhile.
  ({int? operationId, int binding, String deviceId})? _enrolledBinding;
  String? get currentDeviceId => _currentDeviceId;
  set currentDeviceId(String? value) {
    if (_currentDeviceId != value) {
      _deviceBindingEpoch++;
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
    // A forgotten or replaced binding no longer owes a protected-store write.
    if (value != _unsavedDeviceId) _unsavedDeviceId = null;
    // Another device can never replay this one's pending renewal.
    final requested = _openVpnRenewalRequestedDeviceId;
    if (value != null && requested != null && requested != value) {
      unawaited(_forgetOpenVpnRenewalRequest());
    }
    _currentDeviceId = value;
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
  bool _locationOffersStealth(Location location) {
    if (!location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return false;
    }
    final allowed = stealthLocationIds;
    return allowed == null || allowed.contains(location.id);
  }

  String? revokingDeviceId;
  String? _errorMessage;
  String? get errorMessage => _followable(_errorMessage);
  set errorMessage(String? value) => _errorMessage = value;
  String? _deviceErrorMessage;
  String? get deviceErrorMessage => _followable(_deviceErrorMessage);
  set deviceErrorMessage(String? value) => _deviceErrorMessage = value;
  String? securitySettingsError;
  String? splitTunnelSettingsError;
  String? _experienceWriteError;
  String? get experienceSettingsError =>
      _experienceWriteError ??
      (!autoConnectKnown || !notificationsEnabledKnown
          ? _preferenceReadError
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
  Timer? _migrationTimer;
  Duration? _migrationPollDeadline;
  Duration? _migrationRetryDeadline;
  bool _migrationPaused = false;
  StoredLocationMigration? _trackedMigration;
  bool _keepNewerSelection = false;
  String? _migrationSaveWarning;
  String? _migrationConflictLocationId;
  VpnProtocol? _migrationReconnectProtocol;
  // The user gave up that connection, or another client opened a tunnel,
  // since the last command of this window.
  bool _moveReconnectReplaced = false;
  String? _migrationStopGeneration;
  bool _migrationPrepared = false;
  int _migrationEpoch = 0;
  _ServerChange? _preparedChange;
  // This device while its AmneziaWG profile is given back, then until a list
  // of the account tells what is left of it. [confirmed] once the API said
  // that the profile is gone.
  bool _releasingAmneziaWg = false;
  ({String id, bool confirmed})? _releasedDevice;
  Timer? _automaticReconnectTimer;
  bool _automaticReconnectInProgress = false;
  int _automaticReconnectAttempts = 0;
  static const _reconnectDelays = [3, 6, 12, 24, 48];
  // The times a connectivity hint restarted the attempt cycle since the
  // episode began: the adapter events of a failed attempt would otherwise
  // restart it without end. A successful connection, an explicit user
  // action, a system resume and a fresh tunnel drop each open a new episode.
  int _connectivityCycleRestarts = 0;
  static const _connectivityCycleRestartLimit = 5;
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
  VpnProtocol? _automaticReconnectIntent;
  final _recovery = _Recovery();
  // The WireGuard tunnel to reconnect went through the stealth engine: a
  // new connection, when fuzevpnd's own reconnect cannot, goes through it
  // again.
  bool _reconnectThroughStealth = false;
  // The same for a tunnel that ran on the AmneziaWG engine.
  bool _reconnectThroughAmneziaWg = false;
  // On [_elapsed]'s monotonic clock: a wall-clock step (NTP after a resume,
  // a manual change) neither extends nor shortens the window.
  Duration _ignoreConnectivityEventsUntil = Duration.zero;
  bool _automaticWireGuardFallbackAllowed = false;
  // The automatic chain's last step after the failure just seen: none (an
  // account, device or local failure, a portal, the clock, offline), a
  // stealth connection, or one from the cache only (the API is blocked).
  _StealthFallback? _automaticStealthFallback;
  Future<void> _securitySettingsWriteQueue = Future.value();
  Future<void> _experienceSettingsWriteQueue = Future.value();
  Future<void> _recentLocationsQueue = Future.value();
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
  int _sessionEpoch = 0;
  Timer? _tunnelHealthTimer;
  bool _tunnelHealthCheckInProgress = false;
  int _consecutiveDisconnectedChecks = 0;
  int _consecutiveHealthFailures = 0;
  bool _tunnelHealthUnconfirmed = false;
  ({int operationId, String code})? _nativeConnectionFailure;
  // The last refusal of the server, when it is about the profile of one
  // protocol only: the automatic chain then goes on with the others.
  Refusal? _profileRefusal;
  // During the automatic chain, a server without room for one protocol: the
  // choice of the user changes only if no other protocol connects there.
  int? _automaticChainOperation;
  // An attempt that must not touch the tunnel in place any more: it only ends
  // the requests it has begun.
  int? _refusedAttempt;
  VoidCallback? _afterFailedChain;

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
      _lastConnectRequest = _serviceTime();
      _serviceStopPending = false;
      _ownDisconnects.clear();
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
    final operationId = _connectionStateMachine.begin(firstState);
    _tunnelRevision++;
    _runtimeInteractionStarted = true;
    _diagnosticGeneration++;
    _diagnosticCandidate = null;
    _diagnosticOperation = firstState == VpnStatus.disconnecting
        ? 'disconnect'
        : 'connect';
    _connectionTargetLocation = selectedLocation;
    _nativeConnectionFailure = null;
    _moveReconnectReplaced = false;
    final completion = Completer<void>();
    _connectionCommand = completion.future;
    _connectionCommandCancellable = cancellable;
    _userOperation = userConnect ? operationId : null;
    notifyListeners();
    unawaited(
      _executeConnectionCommand(
        operationId,
        action,
        completion,
        userConnect: userConnect,
        fromLaunch: fromLaunch,
      ),
    );
    return completion.future;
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

  Future<void> _executeConnectionCommand(
    int operationId,
    Future<void> Function(int operationId) action,
    Completer<void> completion, {
    bool userConnect = false,
    bool fromLaunch = false,
  }) async {
    final recovers = _recovery.attempt == operationId;
    // Only a failure lasts: the service says its own state again.
    final cause = _showsFailure
        ? _failureCause
        : errorMessage == _lastServiceStateMessage
        ? null
        : errorMessage;
    try {
      int? cancelledGeneration;
      var gaveUp = false;
      var deviceChanged = false;
      bool cancel() {
        if (_disposed || !_acceptConnectionOperation(operationId)) return false;
        // A stop already performed elsewhere must never be sent again.
        // Invalidate before any transport can fall back or adopt a newer
        // tunnel as its own. The finally block will read the current state.
        _invalidateConnectionOperation();
        cancelledGeneration = _connectionStateMachine.generation;
        _connectionCommandCancellable = false;
        return true;
      }

      void cancelFromService() {
        if (cancel()) _noteServiceStop();
      }

      // The service answers the same to an attempt that the user stopped, that
      // another client's preparation replaced, or that began before its own
      // restart. Nobody asked for this one: the state tells the stop.
      void giveUp() {
        if (!cancel()) return;
        gaveUp = true;
        if (recovers) _recovery.attempt = cancelledGeneration;
      }

      _cancelCommandFromService = cancelFromService;
      try {
        if (PlatformFeatures.isLinux) {
          await DaemonChannel.runConnectionCommand(
            () => _runGuardedLinuxCommand(operationId, action),
            onCancelled: recovers || fromLaunch ? giveUp : cancelFromService,
            onDeviceChanged: () => deviceChanged = true,
            expectedDeviceId: () =>
                _sharedDeviceBinding && _unsavedDeviceId == null
                ? currentDeviceId ?? ''
                : null,
          );
        } else {
          await action(operationId);
        }
      } finally {
        if (cancelledGeneration == null) {
          await _leavePassingState(operationId);
          if (PlatformFeatures.isLinux) {
            await _keepBlockedStateShown(operationId);
          }
          if (deviceChanged ||
              (_nativeConnectionFailure?.operationId == operationId &&
                  _nativeConnectionFailure?.code == _deviceChangedCode)) {
            await _endAfterDeviceChange(operationId, userAsked: userConnect);
          }
        }
        _cancelCommandFromService = null;
        final generation = cancelledGeneration;
        if (generation != null && _isCurrentConnectionGeneration(generation)) {
          await (gaveUp
              ? _observeReplacedAttempt(
                  generation,
                  cause: cause,
                  fromLaunch: fromLaunch,
                )
              : _observeCompletedServiceStop(generation));
        }
      }
      if (!completion.isCompleted) completion.complete();
    } catch (error, stackTrace) {
      if (!completion.isCompleted) completion.completeError(error, stackTrace);
    } finally {
      _failureCause =
          (vpnStatus == VpnStatus.blocked || vpnStatus == VpnStatus.error) &&
              errorMessage != _lastServiceStateMessage
          ? errorMessage
          : null;
      _failureLocationId = _connectionTargetLocation?.id;
      _forgetUnusedOptions();
      _finishDiagnosticOperation(operationId);
      if (_nativeConnectionFailure?.operationId == operationId) {
        _nativeConnectionFailure = null;
      }
      // A connection the user asked for here, and that stands, is later
      // than a stop announced while it ran: automatic connections resume.
      if (userConnect &&
          _acceptConnectionOperation(operationId) &&
          vpnStatus == VpnStatus.connected) {
        _userStoppedVpn = false;
        unawaited(_endDeviceRemoval(operationId));
      }
      _connectionStateMachine.finish(operationId);
      if (identical(_connectionCommand, completion.future)) {
        _connectionCommand = null;
        _connectionCommandCancellable = false;
        _userOperation = null;
        _connectionTargetLocation = null;
        // A connect or a disconnect changes the route to the API. This also
        // refreshes the addresses after connectivity hints seen meanwhile.
        if (!_disposed) _api.resetConnections();
        _refreshMissingDevice();
        if (vpnStatus == VpnStatus.connected && userConnect) {
          _forgetPreparationFailures();
          _prepareProtocolsIfPossible();
        }
        // A preference written elsewhere while this command ran.
        unawaited(_reloadChangedSharedPreferences());
      }
      if (!_disposed) notifyListeners();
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
    final running = _connectionCommand;
    _nativeConnectionFailure = null;
    _connectionStateMachine.invalidate(state: state);
    return running;
  }

  void _recordNativeConnectionFailure(int? operationId, String code) {
    if (operationId != null && _acceptConnectionOperation(operationId)) {
      _nativeConnectionFailure = (operationId: operationId, code: code);
    }
  }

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
      _migrationReconnectProtocol != null &&
      (isLocationMigrationActive || _trackedMigration != null);

  bool get isLocationMigrationPaused => _migrationPaused;

  /// Linux: the traffic stays blocked for a change of server that is still
  /// followed and connects at its end, or whose connection was given up here
  /// or replaced by the tunnel of another client. None of them is a failure.
  bool get blockedByServerChange =>
      PlatformFeatures.isLinux &&
      (_moveReconnectReplaced ||
          (migrationReconnectPending && _followsServerChange));

  /// Until it completes, or until it is paused, blocked or interrupted.
  bool get _followsServerChange =>
      !_migrationPaused &&
      (isPollingLocationMigration || (_migrationTimer?.isActive ?? false));

  bool get migrationRetryPending =>
      _migrationRetryDeadline != null && _elapsed() < _migrationRetryDeadline!;

  bool get canRefreshMigration =>
      (locationMigration != null || _trackedMigration != null) &&
      (locationMigrationError != null || _migrationPaused);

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
    if (_migrationReconnectProtocol == null) return;
    _migrationReconnectProtocol = null;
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

  void _applySavedProtocol(String? savedProtocol) {
    final preference = switch (savedProtocol) {
      null => _defaultProtocol,
      'wireguard' => VpnProtocolPreference.wireGuard,
      'auto' => VpnProtocolPreference.automatic,
      'openvpn' => VpnProtocolPreference.openVpn,
      'stealth' => VpnProtocolPreference.stealth,
      'amneziawg' => VpnProtocolPreference.amneziaWg,
      _ => null,
    };
    _unknownProtocol = preference == null;
    _protocolReadPending = _unknownProtocol;
    if (preference == null || preference == _savedProtocol) return;
    _savedProtocol = preference;
    if (preference != protocolPreference) {
      _dropMigrationReconnect();
      _dropReconnectAfterProtocolChange();
      _forgetRefusalOfOtherProtocol();
    }
    protocolPreference = preference;
    vpnProtocol = switch (protocolPreference) {
      VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
      // Stealth is a WireGuard transport, not a protocol of its own: the
      // connection goes through the engine ([_startDeviceConnection]).
      VpnProtocolPreference.automatic ||
      VpnProtocolPreference.wireGuard ||
      VpnProtocolPreference.stealth ||
      VpnProtocolPreference.amneziaWg => VpnProtocol.wireGuard,
    };
  }

  // A missing value allows the default. A failed read does not. A manual
  // choice committed during a retry also settles that preference and wins.
  Future<void> _readConnectionPreferences({bool syncShared = false}) async {
    final revision = ++_connectionPreferencesRevision;
    if (_protocolReadPending || syncShared) {
      var failed = false;
      final protocol = await _traceOptionalLoad(
        _store.vpnProtocol(),
        stage: 'preferences_protocol',
        onFailure: () => failed = true,
      );
      if (_disposed || revision != _connectionPreferencesRevision) return;
      if (failed) {
        _protocolReadPending = true;
      } else {
        _applySavedProtocol(protocol);
      }
    }
    if (_locationReadPending || syncShared) {
      var failed = false;
      final location = await _traceOptionalLoad(
        _store.selectedLocation(),
        stage: 'preferences_selected_location',
        onFailure: () => failed = true,
      );
      if (_disposed || revision != _connectionPreferencesRevision) return;
      if (failed) {
        _locationReadPending = true;
      } else if (_locationReadPending || location != _savedLocationId) {
        // Another client writes its choice before it moves the device, and
        // its connection may then fail without any announcement.
        if (!_locationReadPending) _doubtDeviceCity();
        _locationReadPending = false;
        _savedLocationId = location;
        _suggestedLocationId = null;
        selectedLocation = null;
        _unavailableLocationId = location;
        _forgetRefusalOfOtherServer(location);
      }
    }
    // Without an explicit location, history is the only evidence of the
    // last destination. A failed read must not permit a different default.
    if (_recentReadPending && _savedLocationId == null) {
      final recent = await _traceOptionalLoad<List<String>>(
        _store.recentLocationIds(),
        stage: 'preferences_recent_locations',
      );
      if (_disposed || revision != _connectionPreferencesRevision) return;
      if (recent != null) {
        _recentReadPending = false;
        recentLocationIds = recent;
      }
    }
    if (isInitialized && !_connectionPreferencesPending) {
      _resolveLocationSelection();
      if (errorMessage == _preferenceReadError ||
          errorMessage == _protocolChoiceRequired) {
        errorMessage = null;
      }
      notifyListeners();
    }
  }

  /// Follows a preference another client (the `fuzevpn` command) wrote in
  /// the store fuzevpnd keeps for this account. The window would otherwise
  /// show its last read until the next connection read the store again.
  /// Announcements arrive one at a time: those received while this one is
  /// handled are handed over once, when it returns.
  Future<void> _handleServicePreferencesChanged() async {
    _sharedPreferencesChanged = _sharedSettingsChanged = true;
    // A read in flight may have reached the store before this write.
    final reading = _sharedPreferencesReload;
    if (reading != null) await reading;
    await _reloadChangedSharedPreferences();
  }

  /// Reads the protocol, the location and the protections again after a write
  /// announced by the service, as a connection does before it starts, and
  /// shows them.
  /// Nothing connects or disconnects. Startup and a command in progress
  /// keep the choice they read: the read then waits for the end of the
  /// command, or for the next tunnel check. A server change being followed
  /// holds back the protocol and the location only: it reads them itself
  /// when it completes.
  Future<void> _reloadChangedSharedPreferences() {
    final choices = _sharedPreferencesChanged && !_followsServerChange;
    if (!choices && !_sharedSettingsChanged ||
        _disposed ||
        !isInitialized ||
        !_sharedConnectionPreferences ||
        _isSigningOut ||
        isConnectionBusy) {
      return Future<void>.value();
    }
    return _sharedPreferencesReload ??= () async {
      try {
        if (choices) await _reloadConnectionChoices();
        if (_disposed || !_sharedSettingsChanged) return;
        _sharedSettingsChanged = false;
        if (requiresExplicitDisconnect) await _observeOptionsInForce();
        await _reloadSavedSettings();
        if (!_disposed) notifyListeners();
      } finally {
        _sharedPreferencesReload = null;
      }
    }();
  }

  Future<void> _reloadConnectionChoices() async {
    _sharedPreferencesChanged = false;
    final settled = !_connectionPreferencesPending;
    final choice = (_savedLocationId, _savedProtocol);
    final revision = _connectionPreferencesRevision + 1;
    await _readConnectionPreferences(syncShared: true);
    if (_disposed) return;
    if (settled && choice != (_savedLocationId, _savedProtocol)) {
      // As when the launch connection reads it: a choice made elsewhere is
      // shown, never turned into that connection.
      _cancelLaunchIntent();
    }
    if (revision != _connectionPreferencesRevision) {
      // A command or a choice made here overtook this read.
      _sharedPreferencesChanged = true;
    } else if (_connectionPreferencesPending) {
      // An unreadable store is shown as such, as at startup.
      notifyListeners();
    }
  }

  // Only a missing key means "use the default". A failed read must not
  // silently opt into notifications, or start a connection without consent.
  Future<void> _readLaunchPreferences({
    bool retry = false,
    bool notificationsOnly = false,
  }) async {
    if (!notificationsOnly &&
        !_autoConnectSaved &&
        (!retry || !autoConnectKnown)) {
      var failed = false;
      final saved = await _traceOptionalLoad<String?>(
        _store.autoConnectOnLaunch(),
        stage: 'preferences_auto_connect',
        onFailure: () => failed = true,
      );
      if (_disposed) return;
      if (!_autoConnectSaved) {
        autoConnectKnown = !failed && _validPreferenceFlag(saved);
        autoConnectOnLaunch = autoConnectKnown && saved == 'true';
        if (autoConnectKnown) _launch.learn(autoConnectOnLaunch);
      }
    }
    if (!_notificationsSaved && (!retry || !notificationsEnabledKnown)) {
      var failed = false;
      final saved = await _traceOptionalLoad<String?>(
        _store.windowsNotifications(),
        stage: 'preferences_notifications',
        onFailure: () => failed = true,
      );
      if (_disposed) return;
      if (!_notificationsSaved) {
        notificationsEnabledKnown = !failed && _validPreferenceFlag(saved);
        windowsNotificationsEnabled =
            notificationsEnabledKnown && saved != 'false';
      }
    }
  }

  static bool _validPreferenceFlag(String? value) =>
      value == null || value == 'true' || value == 'false';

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

  Future<void> _loadTheme() async {
    _themeReadPending = false;
    final saved = await _traceOptionalLoad(
      _store.themeMode(),
      stage: 'preferences_theme',
      onFailure: () => _themeReadPending = true,
    );
    // A choice made meanwhile is the saved one.
    if (_disposed || _themeSaved) return;
    themeMode = switch (saved) {
      'dark' => ThemeMode.dark,
      'system' => ThemeMode.system,
      _ => ThemeMode.light,
    };
  }

  Future<void> _loadLanguage() async {
    _languageReadPending = false;
    final saved = await _traceOptionalLoad<String?>(
      _store.appLanguage(),
      stage: 'preferences_language',
      onFailure: () => _languageReadPending = true,
    );
    if (_disposed || _languageSaved) return;
    language = AppLanguageLocale.fromStorage(saved);
  }

  /// Reads what the store could not give at startup, once it answers. The
  /// default values shown meanwhile were nobody's choice.
  Future<void> _retryStartupPreferences() async {
    if (_sharedConnectionPreferences) {
      final known = (autoConnectKnown, notificationsEnabledKnown);
      await _readLaunchPreferences(retry: true);
      if (_disposed) return;
      if (known != (autoConnectKnown, notificationsEnabledKnown)) {
        notifyListeners();
      }
      // The service may also have started between the reading of the security
      // settings and that of its state.
      if (_connectionSettings.outOfReach) {
        await _reloadSavedSettings();
        if (_disposed) return;
        notifyListeners();
      }
    }
    if (!_themeReadPending &&
        !_languageReadPending &&
        !_favoritesReadPending &&
        !_recentReadPending) {
      return;
    }
    if (_themeReadPending) await _loadTheme();
    if (_languageReadPending) await _loadLanguage();
    if (_favoritesReadPending) {
      final saved = await _traceOptionalLoad<List<String>>(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
      );
      // A favorite changed meanwhile was already merged with the record.
      if (saved != null && _favoritesReadPending) {
        _favoritesReadPending = false;
        favoriteLocationIds = {...saved};
      }
    }
    if (_recentReadPending) {
      await _saveRecentLocations(write: false);
    }
    if (!_disposed) notifyListeners();
  }

  Future<void> _initialize() async {
    if (PlatformFeatures.isLinux) _launch.startDeadline();
    // The XDG home directory and PATH can be on a slow filesystem. Neither
    // the service listener nor the launch connection requires this setting.
    unawaited(readLaunchAtStartup());
    await _loadTheme();
    _protocolReadPending = true;
    _locationReadPending = true;
    _sharedConnectionPreferences = PlatformFeatures.isLinux;
    await _readConnectionPreferences();
    await _loadSecuritySettings();
    await _loadSplitTunnelSettings();
    await _readLaunchPreferences();
    favoriteLocationIds = {
      ...?await _traceOptionalLoad<List<String>>(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
        onFailure: () => _favoritesReadPending = true,
      ),
    };
    recentLocationIds = [
      ...?await _traceOptionalLoad<List<String>>(
        _store.recentLocationIds(),
        stage: 'preferences_recent_locations',
        onFailure: () => _recentReadPending = true,
      ),
    ];
    _traceControllerPhase('startup', 'native_preferences', 'begin');
    _configureNativeNetworkProtection();
    _traceControllerPhase('startup', 'native_preferences', 'completed');
    _traceControllerPhase('startup', 'connectivity_listener', 'begin');
    _window.setServiceTunnelEventHandler(
      _handleServiceTunnelEvent,
      clock: _serviceTime,
    );
    _window.setServicePreferencesHandler(_handleServicePreferencesChanged);
    _window.startConnectivityListener(_handleWindowsConnectivityEvent);
    _windowListenerStarted = true;
    _traceControllerPhase('startup', 'connectivity_listener', 'completed');
    await _loadLanguage();
    currentDeviceId = await _traceOptionalLoad<String?>(
      _store.currentDeviceId(),
      stage: 'stored_device_binding',
    );
    await _loadOpenVpnRenewalRequest();
    final startupSessionEpoch = _sessionEpoch;
    bool currentStartupSession() =>
        !_disposed && !_isSigningOut && startupSessionEpoch == _sessionEpoch;
    final token = await _readSavedSessionToken();
    if (currentStartupSession()) {
      _sessionValidationPending = token != null || _sessionStorageUnavailable;
      if (_linuxReports != null && !_sessionValidationPending) {
        // Signed out, or expired, before this window: nothing stays of that
        // account, not even its choice.
        _suspendDiagnostics(purge: true);
      }
    }
    // Resolve native protection before making GUI API requests. A retained
    // lock may outlive this window, and only the native cache can resume it.
    final runtimeClock = Stopwatch()..start();
    _traceControllerPhase('startup', 'runtime_observation', 'begin');
    await Future.wait([
      _loadTunnelState(),
      _loadOpenVpnRuntime(),
      _readStealthEngine(),
      _readAmneziaWgEngine(),
    ]);
    // Keep an existing launch request while the service or its preference
    // store is unavailable. A later preference change cannot create one.
    if (currentStartupSession()) {
      _launch.deferred =
          _launch.connects &&
          token != null &&
          (_connectionPreferencesPending ||
              (_runtimeVerificationPending &&
                  _runtimeVerificationFailureCode == 'broker_unavailable'));
    }
    _traceControllerPhase(
      'startup',
      'runtime_observation',
      'completed',
      code: _runtimeVerificationPending ? 'verification_pending' : 'observed',
      durationMs: runtimeClock.elapsedMilliseconds,
    );
    if (_disposed) return;
    if (_sharedConnectionPreferences && !_runtimeVerificationPending) {
      // The service answers now: it may have started since the first reads.
      await _retryStartupPreferences();
      if (_disposed) return;
    }
    final retainedProtocol = _retainedProtectionProtocol;
    if (PlatformFeatures.isLinux) {
      // Before any request to the API, which may need that tunnel.
      await _serveLaunchRequest();
    } else if (currentStartupSession() &&
        token != null &&
        automaticReconnectEnabled &&
        // A disconnect sent elsewhere since the runtime was read released
        // this protection: the state read is stale, and resuming would arm
        // the kill switch again ([_replayStartupTunnelEvents] reads it).
        !_launchWasStopped &&
        vpnStatus == VpnStatus.blocked &&
        retainedProtocol != null) {
      _automaticReconnectIntent = retainedProtocol;
      // The transport of a tunnel left before this window opened is unknown,
      // and the preference decides.
      _reconnectThroughStealth =
          retainedProtocol == VpnProtocol.wireGuard &&
          protocolPreference == VpnProtocolPreference.stealth;
      _reconnectThroughAmneziaWg =
          retainedProtocol == VpnProtocol.wireGuard &&
          protocolPreference == VpnProtocolPreference.amneziaWg;
      // With no runtime process, the resume would start one: the intent
      // waits for the tunnel monitor to observe a runtime instead.
      if (!_retainedProtectionRuntimeAbsent) {
        await _runConnectionCommand(
          (operationId) => _performAutomaticReconnect(
            operationId,
            protocol: retainedProtocol,
          ),
          initialState: VpnStatus.preparing,
        );
      }
    }
    if ((vpnStatus != VpnStatus.blocked ||
            _apiReachableUnderRetainedProtection) &&
        !_disconnectUnconfirmed &&
        !_runtimeVerificationPending) {
      await Future.wait([
        refreshLocations(_unavailableLocationId),
        _loadProfile(token, expectedSessionEpoch: startupSessionEpoch),
      ]);
      if (currentStartupSession() && profile != null) {
        await refreshDevices();
        // Under a retained kill switch the account is only loaded: nothing
        // connects or migrates from it.
        if (vpnStatus != VpnStatus.blocked) {
          await _resumeStoredLocationMigration();
        }
      }
    } else {
      // Keep the saved token for validation after protection is restored or
      // explicitly released. Do not send requests into a known/unknown lock.
      isLoadingLocations = false;
      apiReachable = false;
      devicesReachable = false;
      _traceControllerPhase(
        'startup',
        'initial_remote_data',
        'deferred',
        code: _runtimeVerificationPending
            ? 'runtime_verification_pending'
            : 'retained_protection',
      );
    }
    if (_connectionPreferencesPending && _launchConnectionMayStart) {
      errorMessage ??= _connectionPreferenceError;
    }
    isInitialized = true;
    _scheduleRuntimeVerificationRetry();
    _scheduleSavedSessionVerificationRetry();
    _startTunnelHealthMonitoring();
    notifyListeners();
    if (_networkReturnedDuringStartup) _reloadUnreachableData();
    // A tunnel change announced meanwhile (`fuzevpn connect` or
    // `disconnect`) is followed before the launch connection may start.
    await _replayStartupTunnelEvents();
    // An unavailable update endpoint never blocks account or VPN startup.
    // Linux packages are updated by APT or DNF, never by the application.
    if (PlatformFeatures.inAppUpdates) unawaited(updates.checkForUpdates());
    if (currentStartupSession() &&
        (PlatformFeatures.isLinux || !_connectionPreferencesPending)) {
      await _connectOnLaunch();
    }
    _prepareProtocolsIfPossible();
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
              (stored == null && expected == _unsavedDeviceId));
    } catch (error) {
      _traceControllerFailure('storage', 'device_binding_storage', error);
      return false;
    }
  }

  /// [removed]: the account no longer has this device.
  Future<bool> _forgetCurrentDeviceBinding({bool removed = false}) async {
    final oldId = currentDeviceId;
    final session = _sessionEpoch;
    final stored = oldId == _unsavedDeviceId ? null : oldId;
    currentDeviceId = null;
    final binding = _deviceBindingEpoch;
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
    if (_disposed ||
        _sessionEpoch != session ||
        _deviceBindingEpoch != binding) {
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

  /// What an explicit stop has to release: the protection or, on Linux, a
  /// tunnel that the service keeps without one and that carries nothing.
  /// [service]: its state, when it was just read.
  Future<VpnProtocol?> _networkProtectionOwner({
    String? tracePrefix,
    _TunnelInPlace? service,
  }) async {
    final owner = await _activeProtectionOwner(tracePrefix: tracePrefix);
    final tunnel = PlatformFeatures.isLinux && owner == null
        ? _unprotectedTunnel(service ?? await _readTunnelInPlace())
        : null;
    _tunnelWithoutProtection = tunnel;
    return owner ?? tunnel;
  }

  Future<VpnProtocol?> _activeProtectionOwner({String? tracePrefix}) async {
    final wireGuardActive = await _nativeProtectionActive(
      VpnProtocol.wireGuard,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_wireguard_protection',
    );
    final openVpnActive = await _nativeProtectionActive(
      VpnProtocol.openVpn,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_openvpn_protection',
    );
    if (wireGuardActive == true) return VpnProtocol.wireGuard;
    if (openVpnActive == true) return VpnProtocol.openVpn;

    // A transient broker query must not make a known fail-closed state appear
    // unprotected. An explicit false response still clears the remembered
    // owner once the native service confirms the filters are gone.
    if (_retainedProtectionProtocol == VpnProtocol.wireGuard &&
        wireGuardActive == null) {
      return _retainedProtectionProtocol;
    }
    if (_retainedProtectionProtocol == VpnProtocol.openVpn &&
        openVpnActive == null) {
      return _retainedProtectionProtocol;
    }
    return null;
  }

  Future<bool?> _nativeProtectionActive(
    VpnProtocol protocol, {
    String? tracePrefix,
  }) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readNativeState<NetworkProtectionStatus>(
      protocol == VpnProtocol.wireGuard
          ? _wireguard.networkProtectionStatus()
          : _openVpn.networkProtectionStatus(),
      traceStage: tracePrefix == null ? null : '${tracePrefix}_snapshot',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An older/unavailable status endpoint may still expose filter presence.
    // That bit preserves a stop action, never a claim of full protection.
    final active =
        status?.active ??
        await _readNativeState<bool>(
          protocol == VpnProtocol.wireGuard
              ? _wireguard.isNetworkProtectionActive()
              : _openVpn.isNetworkProtectionActive(),
          traceStage: tracePrefix == null ? null : '${tracePrefix}_fallback',
        );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    _nativeProtectionStates[protocol] = status;
    _nativeProtectionPresence[protocol] = active;
    if (status != null) _runtimeAbsentObserved = status.runtimeAbsent;
    if (status != null && PlatformFeatures.isLinux) {
      _releasePending = status.releasePending;
      _resolverPending = status.resolverPending;
    }
    if (active == true) _runtimeInteractionStarted = true;
    return active;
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
      _nativeProtectionStates[_retainedProtectionProtocol]?.blocksTraffic ??
      false;

  static const _partialProtectionMessages = [
    'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.',
    'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
  ];

  String get _partialProtectionMessage => _retainsTunnelOnly
      ? _replacedMessage
      : _nativeProtectionStates[_retainedProtectionProtocol] == null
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
      _nativeProtectionStates[_retainedProtectionProtocol] != null &&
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
      : protocol == VpnProtocol.openVpn
      ? _openVpnPlatformErrorMessage(code)
      : _wireGuardPlatformErrorMessage(code);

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
        _nativeConnectionFailure?.operationId == operationId &&
        _nativeConnectionFailure?.code == 'endpoint_resolution_failed';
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
          : _nativeProtectionStates[owner] == null
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'Le nom du serveur WireGuard n’a pas pu être résolu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
    }
    final failure = _nativeConnectionFailure;
    // Retrying behind a captive portal, or with a clock the protection keeps
    // from synchronizing, fails the same way: the kill switch text is
    // replaced by the only step that works, lifting the protection.
    final liftProtection = failure?.operationId == operationId
        ? _liftProtectionMessage(failure?.code)
        : null;
    if (!runtimeOwnedByAnotherUser && liftProtection != null) {
      errorMessage = _besidePartialProtection(liftProtection);
    }
    // The API was not reached (network, clock), or the server never
    // confirmed the WireGuard handshake: the blocked state already says that
    // the protection holds, so the cause stays visible. A partial protection
    // keeps its own text, which says what is not blocked.
    if (!runtimeOwnedByAnotherUser &&
        fullyBlocked &&
        failure?.operationId == operationId) {
      // Also offline, the API blocked, and the Stealth mode's own causes.
      errorMessage = _keptFailureMessage(failure?.code) ?? errorMessage;
    }
    // What only this computer can change is said with it, or every retry
    // would fail the same way without a reason.
    final addressRefusal = failure?.operationId == operationId
        ? _addressRefusalMessage(failure?.code)
        : null;
    if (!runtimeOwnedByAnotherUser && !fullyBlocked && addressRefusal != null) {
      errorMessage = '$addressRefusal\n$_partialProtectionMessage';
    }
    if (!runtimeOwnedByAnotherUser &&
        failure?.operationId == operationId &&
        const {
          'installation_required',
          'openvpn_driver_restart_required',
          'openvpn_cleanup_failed',
          'openvpn_dns_configuration_failed',
          'openvpn_network_configuration_failed',
        }.contains(failure?.code)) {
      final reason = _openVpnPlatformErrorMessage(failure!.code);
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
    _connectionTargetLocation = selectedLocation;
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
        final effective = latest ?? _unsavedDeviceId;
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
          _unsavedDeviceId = hint;
          refreshEpoch = _devicesRefreshEpoch;
          mutationEpoch = _devicesMutationEpoch;
          try {
            if (shared) {
              final saved = await _store.compareAndSetCurrentDeviceId(
                null,
                hint,
              );
              if (!current()) return;
              if (!saved) {
                currentDeviceId = null;
                _markDeviceListUncertain();
                return;
              }
            } else {
              await _store.saveCurrentDeviceId(hint);
            }
            if (!current()) return;
            _unsavedDeviceId = null;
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
      if (error is ApiException &&
          error.isUnauthorized &&
          !_hasLocalApiCause(error)) {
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

  /// The AmneziaWG engine fuzevpnd embeds, read once from system.hello. A
  /// service that cannot be reached leaves it unknown, read again the next
  /// time it is needed. Windows and an older service have none.
  Future<AmneziaWgEngineInfo?> _readAmneziaWgEngine() async {
    if (_amneziaWgEngineRead) return _amneziaWgEngine;
    final epoch = _serviceCapabilitiesEpoch;
    try {
      final engine = await _wireguard.amneziaWgEngine();
      if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
      _amneziaWgEngine = engine;
      _amneziaWgEngineRead = true;
      return engine;
    } catch (error) {
      _traceControllerFailure('runtime_state', 'amneziawg_engine', error);
      return null;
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

  /// The AmneziaWG profile record of [deviceId] for [userId]: the one in
  /// memory, or the store's. An unreadable record is an empty cache.
  Future<AmneziaWgProfileRecord?> _amneziaWgProfileFor({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async {
    final known = _amneziaWgProfileRecord;
    if (known != null &&
        known.userId == userId &&
        known.deviceId == deviceId &&
        protocolVersions.contains(known.profile.protocolVersion)) {
      return known;
    }
    if (!PlatformFeatures.isLinux) return null;
    final epoch = _serviceCapabilitiesEpoch;
    final record = await _store.amneziaWgProfile(
      userId: userId,
      deviceId: deviceId,
      protocolVersions: protocolVersions,
    );
    if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
    if (record != null) _amneziaWgProfileRecord = record;
    return record;
  }

  Future<void> _keepAmneziaWgProfile(AmneziaWgProfileRecord record) async {
    _amneziaWgProfileRecord = record;
    _rememberPrepared(record);
    try {
      await _store.saveAmneziaWgProfile(record.encode());
    } catch (error) {
      // The value is never repeated: only the failure's kind is traced.
      _traceControllerFailure('storage', 'amneziawg_cache', error);
    }
  }

  Future<void> _clearAmneziaWgProfile() async {
    _amneziaWgProfileRecord = null;
    if (!PlatformFeatures.isLinux) return;
    await _safe<void>(_store.clearAmneziaWgProfile());
  }

  /// Erases fuzevpnd's AmneziaWG key pair, and with it the AmneziaWG
  /// configuration the service would replay at startup. A service older
  /// than the protocol has neither.
  Future<void> _resetAmneziaWgIdentity() async {
    if (!PlatformFeatures.isLinux) return;
    try {
      await _wireguard.resetAmneziaWgIdentity();
    } on MissingPluginException {
      return;
    } on PlatformException catch (error) {
      if (error.code != 'not_implemented') rethrow;
    }
  }

  /// The engine fuzevpnd embeds, read once from system.hello. A service
  /// that cannot be reached leaves it unknown, and it is read again the
  /// next time it is needed. Windows and an older service have none.
  Future<StealthEngineInfo?> _readStealthEngine() {
    if (_stealthEngineRead) return Future.value(_stealthEngine);
    final epoch = _serviceCapabilitiesEpoch;
    return _stealthEngineReading ??= () async {
      try {
        final engine = await _wireguard.stealthEngine();
        if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
        _stealthEngine = engine;
        _stealthEngineRead = true;
        return engine;
      } catch (error) {
        _traceControllerFailure('runtime_state', 'stealth_engine', error);
        return null;
      } finally {
        if (epoch == _serviceCapabilitiesEpoch) _stealthEngineReading = null;
      }
    }();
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

  bool get _stealthAvailabilityOutdated =>
      PlatformFeatures.isLinux &&
      _stealthAvailability != null &&
      _elapsed() - _stealthAvailabilityAt >= const Duration(minutes: 1);

  /// `location_ids` is the state of a moment: a full node, or one whose last
  /// report is late, comes back. An answer older than a minute is therefore
  /// asked again before it refuses a connection. An API out of reach leaves
  /// it as it is, and never holds the connection for long.
  Future<void> _refreshOutdatedStealthRefusal() async {
    if (!_stealthAvailabilityOutdated) return;
    await refreshStealthAvailability().timeout(
      const Duration(seconds: 10),
      onTimeout: () {},
    );
  }

  Future<void> _refreshStealthAvailability(int epoch, String userId) async {
    final serviceEpoch = _serviceCapabilitiesEpoch;
    bool current() =>
        serviceEpoch == _serviceCapabilitiesEpoch &&
        _isCurrentSession(epoch, userId);
    // Without an engine nothing is read, and nothing changes.
    var engineFound = false;
    try {
      final engine = await _readStealthEngine();
      if (engine == null || !current()) return;
      engineFound = true;
      final deviceId = currentDeviceId;
      if (deviceId != null) {
        await _stealthCacheFor(userId: userId, deviceId: deviceId);
        if (!current()) return;
      }
      // Under a protection that keeps this window from the API, or while
      // the runtime state is unknown, nothing is sent.
      if (_subscriptionApiBlocked ||
          (vpnStatus == VpnStatus.blocked &&
              !_apiReachableUnderRetainedProtection)) {
        return;
      }
      if (_stealthAvailabilityHeld) return;
      final token = await _accessToken();
      if (token == null || !current() || _isUnconfirmed(token)) return;
      final availability = await _api.stealthAvailability(token);
      if (!current()) return;
      // Its entries are asked now, not at the end of the wait.
      if (_stealthAvailability == null) {
        final state = _protocolPreparation;
        if (state.failures.remove(VpnProtocolPreference.stealth) != null) {
          state.timers.remove(VpnProtocolPreference.stealth)?.cancel();
        }
      }
      _stealthAvailability = availability;
      _stealthAvailabilityAt = _elapsed();
      _stealthServiceUnsupported = false;
    } on ApiException catch (error) {
      _traceControllerFailure('account', 'stealth_availability', error);
      if (!current()) return;
      if (error.observedHttpStatus == HttpStatus.notFound &&
          !error.unreadableBody) {
        _stealthServiceUnsupported = true;
        _stealthAvailability = null;
      } else if (error.statusCode == HttpStatus.conflict &&
          error.observedHttpStatus == HttpStatus.conflict &&
          error.errorCode == 'account_login_required') {
        _stealthAvailability = StealthAvailability.unavailable;
        _stealthAvailabilityAt = _elapsed();
      } else if (PlatformFeatures.isLinux) {
        final seconds =
            error.retryAfterSeconds ??
            (error.statusCode == HttpStatus.tooManyRequests ? 60 : 0);
        if (seconds > 0) {
          _stealthAvailabilityNotBefore = _deadline(
            Duration(seconds: seconds.clamp(1, 3600)),
          );
        }
      }
    } catch (error) {
      _traceControllerFailure('account', 'stealth_availability', error);
    } finally {
      if (engineFound && current()) notifyListeners();
    }
  }

  /// The cache record of [deviceId] for [userId]: the one in memory, or
  /// the store's. An unreadable record is an empty cache.
  Future<StealthCacheRecord?> _stealthCacheFor({
    required String userId,
    required String deviceId,
  }) async {
    final known = _stealthCache;
    if (known != null && known.userId == userId && known.deviceId == deviceId) {
      return known;
    }
    final record = await _store.stealthCache(
      userId: userId,
      deviceId: deviceId,
    );
    if (record == null ||
        _disposed ||
        profile?.userId != userId ||
        currentDeviceId != deviceId) {
      return record;
    }
    _stealthCache = record;
    _stealthEngineOutdatedVersion ??= record.engineOutdatedVersion;
    _handStealthEntriesToService();
    return record;
  }

  /// Best effort: the cache only spares API requests.
  Future<void> _saveStealthCache(StealthCacheRecord record) async {
    final former = _stealthCache?.entries;
    _stealthCache = record;
    if (!identical(former, record.entries)) _handStealthEntriesToService();
    try {
      await _store.saveStealthCache(record.encode());
    } catch (error) {
      _traceControllerFailure('storage', 'stealth_cache', error);
    }
  }

  /// The service connects again by itself with the entries of the last
  /// connection, as long as they are valid. It ignores entries that renew
  /// nothing, and an earlier service does not know the call: no failure
  /// matters here, and nothing waits for the answer.
  void _handStealthEntriesToService() {
    final record = _stealthCache;
    if (!PlatformFeatures.isLinux || record == null) return;
    unawaited(
      _safe<void>(
        _wireguard.updateStealthEntries(
          accountId: record.userId,
          configuration: record.configuration,
          entries: record.entries,
        ),
      ),
    );
  }

  Future<void> _clearStealthCache() async {
    _stealthCache = null;
    _stealthRefreshHeld = null;
    // The AmneziaWG profile belongs to the same device and account, and is
    // forgotten in the same cases (device gone or moved, sign-out).
    await _clearAmneziaWgProfile();
    // Only fuzevpnd stores one (Linux, with an engine); on Windows the key
    // does not exist.
    if (!PlatformFeatures.isLinux) return;
    _wireGuardProfileRecord = null;
    await _safe<void>(_store.clearWireGuardProfile());
    await _safe<void>(_store.clearStealthCache());
  }

  /// The API refused [version]: it is never declared again, and the cache
  /// keeps the refusal for the next start.
  Future<void> _rememberStealthEngineOutdated(String version) async {
    _stealthEngineOutdatedVersion = version;
    final record = _stealthCache;
    if (record != null && record.engineOutdatedVersion != version) {
      await _saveStealthCache(record.withEngineOutdatedVersion(version));
    }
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

  /// While a stealth tunnel is open, renews its entries through it once
  /// their refresh_after has passed (contract: "par le tunnel ouvert").
  /// Checked when the tunnel comes up and on each healthy tunnel check,
  /// against the date so that a suspend is caught up; one renewal at
  /// a time, none inside a Retry-After, and none again for
  /// [_stealthRenewalRetryDelay] after one that did not succeed.
  void _renewStealthEntriesIfDue() {
    final record = _stealthCache;
    final userId = profile?.userId;
    final engine = _stealthEngine;
    final now = _now();
    final held = _stealthRenewalNotBefore?.passed == false;
    final badRequest = _stealthBadRequest;
    if (_stealthRenewalRunning ||
        !stealthActive ||
        vpnStatus != VpnStatus.connected ||
        record == null ||
        userId == null ||
        record.userId != userId ||
        record.deviceId != currentDeviceId ||
        !record.entries.refreshDueAt(now) ||
        held ||
        _stealthRequestsHeld ||
        _stealthServiceUnsupported ||
        (engine != null &&
            (engine.version == _stealthEngineOutdatedVersion ||
                (badRequest != null &&
                    badRequest.deviceId == record.deviceId &&
                    badRequest.engineVersion == engine.version)))) {
      return;
    }
    // Held from the start: an answer that changes nothing, or a renewal
    // that never got sent, is not tried again on the next check.
    _stealthRenewalNotBefore = _deadline(_stealthRenewalRetryDelay);
    _stealthRenewalRunning = true;
    unawaited(
      _refreshStealthEntriesInBackground(
        record,
      ).whenComplete(() => _stealthRenewalRunning = false),
    );
  }

  /// Requests the entries again once refresh_after has passed, through the
  /// open tunnel. Nothing visible depends on it.
  Future<void> _refreshStealthEntriesInBackground(
    StealthCacheRecord record,
  ) async {
    final epoch = _sessionEpoch;
    final userId = record.userId;
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        currentDeviceId == record.deviceId &&
        stealthActive;
    StealthEngineInfo? engine;
    try {
      engine = await _readStealthEngine();
      if (engine == null ||
          engine.version == _stealthEngineOutdatedVersion ||
          _stealthRequestsHeld ||
          !current()) {
        return;
      }
      final token = await _accessToken();
      if (token == null || !current() || _isUnconfirmed(token)) return;
      final entries = await _api.deviceStealthEntries(
        token: token,
        deviceId: record.deviceId,
        transports: engine.supportedTransports,
        engineVersion: engine.version,
      );
      if (!current()) return;
      await _saveStealthCache(
        StealthCacheRecord(
          userId: userId,
          deviceId: record.deviceId,
          locationId: record.locationId,
          engineVersion: engine.version,
          configuration: record.configuration,
          entries: entries,
          receivedAt: _now(),
          engineOutdatedVersion: _stealthEngineOutdatedVersion,
        ),
      );
    } on ApiException catch (error) {
      _traceControllerFailure('wireguard', 'stealth_refresh', error);
      if (!_isCurrentSession(epoch, userId)) return;
      _holdStealthRequestsAfter(error);
      if (engine == null) return;
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'stealth_engine_outdated') {
        // The version this request declared, which the API refused: the
        // cached record may hold an older one.
        await _rememberStealthEngineOutdated(engine.version);
      } else if (error.statusCode == HttpStatus.badRequest &&
          !error.unreadableBody) {
        _stealthBadRequest = (
          deviceId: record.deviceId,
          engineVersion: engine.version,
        );
      }
    } catch (error) {
      _traceControllerFailure('wireguard', 'stealth_refresh', error);
    }
  }

  /// A 429 to an entries request: none is sent before its Retry-After (at
  /// least a second; the API's window is one minute when it says nothing).
  void _holdStealthRequestsAfter(ApiException error) {
    if (error.observedHttpStatus != HttpStatus.tooManyRequests) return;
    final seconds = (error.retryAfterSeconds ?? 60).clamp(1, 3600);
    _stealthRequestsNotBefore = _deadline(Duration(seconds: seconds));
  }

  /// An entries request would fall inside the Retry-After of a 429.
  bool get _stealthRequestsHeld => _stealthRequestsNotBefore?.passed == false;

  /// The availability would be read inside the wait the server gave.
  bool get _stealthAvailabilityHeld =>
      _stealthAvailabilityNotBefore?.passed == false;

  RetryDeadline _deadline(Duration wait) =>
      RetryDeadline(wait, now: _now, elapsed: _elapsed);

  bool _isCurrentSession(int epoch, String? userId) =>
      !_disposed &&
      !_isSigningOut &&
      epoch == _sessionEpoch &&
      userId == profile?.userId;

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

  void _clearDnsFilterState() {
    _dnsFilterGeneration++;
    _dnsFilterRequest = null;
    dnsFilter = null;
    isLoadingDnsFilter = false;
    dnsFilterErrorMessage = null;
    _requestedAdBlocking = null;
  }

  /// Reads the account's ad blocker. Called by its settings panel when it
  /// appears or on retry, never by startup. Concurrent calls share a request.
  Future<void> refreshDnsFilter() => _startDnsFilterRequest(null);

  /// Saves the account's choice. It applies to every device within seconds,
  /// connected or not. Ignored until the current value is known.
  Future<void> setAdBlocking(bool value) {
    if (dnsFilter == null || value == adBlockingShown) return Future.value();
    return _startDnsFilterRequest(value);
  }

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _isSigningOut) return Future.value();
    if (profile == null) {
      _clearDnsFilterState();
      notifyListeners();
      return Future.value();
    }
    final running = _dnsFilterRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _sessionEpoch;
    final userId = profile!.userId;
    final generation = ++_dnsFilterGeneration;
    final completion = Completer<void>();
    // Reserved before notifying, so that a listener joins this request.
    _dnsFilterRequest = completion.future;
    if (adBlocking == null) {
      isLoadingDnsFilter = true;
    } else {
      _requestedAdBlocking = adBlocking;
    }
    dnsFilterErrorMessage = null;
    notifyListeners();
    unawaited(
      _exchangeDnsFilter(
        epoch,
        userId,
        generation,
        adBlocking,
      ).whenComplete(completion.complete),
    );
    return completion.future;
  }

  Future<void> _exchangeDnsFilter(
    int epoch,
    String userId,
    int generation,
    bool? adBlocking,
  ) async {
    bool current() =>
        _isCurrentSession(epoch, userId) && generation == _dnsFilterGeneration;
    final failure = adBlocking == null
        ? 'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.'
        : 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    String? token;
    try {
      token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        dnsFilterErrorMessage = failure;
        return;
      }
      _requireConfirmed(token);
      final value = adBlocking == null
          ? await _api.dnsFilter(token)
          : await _api.setAdBlocking(token: token, enabled: adBlocking);
      if (!current()) return;
      dnsFilter = value;
    } on ApiException catch (error) {
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        if (!await _expireRefusedSession(token) && current()) {
          dnsFilterErrorMessage = failure;
        }
      } else {
        final connectivity = await _classifyApiFailure(error);
        if (!current()) return;
        dnsFilterErrorMessage =
            _connectivityMessage(connectivity) ??
            _localApiFailureMessage(error) ??
            failure;
      }
    } catch (error) {
      if (!current()) return;
      final connectivity = await _classifyApiFailure(error);
      if (!current()) return;
      dnsFilterErrorMessage = _connectivityMessage(connectivity) ?? failure;
    } finally {
      if (current()) {
        isLoadingDnsFilter = false;
        _requestedAdBlocking = null;
        _dnsFilterRequest = null;
      }
      if (!_disposed) notifyListeners();
    }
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
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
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
      if (!_hasLocalApiCause(error) &&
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

  // ApiException also carries local resolver/bridge failures. A synthesized
  // status (e.g. 503) is not proof that the server replied or caused the error.
  bool _hasLocalApiCause(ApiException error) =>
      error.observedHttpStatus == null && error.localErrorCode != null;

  String? _localApiFailureMessage(ApiException error) {
    if (!_hasLocalApiCause(error)) return null;
    // Not diagnostic vocabulary codes: matched before normalization.
    final liftProtection = _liftProtectionMessage(error.diagnosticErrorCode);
    if (liftProtection != null) return liftProtection;
    final code = _localDiagnosticCode(error.diagnosticErrorCode)!;
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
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
    final local = _hasLocalApiCause(error);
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

  void _acceptVerifiedProfile(UserProfile account, String token) {
    profile = account;
    _profileSessionToken = token;
    _sessionValidationPending = false;
    _sessionStorageUnavailable = false;
    _savedSessionVerificationErrorMessage = null;
    _cancelSavedSessionVerificationRetry();
    _bindDiagnosticSession();
  }

  Future<void> _loadProfile(String? token, {int? expectedSessionEpoch}) async {
    final sessionEpoch = expectedSessionEpoch ?? _sessionEpoch;
    if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) return;
    final clock = Stopwatch()..start();
    if (token == null) {
      _traceControllerPhase(
        'account',
        'session_validation',
        'skipped',
        code: 'no_saved_session',
      );
      return;
    }
    _traceControllerPhase('account', 'session_validation', 'begin');
    var sessionToken = token;
    try {
      // A pending request is resumed, a classic session converted and a
      // renewable one renewed when due before the saved session is checked.
      sessionToken = await _sessions.current(token, upgrade: true);
      final loaded = await _api.me(sessionToken);
      if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) {
        _traceControllerPhase(
          'account',
          'session_validation',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      _acceptVerifiedProfile(loaded, sessionToken);
      _traceSavedSessionVerification(
        'saved_session_verification_succeeded',
        durationMs: clock.elapsedMilliseconds,
      );
      notifyListeners();
      // Whether the account is offered the Stealth mode (only read when the
      // service has an engine).
      unawaited(refreshStealthAvailability());
    } on ApiException catch (error) {
      if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        _sessionValidationPending = false;
        _sessionStorageUnavailable = false;
        _savedSessionVerificationErrorMessage = null;
        _cancelSavedSessionVerificationRetry();
        _traceSavedSessionVerification(
          'saved_session_verification_rejected',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        if (PlatformFeatures.isLinux) {
          final stored = await _safe(_store.token());
          if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) {
            return;
          }
          if (stored != null &&
              !_sessions.isSameSession(sessionToken, stored)) {
            // `fuzevpn login` ended meanwhile: its session is the one to check.
            await _loadProfile(stored, expectedSessionEpoch: sessionEpoch);
            return;
          }
        }
        await _clearRejectedSavedSessionToken(sessionEpoch, sessionToken);
      } else {
        _sessionValidationPending = true;
        final connectivity = await _classifyApiFailure(error);
        if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) return;
        _savedSessionVerificationErrorMessage =
            _connectivityMessage(connectivity) ??
            _localApiFailureMessage(error) ??
            (error.errorCode == 'api_resolution_unavailable' ||
                    error.errorCode == 'request_timeout'
                ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
                : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.');
        _traceSavedSessionVerification(
          'saved_session_verification_pending',
          code: error.diagnosticErrorCode,
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
      }
    } catch (error) {
      // An unavailable API does not invalidate the saved session. The profile
      // stays unverified until a later successful authentication check.
      if (!_disposed && !_isSigningOut && sessionEpoch == _sessionEpoch) {
        _sessionValidationPending = true;
        final connectivity = await _classifyApiFailure(error);
        if (_disposed || _isSigningOut || sessionEpoch != _sessionEpoch) return;
        _savedSessionVerificationErrorMessage =
            _connectivityMessage(connectivity) ??
            (error is SocketException ||
                    error is HttpException ||
                    error is HandshakeException ||
                    error is TimeoutException
                ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
                : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.');
        _traceSavedSessionVerification(
          'saved_session_verification_pending',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
      }
    }
  }

  Future<void> _clearRejectedSavedSessionToken(
    int expectedEpoch,
    String token,
  ) async {
    if (_disposed ||
        _isSigningOut ||
        _isExpiringSession ||
        expectedEpoch != _sessionEpoch) {
      return;
    }
    // Keep the rejected credential's cleanup in the same exclusion window as
    // account expiry. A newer login must never be erased by an older deletion.
    _isExpiringSession = true;
    try {
      await _sessions.clear(refused: PlatformFeatures.isLinux ? token : null);
    } catch (_) {
      if (!_disposed && expectedEpoch == _sessionEpoch) {
        errorMessage =
            'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
      }
    } finally {
      _isExpiringSession = false;
    }
  }

  /// The token of every authenticated API call: a renewable session is
  /// renewed first when its access expires within five minutes.
  ///
  /// On Linux `fuzevpn login` and its renewals write the same per-account
  /// storage. A stored token that neither [profile] was confirmed with nor
  /// this window renewed is checked with /me before an account call uses it:
  /// the same account keeps going, another account replaces the profile (the
  /// call that found it gets no token and stops). Without an answer the token
  /// is returned [_isUnconfirmed].
  Future<String?> _accessToken({bool renew = true}) async {
    Future<String?> read() => renew ? _sessions.accessToken() : _store.token();
    final epoch = _sessionEpoch;
    var token = await read();
    if (_disposed || epoch != _sessionEpoch) return null;
    final account = profile;
    final known = _profileSessionToken;
    if (PlatformFeatures.isLinux &&
        token == null &&
        known != null &&
        account != null &&
        !_isSigningOut &&
        !_isExpiringSession &&
        _sessionTokenWrite == null) {
      // The CLI can replace one session record with another. Confirm an
      // absence independently; a storage exception is never a sign-out.
      token = await read();
      if (!_isCurrentSession(epoch, account.userId) ||
          known != _profileSessionToken ||
          _sessionTokenWrite != null) {
        return null;
      }
      if (token == null) {
        await _expireLocalSession(externallyEnded: true);
        return null;
      }
    }
    if (!PlatformFeatures.isLinux ||
        token == null ||
        account == null ||
        known == null ||
        token == known) {
      return token;
    }
    if (_sessions.isSameSession(known, token)) {
      return _profileSessionToken = token;
    }
    return _confirmAccountOnce(token, account);
  }

  Future<String?> _confirmAccountOnce(String token, UserProfile account) =>
      _sessionAccountCheck ??= _confirmSessionAccount(
        token,
        account,
      ).whenComplete(() => _sessionAccountCheck = null);

  /// Linux: /me has not said yet whose session [token] is. No account call may
  /// carry it under the profile on screen. A token that this window renewed
  /// since it was read stays confirmed.
  bool _isUnconfirmed(String token) =>
      _sharedDeviceBinding &&
      !_sessions.isSameSession(token, _profileSessionToken);

  /// Fails an account call as its missing check did.
  void _requireConfirmed(String token) {
    if (!_isUnconfirmed(token)) return;
    throw _accountCheckFailure ??
        const ApiException(
          statusCode: HttpStatus.conflict,
          errorCode: 'session_replaced',
        );
  }

  Future<String?> _confirmSessionAccount(
    String token,
    UserProfile account,
  ) async {
    final epoch = _sessionEpoch;
    final UserProfile owner;
    try {
      owner = await _api.me(token);
      _accountCheckFailure = null;
    } catch (error) {
      _accountCheckFailure = error;
      if (error is! ApiException ||
          !error.isUnauthorized ||
          _hasLocalApiCause(error)) {
        return token;
      }
      // Refused: unless another one was stored meanwhile, the session this
      // window shares is over.
      final stored = await _safe(_store.token());
      if (_isCurrentSession(epoch, account.userId)) {
        if (stored != token) return token;
        await _safe<void>(
          _expireLocalSession(connectionRequest: true, refused: token),
        );
      }
      return null;
    }
    if (_disposed ||
        _isSigningOut ||
        epoch != _sessionEpoch ||
        profile?.userId != account.userId) {
      return null;
    }
    if (owner.userId == account.userId) {
      profile = owner;
      _profileSessionToken = token;
      notifyListeners();
      _prepareProtocolsIfPossible();
      return token;
    }
    _traceControllerPhase(
      'account',
      'session_validation',
      'discarded',
      code: 'superseded',
    );
    // Not awaited: the adoption makes account calls of its own, which must
    // not wait for this check. Its synchronous start already invalidated
    // the previous account's session epoch.
    unawaited(_adoptReplacedSession(token, owner));
    return null;
  }

  /// Another FuzeVPN account's session was stored meanwhile (`fuzevpn
  /// login`): what belonged to the previous account is dropped as at expiry,
  /// without erasing the new session. Publish the profile confirmed by /me
  /// in the same frame. Even one frame without a profile would open the
  /// mandatory sign-in dialog while the new account is already signed in.
  /// The VPN itself is left as it is; the next connection binds the service
  /// identity to the new account.
  Future<void> _adoptReplacedSession(String token, UserProfile owner) async {
    _cancelLaunchIntent();
    _suspendDiagnostics(purge: false);
    final epoch = ++_sessionEpoch;
    final runningConnection = _connectionCommand;
    if (runningConnection != null) {
      _disconnectUnconfirmed = true;
      _invalidateConnectionOperation(state: VpnStatus.error);
      unawaited(_observeConnectionAfterSessionExpiry(runningConnection, epoch));
    }
    _cancelAutomaticReconnect();
    _clearLocationMigrationState();
    currentDeviceId = null;
    realDeviceLocation = null;
    devices = const [];
    isLoadingDevices = true;
    devicesReachable = false;
    devicesReachability = ApiReachability.unknown;
    deviceErrorMessage = null;
    deviceEnrollmentIssue = null;
    _acceptVerifiedProfile(owner, token);
    notifyListeners();
    // The stored binding may be the previous account's device: the new
    // account's device list forgets it.
    final binding = await _safe<String?>(_store.currentDeviceId());
    if (!_isCurrentSession(epoch, owner.userId)) return;
    currentDeviceId = binding;
    await refreshDevices();
    if (!_isCurrentSession(epoch, owner.userId)) return;
    // As after an interactive sign-in, convert a classic session when possible.
    unawaited(_safe(_sessions.current(token, upgrade: true)));
    unawaited(refreshStealthAvailability());
    _prepareProtocolsIfPossible();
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

  Future<void> _renewAndConfirmSession() async {
    final epoch = _sessionEpoch;
    final token = await _accessToken();
    final account = profile;
    if (!PlatformFeatures.isLinux ||
        token == null ||
        account == null ||
        account.emailVerified ||
        _isUnconfirmed(token) ||
        !_isCurrentSession(epoch, account.userId)) {
      return;
    }
    // The address may have been confirmed since.
    await _confirmAccountOnce(token, account);
  }

  /// Linux: `fuzevpn login` may have stored a session since this window found
  /// none. It is verified like one found at startup.
  Future<void> _takeStoredSession() async {
    bool mayTake() =>
        PlatformFeatures.isLinux &&
        profile == null &&
        !savedSessionVerificationPending &&
        !_isExpiringSession &&
        !browserSignInBusy &&
        _sessionTokenWrite == null &&
        _mayVerifySavedSession;
    if (!mayTake()) return;
    final epoch = _sessionEpoch;
    final token = await _store.token();
    if (token == null || epoch != _sessionEpoch || !mayTake()) return;
    _sessionValidationPending = true;
    await _recoverSavedSession(allowAutoConnect: false);
  }

  Future<String?> _readSavedSessionToken() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('storage', 'saved_session_storage', 'begin');
    final epoch = _sessionEpoch;
    try {
      final token = await _store.token();
      if (_disposed || _isSigningOut || epoch != _sessionEpoch) return null;
      _sessionStorageUnavailable = false;
      _savedSessionVerificationErrorMessage = null;
      _traceControllerPhase(
        'storage',
        'saved_session_storage',
        'completed',
        code: token == null ? 'absent' : 'present',
        durationMs: clock.elapsedMilliseconds,
      );
      return token;
    } catch (error) {
      if (!_disposed && !_isSigningOut && epoch == _sessionEpoch) {
        // A failed protected-store read cannot establish that no account was
        // saved. Keep the value on disk and offer passive verification only.
        _sessionStorageUnavailable = true;
        _sessionValidationPending = true;
        _sessionStorageFailureCode = error is PlatformException
            ? error.code
            : null;
        // On Linux the store answers through fuzevpnd, whose refusal is an
        // authorization to obtain, not an unreadable session.
        _savedSessionVerificationErrorMessage =
            (error is PlatformException
                ? _linuxServiceMessage(error.code)
                : null) ??
            'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';
        _traceSavedSessionVerification(
          'saved_session_storage_unavailable',
          error: error,
          stage: 'saved_session_storage',
          durationMs: clock.elapsedMilliseconds,
        );
      }
      return null;
    }
  }

  void _traceSavedSessionVerification(
    String event, {
    String? code,
    Object? error,
    String stage = 'session_validation',
    int? durationMs,
  }) {
    if (error != null) {
      _traceControllerFailure(
        'account',
        stage,
        error,
        event: event,
        durationMs: durationMs,
      );
      return;
    }
    _traceControllerPhase(
      'account',
      stage,
      event,
      code: code,
      durationMs: durationMs,
    );
  }

  void _cancelSavedSessionVerificationRetry() {
    _savedSessionVerificationTimer?.cancel();
    _savedSessionVerificationTimer = null;
    _savedSessionVerificationRetries = 0;
  }

  void _scheduleSavedSessionVerificationRetry() {
    final delays = _launchWaits
        ? _serviceStartupVerificationDelays
        : _savedSessionVerificationDelays;
    if (_disposed ||
        _isSigningOut ||
        !isInitialized ||
        (!savedSessionVerificationPending &&
            !(_launchWaits &&
                (!apiReachable || _connectionPreferencesPending))) ||
        _sessionRecoveryInProgress ||
        _runtimeVerificationPending ||
        isConnectionBusy ||
        (requiresExplicitDisconnect &&
            vpnStatus != VpnStatus.connected &&
            !_apiReachableUnderRetainedProtection) ||
        runtimeOwnedByAnotherUser ||
        _savedSessionVerificationTimer != null ||
        _savedSessionVerificationRetries >= delays.length) {
      return;
    }
    final epoch = _sessionEpoch;
    final delay = delays[_savedSessionVerificationRetries++];
    _savedSessionVerificationTimer = Timer(Duration(milliseconds: delay), () {
      _savedSessionVerificationTimer = null;
      if (!_disposed && epoch == _sessionEpoch) {
        _api.invalidateBootstrapCache();
        unawaited(() async {
          if (savedSessionVerificationPending) {
            await _recoverSavedSession(allowAutoConnect: false);
          } else if (_launchWaits && !apiReachable) {
            final saved = await _safe(_store.selectedLocation());
            if (!_disposed && epoch == _sessionEpoch) {
              await refreshLocations(saved);
            }
          }
          if (_disposed || epoch != _sessionEpoch) return;
          await _resumeLaunchRequest();
          _scheduleSavedSessionVerificationRetry();
        }());
      }
    });
  }

  /// [expectedGeneration] makes a passive observation give way to any command
  /// that began meanwhile: its state writes are not scoped to an operation.
  // Both protocol bits must describe the same service observation. Older
  // implementations may only provide the individual protocol methods.
  Future<
    ({
      bool wireGuard,
      bool openVpn,
      StealthTunnelState? transport,
      _TunnelInPlace service,
      _OptionsInForce? inForce,
    })?
  >
  _linuxTunnelSnapshot() async {
    if (!PlatformFeatures.isLinux || !_sharedTunnelService) return null;
    final status = await _safe(
      _systemService.invokeMapMethod<Object?, Object?>('status'),
    );
    if (status == null || !status.containsKey('tunnel')) return null;
    final tunnel = status['tunnel'];
    final inForce = switch (status['protection']) {
      final Map<Object?, Object?> protection => _OptionsInForce.fromStatus(
        protection,
      ),
      _ => null,
    };
    if (tunnel == null) {
      return (
        wireGuard: false,
        openVpn: false,
        transport: null,
        service: _tunnelInPlace(status),
        inForce: inForce,
      );
    }
    if (tunnel is! Map || tunnel['connected'] is! bool) return null;
    final protocol = tunnel['protocol'];
    if (protocol != 'wireguard' && protocol != 'openvpn') return null;
    return (
      wireGuard: protocol == 'wireguard' && tunnel['connected'] == true,
      openVpn: protocol == 'openvpn' && tunnel['connected'] == true,
      transport: switch (tunnel['transport']) {
        'direct' => StealthTunnelState.direct,
        'stealth' => const StealthTunnelState(stealth: true),
        'amneziawg' => StealthTunnelState.amneziaWgTunnel,
        _ => null,
      },
      service: _tunnelInPlace(status),
      inForce: inForce,
    );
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
    bool superseded() =>
        _disposed ||
        sessionEpoch != _sessionEpoch ||
        (expectedGeneration != null &&
            !_isCurrentConnectionGeneration(expectedGeneration));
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
    try {
      _traceNativeReadStart(stage);
      final previousProtocol = activeProtocol;
      final shown = _shownTunnel;
      final split = splitTunnel;
      final snapshot = await _linuxTunnelSnapshot();
      if (superseded()) return;
      if (snapshot != null) _noteOptionsInForce(snapshot.inForce, split);
      var wireGuardConnected =
          snapshot?.wireGuard ?? await _wireguard.isConnected();
      _traceNativeState(
        stage,
        wireGuardConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      if (wireGuardConnected) {
        _runtimeInteractionStarted = true;
        activeProtocol = VpnProtocol.wireGuard;
      }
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
      if (openVpnConnected) {
        _runtimeInteractionStarted = true;
        activeProtocol ??= VpnProtocol.openVpn;
      }
      if (wireGuardConnected && openVpnConnected && PlatformFeatures.isLinux) {
        // A switch can complete between the two legacy reads. Never stop
        // a real tunnel to resolve a contradiction in passive observations.
        wireGuardConnected = await _wireguard.isConnected();
        if (superseded()) return;
      } else if (wireGuardConnected && openVpnConnected && !observationOnly) {
        // Never leave two tunnels active after a stale or interrupted switch.
        stage = 'startup_duplicate_openvpn_disconnect';
        disconnectAttempted = true;
        await _sendOwnDisconnect(_openVpn.disconnect);
      }
      activeProtocol = wireGuardConnected
          ? VpnProtocol.wireGuard
          : openVpnConnected
          ? VpnProtocol.openVpn
          : null;
      stage = 'startup_protection_owner';
      final protectionOwner = await _networkProtectionOwner(
        tracePrefix: 'startup',
        service: snapshot?.service,
      );
      if (superseded()) return;
      if (activeProtocol == null &&
          protectionOwner == null &&
          VpnProtocol.values.any(
            (protocol) => _nativeProtectionPresence[protocol] == null,
          )) {
        // A stopped tunnel does not prove that its persistent filters are
        // absent. Retry the snapshot and retain a stop action if still unknown.
        await _restoreNetworkStateAfterFailedDisconnect(
          null,
          expectedSessionEpoch: sessionEpoch,
          expectedGeneration: expectedGeneration,
          unconfirmedLocation: unconfirmedLocation,
          restoringStartupState: true,
          announceStop: announceStop,
        );
        if (!_disposed) notifyListeners();
        return;
      }
      stage = 'startup_state_commit';
      if (announceStop && activeProtocol == null) _announceServiceStop();
      if (_runtimeVerificationPending || _disconnectUnconfirmed) {
        errorMessage = null;
      }
      _clearRuntimeVerification();
      // Passive verification cannot resolve duplicate tunnels by stopping one.
      // Preserve the explicit stop-both path until the user requests it.
      _disconnectUnconfirmed =
          (observationOnly || PlatformFeatures.isLinux) &&
          wireGuardConnected &&
          openVpnConnected;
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
      if (restarted && activeProtocol != null && !same) {
        unconfirmedLocation = true;
      }
      if (observationOnly &&
          activeProtocol != null &&
          previousProtocol != activeProtocol) {
        _cancelAutomaticReconnect();
        _migrationReconnectProtocol = null;
        if (!same) {
          // A passive status can reveal a replacement before the connect
          // event arrives (or on an older service with no event at all).
          _tunnelRevision++;
          unconfirmedLocation = true;
        }
      }
      if (activeProtocol == null ||
          previousProtocol != activeProtocol ||
          unconfirmedLocation ||
          runtimeOwnedByAnotherUser) {
        connectedAt = null;
      }
      if (unconfirmedLocation || runtimeOwnedByAnotherUser) {
        _knownTunnelLocationIds.remove(activeProtocol);
      } else if (same && former?.cityId != null) {
        // Never lost, or just brought back by the service.
        _knownTunnelLocationIds[activeProtocol!] = former!.cityId!;
        connectedAt ??= _now();
      }
      if (activeProtocol != null) _formerTunnel = null;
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
                _nativeProtectionStates[protectionOwner]?.phase == 'prepared';
      final observed = activeProtocol != null
          ? VpnStatus.connected
          : _retainedProtectionProtocol != null
          ? _retainedProtectionBlocksTraffic
                ? VpnStatus.blocked
                : _movesUnderPartialProtection || preparingElsewhere
                ? VpnStatus.disconnected
                : VpnStatus.error
          // Linux: no protection, but its table still blocks the network.
          : _releasePending
          ? VpnStatus.error
          : VpnStatus.disconnected;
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
      if (PlatformFeatures.isLinux &&
          (activeProtocol != null || announceStop)) {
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
      tunnelLocationId = runtimeOwnedByAnotherUser || unconfirmedLocation
          ? null
          : _knownTunnelLocationIds[activeProtocol];
      if (kept != null) {
        errorMessage = kept;
      } else if (vpnStatus == VpnStatus.blocked) {
        errorMessage = _lastServiceStateMessage = PlatformFeatures.isLinux
            ? _withoutTunnelMessage(service)
            : preparingElsewhere
            ? _preparingElsewhereMessage
            : _interruptedUnderKillSwitch;
      } else if (_retainedProtectionProtocol != null &&
          (vpnStatus == VpnStatus.error ||
              (preparingElsewhere && !_movesUnderPartialProtection))) {
        errorMessage = _lastServiceStateMessage = PlatformFeatures.isLinux
            ? _withoutTunnelMessage(service)
            : _partialProtectionMessage;
      } else if (activeProtocol == null && _releasePending) {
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
      if (lost != null &&
          vpnStatus == VpnStatus.disconnected &&
          missed != _MissedEvents.historyLost) {
        errorMessage ??= _interruptedMessage;
      }
      if (activeProtocol != null || _retainedProtectionProtocol == null) {
        _lastServiceStateMessage = null;
      }
      _notePendingResolver();
      if (runtimeOwnedByAnotherUser) errorMessage = _otherSessionMessage;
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
      await _restoreNetworkStateAfterFailedDisconnect(
        activeProtocol,
        expectedSessionEpoch: sessionEpoch,
        expectedGeneration: expectedGeneration,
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
    _releasePending,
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
            errorMessage == _preferenceReadError) {
          errorMessage = null;
        }
        _forgetRefusalOfOtherServer(value.id);
        if (operationId != null && _acceptConnectionOperation(operationId)) {
          _connectionTargetLocation = current;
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
  ) async {
    _experiencePreferenceWritesPending++;
    notifyListeners();
    var saved = false;
    final operation = _experienceSettingsWriteQueue.then((_) async {
      try {
        await write();
        if (_disposed) return;
        commit();
        _experienceWriteError = null;
        saved = true;
      } catch (_) {
        if (_disposed) return;
        _experienceWriteError = failureMessage;
      }
      notifyListeners();
    });
    _experienceSettingsWriteQueue = operation;
    try {
      await operation;
      return saved;
    } finally {
      _experiencePreferenceWritesPending--;
      if (!_disposed) notifyListeners();
    }
  }

  /// False when the change could not be saved.
  Future<bool> toggleFavoriteLocation(Location location) {
    late final Set<String> next;
    return _persistExperiencePreference(
      () async {
        // Compute inside the queue, from the last successful commit.
        next = _favoritesReadPending
            ? {...await _store.favoriteLocationIds()}
            : {...favoriteLocationIds};
        if (!next.add(location.id)) next.remove(location.id);
        await _store.saveFavoriteLocationIds(next);
      },
      () {
        _favoritesReadPending = false;
        favoriteLocationIds = next;
      },
      'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
    );
  }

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
    recentLocationIds = _mergeRecentLocations([locationId], recentLocationIds);
    unawaited(_saveRecentLocations());
  }

  static List<String> _mergeRecentLocations(
    List<String> latest,
    List<String> older,
  ) => {...latest, ...older}.take(5).toList(growable: false);

  /// A history the startup could not read is read before it is replaced, and
  /// kept as it is while it cannot be.
  Future<void> _saveRecentLocations({bool write = true}) =>
      _recentLocationsQueue = _recentLocationsQueue.then((_) async {
        if (_disposed) return;
        try {
          if (_recentReadPending) {
            final saved = await _store.recentLocationIds();
            if (_disposed) return;
            _recentReadPending = false;
            recentLocationIds = _mergeRecentLocations(recentLocationIds, saved);
            notifyListeners();
          }
          if (write) await _store.saveRecentLocationIds(recentLocationIds);
        } catch (_) {
          // Only the order of the location list depends on it.
        }
      });

  void _startTunnelHealthMonitoring() {
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = Timer.periodic(
      const Duration(seconds: 4),
      (_) => unawaited(_monitorTunnel()),
    );
  }

  Future<void> _monitorTunnel() async {
    // A preference written elsewhere during startup, a stop or a server
    // change, which no command end reads again.
    unawaited(_reloadChangedSharedPreferences());
    if (PlatformFeatures.isLinux &&
        isInitialized &&
        !_disposed &&
        !_isSigningOut &&
        !_tunnelHealthCheckInProgress &&
        !isConnectionBusy &&
        (_serviceObservationPending ||
            (_disconnectUnconfirmed &&
                !_tunnelHealthUnconfirmed &&
                vpnStatus == VpnStatus.error &&
                !_runtimeVerificationPending) ||
            (vpnStatus == VpnStatus.disconnected &&
                ++_idleServiceChecks >= 5))) {
      // A legacy service does not announce a preparation, and reconnecting
      // to the event stream can miss an entire external command.
      await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
      return;
    }
    if (_watchesTunnelReturn && ++_idleServiceChecks >= 5) {
      await _observeTunnelReturn();
      _keepRecovering();
      return;
    }
    // Checked first, in the same turn: the health check below starts at
    // once whenever a runtime exists.
    if (_observesProtectionWithoutRuntime) {
      await _observeProtectionWithoutRuntime();
    }
    if (_observesPendingRelease) await _observePendingRelease();
    await _checkTunnelHealth();
    if (isInitialized) unawaited(_serveLaunchRequest());
    _keepRecovering();
  }

  bool get _watchesTunnelReturn =>
      PlatformFeatures.isLinux &&
      isInitialized &&
      !_disposed &&
      !_isSigningOut &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy &&
      !runtimeOwnedByAnotherUser &&
      (vpnStatus == VpnStatus.blocked ||
          vpnStatus == VpnStatus.error ||
          connectionPreparedElsewhere);

  bool get _observesPendingRelease =>
      !_disposed &&
      PlatformFeatures.isLinux &&
      (protectionReleasePending || _pendingResolverShown) &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy;

  /// Linux: nothing announces that fuzevpnd finally removed the table of a
  /// released protection, or restored the DNS settings. While either is
  /// shown, the status is read again on each pass; once it says something
  /// else, the whole state is observed again, which clears the message.
  Future<void> _observePendingRelease() async {
    if (!_observesPendingRelease) return;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      final status = await _readNativeState<NetworkProtectionStatus>(
        _wireguard.networkProtectionStatus(),
      );
      if (status != null &&
          (protectionReleasePending && !status.releasePending ||
              _pendingResolverShown &&
                  (status.releasePending || !status.resolverPending)) &&
          _isCurrentConnectionGeneration(generation) &&
          !isConnectionBusy) {
        await _loadTunnelState(
          observationOnly: true,
          expectedGeneration: generation,
        );
      }
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
  }

  bool get _observesProtectionWithoutRuntime =>
      !_disposed &&
      isInitialized &&
      _retainedProtectionRuntimeAbsent &&
      !runtimeOwnedByAnotherUser &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy;

  /// While no runtime process exists under a persisted protection, nothing
  /// publishes a change: the state is read again, passively, so that the
  /// window follows the service once Windows starts it. No call made here
  /// starts a runtime. The automatic reconnect that waited for one is
  /// scheduled as soon as a runtime answers under the same protection.
  Future<void> _observeProtectionWithoutRuntime() async {
    if (!_observesProtectionWithoutRuntime) return;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      await _loadTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
      );
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    if (!_isCurrentConnectionGeneration(generation) ||
        isConnectionBusy ||
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (_retainedProtectionProtocol == null) {
      // The protection is gone as well: the saved session, left unverified
      // under it, can be validated now.
      _scheduleSavedSessionVerificationRetry();
      return;
    }
    _scheduleAutomaticReconnect();
  }

  Future<void> _checkTunnelHealth() async {
    if (_disposed) return;
    if (runtimeOwnedByAnotherUser) {
      if (_tunnelHealthCheckInProgress || isConnectionBusy) return;
      _tunnelHealthCheckInProgress = true;
      try {
        // Ownership can be released from the other desktop. Refresh the
        // read-only snapshot so this window does not remain disabled forever.
        await _loadTunnelState();
      } finally {
        _tunnelHealthCheckInProgress = false;
      }
      return;
    }
    final protocol = activeProtocol;
    if (_tunnelHealthCheckInProgress ||
        isConnectionBusy ||
        (vpnStatus != VpnStatus.connected && !_tunnelHealthUnconfirmed) ||
        protocol == null) {
      _consecutiveDisconnectedChecks = 0;
      return;
    }
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    final revision = _tunnelRevision;
    try {
      final connected = await _isTunnelStillConnected(protocol);
      if (revision != _tunnelRevision ||
          !_isCurrentConnectionGeneration(generation) ||
          isConnectionBusy ||
          (vpnStatus != VpnStatus.connected && !_tunnelHealthUnconfirmed) ||
          activeProtocol != protocol) {
        _consecutiveDisconnectedChecks = 0;
        return;
      }
      if (connected) {
        _consecutiveDisconnectedChecks = 0;
        _consecutiveHealthFailures = 0;
        if (_tunnelHealthUnconfirmed) {
          _tunnelHealthUnconfirmed = false;
          _disconnectUnconfirmed = false;
          _transitionConnection(null, VpnStatus.connected);
          errorMessage = null;
          notifyListeners();
        }
        if (tunnelTransportUnknown) unawaited(_readTunnelTransport());
        // A long stealth connection renews its entries through the tunnel
        // once they are due, before the API may be out of reach.
        _renewStealthEntriesIfDue();
        return;
      }
      _consecutiveHealthFailures = 0;
      _consecutiveDisconnectedChecks++;
      if (_consecutiveDisconnectedChecks < 2) return;
      _consecutiveDisconnectedChecks = 0;
      final lost = _shownTunnel;
      final service = await _readTunnelInPlace();
      if (revision != _tunnelRevision ||
          !_isCurrentConnectionGeneration(generation)) {
        return;
      }
      _tunnelHealthUnconfirmed = false;
      _disconnectUnconfirmed = false;
      if (PlatformFeatures.isLinux) {
        // A tunnel loss can be silent until the service recovers it.
        _api.resetConnections();
        if (lost != null) _noteTunnelLost(lost);
      } else if (automaticReconnectEnabled && profile != null) {
        _automaticReconnectIntent = protocol;
        _reconnectThroughStealth =
            protocol == VpnProtocol.wireGuard && _stealthActive;
        _reconnectThroughAmneziaWg =
            protocol == VpnProtocol.wireGuard && _amneziaWgActive;
        _automaticReconnectAttempts = 0;
        // A fresh tunnel drop opens a new episode.
        _connectivityCycleRestarts = 0;
        _ignoreConnectivityEventsUntil = _elapsed();
      }
      final retainedProtection = await _restoreRetainedNetworkProtection(
        expectedGeneration: generation,
        message: _interruptedUnderKillSwitch,
      );
      if (!_isCurrentConnectionGeneration(generation)) return;
      if (retainedProtection) {
        if (PlatformFeatures.isLinux && !runtimeOwnedByAnotherUser) {
          errorMessage = _lastServiceStateMessage = _withoutTunnelMessage(
            service,
          );
        }
        notifyListeners();
        return;
      }
      if (VpnProtocol.values.any(
        (protocol) => _nativeProtectionPresence[protocol] == null,
      )) {
        // Losing the tunnel does not confirm that its protection is gone.
        // Keep a stop action and retry before scheduling any reconnection.
        _disconnectUnconfirmed = true;
        _tunnelHealthUnconfirmed = true;
        _transitionConnection(null, VpnStatus.error);
        tunnelLocationId = null;
        connectedAt = null;
        errorMessage =
            'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
        notifyListeners();
        return;
      }
      if (_transitionConnection(null, VpnStatus.disconnected)) {
        activeProtocol = null;
        _retainedProtectionProtocol = null;
        tunnelLocationId = null;
        connectedAt = null;
        errorMessage = PlatformFeatures.isLinux && _userStoppedVpn
            ? null
            : _interruptedMessage;
        _forgetUnusedOptions();
        // The protection is gone, but maybe not its table yet.
        _holdPendingRelease();
        notifyListeners();
      }
    } catch (error) {
      // Failure to observe the tunnel does not prove it is down. Bound the
      // time for which the UI may retain its last verified connected status.
      if (revision == _tunnelRevision &&
          _isCurrentConnectionGeneration(generation) &&
          !isConnectionBusy &&
          activeProtocol == protocol &&
          (vpnStatus == VpnStatus.connected || _tunnelHealthUnconfirmed)) {
        _consecutiveDisconnectedChecks = 0;
        _consecutiveHealthFailures++;
        if (_consecutiveHealthFailures >= 3) {
          if (_consecutiveHealthFailures == 3) {
            _emitDiagnosticFailure(
              'runtime_status_unavailable',
              operation: 'probe',
              stage: 'network_check',
            );
          }
          _tunnelHealthUnconfirmed = true;
          _disconnectUnconfirmed = true;
          _transitionConnection(null, VpnStatus.error);
          if (PlatformFeatures.isLinux) deviceEnrollmentIssue = null;
          // Linux: a stopped fuzevpnd is named, with its remedy.
          errorMessage =
              (error is PlatformException
                  ? _linuxServiceMessage(error.code)
                  : null) ??
              'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
          notifyListeners();
        }
      }
    } finally {
      _tunnelHealthCheckInProgress = false;
      if (revision == _tunnelRevision &&
          _isCurrentConnectionGeneration(generation) &&
          vpnStatus != VpnStatus.connected &&
          !_tunnelHealthUnconfirmed) {
        _scheduleAutomaticReconnect();
      }
    }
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
        epoch: _migrationEpoch,
        migration: locationMigration,
        source: tunnelLocation ?? realDeviceLocation,
        stealth: stealthActive,
        amneziaWg: amneziaWgActive,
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
        change.epoch == _migrationEpoch &&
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

  Future<void> _confirmPreparedLocationChange(int operationId) async {
    final prepared = pendingTargetLocation;
    if (prepared == null) return;
    final previousChoice = _protocolReadPending ? null : protocolPreference;
    if (_connectionPreferencesPending || _sharedConnectionPreferences) {
      await _readConnectionPreferences(
        syncShared: _sharedConnectionPreferences,
      );
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (_shouldRetryOpenVpnAvailability) {
      await _loadOpenVpnRuntime();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final sourceProtocol = activeProtocol;
    final stillCurrent =
        isPreparedTargetCurrent(prepared) &&
        (previousChoice == null || previousChoice == protocolPreference);
    final target = locations
        .where((item) => item.id == prepared.id)
        .firstOrNull;
    final targetProtocol =
        target == null || !stillCurrent || _connectionPreferencesPending
        ? null
        : _protocolForLocation(target);
    // Before the current tunnel is touched: without an account nothing can
    // follow it, and a stale copy of the device would choose the wrong way to
    // move it.
    final token = target == null || targetProtocol == null || profile == null
        ? null
        : await _safe(_accessToken());
    final signedIn = target == null || targetProtocol == null || token != null;
    if (!_acceptConnectionOperation(operationId)) return;
    var verified =
        target == null ||
        token == null ||
        (!_isUnconfirmed(token) &&
            await _verifyDevice(
              always: _tiedToItsCity(target.id),
              operationId: operationId,
            ));
    if (!_acceptConnectionOperation(operationId)) return;
    final change = _preparedChange;
    change?.deviceId = currentDeviceId;
    String? saveError;
    DeviceEnrollmentIssue? held;
    if (target != null &&
        targetProtocol != null &&
        signedIn &&
        verified &&
        change != null &&
        PlatformFeatures.isLinux) {
      if (sourceProtocol != null) {
        verified = await _findFormerCity(change, operationId);
        if (!_acceptConnectionOperation(operationId)) return;
        change.deviceId = currentDeviceId;
        if (verified) held = _heldChange(target, targetProtocol);
      }
      if (verified && held == null) {
        saveError = await _saveConfirmedChoice(change, target, operationId);
        if (!_acceptConnectionOperation(operationId)) return;
      }
    }
    if (target == null ||
        targetProtocol == null ||
        !signedIn ||
        !verified ||
        held != null ||
        saveError != null) {
      if (sourceProtocol != null) {
        _transitionConnection(operationId, VpnStatus.connected);
      } else if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
      )) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      if (!_acceptConnectionOperation(operationId)) return;
      if (held != null) deviceEnrollmentIssue = held;
      errorMessage = held != null
          ? null
          : saveError ??
                (!signedIn
                    ? 'Connectez-vous à votre compte avant de vous connecter.'
                    : !verified
                    ? _deviceUnverifiedMessage
                    : _connectionPreferencesPending
                    ? _connectionPreferenceError
                    : !stillCurrent
                    ? 'Le changement de serveur n’a pas pu être effectué.'
                    : target == null
                    ? _serverUnavailableMessage
                    : _openVpnRefusalFor(target) ?? _serverIncompatibleMessage);
      if (identical(pendingTargetLocation, prepared)) {
        pendingTargetLocation = null;
      }
      if (change != null) await _endServerChange(change, operationId);
      notifyListeners();
      return;
    }
    _cancelAutomaticReconnect();
    pendingTargetLocation = target;
    // Once the device left the account, nothing is left to move: this
    // computer is added again in the chosen city.
    if ((targetProtocol == VpnProtocol.openVpn && !_deviceRemoved) ||
        _hasAmneziaWgProfile ||
        (_needsAmneziaWg(target) && currentDeviceId != null)) {
      await _startPreparedLocationMigration(
        operationId: operationId,
        reconnectProtocol: sourceProtocol,
        destinationProtocol: targetProtocol,
      );
      if (change != null) await _endServerChange(change, operationId);
      return;
    }

    // Without an asynchronous certificate migration, stop the active tunnel,
    // select the destination, then reuse the existing registration flow so
    // the same logical device reconnects on the chosen node.
    String? cause;
    try {
      if (sourceProtocol != null &&
          !await _suspendForLocationChange(
            sourceProtocol,
            operationId: operationId,
            expectedTarget: target,
            expectedProtocol: targetProtocol,
          )) {
        if (change != null) await _endServerChange(change, operationId);
        return;
      }
      final result = change?.replaced != null
          ? LocationChangePreparation.selectedLocally
          : await _selectLocation(target, operationId: operationId);
      if (result != LocationChangePreparation.selectedLocally) {
        cause = result == LocationChangePreparation.noLongerPublished
            ? _serverUnavailableMessage
            : experienceSettingsError;
        throw StateError('La destination n’a pas pu être enregistrée.');
      }
      pendingTargetLocation = null;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        forcedProtocol: protocolPreference == VpnProtocolPreference.automatic
            ? null
            : targetProtocol,
        operationId: operationId,
      );
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _showFailedChange(sourceProtocol, operationId, cause);
      notifyListeners();
    }
    if (change != null) await _endServerChange(change, operationId);
  }

  /// The native truth after a change that failed on this computer, with what
  /// failed: nobody asked for a disconnection.
  Future<void> _showFailedChange(
    VpnProtocol? sourceProtocol,
    int? operationId,
    String? cause,
  ) async {
    await _restoreNetworkStateAfterFailedDisconnect(
      sourceProtocol,
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId) ||
        runtimeOwnedByAnotherUser ||
        _disconnectUnconfirmed) {
      return;
    }
    errorMessage = _besidePartialProtection(
      cause ?? 'Le changement de serveur n’a pas pu être effectué.',
    );
  }

  Future<bool> _suspendForLocationChange(
    VpnProtocol protocol, {
    int? operationId,
    Location? expectedTarget,
    VpnProtocol? expectedProtocol,
  }) async {
    // Both preparation and logging await other components. Do not stop a
    // working tunnel if the confirmed destination changed in the meantime.
    void verifyDestination() {
      if (!_acceptConnectionOperation(operationId)) {
        throw StateError('Opération annulée.');
      }
      if (expectedTarget == null) return;
      final current = locations
          .where((item) => item.id == expectedTarget.id)
          .firstOrNull;
      if (current == null ||
          !isPreparedTargetCurrent(expectedTarget) ||
          _protocolForLocation(current) != expectedProtocol) {
        throw StateError('La destination a changé.');
      }
    }

    verifyDestination();
    if (killSwitchEnabled || _serviceHoldsOptions) {
      // Suspend under the source owner's prepared policy. The destination
      // prepares its own policy before enrollment, transferring it natively.
      final city = tunnelLocationId;
      final since = connectedAt;
      if (!await _prepareConnectionNetworkProtection(
        protocol,
        operationId: operationId,
        suspends: true,
      )) {
        // The service refused before it touched the tunnel.
        if (_acceptConnectionOperation(operationId) &&
            await _safe(_isTunnelStillConnected(protocol)) == true &&
            _acceptConnectionOperation(operationId)) {
          await _showFailedChange(protocol, operationId, null);
          if (_acceptConnectionOperation(operationId) &&
              activeProtocol == protocol) {
            tunnelLocationId = city;
            connectedAt = since;
          }
        }
        return false;
      }
      if (protocol == VpnProtocol.wireGuard) {
        verifyDestination();
        await _wireguard.suspendForMigration();
      } else {
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'migration_tunnel_suspend_started',
        );
        verifyDestination();
        await _openVpn.suspendForMigration();
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'migration_tunnel_suspend_succeeded',
        );
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (await _isTunnelStillConnected(protocol)) {
      throw StateError('Le tunnel est toujours actif.');
    }
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _preparedChange?.suspended = true;
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return true;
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

  /// After a prepared migration failed: a source tunnel that was not
  /// suspended is still recorded, and the native truth is shown instead of
  /// the passing state, as on the WireGuard path of a location change.
  Future<void> _restoreUnsuspendedTunnel(
    VpnProtocol? reconnectProtocol,
    int? operationId,
  ) async {
    if (activeProtocol == null || !_acceptConnectionOperation(operationId)) {
      return;
    }
    await _showFailedChange(
      reconnectProtocol ?? activeProtocol,
      operationId,
      locationMigrationError,
    );
  }

  /// [suspends] is the tunnel to stop, when it is not one of the protocol to
  /// reconnect with.
  Future<void> _startPreparedLocationMigration({
    bool connectWhenReady = false,
    int? operationId,
    VpnProtocol? reconnectProtocol,
    VpnProtocol? destinationProtocol,
    VpnProtocol? suspends,
  }) async {
    final target = pendingTargetLocation;
    final selectionAtStart = _savedLocationId;
    final sessionEpoch = _sessionEpoch;
    final epoch = _migrationEpoch;
    final activeProfile = profile;
    final deviceId = currentDeviceId;
    bool currentDevice() =>
        _isCurrentSession(sessionEpoch, activeProfile?.userId) &&
        currentDeviceId == deviceId &&
        epoch == _migrationEpoch;
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId) || !currentDevice()) return;
    if (target == null ||
        token == null ||
        activeProfile == null ||
        deviceId == null ||
        isLocationMigrationActive ||
        (destinationProtocol != null &&
            _preparedChange?.suspended != true &&
            !isPreparedTargetCurrent(target))) {
      final reason = isLocationMigrationActive
          ? 'Un changement de serveur est déjà en cours.'
          : deviceId == null
          ? 'Impossible de vérifier cet appareil pour le moment.'
          : token == null || activeProfile == null
          ? _preferenceReadError
          : 'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
      if (!isLocationMigrationActive) {
        locationMigrationError = reason;
        pendingTargetLocation = null;
      }
      if (activeProtocol != null) {
        _transitionConnection(operationId, VpnStatus.connected);
        errorMessage = reason;
      } else if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: reason,
      )) {
        if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
          return;
        }
        errorMessage = reason;
      }
      notifyListeners();
      return;
    }

    locationMigrationError = null;
    locationMigrationMessage = 'Changement de serveur…';
    try {
      _requireConfirmed(token);
      final inPlace = suspends ?? reconnectProtocol;
      if (inPlace != null) {
        if (!await _suspendForLocationChange(
          inPlace,
          operationId: operationId,
          expectedTarget: destinationProtocol == null || _preparedChange == null
              ? null
              : target,
          expectedProtocol: destinationProtocol,
        )) {
          if (_acceptConnectionOperation(operationId)) {
            locationMigrationMessage = null;
            pendingTargetLocation = null;
          }
          return;
        }
      }
      if (!_acceptConnectionOperation(operationId) || !currentDevice()) return;
      notifyListeners();
      _invalidateDeviceSnapshots();
      // Only the atomic migration route can move a shared device.
      final tunnelAtRequest = tunnelRevision;
      Future<void> validateMove() async {
        if (!await _deviceBindingUnchanged(deviceId)) {
          throw StateError('Le rattachement de cet appareil a changé.');
        }
        await DaemonChannel.validateStopGeneration();
        if (!_acceptConnectionOperation(operationId) ||
            !currentDevice() ||
            tunnelAtRequest != tunnelRevision) {
          throw PlatformException(code: 'operation_cancelled');
        }
      }

      await validateMove();
      if (_releasesAmneziaWg(target, operationId)) {
        if (!await _leaveCity(
          target,
          token: token,
          validate: validateMove,
          protocol:
              destinationProtocol ??
              reconnectProtocol ??
              (connectWhenReady ? VpnProtocol.openVpn : null),
          operationId: operationId,
        )) {
          await _endMoveAttempt(operationId);
          return;
        }
        await validateMove();
      }
      final placed = await _placeDevice(
        target,
        () => ApiClient.withDeviceMutationGuard(
          validateMove,
          () => _api.startLocationMigration(
            token: token,
            deviceId: deviceId,
            locationId: target.id,
          ),
        ),
        current: () =>
            _acceptConnectionOperation(operationId) &&
            currentDevice() &&
            tunnelAtRequest == tunnelRevision,
      );
      if (placed == null) {
        throw PlatformException(code: _cancelledOperationCode);
      }
      // The city stays in doubt until the end of the move reads it.
      final migration = placed.answer;
      // Stop cancels the local connection, but cannot undo a remote move
      // already accepted by the API. Track it for this account and device.
      if (!currentDevice()) return;
      if (migration.deviceId != deviceId ||
          migration.targetLocationId != target.id) {
        throw const ApiException(
          statusCode: 502,
          errorCode: 'invalid_migration_response',
        );
      }
      final marker = StoredLocationMigration(
        migrationId: migration.migrationId,
        deviceId: deviceId,
        targetLocationId: target.id,
        userId: activeProfile.userId,
        selectionAtStart: selectionAtStart,
      );
      _trackLocationMigration(marker);
      if (_acceptConnectionOperation(operationId) &&
          tunnelRevision == tunnelAtRequest) {
        _requestMigrationReconnect(
          destinationProtocol ??
              reconnectProtocol ??
              (connectWhenReady ? VpnProtocol.openVpn : null),
        );
      }
      try {
        await _store.saveLocationMigration(marker);
      } catch (_) {
        if (!currentDevice()) return;
        _migrationSaveWarning =
            'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
      }
      if (!currentDevice()) return;
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId) || !currentDevice()) return;
      if (error.statusCode == HttpStatus.notFound &&
          error.observedHttpStatus == HttpStatus.notFound &&
          error.errorCode == 'not_found') {
        if (await _currentDeviceRemoved(operationId)) {
          // The user agreed to this city: the computer is added again there.
          if (selectedLocation?.id != target.id) {
            await _selectLocation(target, operationId: operationId);
          }
          await _restoreRetainedNetworkProtection(operationId: operationId);
          notifyListeners();
          return;
        }
        if (!_acceptConnectionOperation(operationId) || !currentDevice()) {
          return;
        }
      }
      await _handleLocationMigrationError(
        error,
        token: token,
        stillCurrent: () =>
            _acceptConnectionOperation(operationId) && currentDevice(),
      );
      await _restoreUnsuspendedTunnel(
        suspends ?? reconnectProtocol,
        operationId,
      );
    } catch (error) {
      if (!_acceptConnectionOperation(operationId) || !currentDevice()) return;
      final connectivity = await _classifyApiFailure(
        error,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId) || !currentDevice()) return;
      locationMigrationError =
          _connectivityMessage(connectivity) ??
          'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
      locationMigrationMessage = null;
      if (_trackedMigration == null) pendingTargetLocation = null;
      await _restoreUnsuspendedTunnel(
        suspends ?? reconnectProtocol,
        operationId,
      );
      notifyListeners();
    }
    await _endMoveAttempt(operationId);
  }

  /// A move that left no tunnel ends under the protection still in place.
  Future<void> _endMoveAttempt(int? operationId) async {
    if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message:
            locationMigrationError ??
            (isLocationMigrationActive ? _moveContinuesUnderKillSwitch : null),
      );
      if (!retained &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      notifyListeners();
    }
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

  Future<bool> _isTunnelStillConnected(VpnProtocol protocol) =>
      protocol == VpnProtocol.openVpn
      ? _openVpn.isConnected()
      : _wireguard.isConnected();

  void _requestMigrationReconnect(VpnProtocol? protocol) {
    _migrationStopGeneration = DaemonChannel.currentStopGeneration;
    _migrationPrepared = DaemonChannel.currentStopGenerationPrepared;
    _migrationReconnectProtocol = protocol;
  }

  void _trackLocationMigration(StoredLocationMigration marker) {
    _trackedMigration = marker;
    _migrationSaveWarning = null;
    _migrationConflictLocationId = null;
    _keepNewerSelection = false;
    _migrationReconnectProtocol = null;
    _migrationStopGeneration = null;
    var remaining = marker.retryNotBefore?.difference(_now());
    // Never longer than announced: the clock may have been set back since.
    final announced = marker.retryDelay;
    if (remaining != null && announced != null && remaining > announced) {
      remaining = announced;
    }
    _migrationRetryDeadline = remaining != null && remaining > Duration.zero
        ? _elapsed() + remaining
        : null;
    _restartMigrationPollingWindow();
  }

  void _restartMigrationPollingWindow() {
    if (_migrationPaused) locationMigrationMessage = null;
    _migrationPaused = false;
    _migrationPollDeadline = _elapsed() + const Duration(minutes: 2);
  }

  Future<void> _resumeStoredLocationMigration({
    int? operationId,
    StoredLocationMigration? stored,
    String? requestedLocationId,
    VpnProtocol requestedProtocol = VpnProtocol.openVpn,
  }) async {
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    final epoch = _migrationEpoch;
    if (userId == null || currentDeviceId == null) return;
    final tracked = _trackedMigration;
    if (stored == null &&
        tracked != null &&
        tracked.userId == userId &&
        tracked.deviceId == currentDeviceId) {
      // Reopening the window must not reset a newer selection or the
      // cancellation of a delayed reconnect, even before the first GET.
      await pollLocationMigrationNow();
      return;
    }
    final marker =
        stored ??
        await _safe<StoredLocationMigration?>(_store.locationMigration());
    if (!_isCurrentSession(sessionEpoch, userId) ||
        epoch != _migrationEpoch ||
        marker == null ||
        marker.userId != userId ||
        marker.deviceId != currentDeviceId ||
        isLocationMigrationActive ||
        (operationId != null && !_acceptConnectionOperation(operationId))) {
      return;
    }
    // A user command may overtake a scheduled retry of this same GET.
    // Ignore its older reply and use exactly the marker that was checked.
    _cancelLocationMigrationPolling();
    final choiceIsNewer =
        _keepNewerSelection &&
        _trackedMigration?.migrationId == marker.migrationId;
    _trackLocationMigration(marker);
    // At startup a legacy marker cannot establish whether a saved choice
    // predates the move. Keep a differing choice and require a fresh click.
    final saved = _savedLocationId;
    _keepNewerSelection =
        _locationReadPending ||
        (saved != null &&
            saved != marker.targetLocationId &&
            saved != marker.selectionAtStart);
    if (PlatformFeatures.isLinux ||
        _keepNewerSelection ||
        (marker.selectionAtStart == null && saved != marker.targetLocationId)) {
      // On Linux the end of the move, not the launch, says what comes next.
      _cancelLaunchIntent();
    }
    locationMigration = null;
    pendingTargetLocation = locations
        .where((item) => item.id == marker.targetLocationId)
        .firstOrNull;
    if (requestedLocationId != null) {
      // The choice the move started from is still saved until it ends: only
      // another one, or one recognised as newer before, replaces the move.
      if (choiceIsNewer || requestedLocationId != marker.selectionAtStart) {
        _migrationSelectionChanged(requestedLocationId);
      }
      if (!_keepNewerSelection) _requestMigrationReconnect(requestedProtocol);
    }
    await _pollLocationMigration(operationId: operationId);
  }

  Future<void> _acceptLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    if (_disposed || _isSigningOut || currentDeviceId != migration.deviceId) {
      return;
    }
    final stopped =
        operationId != null && !_acceptConnectionOperation(operationId);
    if (stopped) _migrationReconnectProtocol = null;
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    _invalidateDeviceSnapshots();
    locationMigration = migration;
    pendingTargetLocation =
        locations
            .where((item) => item.id == migration.targetLocationId)
            .firstOrNull ??
        pendingTargetLocation;
    locationMigrationError = _migrationSaveWarning;
    switch (migration.status) {
      case LocationMigrationStatus.draining:
      case LocationMigrationStatus.activating:
        _setLocationMigrationProgress(migration);
        _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
        break;
      case LocationMigrationStatus.ready:
        if (stopped) {
          // Do not wait on our own invalidated command. Finish once it exits.
          _scheduleLocationMigrationPoll(1);
        } else {
          await _finishLocationMigration(migration, operationId: operationId);
        }
        break;
      case LocationMigrationStatus.blocked:
        _cancelLocationMigrationPolling();
        _migrationReconnectProtocol = null;
        _showProtectionLeftByMove();
        locationMigrationMessage = null;
        locationMigrationError =
            'Le changement de serveur nécessite une intervention. Réessayez plus tard ou contactez l’assistance.';
        break;
    }
    if (_isCurrentSession(sessionEpoch, userId)) notifyListeners();
  }

  void _setLocationMigrationProgress(LocationMigration migration) {
    final draining = migration.status == LocationMigrationStatus.draining;
    final id = draining
        ? migration.sourceLocationId
        : migration.targetLocationId;
    final name = locations
        .where((item) => item.id == id)
        .firstOrNull
        ?.displayName;
    if (name == null || name.trim().isEmpty) {
      locationMigrationMessage = 'Le changement de serveur est en cours.';
      return;
    }
    _migrationMessageTemplate = draining
        ? 'Retrait de l’accès à {location}…'
        : 'Activation sur {location}…';
    _migrationMessageLocation = name;
  }

  void _scheduleLocationMigrationPoll(int seconds) {
    _migrationTimer?.cancel();
    _migrationTimer = null;
    final now = _elapsed();
    final deadline = _migrationPollDeadline ??=
        now + const Duration(minutes: 2);
    final requested = Duration(seconds: seconds < 1 ? 1 : seconds);
    final remaining = (_migrationRetryDeadline ?? now) - now;
    final wait = remaining > requested ? remaining : requested;
    if (now + wait > deadline) {
      _pauseLocationMigration();
      return;
    }
    final epoch = _migrationEpoch;
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    _migrationTimer = Timer(wait, () {
      if (epoch == _migrationEpoch && _isCurrentSession(sessionEpoch, userId)) {
        unawaited(_pollLocationMigration());
      }
    });
  }

  void _pauseLocationMigration() {
    _migrationTimer?.cancel();
    _migrationTimer = null;
    _migrationPaused = true;
    locationMigrationMessage =
        'Le suivi du changement de serveur est en pause.';
    final until = _migrationRetryDeadline;
    if (until != null && until > _elapsed()) {
      // Re-enable the button at the deadline without issuing another GET.
      _migrationTimer = Timer(until - _elapsed(), () {
        if (!_disposed) notifyListeners();
      });
    }
    notifyListeners();
  }

  Future<void> _pollLocationMigration({int? operationId}) async {
    if (isPollingLocationMigration) return;
    if (migrationRetryPending) {
      locationMigrationError ??=
          'La progression du changement de serveur est momentanément indisponible.';
      _scheduleLocationMigrationPoll(1);
      return;
    }
    _migrationRetryDeadline = null;
    final migration = locationMigration;
    final marker = _trackedMigration;
    final deviceId = migration?.deviceId ?? marker?.deviceId;
    final migrationId = migration?.migrationId ?? marker?.migrationId;
    final targetId = migration?.targetLocationId ?? marker?.targetLocationId;
    final epoch = _migrationEpoch;
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    bool current() =>
        epoch == _migrationEpoch &&
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        identical(locationMigration, migration);
    if (deviceId == null ||
        migrationId == null ||
        userId == null ||
        (marker != null && marker.userId != userId) ||
        !current()) {
      return;
    }
    _migrationTimer?.cancel();
    isPollingLocationMigration = true;
    notifyListeners();
    String? token;
    try {
      token = await _safe<String?>(_accessToken());
      if (!current()) return;
      if (token == null) {
        locationMigrationError =
            'La progression du changement de serveur est momentanément indisponible.';
        _scheduleLocationMigrationPoll(2);
        return;
      }
      if (migration?.status == LocationMigrationStatus.ready) {
        await _finishLocationMigration(migration!, operationId: operationId);
        return;
      }
      _requireConfirmed(token);
      final update = await _api.getLocationMigration(
        token: token,
        deviceId: deviceId,
        migrationId: migrationId,
      );
      if (!current()) return;
      if (update.deviceId != deviceId ||
          update.migrationId != migrationId ||
          update.targetLocationId != targetId) {
        throw const ApiException(
          statusCode: 502,
          errorCode: 'invalid_migration_response',
        );
      }
      await _acceptLocationMigration(update, operationId: operationId);
    } on ApiException catch (error) {
      if (!current()) return;
      await _handleLocationMigrationError(
        error,
        token: token,
        keepResumeMarker: true,
        stillCurrent: current,
      );
    } catch (_) {
      if (!current()) return;
      locationMigrationError =
          'La progression du changement de serveur est momentanément indisponible.';
      _scheduleLocationMigrationPoll(2);
    } finally {
      if (epoch == _migrationEpoch && _isCurrentSession(sessionEpoch, userId)) {
        isPollingLocationMigration = false;
        notifyListeners();
      }
    }
  }

  /// The CLI writes its choice before it connects, so even a failed attempt
  /// can supersede this move without a corresponding tunnel event.
  Future<bool> _saveMigrationSelection(
    String id,
    bool Function() current,
  ) async {
    if (_keepNewerSelection) return false;
    if (!_sharedConnectionPreferences) {
      await _store.saveSelectedLocation(id);
      return true;
    }
    final marker = _trackedMigration;
    final revision = _connectionPreferencesRevision + 1;
    await _readConnectionPreferences(syncShared: true);
    if (!current() ||
        _connectionPreferencesRevision != revision ||
        _connectionPreferencesPending ||
        _keepNewerSelection) {
      return false;
    }
    final saved = _savedLocationId;
    if (saved == id) return true;
    if (saved != marker?.selectionAtStart &&
        saved != marker?.targetLocationId) {
      return false;
    }
    try {
      if (await _store.compareAndSetSelectedLocation(saved, id)) {
        return current() && revision == _connectionPreferencesRevision;
      }
    } on PlatformException catch (error) {
      // Older daemons cannot guard a write against another client.
      if (error.code != 'not_implemented' && error.code != 'invalid_argument') {
        rethrow;
      }
      return false;
    }
    if (current()) await _readConnectionPreferences(syncShared: true);
    return false;
  }

  Future<void> _finishLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    final epoch = _migrationEpoch;
    if (operationId == null) {
      final running = _connectionCommand;
      if (running != null) await _safe<void>(running);
      if (!_isCurrentSession(sessionEpoch, userId) ||
          epoch != _migrationEpoch) {
        return;
      }
      if (isConnectionBusy) {
        _scheduleLocationMigrationPoll(2);
        return;
      }
      // Confirm the remote device independently of permission to control
      // a tunnel. A newer connection (including another login's) wins.
      if (runtimeOwnedByAnotherUser ||
          _runtimeVerificationPending ||
          activeProtocol != null) {
        _migrationReconnectProtocol = null;
      }
    }
    _migrationTimer?.cancel();
    _migrationTimer = null;
    bool tracking() =>
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == migration.deviceId &&
        epoch == _migrationEpoch &&
        identical(locationMigration, migration);
    bool stillCurrent() =>
        tracking() && _acceptConnectionOperation(operationId);
    bool conflict;
    try {
      final refresh = _devicesRefreshEpoch + 1;
      final mutation = _devicesMutationEpoch;
      await refreshDevices();
      if (!stillCurrent()) return;
      final confirmed = _currentDevice?.location;
      if (!devicesReachable ||
          confirmed == null ||
          refresh != _devicesRefreshEpoch ||
          mutation != _devicesMutationEpoch) {
        throw StateError('La destination ne peut pas être confirmée.');
      }
      // A completed operation can be older than a move by another client.
      // Give a lagging device snapshot one retry. Two matching observations
      // settle the actual location, never a request to connect there.
      conflict = confirmed.id != migration.targetLocationId;
      if (conflict && _migrationConflictLocationId != confirmed.id) {
        _migrationConflictLocationId = confirmed.id;
        throw StateError('La destination ne peut pas être confirmée.');
      }
      final target =
          locations.where((item) => item.id == confirmed.id).firstOrNull ??
          confirmed;
      final saved = await _saveMigrationSelection(target.id, stillCurrent);
      if (!stillCurrent()) return;
      if (!saved) _keepNewerSelection = true;
      if (mutation != _devicesMutationEpoch ||
          _currentDevice?.location?.id != confirmed.id) {
        throw StateError('La destination ne peut pas être confirmée.');
      }
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
      await _clearStealthCache();
      if (!stillCurrent()) return;
      _invalidateDeviceSnapshots();
      realDeviceLocation = target;
      if (!_keepNewerSelection) {
        selectedLocation = target;
        _connectionPreferencesRevision++;
        _savedLocationId = target.id;
        _suggestedLocationId = null;
        _connectionTargetLocation = target;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
    } catch (_) {
      if (!stillCurrent()) return;
      locationMigrationMessage = null;
      locationMigrationError =
          'Le serveur est prêt, mais sa confirmation locale a échoué. La reprise sera retentée automatiquement.';
      _scheduleLocationMigrationPoll(2);
      return;
    } finally {
      if (tracking() && !_acceptConnectionOperation(operationId)) {
        _migrationReconnectProtocol = null;
        _scheduleLocationMigrationPoll(1);
      }
    }
    final superseded = conflict || _keepNewerSelection;
    final reconnectProtocol = superseded ? null : _migrationReconnectProtocol;
    final generation = _migrationStopGeneration;
    final prepared = _migrationPrepared;
    _clearLocationMigrationState(reconnects: reconnectProtocol != null);
    if (superseded) {
      _cancelLaunchIntent();
      _showAbandonedMove();
      notifyListeners();
      return;
    }
    locationMigrationMessage = _moveDoneMessage;
    // Otherwise the connection that follows is announced with it.
    if (operationId != null || reconnectProtocol == null || profile == null) {
      notifyListeners();
    }
    if (reconnectProtocol == null || profile == null) return;
    if (operationId == null &&
        PlatformFeatures.isLinux &&
        _sharedTunnelService &&
        generation == null) {
      // An older daemon cannot prove that a stop did not occur while we
      // waited. Leave the move completed and let the user connect manually.
      locationMigrationError = locationMigrationMessage;
      _showProtectionLeftByMove();
      notifyListeners();
      return;
    }
    final completedEpoch = _migrationEpoch;
    final revision = tunnelRevision;
    final preference = _savedProtocol;
    Future<void> connect(int id) async {
      // Local cleanup and the new service command both yield. A CLI change
      // of protocol does not advance the daemon's connection generation.
      if (_sharedConnectionPreferences) {
        final next = _connectionPreferencesRevision + 1;
        await _readConnectionPreferences(syncShared: true);
        if (next != _connectionPreferencesRevision ||
            _connectionPreferencesPending ||
            _savedLocationId != migration.targetLocationId ||
            _savedProtocol != preference) {
          return;
        }
      }
      if (!_isCurrentSession(sessionEpoch, userId) ||
          _migrationEpoch != completedEpoch ||
          currentDeviceId != migration.deviceId ||
          runtimeOwnedByAnotherUser ||
          activeProtocol != null ||
          tunnelRevision != revision + (operationId == null ? 1 : 0) ||
          !DaemonChannel.resumeStopGeneration(generation, prepared: prepared)) {
        return;
      }
      vpnProtocol = reconnectProtocol;
      if (!_transitionConnection(id, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        skipLocationMigrationCheck: true,
        forcedProtocol:
            PlatformFeatures.isLinux &&
                protocolPreference == VpnProtocolPreference.automatic
            ? null
            : reconnectProtocol,
        operationId: id,
      );
    }

    if (operationId != null) {
      await connect(operationId);
    } else {
      await _runConnectionCommand(connect, initialState: vpnStatus);
      _showProtectionLeftByMove();
      if (!_disposed) notifyListeners();
    }
  }

  /// The move ended without leading where the user chose to go.
  void _showAbandonedMove() {
    locationMigrationError = _moveAbandonedMessage;
    if (incompleteProtectionNotice == null) {
      errorMessage = locationMigrationError;
    }
  }

  /// [stillCurrent] is the caller's own check (its connection command, or
  /// the migration it follows): the connectivity check below can take
  /// seconds, and a sign-out, another account or a newer migration meanwhile
  /// must not receive this failure, nor a poll scheduled for it.
  Future<void> _handleLocationMigrationError(
    ApiException error, {
    required String? token,
    bool keepResumeMarker = false,
    required bool Function() stillCurrent,
  }) async {
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    _traceControllerFailure('account', 'location_migration', error);
    // Offline or blocked: said as such, the rules below unchanged.
    final connectivity = _isApiTransportError(error)
        ? await _classifyApiFailure(error)
        : null;
    if (!_isCurrentSession(sessionEpoch, userId) || !stillCurrent()) return;
    final localMessage =
        _connectivityMessage(connectivity) ?? _localApiFailureMessage(error);
    // A refusal whose reason was lost does not end the move either.
    if (keepResumeMarker &&
        (error.unreadableBody ||
            error.statusCode == 408 ||
            error.statusCode == 429 ||
            error.statusCode >= 500)) {
      locationMigrationError =
          localMessage ??
          'La progression du changement de serveur est momentanément indisponible.';
      final seconds = error.retryAfterSeconds ?? 2;
      final marker = _trackedMigration;
      if (error.statusCode == 429 && seconds > 0 && marker != null) {
        final wait = Duration(seconds: seconds);
        _migrationRetryDeadline = _elapsed() + wait;
        final held = marker.withRetryNotBefore(_now().add(wait), wait);
        _trackedMigration = held;
        try {
          await _store.saveLocationMigration(held);
        } catch (_) {
          if (!stillCurrent()) return;
          _migrationSaveWarning =
              'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
        }
        if (!stillCurrent()) return;
      }
      _scheduleLocationMigrationPoll(seconds);
      notifyListeners();
      return;
    }
    if (PlatformFeatures.isLinux &&
        error.errorCode == 'device_location_locked' &&
        !_hasAmneziaWgProfile) {
      // An AmneziaWG profile that this window does not know may be the cause:
      // the next attempt then gives it back.
      await refreshDevices();
      if (!_isCurrentSession(sessionEpoch, userId) || !stillCurrent()) return;
    }
    _cancelLocationMigrationPolling();
    _emitDiagnosticError(
      _apiFailureDiagnostic(error, operation: 'refresh', stage: 'enrollment'),
    );
    if (localMessage != null) {
      locationMigrationError = localMessage;
      locationMigrationMessage = null;
      if (!keepResumeMarker) {
        locationMigration = null;
        pendingTargetLocation = null;
      }
      notifyListeners();
      return;
    }
    if (keepResumeMarker &&
        error.statusCode == HttpStatus.notFound &&
        error.observedHttpStatus == HttpStatus.notFound &&
        error.errorCode == 'not_found') {
      await _reconcileMissingLocationMigration();
      return;
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      locationMigrationError = capacityIssue.message;
      _refreshAfterCapacityRejection(capacityIssue, pendingTargetLocation);
    } else if (error.isUnauthorized) {
      // Linux: the change the user asked for goes on after the sign-in.
      if (await _expireRefusedSession(
        token,
        connectionRequest: PlatformFeatures.isLinux && !keepResumeMarker,
      )) {
        locationMigrationError =
            'Votre session a expiré. Connectez-vous de nouveau.';
      } else if (!_isCurrentSession(sessionEpoch, userId) || !stillCurrent()) {
        return;
      } else {
        locationMigrationError =
            'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';
      }
    } else {
      switch (error.errorCode) {
        case 'device_location_locked' when PlatformFeatures.isLinux:
          if (_hasAmneziaWgProfile) {
            locationMigrationError = _deviceLocationLockedMessage;
          } else {
            locationMigrationError = null;
            deviceEnrollmentIssue = _deviceLocationLockedIssue();
          }
          break;
        case 'device_location_locked':
          locationMigrationError = _deviceLocationLockedMessage;
          break;
        case 'location_migration_pending':
          locationMigrationError =
              'Un changement de serveur est déjà en cours pour cet appareil. Réessayez dans quelques minutes.';
          break;
        case 'location_migration_blocked':
        case 'target_ca_mismatch':
          locationMigrationError =
              'Le serveur cible ne peut pas être préparé pour le moment. Réessayez plus tard ou contactez l’assistance.';
          break;
        case 'target_unavailable':
        case 'openvpn_signer_unavailable':
          locationMigrationError =
              'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.';
          break;
        case 'invalid_location':
        case 'not_found':
        case 'location_migration_conflict':
          locationMigrationError = _moveAbandonedMessage;
          break;
        default:
          locationMigrationError =
              'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';
          break;
      }
    }
    locationMigrationMessage = null;
    if (!keepResumeMarker) {
      locationMigration = null;
      pendingTargetLocation = null;
    }
    notifyListeners();
  }

  Future<void> _reconcileMissingLocationMigration() async {
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    final migrationEpoch = _migrationEpoch;
    final migration = locationMigration;
    final deviceRefreshEpoch = _devicesRefreshEpoch + 1;
    final deviceMutationEpoch = _devicesMutationEpoch;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        migrationEpoch == _migrationEpoch &&
        currentDeviceId == deviceId &&
        identical(locationMigration, migration) &&
        deviceRefreshEpoch == _devicesRefreshEpoch &&
        deviceMutationEpoch == _devicesMutationEpoch;
    locationMigrationMessage = null;
    locationMigrationError = _moveAbandonedMessage;
    if (userId == null || deviceId == null) {
      notifyListeners();
      return;
    }
    await refreshDevices();
    if (!current()) return;
    final confirmedLocation = _currentDevice?.location;
    if (!devicesReachable || confirmedLocation == null) {
      notifyListeners();
      return;
    }
    try {
      if (_sharedConnectionPreferences && !_keepNewerSelection) {
        await _readConnectionPreferences(syncShared: true);
        if (!current()) return;
      }
      // On Linux a saved choice stays the user's: the next connection asks
      // for that city again. Without one, the device's own city becomes it.
      final chosen = _savedLocationId;
      final preserve =
          _keepNewerSelection ||
          (PlatformFeatures.isLinux &&
              (_locationReadPending ||
                  (chosen != null && chosen != confirmedLocation.id))) ||
          !await _saveMigrationSelection(confirmedLocation.id, current) ||
          _keepNewerSelection;
      if (!current()) return;
      if (preserve) _cancelLaunchIntent();
      await _store.clearLocationMigration();
      if (!current()) return;
      // As when a migration finishes: entries cached before it may reach
      // the source node, which this device's peer no longer matches.
      await _clearStealthCache();
      if (!current()) return;
      _clearLocationMigrationState();
      realDeviceLocation = confirmedLocation;
      if (preserve) {
        _showAbandonedMove();
      } else {
        selectedLocation = confirmedLocation;
        _connectionPreferencesRevision++;
        _savedLocationId = confirmedLocation.id;
        _suggestedLocationId = null;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
    } catch (_) {
      // Keep the resume state until both the device and durable cleanup are
      // confirmed. Reconciliation never releases protection or reconnects.
    }
    if (_isCurrentSession(sessionEpoch, userId)) notifyListeners();
  }

  void _cancelLocationMigrationPolling() {
    _migrationEpoch++;
    _migrationTimer?.cancel();
    _migrationTimer = null;
    isPollingLocationMigration = false;
  }

  void _clearLocationMigrationState({bool reconnects = false}) {
    _cancelLocationMigrationPolling();
    if (migrationShowsConnectionError ||
        (vpnStatus != VpnStatus.blocked &&
            _moveProgressMessages.contains(errorMessage))) {
      errorMessage = null;
    }
    locationMigration = null;
    pendingTargetLocation = null;
    locationMigrationMessage = null;
    locationMigrationError = null;
    _migrationReconnectProtocol = null;
    _migrationStopGeneration = null;
    _preparedChange = null;
    _trackedMigration = null;
    _migrationPaused = false;
    _migrationRetryDeadline = null;
    _migrationPollDeadline = null;
    _migrationSaveWarning = null;
    _migrationConflictLocationId = null;
    _keepNewerSelection = false;
    if (!reconnects) _showProtectionLeftByMove();
  }

  /// Used by the interface and tests to retry a persisted migration without
  /// creating a second migration request.
  Future<void> pollLocationMigrationNow() {
    if (migrationRetryPending) return Future<void>.value();
    if (_migrationPaused) _restartMigrationPollingWindow();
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
          _migrationReconnectProtocol = null;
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
    final area = protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn';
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
      if (protocol == VpnProtocol.wireGuard) {
        await _wireguard.prepareNetworkProtection();
      } else {
        await _openVpn.prepareNetworkProtection();
      }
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
      final reason = protocol == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage(error.code)
          : _openVpnPlatformErrorMessage(error.code);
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
    final connected = await _safe<bool>(
      protocol == VpnProtocol.wireGuard
          ? _wireguard.isConnected()
          : _openVpn.isConnected(),
    );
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
    final since = connectedAt;
    if (!_markNativeConnected(
      protocol,
      operationId: operationId,
      cached: true,
    )) {
      return false;
    }
    // The same tunnel: its duration goes on.
    if (since != null) connectedAt = since;
    return true;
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

  _OptionsInForce? get _heldOptions =>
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

  void _ignoreConnectivityEvents(Duration duration) {
    final candidate = _elapsed() + duration;
    if (candidate > _ignoreConnectivityEventsUntil) {
      _ignoreConnectivityEventsUntil = candidate;
    }
  }

  /// A choice made while nothing is connected nor protected is about the next
  /// connection: the former one no longer comes back.
  void _dropReconnectAfterProtocolChange() {
    if (PlatformFeatures.isLinux &&
        activeProtocol == null &&
        _retainedProtectionProtocol == null) {
      _cancelAutomaticReconnect();
    }
  }

  void _cancelAutomaticReconnect() {
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectIntent = null;
    _reconnectThroughStealth = false;
    _reconnectThroughAmneziaWg = false;
    _automaticReconnectAttempts = 0;
    _connectivityCycleRestarts = 0;
  }

  /// Read at scheduling time, outside the activation's zone. A service can
  /// advance its generation while its announcement is still in the queue.
  /// A failed read cannot establish continuity. An older service may reply
  /// successfully without providing a generation at all.
  Future<({String? generation})?> _scheduledReconnectState() async {
    try {
      return (generation: await DaemonChannel.readStopGeneration());
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  void _scheduleAutomaticReconnect({
    Duration? delay,
    Future<({String? generation})?>? scheduledState,
  }) {
    if (_disposed ||
        _disconnectUnconfirmed ||
        _isInstallingUpdate ||
        _isSigningOut ||
        // After an explicit stop, only the user connects again.
        _userStoppedVpn ||
        // An attempt would start the runtime that does not exist: the tunnel
        // monitor schedules it once a runtime answers.
        _retainedProtectionRuntimeAbsent ||
        runtimeOwnedByAnotherUser ||
        !automaticReconnectEnabled ||
        _automaticReconnectIntent == null ||
        (!PlatformFeatures.isLinux &&
            _automaticReconnectAttempts >= _reconnectDelays.length) ||
        _automaticReconnectTimer != null) {
      return;
    }
    final snapshot =
        scheduledState ??
        (PlatformFeatures.isLinux && _sharedTunnelService
            ? _scheduledReconnectState()
            : null);
    _automaticReconnectTimer = Timer(
      delay ?? _nextReconnectDelay,
      () => unawaited(
        PlatformFeatures.isLinux
            ? _recoverTunnel(snapshot)
            : _reconnectAfterWindowsEvent(),
      ),
    );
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

  Future<void> _recoverSavedSession({bool allowAutoConnect = true}) async {
    if (!canRetrySavedSessionVerification) return;
    // Under a retained protection the account is only verified: nothing
    // connects or migrates from it.
    final revision = _tunnelRevision;
    bool mayConnect() =>
        allowAutoConnect &&
        !_launchWasStopped &&
        revision == _tunnelRevision &&
        !(requiresExplicitDisconnect && vpnStatus != VpnStatus.connected);
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'saved_session_recovery', 'begin');
    final epoch = _sessionEpoch;
    _sessionRecoveryInProgress = true;
    notifyListeners();
    try {
      final token = await _readSavedSessionToken();
      if (_disposed || _isSigningOut || epoch != _sessionEpoch) return;
      if (_sessionStorageUnavailable) return;
      if (token == null) {
        _sessionValidationPending = false;
        _cancelSavedSessionVerificationRetry();
        return;
      }
      await _loadProfile(token);
      if (!_isCurrentSession(epoch, profile?.userId) ||
          profile == null ||
          savedSessionVerificationPending) {
        return;
      }
      final savedLocation = await _safe(_store.selectedLocation());
      if (!_isCurrentSession(epoch, profile?.userId)) return;
      await refreshLocations(savedLocation);
      await refreshDevices();
      if (!_isCurrentSession(epoch, profile?.userId)) return;
      if (mayConnect()) await _resumeStoredLocationMigration();
      if (!PlatformFeatures.isLinux &&
          _isCurrentSession(epoch, profile?.userId) &&
          mayConnect()) {
        await _connectOnLaunch();
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'saved_session_recovery',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      _sessionRecoveryInProgress = false;
      _scheduleSavedSessionVerificationRetry();
      unawaited(_serveLaunchRequest());
      _traceControllerPhase(
        'account',
        'saved_session_recovery',
        'finished',
        code: savedSessionVerificationPending
            ? 'verification_pending'
            : 'settled',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!_disposed) notifyListeners();
    }
  }

  /// Validates the saved account without login, native identity work, cached
  /// tunnel reconnection or a location migration. Only confirmed authentication
  /// rejection may remove the saved credential.
  Future<void> retrySavedSessionVerification() {
    _cancelLaunchIntent();
    _cancelSavedSessionVerificationRetry();
    _api.invalidateBootstrapCache();
    return _recoverSavedSession(allowAutoConnect: false);
  }

  Future<void> _handleWindowsConnectivityEvent(
    WindowsConnectivityEvent event,
  ) async {
    if (_disposed) return;
    if (event == WindowsConnectivityEvent.systemResumed) {
      // A resume never comes from this window's own command, and the
      // monotonic clock of the window stands still while the computer
      // sleeps: a window opened just before the suspend no longer applies.
      _ignoreConnectivityEventsUntil = _elapsed();
      final since = connectedAt;
      if (PlatformFeatures.isLinux && since != null) {
        // The time asleep belongs to the duration of a tunnel still there.
        connectedAt = since;
        notifyListeners();
      }
    }
    // The adapter being started fires these hints. A fresh API resolution
    // would queue behind that connect on the single privileged worker and
    // outlive its own timeout: the command refreshes it once it completes.
    if (_connectionCommand == null) {
      // A physical network change can leave stale keep-alive sockets even
      // when no tunnel was up. Do this before retrying session validation.
      if (PlatformFeatures.isLinux) {
        _api.resetConnections();
      } else {
        _api.invalidateBootstrapCache();
      }
    }
    unawaited(_resumeDiagnostics());
    if (_isInstallingUpdate) return;
    // After an explicit stop the saved session is still validated, but the
    // launch connection it could start is not.
    final revision = _tunnelRevision;
    // A silent tunnel gets another chance on the new network.
    _launch.forgetSilence();
    _recovery.silentSince = null;
    if (PlatformFeatures.isLinux && !isInitialized) {
      _networkReturnedDuringStartup = true;
    }
    await _recoverSavedSession(allowAutoConnect: !_userStoppedVpn);
    unawaited(_serveLaunchRequest());
    if (_disposed || _isSigningOut || runtimeOwnedByAnotherUser) return;
    if (PlatformFeatures.isLinux &&
        event == WindowsConnectivityEvent.networkAvailable &&
        _migrationPaused &&
        !migrationRetryPending &&
        !isConnectionBusy) {
      // The follow-up gave up without a network. The connection the user
      // asked for still waits for it.
      unawaited(pollLocationMigrationNow());
    }
    unawaited(_forgetOfflineMessage());
    _reloadUnreachableData();
    // A stop or replacement received during account recovery supersedes
    // this hint even when a new tunnel now appears connected.
    if (revision != _tunnelRevision ||
        !automaticReconnectEnabled ||
        (profile == null &&
            (_automaticReconnectIntent == null ||
                _retainedProtectionProtocol == null))) {
      return;
    }
    if (_elapsed() < _ignoreConnectivityEventsUntil) return;
    if (vpnStatus == VpnStatus.connected && activeProtocol != null) {
      _automaticReconnectIntent = activeProtocol;
      _reconnectThroughStealth = stealthActive;
      _reconnectThroughAmneziaWg = amneziaWgActive;
    }
    if (_automaticReconnectIntent == null ||
        _automaticReconnectInProgress ||
        isConnectionBusy ||
        // Nothing can be scheduled while no runtime exists: the hint must
        // not use up the restarts of the cycle that follows.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (event == WindowsConnectivityEvent.systemResumed) {
      _connectivityCycleRestarts = 0;
    } else if (_connectivityCycleRestarts >= _connectivityCycleRestartLimit) {
      // The cycle already restarted that many times in this episode: the
      // attempts left in it still run, then the retained state waits for
      // the user.
      return;
    } else {
      _connectivityCycleRestarts++;
    }
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectAttempts = 0;
    final delay = event == WindowsConnectivityEvent.systemResumed
        ? const Duration(seconds: 2)
        : const Duration(seconds: 3);
    _scheduleAutomaticReconnect(delay: delay);
  }

  /// The catalogue or the device list failed to load (offline, or the API
  /// out of reach): the network may be back, and nothing else would load
  /// them again, as both cards promise.
  void _reloadUnreachableData() {
    final mayReload =
        isInitialized &&
        !isConnectionBusy &&
        !_runtimeVerificationPending &&
        !_disconnectUnconfirmed &&
        // Never into a protection that keeps this window from the API.
        !(requiresExplicitDisconnect &&
            vpnStatus != VpnStatus.connected &&
            !_apiReachableUnderRetainedProtection);
    final stealthUnread =
        _stealthAvailability == null &&
        _protocolPreparation.failures.containsKey(
          VpnProtocolPreference.stealth,
        );
    if (mayReload) _forgetPreparationFailures();
    if (mayReload && apiReachable) _prepareProtocolsIfPossible();
    if (mayReload && (_stealthAvailabilityOutdated || stealthUnread)) {
      unawaited(refreshStealthAvailability());
    }
    if (mayReload && !apiReachable) {
      unawaited(() async {
        final epoch = _sessionEpoch;
        final saved = await _safe(_store.selectedLocation());
        if (_disposed || epoch != _sessionEpoch || apiReachable) return;
        await refreshLocations(saved);
      }());
    }
    final linux = PlatformFeatures.isLinux;
    if (mayReload &&
        (!devicesReachable ||
            (linux &&
                revokingDeviceId == null &&
                deviceErrorMessage == _offlineMessage)) &&
        profile != null &&
        !isLoadingDevices) {
      unawaited(refreshDevices());
    }
    if (mayReload && linux) {
      if (subscriptionErrorMessage == _offlineMessage) {
        unawaited(refreshSubscription());
      }
      if (dnsFilterErrorMessage == _offlineMessage) {
        unawaited(refreshDnsFilter());
      }
    }
  }

  /// Handles, in order, the tunnel changes announced while startup was
  /// loading the account and the catalogue: the state startup read may be
  /// stale by now, and nothing else would read it again (the tunnel
  /// monitor only follows a connection it shows).
  Future<void> _replayStartupTunnelEvents() async {
    if (_startupTunnelEvents.isEmpty) return;
    final events = List.of(_startupTunnelEvents);
    _startupTunnelEvents.clear();
    _replayingStartupTunnelEvents = true;
    try {
      for (final (event, arrivals) in events) {
        if (_disposed) return;
        await _handleServiceTunnelEvent(event, arrivals);
      }
    } finally {
      _replayingStartupTunnelEvents = false;
    }
  }

  /// Follows a tunnel change the Linux service announced: the `fuzevpn`
  /// command and root act on the same tunnel as this window, which would
  /// otherwise learn of it only from the health check, and only while it
  /// shows a connection.
  ///
  /// A disconnect this window did not send is an explicit stop, exactly as
  /// if Disconnect had been pressed here: nothing reconnects on its own until
  /// the user connects again, and the release is not reported as an
  /// unexpected interruption. A tunnel this window did not start is shown
  /// at a location it cannot confirm, and counts as the user connecting
  /// again.
  Future<void> _handleServiceTunnelEvent(
    ServiceTunnelEvent event,
    List<DateTime> receivedAt,
  ) async {
    if (_disposed) return;
    // A real statusChanged (with a receipt) can be the only announcement
    // of a service recovery, even when the protocol stayed the same. The
    // periodic reconciliation has no receipt and may find no change at all.
    final routeAnnounced =
        event != ServiceTunnelEvent.subscribed &&
        (event != ServiceTunnelEvent.reconcile || receivedAt.isNotEmpty);
    if (routeAnnounced && _connectionCommand == null) {
      // A tunnel started or stopped elsewhere (or perhaps during a gap or a
      // service restart) moved the route to the API. Idle sockets opened
      // before would hold the next account request until its timeout.
      _api.resetConnections();
    }
    if (event == ServiceTunnelEvent.historyLost) {
      _tunnelRevision++;
      // The missing interval may contain a stop. A new generation obtained
      // after that gap must not authorize the old timer.
      _missEvents(_MissedEvents.historyLost);
      _migrationReconnectProtocol = null;
      _serviceLocationUnknown = true;
      _doubtDeviceCity();
      _legacyConnectEchoPending = false;
    } else if (event == ServiceTunnelEvent.restarted ||
        event == ServiceTunnelEvent.subscribed) {
      // hello may have answered before the first waitEvent response,
      // even from an instance that is no longer running.
      final restarted = event == ServiceTunnelEvent.restarted;
      _tunnelRevision++;
      _ownDisconnects.clear();
      _legacyConnectEchoPending = false;
      if (restarted) {
        // The stop generation starts again with the service.
        _missEvents(_MissedEvents.serviceRestarted);
        _migrationReconnectProtocol = null;
      } else if (_lastConnectRequest != null) {
        // This window connected before it followed the service, which did not
        // run yet: it missed no more than after a restart.
        _missEvents(_MissedEvents.serviceRestarted);
      } else {
        // The first subscription is a cursor position, not a replay of
        // earlier replacements: it does not prove the previous city.
        _serviceLocationUnknown = true;
      }
      if (restarted ||
          _stealthEngineRead ||
          _amneziaWgEngineRead ||
          _stealthEngineReading != null) {
        await _refreshServiceCapabilities();
      }
      if ((restarted || _connectionSettings.outOfReach) && !_disposed) {
        await _retryStartupPreferences();
      }
      if (_disposed) return;
      event = ServiceTunnelEvent.reconcile;
    }
    if (_isSigningOut || _isInstallingUpdate) {
      _serviceObservationPending = true;
      return;
    }
    // Whether this window sent a disconnect depends on when the service
    // announced it, not on when the announcement is handed over (after the
    // previous event's handling). Another account releasing its own tunnel
    // stops nothing of this one's.
    final arrivals = receivedAt.isEmpty ? [_serviceTime()] : receivedAt;
    // During startup, and while its queued changes are handed over, the
    // owner of a tunnel announced meanwhile is not known yet: a disconnect
    // stops this window's VPN only when startup found one this window shows
    // or retains. Otherwise another account connecting and disconnecting
    // meanwhile would cancel the launch connection.
    final ownerUnknown = !isInitialized || _replayingStartupTunnelEvents;
    final latestRequest = _lastConnectRequest;
    final current = arrivals.where(
      (arrival) => latestRequest == null || !arrival.isBefore(latestRequest),
    );
    var externalStop =
        event == ServiceTunnelEvent.disconnectedElsewhere && current.isNotEmpty;
    if (event == ServiceTunnelEvent.disconnected) {
      // Consume every echo even when an external stop is in the same batch.
      for (final arrival in current) {
        if (!_consumeOwnDisconnect(arrival)) externalStop = true;
      }
    }
    final stoppedElsewhere =
        externalStop &&
        !runtimeOwnedByAnotherUser &&
        (!ownerUnknown ||
            activeProtocol != null ||
            _retainedProtectionProtocol != null);
    if (stoppedElsewhere) {
      _serviceStopPending = true;
      _legacyConnectEchoPending = false;
      _cancelLaunchIntent();
      _userStoppedVpn = true;
      _formerTunnel = null;
      _connectionSettings.released();
      _endWaitingConnection();
      _cancelAutomaticReconnect();
      _migrationReconnectProtocol = null;
      _tunnelRevision++;
      // The service already released the old tunnel. A second stop after
      // enrollment would instead tear down a later connection from the CLI.
      if (!ownerUnknown &&
          _stopRequest == null &&
          _connectionCommand != null &&
          _connectionCommandCancellable) {
        _cancelCommandFromService?.call();
      }
    }
    if (!isInitialized) {
      // Startup still loads the account and the catalogue, and the state it
      // read before may already be stale. The stop above already holds, so
      // that the launch connection does not start; the state is read again
      // once startup is done ([_replayStartupTunnelEvents]).
      if (_startupTunnelEvents.length >= 8) _startupTunnelEvents.removeAt(0);
      _startupTunnelEvents.add((event, arrivals));
      return;
    }
    // Never hold the event queue behind enrollment: a stop may be next.
    // Only join an explicit stop this announcement already triggered.
    final stop = _stopRequest;
    if (stoppedElsewhere && stop != null) {
      await _safe<void>(stop);
      if (_disposed || _isSigningOut) return;
    }
    final connected =
        event == ServiceTunnelEvent.connectedElsewhere ||
        event == ServiceTunnelEvent.connected;
    if (connected && current.isNotEmpty) {
      final localEcho =
          event == ServiceTunnelEvent.connected &&
          _legacyConnectEchoPending &&
          arrivals.length == 1;
      _legacyConnectEchoPending = false;
      if (!localEcho) {
        _tunnelRevision++;
        _formerTunnel = null;
        _endWaitingConnection();
        _cancelAutomaticReconnect();
        _migrationReconnectProtocol = null;
        _moveReconnectReplaced = true;
        _serviceLocationUnknown = true;
        _serviceStopPending = false;
        // The options in force stay: only a stop gives them up.
        _doubtDeviceCity();
      }
    }
    if (isConnectionBusy ||
        _tunnelHealthCheckInProgress ||
        // Its reading may precede this announcement.
        (PlatformFeatures.isLinux && _runtimeVerificationInProgress)) {
      _serviceObservationPending = true;
      return;
    }
    _idleServiceChecks = 0;
    _serviceObservationPending = false;
    if (_runtimeVerificationPending) {
      // A fresh announcement is evidence of recovery even after the
      // automatic startup retries ran out. Consume that signal only once.
      unawaited(_safe<void>(retryRuntimeVerification(automatic: true)));
      return;
    }
    final invalidateLocation = _serviceLocationUnknown;
    final announceStop = _serviceStopPending;
    _serviceLocationUnknown = false;
    _serviceStopPending = false;
    final generation = _connectionStateMachine.generation;
    var hiddenStop = false;
    _tunnelHealthCheckInProgress = true;
    try {
      final missed = _recovery.missed;
      final service = missed == null ? null : await _readServiceState();
      if (!_isCurrentConnectionGeneration(generation)) return;
      // Without an answer, the next reading settles it.
      if (service != null) {
        _recovery.missed = null;
        hiddenStop = _mayHideStop(missed!, service);
      }
      if (missed == _MissedEvents.serviceRestarted) {
        // `fuzevpn` may have connected before this window followed the new
        // service: the city it saved first tells where the tunnel leads.
        await _handleServicePreferencesChanged();
        if (!_isCurrentConnectionGeneration(generation)) return;
      }
      final stopped = service?.stopped;
      await _loadTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
        routeAnnounced: routeAnnounced,
        // Shown as the stop it is, never as an interruption.
        announceStop: announceStop || stopped == true,
        // The last location this window connected to says nothing about a
        // tunnel started elsewhere, from the very first notification of it.
        // After its restart, an earlier service does not say who connected.
        unconfirmedLocation:
            invalidateLocation ||
            (missed == _MissedEvents.serviceRestarted &&
                service?.announces != true),
        missed: missed == _MissedEvents.historyLost && stopped != null
            ? null
            : missed,
      );
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    if (!_isCurrentConnectionGeneration(generation) || isConnectionBusy) {
      return;
    }
    if (hiddenStop) _cancelAutomaticReconnect();
    _keepRecovering();
    final protocol = activeProtocol;
    if (!announceStop &&
        vpnStatus == VpnStatus.connected &&
        protocol != null &&
        !runtimeOwnedByAnotherUser) {
      _userStoppedVpn = false;
    }
    if (_deviceCityDoubtful) _prepareProtocolsIfPossible();
    unawaited(_serveLaunchRequest());
  }

  Future<void> _reconnectAfterWindowsEvent() async {
    _automaticReconnectTimer = null;
    final protocol = _automaticReconnectIntent;
    if (!automaticReconnectEnabled ||
        _disconnectUnconfirmed ||
        protocol == null ||
        (profile == null && _retainedProtectionProtocol == null) ||
        (selectedLocation == null &&
            _knownTunnelLocationIds[protocol] == null &&
            _retainedProtectionProtocol == null) ||
        _automaticReconnectInProgress ||
        // Whatever armed this timer, nothing reconnects after an explicit
        // stop.
        _userStoppedVpn ||
        // No runtime process exists: the attempt would start one. The
        // intent is kept, and the tunnel monitor schedules the attempt
        // again once a runtime answers.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (isConnectionBusy) {
      _scheduleAutomaticReconnect(delay: const Duration(seconds: 1));
      return;
    }
    _automaticReconnectAttempts++;
    await _runConnectionCommand(
      (operationId) =>
          _performAutomaticReconnect(operationId, protocol: protocol),
      initialState: VpnStatus.preparing,
    );
  }

  void _markReconnectUnconfirmed(int operationId) {
    _cancelAutomaticReconnect();
    _disconnectUnconfirmed = true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage =
        'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
  }

  /// [service]: what the Linux service did just before.
  Future<void> _performAutomaticReconnect(
    int operationId, {
    required VpnProtocol protocol,
    _TunnelInPlace? service,
  }) async {
    final connectedSince = connectedAt;
    _automaticReconnectInProgress = true;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    vpnProtocol = protocol;
    errorMessage = null;
    notifyListeners();
    try {
      final protectionBeforeReconnect = await _networkProtectionOwner();
      if (!_acceptConnectionOperation(operationId)) return;
      if (protectionBeforeReconnect != null) {
        _retainedProtectionProtocol = protectionBeforeReconnect;
      }
      if (_retainedProtectionRuntimeAbsent) {
        // The runtime stopped since this attempt was scheduled. Preparing
        // the protection would start one: the retained state is shown
        // again and the attempt waits for the tunnel monitor.
        if (!await _restoreRetainedNetworkProtection(
              operationId: operationId,
              message:
                  'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
            ) &&
            vpnStatus == VpnStatus.preparing) {
          // Nothing is retained any more: the attempt must still end in a
          // state the next command can begin from.
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage ??=
              'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
        }
        return;
      }
      // A network change or a new daily window may have made direct UDP
      // usable again. Replaying only the cached transport would skip the
      // new network's plan. Never infer a destination for an external tunnel.
      final announces = service?.announces ?? false;
      final rebuilds =
          await _canRebuildFormerTunnel(protocol) &&
          (announces || _formerTunnel?.cityId == _requestedLocation?.id);
      if (!_acceptConnectionOperation(operationId)) return;
      if (service != null && announces && !service.connected) {
        await _bringTunnelBack(
          operationId,
          protocol,
          resumable: service.resumable,
        );
      } else if (rebuilds &&
          protocol == VpnProtocol.wireGuard &&
          protocolPreference == VpnProtocolPreference.automatic) {
        await _rebuildFormerTunnel(operationId, protocol);
      } else if (PlatformFeatures.isLinux &&
          protocol == VpnProtocol.openVpn &&
          _openVpnRenewalDueForReconnect) {
        // The service replays its certificate without any date check. A new
        // one is asked first, for the city of the former tunnel only.
        if (rebuilds) {
          await _bringTunnelBack(operationId, protocol, resumable: true);
        }
      } else if (protocol == VpnProtocol.openVpn &&
          _openVpnRenewalDueForReconnect) {
        // The broker would replay its cached certificate without any date
        // check: one due for renewal is renewed through the control plane
        // first. Like [retryConnection], this never disconnects first: the
        // native prepare rebuilds a retained kill switch candidate-first, so
        // traffic stays blocked until the new tunnel is up.
        await _startDeviceConnection(
          identityWasReset: false,
          forcedProtocol: VpnProtocol.openVpn,
          operationId: operationId,
        );
        if (_openVpnCertificateUnansweredOperation == operationId &&
            _openVpnCertificateOnlySuspected) {
          await _replayOpenVpnProfile(operationId);
        }
      } else {
        if (!await _prepareConnectionNetworkProtection(
          protocol,
          operationId: operationId,
        )) {
          // Refused, with the tunnel left as it was: nothing is lost, and the
          // same request would get the same answer.
          if (_acceptConnectionOperation(operationId) &&
              vpnStatus == VpnStatus.connected) {
            _automaticReconnectIntent = null;
          }
          return;
        }
        // Native resume can repair a protected tunnel even while WFP prevents
        // this GUI from contacting the API. No tunnel material enters Dart.
        if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
        var restored = false;
        try {
          restored = protocol == VpnProtocol.wireGuard
              ? await _wireguard.reconnect()
              : await _openVpn.reconnect();
        } on PlatformException catch (error) {
          // A service with stale Stealth entries can still report the
          // failed replay as an error instead of an empty resume cache.
          if (protocol != VpnProtocol.wireGuard ||
              !_reconnectThroughStealth ||
              (error.code != 'stealth_entries_expired' &&
                  error.code != 'stealth_entries_failed')) {
            rethrow;
          }
        }
        if (!_acceptConnectionOperation(operationId)) return;
        // A proactive resume may leave the current tunnel untouched. An
        // unreadable status cannot authorize a second connection.
        final stillConnected = restored
            ? false
            : await _safe<bool>(_isTunnelStillConnected(protocol));
        if (!_acceptConnectionOperation(operationId)) return;
        if (stillConnected == null) {
          _markReconnectUnconfirmed(operationId);
          return;
        }
        if (restored || stillConnected) {
          final since = connectedAt;
          _markNativeConnected(
            protocol,
            operationId: operationId,
            cached: true,
          );
          if (stillConnected && since != null) connectedAt = since;
        } else {
          final protectionNow = await _networkProtectionOwner();
          if (!_acceptConnectionOperation(operationId)) return;
          final retained =
              protectionBeforeReconnect != null || protectionNow != null;
          if (retained) {
            _retainedProtectionProtocol =
                protectionNow ?? protectionBeforeReconnect;
          }
          // The Linux owner's application can reach the API. Only rebuild
          // a connection this window confirmed on the requested location.
          // OpenVPN loses its in-memory replay cache on a service restart.
          final rebuildUnderProtection =
              rebuilds &&
              protectionNow == protocol &&
              _nativeProtectionStates[protocol] != null &&
              _apiReachableUnderRetainedProtection;
          if (retained && !rebuildUnderProtection) {
            _transitionConnection(
              operationId,
              _retainedProtectionBlocksTraffic
                  ? VpnStatus.blocked
                  : VpnStatus.error,
            );
            activeProtocol = null;
            tunnelLocationId = null;
            connectedAt = null;
            errorMessage = !_retainedProtectionBlocksTraffic
                ? _partialProtectionMessage
                // Nothing was resumed, and nothing was tried: the service
                // keeps no OpenVPN tunnel across its restart, and a tunnel
                // this window did not start (from the command line, before
                // the window opened) is not rebuilt on its own. The text is
                // the one this state has when the window only observes it.
                // Retry rebuilds the tunnel from the account, under the
                // same kill switch, once the account is loaded.
                : _apiReachableUnderRetainedProtection
                ? 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.'
                : 'La configuration locale de reprise est indisponible. Le kill switch bloque toujours le trafic réseau. Déconnectez-vous avant de réessayer.';
            return;
          }
          if (!retained) {
            final protectionStates = await Future.wait([
              _safe<bool>(_wireguard.isNetworkProtectionActive()),
              _safe<bool>(_openVpn.isNetworkProtectionActive()),
            ]);
            if (!_acceptConnectionOperation(operationId)) return;
            if (protectionStates.any((active) => active != false)) {
              _markReconnectUnconfirmed(operationId);
              return;
            }
          }
          _transitionConnection(
            operationId,
            !retained
                ? VpnStatus.disconnected
                : _retainedProtectionBlocksTraffic
                ? VpnStatus.blocked
                : VpnStatus.error,
          );
          activeProtocol = null;
          tunnelLocationId = null;
          connectedAt = null;
          final lostLocation =
              _formerTunnel?.cityId ?? _knownTunnelLocationIds[protocol];
          if (!rebuilds &&
              lostLocation != null &&
              lostLocation != _requestedLocation?.id) {
            // A catalogue refresh can also replace a suggested destination.
            // Rebuilding there would be a new connection, not a resumption.
            _cancelAutomaticReconnect();
            return;
          }
          _transitionConnection(operationId, VpnStatus.preparing);
          if (rebuilds) {
            await _rebuildFormerTunnel(operationId, protocol);
          } else {
            await _startDeviceConnection(
              identityWasReset: false,
              forcedProtocol: protocol,
              // A stealth tunnel comes back through the engine.
              forcedStealth:
                  protocol == VpnProtocol.wireGuard && _reconnectThroughStealth,
              // An AmneziaWG tunnel comes back on its engine, never as
              // plain WireGuard.
              forcedAmneziaWg:
                  protocol == VpnProtocol.wireGuard &&
                  _reconnectThroughAmneziaWg,
              operationId: operationId,
            );
          }
        }
      }
      if (vpnStatus == VpnStatus.connected &&
          // The automatic chain may connect with another protocol.
          (PlatformFeatures.isLinux || activeProtocol == protocol)) {
        _automaticReconnectIntent = null;
        errorMessage = null;
        // A window reopened under a retained lock could not validate its saved
        // session yet. Once native resume succeeds, API access is safe again.
        if (profile == null && isInitialized) {
          final token = await _safe(_store.token());
          if (!_acceptConnectionOperation(operationId)) return;
          if (token != null) {
            final savedLocation = await _safe(_store.selectedLocation());
            if (!_acceptConnectionOperation(operationId)) return;
            await Future.wait([
              refreshLocations(savedLocation),
              _loadProfile(token),
            ]);
            if (!_acceptConnectionOperation(operationId)) return;
            if (profile != null) await refreshDevices();
            // Native cache restoration does not attest a server destination.
          }
        }
      } else {
        final existingTunnelConnected =
            await _safe<bool>(_isTunnelStillConnected(protocol)) ?? false;
        if (!_acceptConnectionOperation(operationId)) return;
        if (existingTunnelConnected &&
            _markNativeConnected(
              protocol,
              operationId: operationId,
              cached: true,
            )) {
          _automaticReconnectIntent = null;
          // It never stopped: its duration goes on.
          if (PlatformFeatures.isLinux) {
            connectedAt = connectedSince ?? connectedAt;
          }
        } else if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
          fallback:
              'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.',
        )) {
          // With no retained protection, the attempt must still end in a
          // state the next command can begin from.
          if (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.connecting) {
            _transitionConnection(operationId, VpnStatus.error);
          }
          errorMessage ??=
              'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
        }
        // Every request would get the same answer: only the card's action
        // replaces a revoked profile.
        if (deviceEnrollmentIssue?.kind ==
            DeviceEnrollmentIssueKind.openVpnProfileRevoked) {
          _cancelAutomaticReconnect();
        }
      }
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (protocol == VpnProtocol.openVpn && error is PlatformException) {
        _rememberOpenVpnCertificateRefusal(error.code);
      }
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      if (runtimeOwnedByAnotherUser) {
        _cancelAutomaticReconnect();
        errorMessage = _otherSessionMessage;
        return;
      }
      // A reconnect refused behind a captive portal or for the clock fails
      // the same way on every attempt: its advice replaces the generic text.
      final code = error is PlatformException
          ? _connectionFailureCode(error)
          : null;
      final advice =
          _liftProtectionMessage(code) ??
          _addressRefusalMessage(code) ??
          _platformFailureMessage(protocol, code);
      if (vpnStatus == VpnStatus.connected) {
        _automaticReconnectIntent = null;
        errorMessage = null;
        if (PlatformFeatures.isLinux) {
          connectedAt = connectedSince ?? connectedAt;
        }
      } else if (vpnStatus == VpnStatus.blocked) {
        errorMessage =
            advice ??
            'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.';
      } else {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = [
          advice ??
              'La reconnexion automatique n’a pas pu être terminée. Réessayez.',
          if (PlatformFeatures.isLinux && _retainedProtectionProtocol != null)
            _partialProtectionMessage,
        ].join('\n');
      }
    } finally {
      _automaticReconnectInProgress = false;
      if (vpnStatus != VpnStatus.connected) {
        _ignoreConnectivityEventsUntil = _elapsed();
        _scheduleAutomaticReconnect();
      } else {
        _automaticReconnectAttempts = 0;
      }
      if (!_disposed) notifyListeners();
    }
  }

  /// Reconnects with the profile the service holds, without the API. The
  /// attempt that asked the API already prepared the protection.
  Future<void> _replayOpenVpnProfile(int operationId) async {
    if (!_transitionConnection(operationId, VpnStatus.preparing) ||
        !_transitionConnection(operationId, VpnStatus.connecting)) {
      return;
    }
    if (await _openVpn.reconnect() &&
        _markNativeConnected(
          VpnProtocol.openVpn,
          operationId: operationId,
          cached: true,
        )) {
      // The server accepted the certificate it was suspected of refusing.
      _openVpnCertificateRefusal = null;
    }
  }

  Future<bool> signIn({required String email, required String password}) =>
      _performSignIn(() => _api.login(email: email, password: password));

  Future<bool> signInWithBrowser() async {
    if (_signInInProgress ||
        browserSignInBusy ||
        _isSigningOut ||
        _isExpiringSession ||
        _disposed) {
      return false;
    }
    browserSignInErrorMessage = null;
    final cancellation = Completer<void>();
    _browserCancellation = cancellation;
    var succeeded = false;
    try {
      succeeded = await _performSignIn(
        () => _authenticateWithBrowser(cancellation),
        browser: true,
      );
      if (!succeeded && !cancellation.isCompleted && !_disposed) {
        browserSignInErrorMessage = errorMessage;
      }
      return succeeded;
    } finally {
      if (identical(_browserCancellation, cancellation)) {
        if (!cancellation.isCompleted) cancellation.complete();
        _browserCancellation = null;
        final attempt = _browserAuthAttempt;
        _browserAuthAttempt = null;
        _browserAuthorizationUri = null;
        if (attempt != null) await attempt.dispose();
        browserSignInStatus = BrowserSignInStatus.idle;
        if (!_disposed) notifyListeners();
      }
    }
  }

  Future<T> _browserWork<T>(Future<T> work, Completer<void> cancellation) =>
      Future.any([
        work,
        cancellation.future.then<T>((_) => throw BrowserAuthException.canceled),
      ]);

  Future<AuthSession> _authenticateWithBrowser(
    Completer<void> cancellation,
  ) async {
    final clock = Stopwatch()..start();
    Future<T> beforeDeadline<T>(Future<T> work) {
      final remaining = _browserAuth.timeout - clock.elapsed;
      return _browserWork(work, cancellation)
          .timeout(
            remaining > Duration.zero ? remaining : Duration.zero,
            onTimeout: () => throw BrowserAuthException.timeout,
          )
          .then((value) {
            if (clock.elapsed >= _browserAuth.timeout) {
              throw BrowserAuthException.timeout;
            }
            return value;
          });
    }

    browserSignInStatus = BrowserSignInStatus.openingBrowser;
    errorMessage = null;
    notifyListeners();
    _browserAuthStage = 'browser_auth_listener';
    _traceControllerPhase('account', 'browser_auth_listener', 'begin');
    _browserAuth.pageTexts = AppStrings.forLanguage(
      language.resolved,
    ).browserAuthPageTexts;
    final creating = _browserAuth.start();
    // Binding can finish after an explicit cancellation. Close that listener
    // as well; it must never become an orphan waiting for browser traffic.
    unawaited(
      creating.then<void>((attempt) {
        if (cancellation.isCompleted) unawaited(attempt.dispose());
      }, onError: (Object _, StackTrace _) {}),
    );
    final attempt = await beforeDeadline(creating);
    _browserAuthAttempt = attempt;
    _traceControllerPhase('account', 'browser_auth_listener', 'completed');
    final url = attempt.authorizationUri(
      BrandConfig.portalWindowsConnect,
      BrandConfig.desktopClientId,
    );
    _browserAuthorizationUri = url;
    _browserAuthStage = 'browser_auth_open';
    _traceControllerPhase('account', 'browser_auth_open', 'begin');
    bool opened;
    try {
      opened = await beforeDeadline(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
      );
    } on BrowserAuthException {
      rethrow;
    } catch (_) {
      // Platform messages can contain the complete authorization URL.
      throw BrowserAuthException.launchFailed;
    }
    if (!opened) {
      throw BrowserAuthException.launchFailed;
    }
    _traceControllerPhase('account', 'browser_auth_open', 'completed');
    browserSignInStatus = BrowserSignInStatus.waitingForBrowser;
    notifyListeners();
    _browserAuthStage = 'browser_auth_callback';
    _traceControllerPhase('account', 'browser_auth_callback', 'begin');
    final code = await beforeDeadline(attempt.callback);
    _traceControllerPhase('account', 'browser_auth_callback', 'completed');
    browserSignInStatus = BrowserSignInStatus.completingSignIn;
    notifyListeners();
    _browserAuthStage = 'browser_auth_exchange';
    _traceControllerPhase('account', 'browser_auth_exchange', 'begin');
    // Do not retry this one-use code after a lost response. A fresh explicit
    // browser authorization is required instead.
    final session = await beforeDeadline(
      _api.exchangeWindowsBrowserCode(
        code: code,
        redirectUri: attempt.redirectUri,
        codeVerifier: attempt.codeVerifier,
      ),
    );
    _traceControllerPhase('account', 'browser_auth_exchange', 'completed');
    // Once the token arrives within the authorization deadline, finalize the
    // normal session. Do not interrupt protected storage with that deadline.
    await _browserWork(_window.show(), cancellation);
    return session;
  }

  Future<bool> reopenBrowserSignIn() async {
    final url = _browserAuthorizationUri;
    final cancellation = _browserCancellation;
    if (url == null ||
        cancellation == null ||
        cancellation.isCompleted ||
        browserSignInStatus != BrowserSignInStatus.waitingForBrowser) {
      return false;
    }
    bool current() =>
        !_disposed &&
        identical(_browserCancellation, cancellation) &&
        !cancellation.isCompleted &&
        browserSignInStatus == BrowserSignInStatus.waitingForBrowser;
    try {
      final opened = await _browserWork(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
        cancellation,
      );
      if (!opened) throw BrowserAuthException.launchFailed;
      if (!current()) return false;
      browserSignInErrorMessage = null;
      notifyListeners();
      return opened;
    } catch (_) {
      if (current()) {
        browserSignInErrorMessage = _browserSignInFailureMessage(
          'browser_auth_launch_failed',
        );
        _traceControllerPhase(
          'account',
          'browser_auth_open',
          'failed',
          code: 'browser_auth_launch_failed',
        );
        notifyListeners();
      }
      return false;
    }
  }

  void cancelBrowserSignIn() {
    final cancellation = _browserCancellation;
    if (cancellation == null || cancellation.isCompleted) return;
    cancellation.complete();
    _signInGeneration++;
    final attempt = _browserAuthAttempt;
    if (attempt != null) unawaited(attempt.cancel());
    browserSignInErrorMessage = null;
    errorMessage = null;
    _traceControllerPhase('account', 'account_authentication', 'cancelled');
    if (!_disposed) notifyListeners();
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
    if (_isSigningOut ||
        _isExpiringSession ||
        _disposed ||
        _signInInProgress ||
        browserSignInBusy) {
      return false;
    }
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
    final sessionEpoch = ++_sessionEpoch;
    _cancelSavedSessionVerificationRetry();
    bool current() =>
        !_isSigningOut &&
        !_disposed &&
        sessionEpoch == _sessionEpoch &&
        generation == _signInGeneration;
    var credentialsAccepted = false;
    var profileLoaded = false;
    var signInStage = 'account_authentication';
    try {
      final session = await authenticate();
      if (!current()) return false;
      credentialsAccepted = true;
      signInStage = 'session_validation';
      final nextProfile = await _api.me(session.accessToken);
      if (!current()) return false;
      profileLoaded = true;
      signInStage = 'local_identity';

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
      final generation = _connectionStateMachine.generation;
      try {
        await _wireguard.prepareIdentityForAccount(nextProfile.userId);
      } finally {
        if (observeActiveTunnel &&
            current() &&
            _isCurrentConnectionGeneration(generation) &&
            _connectionCommand == null) {
          await _loadTunnelState(
            observationOnly: true,
            expectedGeneration: generation,
          );
          if (current() &&
              _isCurrentConnectionGeneration(generation) &&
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
      signInStage = 'saved_session_storage';
      final writing = _sessions.save(session.accessToken);
      _sessionTokenWrite = writing;
      try {
        await writing;
      } finally {
        if (identical(_sessionTokenWrite, writing)) _sessionTokenWrite = null;
      }
      if (!current()) return false;
      profile = nextProfile;
      _profileSessionToken = session.accessToken;
      _sessionValidationPending = false;
      _sessionStorageUnavailable = false;
      _savedSessionVerificationErrorMessage = null;
      _cancelSavedSessionVerificationRetry();
      _bindDiagnosticSession();
      signInStage = 'device_catalogue';
      await refreshDevices();
      if (!current()) return false;
      // The catalogue may never have loaded: deferred under a protection
      // released since, or unreachable at startup.
      if (!apiReachable || locations.isEmpty) {
        await refreshLocations(await _safe<String?>(_store.selectedLocation()));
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
      unawaited(_safe(_sessions.current(session.accessToken, upgrade: true)));
      unawaited(refreshStealthAvailability());
      _prepareProtocolsIfPossible();
      return true;
    } on BrowserAuthException catch (error) {
      if (!current()) return false;
      _traceControllerFailure('account', _browserAuthStage, error);
      errorMessage = _browserSignInFailureMessage(error.code);
      notifyListeners();
      return false;
    } on ApiException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      final connectivity = await _classifyApiFailure(error);
      if (!current()) return false;
      final connectivityMessage = _connectivityMessage(connectivity);
      final localMessage = _localApiFailureMessage(error);
      if (connectivityMessage != null) {
        errorMessage = connectivityMessage;
      } else if (localMessage != null) {
        errorMessage = localMessage;
      } else if (browser && error.errorCode == 'desktop_auth_invalid_grant') {
        errorMessage =
            'Cette demande de connexion a expiré ou a déjà été utilisée. Recommencez depuis FuzeVPN.';
      } else if (browser && error.errorCode == 'desktop_auth_unavailable') {
        errorMessage =
            'La connexion par navigateur est momentanément indisponible. Utilisez votre adresse e-mail et votre mot de passe, ou réessayez plus tard.';
      } else if (browser &&
          !credentialsAccepted &&
          (error.errorCode == 'account_login_required' ||
              error.isUnauthorized)) {
        errorMessage =
            'Reconnectez-vous à votre compte dans le navigateur, puis réessayez depuis FuzeVPN.';
      } else if (browser &&
          const {
            'desktop_auth_invalid_request',
            'invalid_json',
            'browser_auth_invalid_response',
          }.contains(error.errorCode)) {
        errorMessage = _browserSignInFailureMessage(
          'browser_auth_invalid_response',
        );
      } else if (!credentialsAccepted &&
          error.statusCode == HttpStatus.unauthorized &&
          error.errorCode == 'invalid_credentials') {
        errorMessage =
            'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
      } else if (error.isUnauthorized) {
        errorMessage = 'Votre session a expiré. Connectez-vous de nouveau.';
      } else if (error.statusCode == HttpStatus.tooManyRequests &&
          error.errorCode == 'rate_limited') {
        errorMessage =
            'Trop de tentatives de connexion. Réessayez dans quelques instants.';
      } else {
        errorMessage = _signInFailureMessage(
          credentialsAccepted: credentialsAccepted,
          profileLoaded: profileLoaded,
          networkFailure:
              (error.statusCode == HttpStatus.requestTimeout &&
                  error.errorCode == 'request_timeout') ||
              (error.statusCode == HttpStatus.serviceUnavailable &&
                  error.errorCode == 'api_resolution_unavailable'),
        );
      }
      notifyListeners();
      return false;
    } on PlatformException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      errorMessage =
          error.code.startsWith('storage_') ||
              error.code.startsWith('secure_storage_')
          ? 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.'
          : error.code == 'runtime_owned_by_another_user'
          ? _otherSessionMessage
          : _linuxServiceMessage(error.code) ??
                'Impossible de préparer l’identité VPN sécurisée de cet appareil.';
      notifyListeners();
      return false;
    } catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      final connectivity = await _classifyApiFailure(error);
      if (!current()) return false;
      errorMessage =
          _connectivityMessage(connectivity) ??
          _signInFailureMessage(
            credentialsAccepted: credentialsAccepted,
            profileLoaded: profileLoaded,
            networkFailure:
                error is SocketException ||
                error is HttpException ||
                error is HandshakeException ||
                error is TimeoutException,
          );
      notifyListeners();
      return false;
    } finally {
      _signInInProgress = false;
      _scheduleSavedSessionVerificationRetry();
    }
  }

  static String _signInFailureMessage({
    required bool credentialsAccepted,
    required bool profileLoaded,
    required bool networkFailure,
  }) {
    if (profileLoaded) {
      return 'Impossible de finaliser la connexion à ce compte. Réessayez.';
    }
    if (credentialsAccepted) {
      return 'Votre connexion a été acceptée, mais les informations du compte ne peuvent pas être chargées pour le moment. Réessayez plus tard.';
    }
    return networkFailure
        ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
        : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
  }

  Future<void> toggleConnection() {
    final disconnect = requiresExplicitDisconnect;
    if (!disconnect &&
        (_sharedConnectionPreferences || _shouldRetryOpenVpnAvailability)) {
      return quickConnect();
    }
    return _runConnectionCommand(
      (operationId) => _toggleConnection(operationId, disconnect: disconnect),
      initialState: disconnect ? VpnStatus.disconnecting : VpnStatus.preparing,
      cancellable: !disconnect,
      userConnect: !disconnect,
    );
  }

  Future<void> _toggleConnection(
    int operationId, {
    required bool disconnect,
  }) async {
    if (disconnect) {
      await _explicitDisconnect(operationId);
      return;
    }
    if (_connectionPreferencesPending) {
      await _quickConnect(operationId, disconnect: false);
      return;
    }
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    await _startDeviceConnection(
      identityWasReset: false,
      operationId: operationId,
    );
  }

  /// The explicit Disconnect: the only path that releases the protections.
  /// With [confirmIdle] (after a cancelled command, or from an unknown
  /// runtime state), the disconnected state is published only once native
  /// reads show both tunnels and both protections absent; otherwise the
  /// native truth is restored, as after any failed disconnect.
  ///
  /// It leaves an OpenVPN renewal as it stands: the marker and its CSR
  /// fingerprint, the known certificate date and any server refusal are
  /// kept, so the next connection replays the same pending CSR or renews as
  /// needed.
  Future<void> _explicitDisconnect(
    int operationId, {
    bool confirmIdle = false,
    bool legacyOnly = false,
  }) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    // Nothing connects on its own after this for the rest of the session.
    _userStoppedVpn = true;
    _formerTunnel = null;
    _endWaitingConnection();
    // Releasing a prepared kill switch is an explicit cancellation of any
    // delayed OpenVPN reconnect. The remote migration may keep progressing,
    // but it must not silently re-arm the tunnel afterwards.
    _migrationReconnectProtocol = null;
    try {
      await _disconnectActiveTunnel(legacyOnly: legacyOnly);
      if (confirmIdle || (PlatformFeatures.isLinux && _sharedTunnelService)) {
        // A command cancelled mid-flight may have left a tunnel or a policy
        // this window never recorded: an acknowledged disconnect is not
        // proof enough.
        final states = await Future.wait([
          _safe<bool>(_wireguard.isConnected()),
          _safe<bool>(_openVpn.isConnected()),
          _nativeProtectionActive(VpnProtocol.wireGuard),
          _nativeProtectionActive(VpnProtocol.openVpn),
        ]);
        if (PlatformFeatures.isLinux &&
            _sharedTunnelService &&
            (states[0] == true || states[1] == true)) {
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
        if (!states.every((value) => value == false)) {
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
    _migrationReconnectProtocol = null;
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
    if (cancellable && PlatformFeatures.isLinux && _sharedTunnelService) {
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
    final stateUnknown = _runtimeVerificationPending;
    _cancelLaunchIntent();
    _userStoppedVpn = true;
    _formerTunnel = null;
    _endWaitingConnection();
    // Before the invalidation: the cancelled command then finds no intent
    // to schedule another attempt from, nor a migration to reconnect after.
    _cancelAutomaticReconnect();
    _migrationReconnectProtocol = null;
    if (cancelRunning || stateUnknown) {
      // The cancelled command may have prepared or connected either
      // protocol without recording it: the disconnect addresses both.
      _disconnectUnconfirmed = true;
    }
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
    final takeover = runtimeOwnerAway;
    if (cancelRunning || stateUnknown || takeover) {
      _disconnectUnconfirmed = true;
    }
    if (stop.received) {
      await _observeInterruption(stop);
    } else {
      await _safe<void>(
        _runConnectionCommand(
          (operationId) => _explicitDisconnect(
            operationId,
            confirmIdle: cancelRunning || stateUnknown || takeover,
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
  Future<void> quickConnect() {
    final disconnect = requiresExplicitDisconnect;
    return _runConnectionCommand(
      (operationId) => _quickConnect(operationId, disconnect: disconnect),
      initialState: disconnect ? VpnStatus.disconnecting : VpnStatus.preparing,
      cancellable: !disconnect,
      userConnect: !disconnect,
    );
  }

  Future<void> _quickConnect(
    int operationId, {
    required bool disconnect,
    bool fromLaunch = false,
  }) async {
    if (disconnect) {
      await _toggleConnection(operationId, disconnect: true);
      return;
    }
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
      _connectionTargetLocation = selectedLocation;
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
      final fallback = protocolPreference == VpnProtocolPreference.automatic
          ? locations
                    .where(
                      (location) => location.supportedProtocols.contains(
                        VpnProtocol.wireGuard,
                      ),
                    )
                    .firstOrNull ??
                locations.where(_locationSupportsPreference).firstOrNull
          : locations.where(_locationSupportsPreference).firstOrNull;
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
    await _toggleConnection(operationId, disconnect: false);
  }

  bool _locationSupportsPreference(Location location) =>
      switch (protocolPreference) {
        VpnProtocolPreference.automatic =>
          _automaticProtocolFor(location) != null,
        VpnProtocolPreference.wireGuard => location.supportedProtocols.contains(
          VpnProtocol.wireGuard,
        ),
        VpnProtocolPreference.openVpn =>
          openVpnRuntimeAvailable &&
              location.supportedProtocols.contains(VpnProtocol.openVpn),
        // A location the mode is not offered on is unsupported, as for a
        // protocol (contract: never read from supported_protocols).
        VpnProtocolPreference.stealth => _locationOffersStealth(location),
        VpnProtocolPreference.amneziaWg => _locationOffersAmneziaWg(location),
      };

  VpnProtocol? _protocolForLocation(Location location) {
    if (protocolPreference == VpnProtocolPreference.stealth) {
      return _locationOffersStealth(location) ? VpnProtocol.wireGuard : null;
    }
    if (protocolPreference == VpnProtocolPreference.amneziaWg) {
      return _locationOffersAmneziaWg(location) ? VpnProtocol.wireGuard : null;
    }
    if (protocolPreference == VpnProtocolPreference.automatic) {
      return _automaticProtocolFor(location);
    }
    final chosen = _protocolForConnection();
    if (!location.supportedProtocols.contains(chosen) ||
        (chosen == VpnProtocol.openVpn && !openVpnRuntimeAvailable)) {
      return null;
    }
    return chosen;
  }

  VpnProtocol? _protocolForConnection({VpnProtocol? forcedProtocol}) {
    if (forcedProtocol != null) return forcedProtocol;
    // Stealth is WireGuard carried by the engine, AmneziaWG WireGuard run
    // by its own.
    if (protocolPreference == VpnProtocolPreference.stealth ||
        protocolPreference == VpnProtocolPreference.amneziaWg) {
      return VpnProtocol.wireGuard;
    }
    if (protocolPreference == VpnProtocolPreference.openVpn) {
      return VpnProtocol.openVpn;
    }
    if (protocolPreference == VpnProtocolPreference.wireGuard) {
      return VpnProtocol.wireGuard;
    }
    final location = _requestedLocation;
    return location == null ? null : _automaticProtocolFor(location);
  }

  VpnProtocol? _automaticProtocolFor(Location location) {
    if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return VpnProtocol.wireGuard;
    }
    if (PlatformFeatures.isLinux) {
      return _locationOffersAmneziaWg(location) &&
              amneziaWgStatus != AmneziaWgStatus.engineMissing
          ? VpnProtocol.wireGuard
          : null;
    }
    if (openVpnRuntimeAvailable &&
        location.supportedProtocols.contains(VpnProtocol.openVpn)) {
      return VpnProtocol.openVpn;
    }
    return null;
  }

  /// False when nothing was stopped: with [ownOnly], the VPN in place is the
  /// one of another account.
  Future<bool> _disconnectActiveTunnel({
    bool ownOnly = false,
    bool legacyOnly = false,
  }) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (PlatformFeatures.isLinux && _sharedTunnelService && !legacyOnly) {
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
    await _disconnectLegacyTunnel();
    return true;
  }

  Future<void> _disconnectLegacyTunnel() async {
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
    final requestedProtocol =
        activeProtocol ?? _retainedProtectionProtocol ?? VpnProtocol.wireGuard;
    await _disconnectProtocol(requestedProtocol);
    await _releaseRemainingProtectionOwner(requestedProtocol);
  }

  /// Disconnects the protocol that still owns the network protection after
  /// [requestedProtocol] was stopped.
  ///
  /// A prepared policy can atomically change the native owner (WFP filters on
  /// Windows, the nftables protection of the Linux service) before the UI has
  /// replaced its last connected protocol. If that operation is then
  /// interrupted, stopping the cached protocol succeeds but intentionally
  /// cannot remove the other protocol's protection. Resolve the authoritative
  /// native owner once more so an explicit Disconnect or a sign-out always
  /// releases the remaining FuzeVPN policy instead of requiring an application
  /// restart.
  Future<void> _releaseRemainingProtectionOwner(
    VpnProtocol requestedProtocol,
  ) async {
    var protectionStates = await Future.wait([
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    final remainingOwner = protectionStates[0] == true
        ? VpnProtocol.wireGuard
        : protectionStates[1] == true
        ? VpnProtocol.openVpn
        : null;
    if (remainingOwner != null) {
      await _disconnectProtocol(remainingOwner);
    } else {
      final otherProtocol = requestedProtocol == VpnProtocol.wireGuard
          ? VpnProtocol.openVpn
          : VpnProtocol.wireGuard;
      final otherState = requestedProtocol == VpnProtocol.wireGuard
          ? protectionStates[1]
          : protectionStates[0];
      if (otherState == null) {
        // An unavailable status read is not evidence that the other owner's
        // dynamic filters are absent. Its disconnect is idempotent and lets
        // the authenticated broker release a transferred prepared policy.
        await _disconnectProtocol(otherProtocol);
      }
    }
  }

  Future<VpnProtocol?> _protocolRequiringDisconnect() async {
    final states = await Future.wait([
      _safe<bool>(_wireguard.isConnected()),
      _safe<bool>(_openVpn.isConnected()),
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    _disconnectUnconfirmed =
        _disconnectUnconfirmed || states.any((state) => state == null);
    if (activeProtocol case final protocol?) return protocol;
    if (states[0] == true || states[2] == true) {
      return VpnProtocol.wireGuard;
    }
    if (states[1] == true || states[3] == true) {
      return VpnProtocol.openVpn;
    }
    if (_retainedProtectionProtocol case final protocol?) return protocol;
    if (_disconnectUnconfirmed) {
      return states[0] == null || states[2] == null
          ? VpnProtocol.wireGuard
          : VpnProtocol.openVpn;
    }
    return null;
  }

  /// Sends one disconnect of this window, so that the service's
  /// announcement of it is not taken for a stop requested elsewhere.
  Future<void> _sendOwnDisconnect(Future<void> Function() disconnect) async {
    _legacyConnectEchoPending = false;
    final now = _serviceTime();
    // Spans are kept well past their grace period: an announcement may be
    // handed over long after it arrived, behind a slow handler.
    _ownDisconnects.removeWhere((span) {
      final ended = span.endedAt;
      return ended != null &&
          now.difference(ended) > const Duration(minutes: 10);
    });
    if (_ownDisconnects.length >= 32) _ownDisconnects.removeAt(0);
    final span = _OwnDisconnect(now);
    _ownDisconnects.add(span);
    try {
      await disconnect();
    } finally {
      span.endedAt = _serviceTime();
    }
  }

  // Only for legacy announcements without a service-supplied origin.
  bool _consumeOwnDisconnect(DateTime arrival) {
    final index = _ownDisconnects.indexWhere((span) {
      if (arrival.isBefore(span.sentAt)) return false;
      final ended = span.endedAt;
      return ended == null ||
          arrival.difference(ended) < const Duration(seconds: 5);
    });
    if (index < 0) return false;
    _ownDisconnects.removeAt(index);
    return true;
  }

  Future<void> _disconnectProtocol(VpnProtocol protocol) async {
    final area = protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn';
    await DiagnosticLog.record(area: area, event: 'disconnect_started');
    try {
      switch (protocol) {
        case VpnProtocol.openVpn:
          await _sendOwnDisconnect(_openVpn.disconnect);
          break;
        case VpnProtocol.wireGuard:
          await _sendOwnDisconnect(_wireguard.disconnect);
          break;
      }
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
      _connectionTargetLocation = selectedLocation;
    }
    if (!await _loadMissingCatalogue(operationId)) return;
    if (_shouldRetryOpenVpnAvailability) {
      await _loadOpenVpnRuntime();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await _startDeviceConnection(
      identityWasReset: false,
      operationId: operationId,
    );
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
        if (!_acceptConnectionOperation(operationId)) return;
        if (automatic) {
          await _connectAutomatic(
            token,
            resetKey: key,
            operationId: operationId,
          );
        } else if (await _amneziaWgConnectionAllowed(operationId)) {
          // Never plain WireGuard under the AmneziaWG preference: without
          // its engine or its location, the attempt is refused.
          await _enrollAndConnectAmneziaWg(
            token,
            identityWasReset: true,
            operationId: operationId,
          );
        }
      } else {
        await _wireguard.recreateIdentityForAccount(activeProfile.userId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (!_hasAmneziaWgProfile) await _forgetCurrentDeviceBinding();
        if (automatic) {
          await _connectAutomatic(
            token,
            resetKey: key,
            operationId: operationId,
          );
        } else {
          await _enrollAndConnect(
            token,
            identityWasReset: true,
            operationId: operationId,
            stealth: protocolPreference == VpnProtocolPreference.stealth,
          );
        }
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

  /// [forcedStealth] reconnects a WireGuard tunnel through the stealth
  /// engine whatever the preference (a tunnel the automatic chain carried
  /// through it). [forcedAmneziaWg] reconnects one that ran on the
  /// AmneziaWG engine through it, whatever the preference. [restored] is the
  /// exact transport of a tunnel to bring back: the preference, which may
  /// have changed since, does not add to it.
  Future<void> _startDeviceConnection({
    required bool identityWasReset,
    bool skipLocationMigrationCheck = false,
    VpnProtocol? forcedProtocol,
    bool forcedStealth = false,
    bool forcedAmneziaWg = false,
    _WireGuardTransport? restored,
    int? operationId,
  }) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    await _withReachableApi(
      operationId,
      () => _connectDevice(
        identityWasReset: identityWasReset,
        skipLocationMigrationCheck: skipLocationMigrationCheck,
        forcedProtocol: forcedProtocol,
        forcedStealth: forcedStealth,
        forcedAmneziaWg: forcedAmneziaWg,
        restored: restored,
        operationId: operationId,
      ),
      forcedProtocol: forcedProtocol,
    );
  }

  Future<void> _connectDevice({
    required bool identityWasReset,
    required bool skipLocationMigrationCheck,
    required VpnProtocol? forcedProtocol,
    required bool forcedStealth,
    required bool forcedAmneziaWg,
    required _WireGuardTransport? restored,
    required int? operationId,
  }) async {
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId)) return;
    // A location switch may begin by stopping the previous tunnel. Its
    // enrollment/recovery result belongs to the new connection attempt.
    if (_diagnosticOperation != 'renew') _diagnosticOperation = 'connect';
    if (profile == null || token == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous à votre compte avant de vous connecter.';
      notifyListeners();
      return;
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
        if (!_acceptConnectionOperation(operationId)) return;
        _amneziaWgHintReadPending = true;
        _traceControllerFailure('storage', 'device_binding_storage', error);
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _wireGuardPlatformErrorMessage('storage_error');
        notifyListeners();
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _amneziaWgHintReadPending = false;
      if (hint != null && hint.isNotEmpty && currentDeviceId == null) {
        await refreshDevices();
        if (!_acceptConnectionOperation(operationId)) return;
        if (!devicesReachable ||
            isLoadingDevices ||
            _amneziaWgHintReadPending) {
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage =
              'La liste de vos appareils ne peut pas être chargée pour le moment.';
          notifyListeners();
          return;
        }
      }
    }
    if (_requestedLocation == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Choisissez un emplacement avant de vous connecter.';
      notifyListeners();
      return;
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
      return;
    }
    // Before the protection is armed for an attempt that would end anyway.
    if (!await _mayRegister(operationId)) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
      notifyListeners();
      return;
    }
    // The location this device was enrolled on before this attempt enrolls
    // it on the requested one: there, the automatic chain's stealth step
    // lets the entries request decide, whatever location_ids says.
    final enrolledLocationId = _enrolledLocationId;
    final automaticAttempt =
        forcedProtocol == null &&
        protocolPreference == VpnProtocolPreference.automatic;
    final resolvedProtocol = _protocolForConnection(
      forcedProtocol: forcedProtocol,
    );
    if (resolvedProtocol == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _noProtocolOnServerMessage;
      notifyListeners();
      return;
    }
    vpnProtocol = resolvedProtocol;
    if (isLocationMigrationActive) {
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
      return;
    }
    // Stealth: the Stealth preference (a location change or a reconnect
    // keeps it), or a tunnel the automatic chain carried through it.
    final stealth =
        vpnProtocol == VpnProtocol.wireGuard &&
        (restored?.stealth ??
            (forcedStealth ||
                protocolPreference == VpnProtocolPreference.stealth));
    // AmneziaWG: the AmneziaWG preference (a location change or a
    // reconnect keeps it, as for Stealth: a forced protocol never falls
    // back to plain WireGuard), or a tunnel that ran on its engine.
    final amneziaWg =
        vpnProtocol == VpnProtocol.wireGuard &&
        !stealth &&
        (restored?.amneziaWg ??
            (forcedAmneziaWg ||
                protocolPreference == VpnProtocolPreference.amneziaWg));
    if (!amneziaWg &&
        !(PlatformFeatures.isLinux && automaticAttempt) &&
        !_requestedLocation!.supportedProtocols.contains(vpnProtocol)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = vpnProtocol == VpnProtocol.openVpn
          ? _openVpnNotOnServerMessage
          : _protocolNotOnServerMessage;
      notifyListeners();
      return;
    }
    if (stealth && !await _stealthConnectionAllowed(operationId)) return;
    if (amneziaWg && !await _amneziaWgConnectionAllowed(operationId)) return;
    if (PlatformFeatures.isLinux &&
        vpnProtocol == VpnProtocol.openVpn &&
        !openVpnRuntimeAvailable) {
      await _loadOpenVpnRuntime();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (vpnProtocol == VpnProtocol.openVpn && !openVpnRuntimeAvailable) {
      _transitionConnection(operationId, VpnStatus.error);
      _setOpenVpnIssue(
        DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        PlatformFeatures.isLinux
            ? _linuxOpenVpnUnavailableMessage
            : 'Le composant OpenVPN intégré n’a pas pu être préparé sur cet ordinateur. Fermez puis rouvrez FuzeVPN et acceptez la demande Windows.',
      );
      notifyListeners();
      return;
    }
    final subscriptionEpoch = _sessionEpoch;
    final subscriptionUserId = profile?.userId;
    if (!await _checkSubscriptionBeforeConnection(
      token,
      operationId: operationId,
    )) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return;
    }
    if (!_isCurrentSession(subscriptionEpoch, subscriptionUserId) ||
        !_acceptConnectionOperation(operationId)) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return;
    }
    if (!await _prepareConnectionNetworkProtection(
      vpnProtocol,
      operationId: operationId,
    )) {
      return;
    }
    if (!skipLocationMigrationCheck &&
        (vpnProtocol == VpnProtocol.openVpn
            ? await _ensureSelectedLocationMatchesDevice(
                operationId: operationId,
              )
            : PlatformFeatures.isLinux &&
                  await _followAcceptedMove(
                    _requestedLocation!,
                    vpnProtocol,
                    operationId,
                  ))) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected) {
        notifyListeners();
        return;
      }
      if (!await _restoreRetainedNetworkProtection(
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
      notifyListeners();
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    final movedFrom = PlatformFeatures.isLinux
        ? _enrolledLocationId
        : enrolledLocationId;
    if (!skipLocationMigrationCheck &&
        vpnProtocol == VpnProtocol.wireGuard &&
        (amneziaWg ||
            _hasAmneziaWgProfile ||
            _needsAmneziaWg(_requestedLocation!)) &&
        movedFrom != null &&
        movedFrom != _requestedLocation!.id) {
      final inPlace = await _readTunnelInPlace();
      if (!_acceptConnectionOperation(operationId)) return;
      // The user asked for this connection, not for the change of a dialog
      // closed earlier.
      if (_preparedChange?.suspended != true) _preparedChange = null;
      pendingTargetLocation = _requestedLocation;
      await _startPreparedLocationMigration(
        operationId: operationId,
        destinationProtocol: vpnProtocol,
        suspends: inPlace?.protocol,
      );
      return;
    }
    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    final diagnosticArea = vpnProtocol == VpnProtocol.wireGuard
        ? 'wireguard'
        : 'openvpn';
    await DiagnosticLog.record(
      area: diagnosticArea,
      event: 'connection_started',
    );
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
      if (vpnProtocol == VpnProtocol.wireGuard) {
        // Stop only a tunnel that is actually active. Calling the inactive
        // OpenVPN bridge here left the next WireGuard connection waiting on
        // an unrelated native teardown after a normal disconnect.
        if (activeProtocol == VpnProtocol.openVpn) {
          await _disconnectProtocol(VpnProtocol.openVpn);
        }
        _automaticWireGuardFallbackAllowed = false;
        _automaticStealthFallback = null;
        final manualStep = amneziaWg
            ? VpnProtocolPreference.amneziaWg
            : VpnProtocolPreference.wireGuard;
        final manualPlan =
            PlatformFeatures.isLinux && !automaticAttempt && !stealth
            ? await _automaticNetwork?.forLocation(_requestedLocation!.id)
            : null;
        if (!_acceptConnectionOperation(operationId)) return;
        if (automaticAttempt && PlatformFeatures.isLinux) {
          await _connectAutomatic(
            token,
            operationId: operationId,
            resetKey: identityWasReset ? DeviceKey.wireGuard : null,
          );
        } else if (amneziaWg) {
          await _enrollAndConnectAmneziaWg(
            token,
            identityWasReset: identityWasReset,
            operationId: operationId,
          );
        } else {
          Future<void> attempt() => _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            operationId: operationId,
            stealth: stealth,
          );
          await attempt();
          if (await _movedSinceProfile(operationId) &&
              _transitionConnection(operationId, VpnStatus.preparing)) {
            errorMessage = null;
            notifyListeners();
            await attempt();
          }
        }
        if (manualPlan != null && _acceptConnectionOperation(operationId)) {
          if (vpnStatus == VpnStatus.connected) {
            await manualPlan.markWorking(manualStep);
          } else if (_nativeConnectionFailure?.code ==
              (amneziaWg
                  ? _amneziaWgBlockedFailureCode
                  : 'tunnel_handshake_timeout')) {
            await manualPlan.markBlocked(manualStep);
          }
        }
        // The shared Windows client still has its own legacy fallback policy.
        if (!PlatformFeatures.isLinux &&
            automaticAttempt &&
            _acceptConnectionOperation(operationId) &&
            vpnStatus != VpnStatus.connected &&
            _automaticWireGuardFallbackAllowed &&
            openVpnRuntimeAvailable &&
            _requestedLocation!.supportedProtocols.contains(
              VpnProtocol.openVpn,
            )) {
          // A native WireGuard startup failure is the only automatic fallback
          // case. API, account and device errors must remain visible as-is.
          _automaticWireGuardFallbackAllowed = false;
          if (!_acceptConnectionOperation(operationId)) return;
          vpnProtocol = VpnProtocol.openVpn;
          _transitionConnection(operationId, VpnStatus.preparing);
          errorMessage = null;
          deviceEnrollmentIssue = null;
          notifyListeners();
          await _enrollAndConnectOpenVpn(token, operationId: operationId);
        }
        // Last, once: the envelope may get through what blocked WireGuard
        // (and OpenVPN), or reach the node with the cached configuration
        // while the API is blocked.
        final stealthFallback = _automaticStealthFallback;
        _automaticStealthFallback = null;
        if (!PlatformFeatures.isLinux &&
            automaticAttempt &&
            stealthFallback != null &&
            _acceptConnectionOperation(operationId) &&
            vpnStatus != VpnStatus.connected &&
            await _stealthFallbackUsable(
              cacheOnly: stealthFallback == _StealthFallback.cachedOnly,
              enrolledLocationId: enrolledLocationId,
              operationId: operationId,
            )) {
          vpnProtocol = VpnProtocol.wireGuard;
          _transitionConnection(operationId, VpnStatus.preparing);
          errorMessage = null;
          deviceEnrollmentIssue = null;
          notifyListeners();
          // OpenVPN may own the prepared protection by now: the native swap
          // keeps the traffic blocked while WireGuard takes it back.
          if (killSwitchEnabled &&
              _retainedProtectionProtocol != VpnProtocol.wireGuard &&
              !await _prepareConnectionNetworkProtection(
                VpnProtocol.wireGuard,
                operationId: operationId,
              )) {
            return;
          }
          await _enrollAndConnect(
            token,
            identityWasReset: false,
            operationId: operationId,
            stealth: true,
            cachedStealthOnly: stealthFallback == _StealthFallback.cachedOnly,
            automaticChain: true,
          );
        }
      } else {
        // The active tunnel was already stopped by the Disconnect action.
        // Do not send a second stop request to the other native engine on a
        // later connection attempt.
        if (activeProtocol == VpnProtocol.wireGuard) {
          await _disconnectProtocol(VpnProtocol.wireGuard);
        }
        await _enrollAndConnectOpenVpn(token, operationId: operationId);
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
      errorMessage = vpnProtocol == VpnProtocol.openVpn
          ? _openVpnPlatformErrorMessage(error.code)
          : _wireGuardPlatformErrorMessage(error.code);
      if (vpnProtocol == VpnProtocol.wireGuard &&
          error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailable(
          amneziaWg
              ? VpnProtocolPreference.amneziaWg
              : VpnProtocolPreference.wireGuard,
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
    notifyListeners();
  }

  /// [stealth] carries the tunnel through fuzevpnd's stealth engine: the
  /// same enrollment, then the device's stealth entries (cached or
  /// requested) and `wireguard.connectStealth`. When the API cannot be
  /// reached although the Internet works, the cached configuration and
  /// entries of this device and location connect without it;
  /// [cachedStealthOnly] goes there directly (the automatic chain, after
  /// that failure). [automaticChain] marks the chain's last step, whose
  /// tunnel failure says that every protocol failed.
  Future<void> _enrollAndConnect(
    String token, {
    required bool identityWasReset,
    bool allowOpenVpnProfileRelease = true,
    bool allowAmneziaWgRelease = true,
    int? operationId,
    bool stealth = false,
    bool cachedStealthOnly = false,
    bool automaticChain = false,
    WireGuardProfileRecord? reuseActivation,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _invalidateDeviceSnapshots();
    _nativeConnectionFailure = null;
    if (stealth) _stealthAttemptOperation = operationId;
    final registrationBinding = _deviceBindingEpoch;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final DeviceConfiguration configuration;
      StealthEntries? stealthEntries;
      // The cache record a connection without the API uses.
      StealthCacheRecord? offlineRecord;
      if (cachedStealthOnly) {
        offlineRecord = _usableStealthCacheFor(_requestedLocation?.id);
        if (offlineRecord == null) {
          _failStealth(operationId, 'stealth_entries_expired');
          return;
        }
        configuration = offlineRecord.configuration;
      } else {
        if (!await _mayRegister(operationId)) return;
        // The native bridge creates and retains the private key. Dart
        // receives the public key only, then asks the API for a short,
        // complete tunnel configuration for the selected location.
        final publicKey = await _wireguard.getOrCreatePublicKey(
          accountId: profile!.userId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'local_identity_ready',
        );
        if (!_acceptConnectionOperation(operationId) ||
            registrationBinding != _deviceBindingEpoch) {
          return;
        }
        DeviceConfiguration? registration;
        try {
          registration = await _wireGuardForConnection(
            token: token,
            publicKey: publicKey,
            operationId: operationId,
            identityWasReset: identityWasReset,
            reuseActivation: reuseActivation,
          );
        } catch (error) {
          if (!stealth) rethrow;
          // The API is blocked: the configuration and entries this device
          // received for this location reach the node without it.
          offlineRecord = await _stealthCacheForBlockedApi(
            error,
            operationId: operationId,
          );
          if (offlineRecord == null) rethrow;
        }
        if (offlineRecord != null) {
          configuration = offlineRecord.configuration;
        } else {
          if (registration == null) return;
          configuration = registration;
          if (!_acceptConnectionOperation(operationId)) return;
          if (stealth) {
            await _awaitPendingProfileWrite(VpnProtocolPreference.stealth);
            if (!_acceptConnectionOperation(operationId)) return;
            stealthEntries = await _stealthEntriesForConnection(
              token,
              configuration,
              locationId: _requestedLocation!.id,
              operationId: operationId,
            );
            if (stealthEntries == null) return;
            if (!_acceptConnectionOperation(operationId)) return;
          }
        }
      }
      if (offlineRecord != null) stealthEntries = offlineRecord.entries;
      final locationId = _requestedLocation?.id;
      realDeviceLocation = _requestedLocation;
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      notifyListeners();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_started',
      );
      // If a native attempt fails ambiguously, its cache may already contain
      // the new destination. Only a confirmed success can attest it again.
      if (!_acceptConnectionOperation(operationId)) return;
      if (PlatformFeatures.isLinux &&
          configuration.deviceId != currentDeviceId) {
        _failDeviceChanged(operationId);
        return;
      }
      _forgetTunnelCity(VpnProtocol.wireGuard);
      final sent = PlatformFeatures.isLinux
          ? configuration.at(locationId)
          : configuration;
      StealthEntries? connectedEntries;
      if (stealthEntries != null && locationId != null) {
        connectedEntries = await _connectStealth(
          sent,
          stealthEntries,
          // Entries are requested again on failure only while the API
          // answers.
          token: offlineRecord == null ? token : null,
          locationId: locationId,
          operationId: operationId,
        );
      } else {
        await _wireguard.connect(sent);
      }
      if (!_acceptConnectionOperation(operationId)) return;
      // The native connect call returns success only after Windows reports the
      // WireGuard service running and the requested protections are active.
      // A second SCM query from the unelevated UI can briefly be denied even
      // though that confirmed tunnel is already carrying traffic.
      _markNativeConnected(
        VpnProtocol.wireGuard,
        operationId: operationId,
        stealth: connectedEntries != null,
      );
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_acknowledged',
      );
      if (connectedEntries != null && locationId != null) {
        await _keepStealthCache(
          configuration,
          connectedEntries,
          locationId: locationId,
        );
      }
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      // On Linux the release reads the profiles from the server itself: a
      // list read before the OpenVPN profile existed must not prevent it.
      if (!_hasAmneziaWgProfile &&
          (_sharedDeviceBinding ||
              (_currentDevice?.hasWireGuardProfile != false &&
                  _currentDevice?.hasOpenVpnProfile != false &&
                  (_currentDevice?.hasOpenVpnProfile == null ||
                      _enrolledLocationId == null ||
                      _enrolledLocationId != _requestedLocation?.id))) &&
          allowOpenVpnProfileRelease &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_location_locked') {
        // OpenVPN still holds this device's location: the expected first
        // step of a protocol switch, so neither a failure nor an incident.
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'openvpn_profile_release_required',
          code: error.diagnosticFailureCode,
          httpStatus: error.diagnosticHttpStatus,
        );
        if (registrationBinding == _deviceBindingEpoch &&
            await _releaseOpenVpnProfileForWireGuard(
              token,
              operationId: operationId,
            ) &&
            _acceptConnectionOperation(operationId) &&
            registrationBinding == _deviceBindingEpoch) {
          await _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            allowOpenVpnProfileRelease: false,
            allowAmneziaWgRelease: allowAmneziaWgRelease,
            operationId: operationId,
            stealth: stealth,
            automaticChain: automaticChain,
          );
          return;
        }
        if (!_acceptConnectionOperation(operationId)) return;
      }
      // The device turned out to be in another city, or to have an AmneziaWG
      // profile that this window did not know.
      if (allowAmneziaWgRelease &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_location_locked' &&
          registrationBinding == _deviceBindingEpoch &&
          _requestedLocation != null &&
          _releasesAmneziaWg(_requestedLocation!, operationId)) {
        final left = await _leaveCityToEnroll(token, operationId: operationId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (left) {
          await _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            allowOpenVpnProfileRelease: allowOpenVpnProfileRelease,
            allowAmneziaWgRelease: false,
            operationId: operationId,
            stealth: stealth,
            automaticChain: automaticChain,
          );
          return;
        }
      }
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          !identityWasReset &&
          _userAsked(operationId) &&
          await _recreateWireGuardIdentityForRecovery(
            operationId: operationId,
          )) {
        await _enrollAndConnect(
          token,
          identityWasReset: true,
          operationId: operationId,
          stealth: stealth,
          automaticChain: automaticChain,
        );
        return;
      }
      await _handleDeviceEnrollmentError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        step: stealth
            ? VpnProtocolPreference.stealth
            : VpnProtocolPreference.wireGuard,
        operationId: operationId,
      );
      if (PlatformFeatures.isLinux && stealth) {
        await _recordUnexplainedSilence(error, operationId);
      }
      // The API was not reached while the Internet works (or the service
      // cannot tell): the automatic chain may still connect from the cache.
      if (!stealth &&
          _acceptConnectionOperation(operationId) &&
          _isApiTransportError(error) &&
          !ConnectivityProbe.reportsOffline(error)) {
        final connectivity = await _checkConnectivity(operationId: operationId);
        if (connectivity == ConnectivityState.online ||
            connectivity == ConnectivityState.unknown) {
          _automaticStealthFallback = _StealthFallback.cachedOnly;
        }
      }
    } on PlatformException catch (error) {
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          !_endedAttemptCodes.contains(error.code) &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: error.code,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      // The automatic chain ends with this tunnel failure: every protocol
      // failed. Its own text stays for any other cause.
      final chainExhausted =
          automaticChain && _tunnelFailureCodes.contains(error.code);
      final code = _connectionFailureCode(error);
      _recordNativeConnectionFailure(
        operationId,
        chainExhausted ? _automaticChainFailureCode : code,
      );
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: error,
      );
      // Only a transport failure can justify a new profile request. An
      // unknown service error may instead be a local prerequisite failure.
      _automaticWireGuardFallbackAllowed =
          nativeConnectAttempted &&
          !stealth &&
          (PlatformFeatures.isLinux
              ? error.code == 'tunnel_handshake_timeout'
              : _wireGuardTransportFailures.contains(error.code));
      _automaticStealthFallback = _automaticWireGuardFallbackAllowed
          ? _StealthFallback.entries
          : null;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = chainExhausted
          ? _allProtocolsFailedMessage
          : _wireGuardPlatformErrorMessage(code);
      if (error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailable(
          VpnProtocolPreference.wireGuard,
        );
      }
    } catch (error) {
      if (!nativeConnectAttempted && _isApiTransportFailure(error)) {
        // The API was not reached (network, TLS, clock): not a native
        // startup failure, so no OpenVPN fallback, and the cause is shown.
        if (!_acceptConnectionOperation(operationId)) return;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        _automaticWireGuardFallbackAllowed = false;
        final marker = await _apiTransportFailureMarker(
          error,
          operationId: operationId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        final apiOutOfReach =
            marker == _apiBlockedFailureCode ||
            marker == _apiUnreachableFailureCode;
        // Blocked while the Internet works, or unknown: the automatic chain
        // may still connect with the cached configuration and entries.
        _automaticStealthFallback = !stealth && apiOutOfReach
            ? _StealthFallback.cachedOnly
            : null;
        // A stealth connection whose cached entries for this location
        // expired, with no API to renew them, says so.
        final kept =
            stealth &&
                apiOutOfReach &&
                _expiredStealthCacheFor(_requestedLocation?.id)
            ? 'stealth_entries_expired'
            : marker;
        _recordNativeConnectionFailure(operationId, kept);
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _apiTransportFailureMarkerMessage(kept);
        return;
      }
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: 'unexpected_error',
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_failed',
        code: 'unexpected_error',
      );
      _automaticWireGuardFallbackAllowed = false;
      _automaticStealthFallback = null;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _wireGuardPlatformErrorMessage('unexpected_error');
    }
  }

  /// An explicit AmneziaWG connection needs the service's engine and a
  /// location the catalog offers with one of its versions: the attempt
  /// otherwise ends here, before any protection is prepared.
  Future<bool> _amneziaWgConnectionAllowed(int? operationId) async {
    final engine = await _readAmneziaWgEngine();
    if (!_acceptConnectionOperation(operationId)) return false;
    String? refusal;
    if (engine == null) {
      // Unread: the service did not answer, which its own text says.
      refusal = _amneziaWgEngineRead
          ? _amneziaWgUpdateMessage
          : _wireGuardPlatformErrorMessage('broker_unavailable');
    } else {
      // The catalog may have changed since it was read: asked again.
      await refreshAmneziaWg();
      if (!_acceptConnectionOperation(operationId)) return false;
      final location = _requestedLocation!;
      if (_amneziaWgCatalog == null) {
        // Not read: the API did not answer. A profile kept for this
        // location may still connect without it.
        final userId = profile?.userId;
        final deviceId = currentDeviceId;
        final cached = userId == null || deviceId == null
            ? null
            : await _amneziaWgProfileFor(
                userId: userId,
                deviceId: deviceId,
                protocolVersions: engine.protocolVersions,
              );
        if (!_acceptConnectionOperation(operationId)) return false;
        if (cached == null || cached.locationId != location.id) {
          refusal = _apiUnreachableMessage;
        }
      } else if (!_locationOffersAmneziaWg(location) ||
          _amneziaWgCatalog?.protocolVersionFor(
                location.id,
                engine.protocolVersions,
              ) ==
              null) {
        refusal = _amneziaWgUnavailableMessage;
      }
    }
    if (refusal == null) return true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = refusal;
    notifyListeners();
    return false;
  }

  /// Creation and attachment return the same profile. A 202 already binds
  /// this key to a quota slot, even if polling or tunnel startup fails.
  Future<AmneziaWgProfile?> _amneziaWgReadyProfile(
    String token, {
    required String? deviceId,
    required Location location,
    required String publicKey,
    required String protocolVersion,
    required bool dualStack,
    required VoidCallback onResponse,
    int? operationId,
  }) async {
    final session = _sessionEpoch;
    final userId = profile!.userId;
    final binding = _deviceBindingEpoch;
    bool current() =>
        _isCurrentSession(session, userId) &&
        _acceptConnectionOperation(operationId);
    _requireConfirmed(token);
    final name = deviceId == null ? await _deviceName() : null;
    if (!current() || binding != _deviceBindingEpoch) return null;
    var cityDoubts = 0;
    Future<AmneziaWgProfileAnswer?> enroll(bool dual) async {
      if (deviceId != null) {
        return _api.attachAmneziaWgProfile(
          token: token,
          deviceId: deviceId,
          publicKey: publicKey,
          protocolVersion: protocolVersion,
          dualStack: dual,
        );
      }
      final placed = await _placeDevice(
        location,
        () => _api.createAmneziaWgDevice(
          token: token,
          name: name!,
          locationId: location.id,
          publicKey: publicKey,
          protocolVersion: protocolVersion,
          dualStack: dual,
        ),
        current: () => current() && binding == _deviceBindingEpoch,
      );
      cityDoubts = placed?.doubts ?? 0;
      return placed?.answer;
    }

    Future<AmneziaWgProfileAnswer> read(String id) => _api.amneziaWgProfile(
      token: token,
      deviceId: id,
      protocolVersions: [protocolVersion],
    );

    var requireDual = false;
    Future<AmneziaWgProfileAnswer?> enrollOrRead(bool dual) async {
      try {
        return await enroll(dual);
      } on ApiException catch (error) {
        if (deviceId == null ||
            !current() ||
            binding != _deviceBindingEpoch ||
            error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'amneziawg_ipv6_profile_locked') {
          rethrow;
        }
        onResponse();
        requireDual = true;
        return read(deviceId);
      }
    }

    AmneziaWgProfileAnswer? enrolled;
    try {
      enrolled = await enrollOrRead(dualStack);
    } on ApiException catch (error) {
      if (!current() || binding != _deviceBindingEpoch) return null;
      if (!dualStack ||
          requireDual ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      onResponse();
      await refreshAmneziaWg();
      if (!current() || binding != _deviceBindingEpoch) return null;
      if ((error.retryAfterSeconds ?? 0) > 0) rethrow;
      final kept = deviceId == null
          ? null
          : await _amneziaWgProfileFor(
              userId: userId,
              deviceId: deviceId,
              protocolVersions: [protocolVersion],
            );
      if (!current() || binding != _deviceBindingEpoch) return null;
      if (kept != null &&
          kept.publicKey == publicKey &&
          kept.locationId == location.id &&
          kept.profile.configuration?.supportsIpv6 == true) {
        requireDual = true;
        enrolled = await read(kept.deviceId);
      } else {
        enrolled = await enrollOrRead(false);
      }
    }
    if (enrolled == null) return null;
    var answer = enrolled;

    onResponse();
    final id = deviceId ?? answer.profile.deviceId;
    void validate(AmneziaWgProfile value) {
      if (deviceId != null &&
          value.deviceId == id &&
          value.locationId != location.id) {
        // Attached where the device really is: the next connection reads
        // its city again and moves it.
        _amneziaWgBound = true;
        _doubtDeviceCity();
      }
      if (value.deviceId != id || value.locationId != location.id) {
        throw const ApiException(
          statusCode: HttpStatus.badGateway,
          errorCode: _amneziaWgMismatchCode,
        );
      }
      if (value.ready &&
          requireDual &&
          value.configuration?.supportsIpv6 != true) {
        throw const ApiException(
          statusCode: HttpStatus.badGateway,
          errorCode: 'invalid_amneziawg_profile',
        );
      }
    }

    if (!_isCurrentSession(session, userId) || binding != _deviceBindingEpoch) {
      return null;
    }
    validate(answer.profile);
    if (deviceId == null) {
      if (!await _enrollmentSessionUnchanged(operationId) ||
          !_isCurrentSession(session, userId) ||
          binding != _deviceBindingEpoch) {
        return null;
      }
      currentDeviceId = id;
      _enrolledBinding = (
        operationId: operationId,
        binding: _deviceBindingEpoch,
        deviceId: id,
      );
      _settleDeviceCity(cityDoubts);
    } else {
      _invalidateDeviceSnapshots();
    }
    // A local Stop cannot undo a creation or an attachment the API already
    // accepted: from now on only a server change moves this device.
    _amneziaWgBound = true;
    realDeviceLocation = location;
    // Older services may not store this optional sign-in hint. The active
    // session still requires a durable current_device_id below.
    await _safe<void>(_store.saveAmneziaWgDeviceId(id));
    if (!_isCurrentSession(session, userId) ||
        currentDeviceId != id ||
        (deviceId != null && !current())) {
      return null;
    }
    if ((deviceId == null || id == _unsavedDeviceId) &&
        !await _saveDeviceBinding(
          id,
          protocol: VpnProtocol.wireGuard,
          operationId: operationId,
        )) {
      return null;
    }
    final clock = Stopwatch()..start();
    while (!answer.profile.ready) {
      if (!current() || currentDeviceId != id) return null;
      final seconds = answer.retryAfterSeconds ?? 2;
      final delay = Duration(
        seconds: seconds.clamp(1, _amneziaWgActivationTimeout.inSeconds + 1),
      );
      if (clock.elapsed + delay > _amneziaWgActivationTimeout) {
        throw ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
          retryAfterSeconds: answer.retryAfterSeconds,
        );
      }
      await Future<void>.delayed(delay);
      if (!current() || currentDeviceId != id) return null;
      answer = await read(id);
      validate(answer.profile);
    }
    return current() && currentDeviceId == id ? answer.profile : null;
  }

  /// The profile kept for this account, device, location and key that
  /// connects without the API after [error] ([_cachedProfileAllowedAfter]),
  /// while the Internet works (or, under an armed protection, the service
  /// cannot tell).
  Future<AmneziaWgProfileRecord?> _amneziaWgProfileForBlockedApi(
    Object error, {
    required String publicKey,
    required String locationId,
    required List<String> protocolVersions,
    int? operationId,
  }) async {
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (!_cachedProfileAllowedAfter(error) ||
        userId == null ||
        deviceId == null) {
      return null;
    }
    final record = await _amneziaWgProfileFor(
      userId: userId,
      deviceId: deviceId,
      protocolVersions: protocolVersions,
    );
    if (!_acceptConnectionOperation(operationId) ||
        record == null ||
        record.locationId != locationId ||
        record.publicKey != publicKey) {
      return null;
    }
    return await _internetReachableAfter(error, operationId: operationId)
        ? record
        : null;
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

  /// A first AmneziaWG connection creates its own logical device. Later
  /// connections attach or retrieve the profile at the bound location.
  Future<void> _enrollAndConnectAmneziaWg(
    String token, {
    required bool identityWasReset,
    bool cacheOnly = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _invalidateDeviceSnapshots();
    _nativeConnectionFailure = null;
    final binding = _deviceBindingEpoch;
    final engine = _amneziaWgEngine;
    final location = _requestedLocation;
    final userId = profile?.userId;
    if (engine == null || location == null || userId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _amneziaWgUnavailableMessage;
      return;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      if (!await _mayRegister(operationId)) return;
      final amneziaWgKey = await _wireguard.getOrCreateAmneziaWgPublicKey(
        accountId: userId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'local_identity_ready',
      );
      if (!_acceptConnectionOperation(operationId) ||
          binding != _deviceBindingEpoch) {
        return;
      }
      final catalog =
          _amneziaWgCatalog ??
          (location.amneziaWg != null && _amneziaWgCatalogFailure == null
              ? AmneziaWgCatalog.fromLocations([location])
              : null);
      final protocolVersion = catalog?.protocolVersionFor(
        location.id,
        engine.protocolVersions,
      );
      AmneziaWgProfile? ready;
      final prepared = _amneziaWgProfileRecord;
      if (!identityWasReset &&
          prepared != null &&
          _freshlyPrepared(prepared) &&
          prepared.userId == userId &&
          prepared.deviceId == currentDeviceId &&
          prepared.locationId == location.id &&
          prepared.publicKey == amneziaWgKey &&
          prepared.profile.protocolVersion == protocolVersion) {
        ready = prepared.profile;
      }
      if (cacheOnly && ready == null) {
        final id = currentDeviceId;
        final cached = id == null
            ? null
            : await _amneziaWgProfileFor(
                userId: userId,
                deviceId: id,
                protocolVersions: engine.protocolVersions,
              );
        if (!_acceptConnectionOperation(operationId)) return;
        if (cached == null ||
            cached.locationId != location.id ||
            cached.deviceId != currentDeviceId ||
            cached.publicKey != amneziaWgKey ||
            cached.profile.protocolVersion != protocolVersion) {
          _recordNativeConnectionFailure(
            operationId,
            _apiUnreachableFailureCode,
          );
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = _apiUnreachableMessage;
          return;
        }
        ready = cached.profile;
      }
      var receivedProfile = false;
      if (ready == null) {
        try {
          if (protocolVersion == null) {
            final failure = _amneziaWgCatalogFailure;
            if (catalog == null && failure != null) throw failure;
            _transitionConnection(operationId, VpnStatus.error);
            errorMessage = _amneziaWgUnavailableMessage;
            return;
          }
          ready = await _requestUnlessHeld(
            VpnProtocolPreference.amneziaWg,
            location.id,
            () => _amneziaWgReadyProfile(
              token,
              deviceId: currentDeviceId,
              location: location,
              publicKey: amneziaWgKey,
              protocolVersion: protocolVersion,
              dualStack:
                  catalog!
                      .ipFamiliesFor(location.id)
                      ?.contains(IpFamily.ipv6) ??
                  false,
              onResponse: () => receivedProfile = true,
              operationId: operationId,
            ),
          );
          if (ready == null) return;
          await DiagnosticLog.record(
            area: 'wireguard',
            event: 'api_configuration_received',
          );
        } catch (error) {
          // Never replay an older configuration over an activation in progress.
          if (receivedProfile || !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          final cached = await _amneziaWgProfileForBlockedApi(
            error,
            publicKey: amneziaWgKey,
            locationId: location.id,
            protocolVersions: engine.protocolVersions,
            operationId: operationId,
          );
          if (cached == null) rethrow;
          ready = cached.profile;
        }
        if (receivedProfile && _acceptConnectionOperation(operationId)) {
          // A ready activation remains useful even if this network rejects UDP.
          await _keepAmneziaWgProfile(
            AmneziaWgProfileRecord(
              userId: userId,
              publicKey: amneziaWgKey,
              profile: ready,
            ),
          );
        }
      }
      if (!_acceptConnectionOperation(operationId) ||
          ready.deviceId != currentDeviceId ||
          ready.locationId != location.id) {
        return;
      }
      realDeviceLocation = location;
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      notifyListeners();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_started',
      );
      if (!_acceptConnectionOperation(operationId) ||
          ready.locationId != _requestedLocation?.id) {
        return;
      }
      if (ready.deviceId != currentDeviceId) {
        _failDeviceChanged(operationId);
        return;
      }
      _forgetTunnelCity(VpnProtocol.wireGuard);
      await _wireguard.connectAmneziaWg(ready);
      if (!_acceptConnectionOperation(operationId)) return;
      _markNativeConnected(
        VpnProtocol.wireGuard,
        operationId: operationId,
        amneziaWg: true,
      );
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_acknowledged',
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      final message = switch (error.errorCode) {
        'invalid_amneziawg_profile' ||
        _amneziaWgMismatchCode => _amneziaWgInvalidProfileMessage,
        'amneziawg_version_unsupported' ||
        'invalid_location' ||
        'invalid_ip_families' => _amneziaWgUnavailableMessage,
        _ => null,
      };
      if (message != null) {
        if (message == _amneziaWgUnavailableMessage) {
          _recordNativeConnectionFailure(operationId, 'amneziawg_unavailable');
          unawaited(refreshAmneziaWg());
        } else if (error.errorCode != _amneziaWgMismatchCode) {
          // Only this protocol is concerned: the automatic chain goes on.
          _profileRefusal = Refusal.of(
            error,
            step: VpnProtocolPreference.amneziaWg,
            locationId: location.id,
          );
        }
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = message;
        return;
      }
      await _handleDeviceEnrollmentError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        step: VpnProtocolPreference.amneziaWg,
        operationId: operationId,
      );
      await _recordUnexplainedSilence(error, operationId);
    } on PlatformException catch (error) {
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          !_endedAttemptCodes.contains(error.code) &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: error.code,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      // A handshake that never came: UDP towards the node is probably
      // blocked, which the other protocols may get through.
      final blocked =
          nativeConnectAttempted && error.code == 'tunnel_handshake_timeout';
      final code = _connectionFailureCode(error);
      _recordNativeConnectionFailure(
        operationId,
        blocked ? _amneziaWgBlockedFailureCode : code,
      );
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: error,
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = blocked
          ? _amneziaWgBlockedMessage
          : code == 'invalid_configuration'
          ? _amneziaWgInvalidProfileMessage
          : _wireGuardPlatformErrorMessage(code);
      if (error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailable(
          VpnProtocolPreference.amneziaWg,
        );
      }
    } catch (error) {
      if (!nativeConnectAttempted && _isApiTransportFailure(error)) {
        if (!_acceptConnectionOperation(operationId)) return;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        final marker = await _apiTransportFailureMarker(
          error,
          operationId: operationId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        _recordNativeConnectionFailure(operationId, marker);
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _apiTransportFailureMarkerMessage(marker);
        return;
      }
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: 'unexpected_error',
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_failed',
        code: 'unexpected_error',
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _wireGuardPlatformErrorMessage('unexpected_error');
    }
  }

  /// No answer from the API, and the service cannot tell whether the Internet
  /// works: the cause is kept, and the automatic chain goes on from the cache.
  Future<void> _recordUnexplainedSilence(
    ApiException error,
    int? operationId,
  ) async {
    if (_acceptConnectionOperation(operationId) &&
        _isApiTransportError(error) &&
        !ConnectivityProbe.reportsOffline(error) &&
        await _checkConnectivity(operationId: operationId) ==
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

  static const _wireGuardTransportFailures = {
    'tunnel_handshake_timeout',
    'tunnel_failure',
    'wireguard_start_failed',
    'endpoint_resolution_failed',
  };

  static const _openVpnTransportFailures = {
    'openvpn_no_server_response',
    'openvpn_connection_timeout',
    'openvpn_client_certificate_unconfirmed',
    'openvpn_tls_handshake_failed',
    'endpoint_resolution_failed',
  };

  /// Tunnel failures of the automatic chain's last step that end it with
  /// "every protocol failed": the envelope got no further than the others.
  static const _tunnelFailureCodes = {
    ..._wireGuardTransportFailures,
    'stealth_entries_failed',
    'stealth_entries_expired',
  };

  /// An explicit stealth connection needs the service's engine, in a
  /// version the API accepts, and a location the mode is offered on: the
  /// attempt otherwise ends here, before any protection is prepared.
  Future<bool> _stealthConnectionAllowed(int? operationId) async {
    final engine = await _readStealthEngine();
    if (!_acceptConnectionOperation(operationId)) return false;
    String? refusal;
    if (engine == null) {
      // Unread: the service did not answer, which its own text says.
      refusal = _stealthEngineRead
          ? _stealthUpdateMessage
          : _wireGuardPlatformErrorMessage('broker_unavailable');
    } else if (!_stealthEngineUsable) {
      refusal = _stealthUpdateMessage;
    } else if (_stealthServiceUnsupported) {
      refusal = _stealthUnavailableMessage;
    } else {
      final location = _requestedLocation!;
      final userId = profile?.userId;
      final deviceId = currentDeviceId;
      if (userId != null && deviceId != null) {
        await _stealthCacheFor(userId: userId, deviceId: deviceId);
        if (!_acceptConnectionOperation(operationId)) return false;
      }
      // Which locations offer the mode, unless this one's cache is enough.
      if (_usableStealthCacheFor(location.id) == null &&
          _stealthAvailability == null) {
        await refreshStealthAvailability();
        if (!_acceptConnectionOperation(operationId)) return false;
      } else if (!_locationOffersStealth(location)) {
        await _refreshOutdatedStealthRefusal();
        if (!_acceptConnectionOperation(operationId)) return false;
      }
      if (_stealthServiceUnsupported) {
        refusal = _stealthUnavailableMessage;
      } else if (!_stealthEngineUsable) {
        refusal = _stealthUpdateMessage;
      } else if (!_locationOffersStealth(location)) {
        refusal = _protocolNotOnServerMessage;
      }
    }
    if (refusal == null) return true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = refusal;
    notifyListeners();
    return false;
  }

  /// Whether the automatic chain's stealth step can run for the requested
  /// location: an engine the API accepts, then this device's valid cache,
  /// or ([cacheOnly] false) a location the account is offered the mode on,
  /// or the one the device was enrolled on before the chain
  /// ([enrolledLocationId]).
  Future<bool> _stealthFallbackUsable({
    required bool cacheOnly,
    required String? enrolledLocationId,
    int? operationId,
  }) async {
    final engine = await _readStealthEngine();
    if (!_acceptConnectionOperation(operationId) ||
        engine == null ||
        !_stealthEngineUsable ||
        _stealthServiceUnsupported) {
      return false;
    }
    final location = _requestedLocation;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (location == null ||
        userId == null ||
        !location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return false;
    }
    if (deviceId != null) {
      await _stealthCacheFor(userId: userId, deviceId: deviceId);
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    if (_usableStealthCacheFor(location.id) != null) return true;
    if (cacheOnly) return false;
    final refused = _stealthRefused;
    if (refused != null &&
        refused.deviceId == deviceId &&
        refused.locationId == location.id) {
      return false;
    }
    // location_ids only says where a new enrollment may go: on the
    // device's own location the entries request decides.
    bool offered() {
      final availability = _stealthAvailability;
      return availability != null &&
          availability.available &&
          availability.offersKnownTransport &&
          (availability.locationIds.contains(location.id) ||
              enrolledLocationId == location.id);
    }

    if (_stealthAvailability == null) {
      await refreshStealthAvailability();
    } else if (!offered()) {
      await _refreshOutdatedStealthRefusal();
    }
    return _acceptConnectionOperation(operationId) &&
        _stealthEngineUsable &&
        !_stealthServiceUnsupported &&
        offered();
  }

  /// The cache record that connects without the API after [error], or
  /// null: [error] must leave it usable ([_cachedProfileAllowedAfter]), the
  /// record be valid for this account, device and location, and the Internet
  /// work (or, under an armed protection, the service be unable to tell).
  Future<StealthCacheRecord?> _stealthCacheForBlockedApi(
    Object error, {
    int? operationId,
  }) async {
    if (!_cachedProfileAllowedAfter(error) ||
        !_stealthEngineUsable ||
        _stealthServiceUnsupported) {
      return null;
    }
    final location = _requestedLocation;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (location == null || userId == null || deviceId == null) return null;
    await _stealthCacheFor(userId: userId, deviceId: deviceId);
    if (!_acceptConnectionOperation(operationId)) return null;
    final record = _usableStealthCacheFor(location.id);
    if (record == null) return null;
    return await _internetReachableAfter(error, operationId: operationId)
        ? record
        : null;
  }

  /// The stealth entries of [configuration]'s device for this connection:
  /// the cached ones until their refresh_after, otherwise requested (and
  /// cached with the configuration). A transient refusal falls back on
  /// entries still valid; the others follow the contract. Null once the
  /// failure is reported.
  Future<StealthEntries?> _stealthEntriesForConnection(
    String token,
    DeviceConfiguration configuration, {
    required String locationId,
    int? operationId,
  }) async {
    final userId = profile?.userId;
    final engine = _stealthEngine;
    if (userId == null) return null;
    if (engine == null || !_stealthEngineUsable) {
      _failStealth(operationId, _stealthUpdateFailureCode);
      return null;
    }
    final deviceId = configuration.deviceId;
    await _stealthCacheFor(userId: userId, deviceId: deviceId);
    if (!_acceptConnectionOperation(operationId)) return null;
    final usable = _usableStealthCacheFor(locationId);
    if (usable != null && !usable.entries.refreshDueAt(_now())) {
      return usable.entries;
    }
    final badRequest = _stealthBadRequest;
    if (badRequest != null &&
        badRequest.deviceId == deviceId &&
        badRequest.engineVersion == engine.version) {
      // The same request was refused as malformed: never sent again.
      if (usable != null) return usable.entries;
      _failStealth(operationId, _stealthUnavailableFailureCode);
      return null;
    }
    if (_stealthRequestsHeld) {
      // Inside the Retry-After of a 429: the account's shared limit is not
      // spent again.
      if (usable != null) return usable.entries;
      _failStealth(operationId, _stealthRateLimitedFailureCode);
      return null;
    }
    for (var attempt = 0; ; attempt++) {
      try {
        _requireConfirmed(token);
        final entries = await _api.deviceStealthEntries(
          token: token,
          deviceId: deviceId,
          transports: engine.supportedTransports,
          engineVersion: engine.version,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        _stealthRefused = null;
        await _saveStealthCache(
          StealthCacheRecord(
            userId: userId,
            deviceId: deviceId,
            locationId: locationId,
            engineVersion: engine.version,
            configuration: configuration,
            entries: entries,
            receivedAt: _now(),
            engineOutdatedVersion: _stealthEngineOutdatedVersion,
          ),
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        return entries;
      } on ApiException catch (error) {
        if (!_acceptConnectionOperation(operationId)) return null;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        // Nothing was handed out nor noted: asked again once.
        if (attempt == 0 &&
            error.statusCode == HttpStatus.conflict &&
            error.observedHttpStatus == HttpStatus.conflict &&
            error.errorCode == 'account_changed_concurrently') {
          continue;
        }
        return _stealthEntriesRefused(
          error,
          token: token,
          usable: usable,
          deviceId: deviceId,
          locationId: locationId,
          engineVersion: engine.version,
          operationId: operationId,
        );
      } catch (error) {
        if (!_acceptConnectionOperation(operationId)) return null;
        // No answer: the entries still valid are tried.
        if (usable != null) return usable.entries;
        if (!_isApiTransportFailure(error)) rethrow;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        final marker = await _apiTransportFailureMarker(
          error,
          operationId: operationId,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        // Entries this device held for this location expired, and the
        // API cannot renew them.
        _failStealth(
          operationId,
          (marker == _apiBlockedFailureCode ||
                      marker == _apiUnreachableFailureCode) &&
                  _expiredStealthCacheFor(locationId)
              ? 'stealth_entries_expired'
              : marker,
        );
        return null;
      }
    }
  }

  /// A refusal of `POST /v1/devices/{id}/stealth`, per the contract.
  Future<StealthEntries?> _stealthEntriesRefused(
    ApiException error, {
    required String token,
    required StealthCacheRecord? usable,
    required String deviceId,
    required String locationId,
    required String engineVersion,
    int? operationId,
  }) async {
    final observed = error.observedHttpStatus;
    final code = error.errorCode;
    if (observed == HttpStatus.notFound && !error.unreadableBody) {
      // A device removed from the account answers the same way.
      if (await _currentDeviceRemoved(operationId)) return null;
      if (!_acceptConnectionOperation(operationId)) return null;
      // Only an API older than the mode answers 404 to a device it
      // enrolled a moment ago: the mode is not offered.
      _stealthServiceUnsupported = true;
      _failStealth(operationId, _stealthUnavailableFailureCode, error: error);
      return null;
    }
    if (observed == HttpStatus.conflict &&
        (code == 'stealth_unavailable' || code == 'device_not_wireguard')) {
      // Nothing new was handed out: entries still valid keep working.
      if (code == 'stealth_unavailable' && usable != null) {
        return usable.entries;
      }
      _stealthRefused = (deviceId: deviceId, locationId: locationId);
      _failStealth(operationId, _stealthUnavailableFailureCode, error: error);
      return null;
    }
    if (observed == HttpStatus.conflict && code == 'stealth_engine_outdated') {
      await _rememberStealthEngineOutdated(engineVersion);
      if (!_acceptConnectionOperation(operationId)) return null;
      _failStealth(operationId, _stealthUpdateFailureCode, error: error);
      return null;
    }
    if (observed == HttpStatus.tooManyRequests) {
      _holdStealthRequestsAfter(error);
      if (usable != null) return usable.entries;
      _failStealth(operationId, _stealthRateLimitedFailureCode, error: error);
      return null;
    }
    // A bad or intercepted answer (a proxy, a truncated body) is no
    // refusal from the API: as for a 5xx, the cache stays usable.
    final transient =
        error.unreadableBody ||
        (observed != null && observed >= HttpStatus.internalServerError) ||
        (observed == HttpStatus.conflict &&
            code == 'account_changed_concurrently') ||
        (observed == null && code == 'invalid_stealth_response') ||
        _isApiTransportError(error);
    if (transient && usable != null) return usable.entries;
    if (error.statusCode == HttpStatus.badRequest && !error.unreadableBody) {
      // An error of this application: the same request is not repeated.
      _stealthBadRequest = (deviceId: deviceId, engineVersion: engineVersion);
    }
    // Session, subscription, account and server failures: the enrollment
    // rules, unchanged.
    await _handleDeviceEnrollmentError(
      error,
      token: token,
      identityWasReset: false,
      step: VpnProtocolPreference.stealth,
      operationId: operationId,
    );
    if (PlatformFeatures.isLinux) {
      await _recordUnexplainedSilence(error, operationId);
    }
    _automaticWireGuardFallbackAllowed = false;
    _automaticStealthFallback = null;
    return null;
  }

  /// Ends a stealth attempt with the text of [marker], kept over a
  /// retained kill switch.
  void _failStealth(int? operationId, String marker, {ApiException? error}) {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    if (error != null) {
      _diagnosticCandidate = _apiFailureDiagnostic(
        error,
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
    }
    _automaticWireGuardFallbackAllowed = false;
    _automaticStealthFallback = null;
    deviceEnrollmentIssue = null;
    _recordNativeConnectionFailure(operationId, marker);
    errorMessage =
        _keptFailureMessage(marker) ??
        _liftProtectionMessage(marker) ??
        _apiUnreachableMessage;
  }

  /// `wireguard.connectStealth`, with the contract's rule when every entry
  /// failed: while the API answers ([token]), the entries are requested
  /// again at once, once per failure, and tried once more if the answer
  /// changed them. The same entries with the same credentials are not
  /// requested again before their refresh_after. Returns the entries the
  /// tunnel came up with.
  Future<StealthEntries> _connectStealth(
    DeviceConfiguration configuration,
    StealthEntries entries, {
    required String? token,
    required String locationId,
    int? operationId,
  }) async {
    try {
      await _wireguard.connectStealth(configuration, entries);
      return entries;
    } on PlatformException catch (error, stackTrace) {
      final engine = _stealthEngine;
      final userId = profile?.userId;
      final deviceId = configuration.deviceId;
      final held = _stealthRefreshHeld;
      if (token == null ||
          engine == null ||
          userId == null ||
          engine.version == _stealthEngineOutdatedVersion ||
          !const {
            'stealth_entries_failed',
            'stealth_entries_expired',
          }.contains(error.code) ||
          !_acceptConnectionOperation(operationId) ||
          _stealthRequestsHeld ||
          (error.code == 'stealth_entries_failed' &&
              held != null &&
              held.deviceId == deviceId &&
              _now().isBefore(held.until))) {
        rethrow;
      }
      final StealthEntries fresh;
      try {
        _requireConfirmed(token);
        fresh = await _api.deviceStealthEntries(
          token: token,
          deviceId: deviceId,
          transports: engine.supportedTransports,
          engineVersion: engine.version,
        );
      } catch (refreshError) {
        _traceControllerFailure('wireguard', 'stealth_entries', refreshError);
        if (refreshError is ApiException) {
          _holdStealthRequestsAfter(refreshError);
          if (refreshError.statusCode == HttpStatus.conflict &&
              refreshError.errorCode == 'stealth_engine_outdated') {
            await _rememberStealthEngineOutdated(engine.version);
          }
        }
        // The tunnel's own failure is the outcome.
        Error.throwWithStackTrace(error, stackTrace);
      }
      if (!_acceptConnectionOperation(operationId)) {
        Error.throwWithStackTrace(error, stackTrace);
      }
      await _saveStealthCache(
        StealthCacheRecord(
          userId: userId,
          deviceId: deviceId,
          locationId: locationId,
          engineVersion: engine.version,
          configuration: configuration,
          entries: fresh,
          receivedAt: _now(),
          engineOutdatedVersion: _stealthEngineOutdatedVersion,
        ),
      );
      if (error.code == 'stealth_entries_failed' &&
          fresh.sameCredentials(entries)) {
        // The API hands out a blocked entry while it stays active.
        _stealthRefreshHeld = (deviceId: deviceId, until: fresh.refreshAfter);
        Error.throwWithStackTrace(error, stackTrace);
      }
      if (!_acceptConnectionOperation(operationId)) {
        Error.throwWithStackTrace(error, stackTrace);
      }
      await _wireguard.connectStealth(configuration, fresh);
      return fresh;
    }
  }

  /// After a stealth tunnel came up: the cache keeps the configuration it
  /// used (a new enrollment may have changed it), and entries due for
  /// renewal are requested through the open tunnel.
  Future<void> _keepStealthCache(
    DeviceConfiguration configuration,
    StealthEntries entries, {
    required String locationId,
  }) async {
    final userId = profile?.userId;
    final engine = _stealthEngine;
    if (userId == null || engine == null) return;
    final record = _stealthCache;
    final sameEntries = record != null && identical(record.entries, entries);
    final candidate = StealthCacheRecord(
      userId: userId,
      deviceId: configuration.deviceId,
      locationId: locationId,
      engineVersion: sameEntries ? record.engineVersion : engine.version,
      configuration: configuration,
      entries: entries,
      receivedAt: sameEntries ? record.receivedAt : _now(),
      engineOutdatedVersion: _stealthEngineOutdatedVersion,
    );
    if (record == null || candidate.encode() != record.encode()) {
      await _saveStealthCache(candidate);
    }
    _renewStealthEntriesIfDue();
  }

  Future<bool> _recreateWireGuardIdentityForRecovery({
    int? operationId,
    bool clearOpenVpnProfile = false,
  }) async {
    final userId = profile?.userId;
    if (!_acceptConnectionOperation(operationId) || userId == null) {
      return false;
    }
    final session = _sessionEpoch;
    final binding = _deviceBindingEpoch;
    bool current() =>
        _isCurrentSession(session, userId) &&
        binding == _deviceBindingEpoch &&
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
    final binding = _deviceBindingEpoch;
    final session = _sessionEpoch;
    final userId = profile?.userId;
    bool sameDevice() =>
        _isCurrentSession(session, userId) && binding == _deviceBindingEpoch;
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
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return null;
    _requireConfirmed(token);
    final target = _requestedLocation!;
    final id = currentDeviceId;
    final bindingEpoch = _deviceBindingEpoch;
    // At startup a connection can race the first device list. If the
    // service supports AmneziaWG, resolve a missing snapshot first.
    if (id != null &&
        id.isNotEmpty &&
        !_hasAmneziaWgProfile &&
        _currentDevice == null &&
        _amneziaWgEngine != null) {
      final list = await _api.devices(token);
      if (!current() || currentDeviceId != id) return null;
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
      if (!current() || currentDeviceId != id) return null;
      if (!here) throw elsewhere;
    }
    final requestDualStack =
        target.supportsIpv6 &&
        (id == null ||
            id.isEmpty ||
            (attach && _currentDevice?.hasWireGuardProfile != true));
    final name = attach ? null : await _deviceName();
    if (!current() || currentDeviceId != id) return null;
    Future<({DeviceConfiguration answer, int doubts})?> request(
      bool dual,
    ) async => attach
        ? (
            answer: await _api.attachWireGuardProfile(
              token: token,
              deviceId: id,
              publicKey: publicKey,
              ipFamilies: dual ? dualStackIpFamilies : null,
            ),
            doubts: 0,
          )
        : await _placeDevice(
            target,
            () => _api.registerDevice(
              token: token,
              name: name!,
              publicKey: publicKey,
              locationId: target.id,
              ipFamilies: dual ? dualStackIpFamilies : null,
            ),
            current: () => current() && currentDeviceId == id,
          );
    var dual = requestDualStack;
    ({DeviceConfiguration answer, int doubts})? accepted;
    try {
      accepted = await request(dual);
    } on ApiException catch (error) {
      if (!current() || currentDeviceId != id) return null;
      if (!requestDualStack ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable' ||
          (error.retryAfterSeconds ?? 0) > 0) {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current() || currentDeviceId != id) return null;
      dual = false;
      accepted = await request(dual);
    }
    if (accepted == null) return null;
    final configuration = accepted.answer;

    // Stop cancels activation, not an already accepted first registration.
    // The logical device and its quota belong to the originating account.
    bool sameOwner() =>
        _isCurrentSession(epoch, userId) && bindingEpoch == _deviceBindingEpoch;
    if (!sameOwner() || (id != null && !current())) return null;
    if (protocol == VpnProtocol.wireGuard) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'api_configuration_received',
      );
      if (!sameOwner() || (id != null && !current())) return null;
    }
    if (attach) {
      // The device may have been moved while its key was being attached.
      final here = await _deviceIsIn(target, token: token, deviceId: id);
      if (!sameOwner() || !current()) return null;
      if (!here) throw elsewhere;
    }
    if (!await _enrollmentSessionUnchanged(operationId) || !sameOwner()) {
      return null;
    }
    final expected = id == _unsavedDeviceId ? null : id;
    currentDeviceId = configuration.deviceId;
    _enrolledBinding = (
      operationId: operationId,
      binding: _deviceBindingEpoch,
      deviceId: configuration.deviceId,
    );
    if (!attach && PlatformFeatures.isLinux) {
      realDeviceLocation = target;
      _settleDeviceCity(accepted.doubts);
    }
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      expected: expected,
      protocol: protocol,
      operationId: operationId,
    )) {
      if (current() && protocol == VpnProtocol.wireGuard) {
        // A storage failure is not a WireGuard startup failure.
        _automaticWireGuardFallbackAllowed = false;
        _automaticStealthFallback = null;
      }
      return null;
    }
    if (!current() || currentDeviceId != configuration.deviceId) return null;
    return (configuration: configuration, requestedDualStack: dual);
  }

  /// The API has already bound [deviceId] to this computer, so memory keeps
  /// the server's value for the next attempt. Fail closed: no tunnel starts
  /// while the protected store cannot persist that binding.
  Future<bool> _saveDeviceBinding(
    String deviceId, {
    required VpnProtocol protocol,
    String? expected,
    int? operationId,
  }) async {
    final session = _sessionEpoch;
    final owner = profile?.userId;
    final binding = _deviceBindingEpoch;
    bool current() =>
        _isCurrentSession(session, owner) &&
        binding == _deviceBindingEpoch &&
        currentDeviceId == deviceId;
    try {
      if (_sharedDeviceBinding) {
        final saved = await _store.compareAndSetCurrentDeviceId(
          expected,
          deviceId,
        );
        if (!current()) return false;
        if (!saved) {
          // A different client bound a device while this request was in
          // flight. Never restore the previous id over that client's choice.
          final latest = await _store.currentDeviceId();
          if (!current()) return false;
          if (latest != deviceId) {
            currentDeviceId = latest;
            realDeviceLocation = null;
            if (_acceptConnectionOperation(operationId)) {
              _transitionConnection(operationId, VpnStatus.error);
              errorMessage =
                  'La liste de vos appareils ne peut pas être chargée pour le moment.';
            }
            unawaited(refreshDevices());
            return false;
          }
        }
      } else {
        await _store.saveCurrentDeviceId(deviceId);
      }
      if (!current()) return false;
      if (_unsavedDeviceId == deviceId) _unsavedDeviceId = null;
      await _endDeviceRemoval(operationId);
      return current();
    } catch (error) {
      if (!current()) return false;
      _unsavedDeviceId = deviceId;
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn',
        event: 'device_binding_failed',
        stage: 'device_binding_storage',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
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
      final message = protocol == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage('storage_error')
          : _openVpnPlatformErrorMessage('storage_error');
      errorMessage = message;
      // A retained kill switch replaces errorMessage with its own notice. The
      // card keeps naming the store and offers a retry that keeps WFP armed.
      deviceEnrollmentIssue = DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.unknown,
        title: 'Connexion impossible',
        message: message,
      );
      return false;
    }
  }

  Future<({String deviceId, List<IpFamily>? profileIpFamilies})?>
  _ensureLogicalDevice(String token, {int? operationId}) async {
    final existingId = currentDeviceId;
    if (existingId != null && existingId.isNotEmpty) {
      // OpenVPN reuses the device without a new registration, so persist a
      // binding that an earlier attempt could not store before using it.
      if (existingId == _unsavedDeviceId &&
          !await _saveDeviceBinding(
            existingId,
            protocol: VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return null;
      }
      return (deviceId: existingId, profileIpFamilies: null);
    }

    // The existing WireGuard registration creates the one logical device.
    // It is deliberately not connected here: OpenVPN will use its profile on
    // this exact device, preserving the global two-device limit.
    _invalidateDeviceSnapshots();
    if (!await _mayRegister(operationId)) return null;
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      protocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    if (registration == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    final configuration = registration.configuration;
    realDeviceLocation = _requestedLocation;
    return (
      deviceId: configuration.deviceId,
      profileIpFamilies: registration.requestedDualStack
          ? dualStackIpFamilies
          : null,
    );
  }

  Future<void> _enrollAndConnectOpenVpn(
    String token, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _nativeConnectionFailure = null;
    // Automatic WireGuard fallback changes the WFP owner before any OpenVPN
    // control-plane request. The native swap keeps all non-FuzeVPN traffic
    // blocked while this process obtains the replacement activation profile.
    if ((killSwitchEnabled || _serviceHoldsOptions) &&
        _retainedProtectionProtocol != VpnProtocol.openVpn &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'profile_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final logicalDevice = await _ensureLogicalDevice(
        token,
        operationId: operationId,
      );
      if (logicalDevice == null) return;
      final deviceId = logicalDevice.deviceId;
      if (!_acceptConnectionOperation(operationId)) return;
      final prepared = await _openVpnActivationForConnection(
        token: token,
        deviceId: deviceId,
        ipFamilies: logicalDevice.profileIpFamilies,
        operationId: operationId,
      );
      if (prepared == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      // A list read before this profile existed would hide it.
      if (PlatformFeatures.isLinux) _noteDeviceProfiles(openVpn: true);
      var activation = prepared.activation;
      if (PlatformFeatures.isLinux) {
        // The profile leads to the city the device is in, which another
        // client may have changed since the list was read.
        final target = _requestedLocation!;
        final here = await _deviceIsIn(
          target,
          token: token,
          deviceId: deviceId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        if (!here) {
          throw const ApiException(
            statusCode: HttpStatus.conflict,
            errorCode: 'device_location_locked',
          );
        }
        activation = activation.at(target.id);
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'api_activation_received',
      );
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      notifyListeners();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_started',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      _forgetTunnelCity(VpnProtocol.openVpn);
      await _openVpn.importAndConnect(activation);
      if (!_acceptConnectionOperation(operationId)) return;
      // importAndConnect succeeds only after OpenVPN Core emitted CONNECTED,
      // installed network protection and imported the identity atomically.
      // Do not turn that confirmation into a false GUI error with an immediate
      // second IPC query while the broker is rotating its pipe instance.
      _markNativeConnected(VpnProtocol.openVpn, operationId: operationId);
      // A renewed certificate connected: its pending key is the active one.
      // A tunnel started with the current certificate after a failed renewal
      // keeps the pending CSR for the next attempt.
      if (prepared.renewed) await _forgetOpenVpnRenewalRequest();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_acknowledged',
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          !identityWasReset &&
          _userAsked(operationId) &&
          await _recreateWireGuardIdentityForRecovery(
            operationId: operationId,
            clearOpenVpnProfile: true,
          )) {
        await _forgetOpenVpnRenewalRequest();
        await _enrollAndConnectOpenVpn(
          token,
          identityWasReset: true,
          operationId: operationId,
        );
        return;
      }
      await _handleOpenVpnError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
      // An account or device refusal ends the automatic chain; an API out
      // of reach while the Internet works leaves it the cache only.
      if (_automaticStealthFallback != null &&
          _acceptConnectionOperation(operationId)) {
        if (_isApiTransportError(error)) {
          final connectivity = ConnectivityProbe.reportsOffline(error)
              ? ConnectivityState.offline
              : await _checkConnectivity(operationId: operationId);
          _automaticStealthFallback =
              connectivity == ConnectivityState.online ||
                  connectivity == ConnectivityState.unknown
              ? _StealthFallback.cachedOnly
              : null;
        } else {
          _automaticStealthFallback = null;
        }
      }
    } on PlatformException catch (error) {
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          !_endedAttemptCodes.contains(error.code) &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'native_state_recovered',
          code: error.code,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _rememberOpenVpnCertificateRefusal(error.code);
      final code = _connectionFailureCode(error);
      _recordNativeConnectionFailure(operationId, code);
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'native_connect_failed',
        error: error,
      );
      // What the envelope cannot fix ends the automatic chain here.
      if (!nativeConnectAttempted ||
          !_openVpnTransportFailures.contains(error.code)) {
        _automaticStealthFallback = null;
      }
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _openVpnPlatformErrorMessage(code);
    } catch (error) {
      if (!nativeConnectAttempted && _isApiTransportFailure(error)) {
        if (!_acceptConnectionOperation(operationId)) return;
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        final marker = await _apiTransportFailureMarker(
          error,
          operationId: operationId,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        if (_automaticStealthFallback != null) {
          _automaticStealthFallback =
              marker == _apiBlockedFailureCode ||
                  marker == _apiUnreachableFailureCode
              ? _StealthFallback.cachedOnly
              : null;
        }
        _recordNativeConnectionFailure(operationId, marker);
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _apiTransportFailureMarkerMessage(marker);
        return;
      }
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'native_state_recovered',
          code: 'unexpected_error',
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_failed',
        code: 'unexpected_error',
      );
      _automaticStealthFallback = null;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Le tunnel OpenVPN n’a pas pu être démarré.';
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

  /// The text of a marker [_apiTransportFailureMarker] returned.
  String _apiTransportFailureMarkerMessage(String marker) =>
      _keptFailureMessage(marker) ??
      _liftProtectionMessage(marker) ??
      _apiUnreachableMessage;

  /// Returns the activation this connection imports, and whether it is a
  /// renewed one. A certificate that expires within [_openVpnRenewalWindow],
  /// has expired, was refused by the server or still has a renewal pending is
  /// renewed first, and the tunnel starts with the renewed one. Otherwise
  /// creating the profile with the active key replays the stored certificate
  /// for free, and its date decides. When a renewal that was only due fails
  /// without saying anything against the current certificate (no answer, a
  /// server error, the hourly limit, a node still applying), the tunnel
  /// starts with that certificate while it is still valid; the pending CSR
  /// stays for the next attempt.
  Future<({OpenVpnActivation activation, bool renewed})?>
  _openVpnActivationForConnection({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    String? pendingCsr;
    if (_openVpnRenewalRequestedDeviceId == deviceId) {
      pendingCsr = await _openVpn.renewCsr(
        accountId: profile!.userId,
        deviceId: deviceId,
      );
      if (!_acceptConnectionOperation(operationId)) return null;
      final marked = _openVpnRenewalCsrSha256;
      if (marked != null && marked != _csrSha256(pendingCsr)) {
        // The marked key is gone: a connection this window did not see
        // promoted it, or it was lost. Nothing is left to replay.
        await _forgetOpenVpnRenewalRequest();
        if (!_acceptConnectionOperation(operationId)) return null;
      }
    }
    var trigger = _openVpnRenewalTrigger(deviceId);
    OpenVpnActivation? current;
    // False once the server refused the active key's creation: its
    // certificate is no longer one to fall back on.
    var currentUsable = true;
    if (trigger == null) {
      try {
        current = await _currentOpenVpnActivation(
          token: token,
          deviceId: deviceId,
          ipFamilies: ipFamilies,
          operationId: operationId,
        );
        if (current == null || !_acceptConnectionOperation(operationId)) {
          return null;
        }
        trigger = _openVpnRenewalTrigger(deviceId);
        if (trigger == null) return (activation: current, renewed: false);
      } on ApiException catch (error) {
        // The server no longer recovers an expired certificate for its own
        // CSR, or keeps the profile for a key this device lost, and refuses
        // the creation: only a renewal replaces that certificate.
        if (error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'openvpn_profile_exists' ||
            !_acceptConnectionOperation(operationId)) {
          rethrow;
        }
        trigger = 'automatic';
        currentUsable = false;
      }
    }
    final operationBefore = _diagnosticOperation;
    final dateKnown = _knownOpenVpnNotAfter(deviceId) != null;
    try {
      final renewed = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        trigger: trigger,
        csrPem: pendingCsr,
        operationId: operationId,
      );
      return renewed == null ? null : (activation: renewed, renewed: true);
    } catch (error) {
      // Only a renewal that was due, not one of an expired or refused
      // certificate, and only a failure that leaves the current certificate
      // as it was.
      if (trigger != 'automatic' ||
          !currentUsable ||
          !_openVpnRenewalFailureTransient(error) ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      // The first acknowledgement invalidates the old certificate, even
      // when a later readiness poll ended in a timeout or server error.
      if (!_openVpnReplayExpected(deviceId)) {
        // Without a known date, only a renewal the server says it is
        // applying tells that this certificate is replaced.
        if (!dateKnown &&
            !(error is ApiException &&
                error.errorCode == 'openvpn_operation_pending')) {
          _openVpnCertificateUnansweredOperation = operationId;
        }
        rethrow;
      }
      OpenVpnActivation? fallback = current;
      if (fallback == null) {
        // A renewal left pending by an earlier attempt was tried first:
        // creating the profile with the active key replays its certificate
        // for free while the server still holds it. If the server stored the
        // renewal meanwhile, it refuses, and the renewal's failure stands.
        try {
          fallback = await _currentOpenVpnActivation(
            token: token,
            deviceId: deviceId,
            ipFamilies: ipFamilies,
            operationId: operationId,
          );
        } catch (refusal) {
          fallback = null;
          if (_openVpnRenewalFailureTransient(refusal)) {
            _openVpnCertificateUnansweredOperation = operationId;
          }
          if (refusal is ApiException &&
              refusal.errorCode == 'openvpn_profile_exists') {
            _openVpnCertificateUnread = false;
          }
        }
        if (!_acceptConnectionOperation(operationId)) return null;
      }
      if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;
      // The renewal's failure is not this connection's outcome: a native
      // failure of the tunnel that follows is reported as itself.
      _diagnosticCandidate = null;
      _diagnosticOperation = operationBefore;
      return (activation: fallback, renewed: false);
    }
  }

  /// Creates the profile with the active key, which replays its stored
  /// certificate for free, and records that certificate's date.
  Future<OpenVpnActivation?> _currentOpenVpnActivation({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    final csrPem = await _openVpn.getOrCreateCsr(
      accountId: profile!.userId,
      deviceId: deviceId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(area: 'openvpn', event: 'local_identity_ready');
    final created = await _createReadyOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
      operationId: operationId,
    );
    if (created == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    _openVpnCertificate = (deviceId: deviceId, notAfter: created.notAfter);
    return created;
  }

  /// A renewal failure that says nothing against the current certificate:
  /// no answer, a refusal whose reason was lost on the way, a server error,
  /// the hourly limit (from the server or still running here) or a node
  /// still applying an earlier change.
  static bool _openVpnRenewalFailureTransient(Object error) {
    if (error is IOException || error is TimeoutException) return true;
    if (error is! ApiException) return false;
    final status = error.statusCode;
    return error.observedHttpStatus == null ||
        error.unreadableBody ||
        status >= HttpStatus.internalServerError ||
        status == HttpStatus.tooManyRequests ||
        (status == HttpStatus.conflict &&
            error.errorCode == 'openvpn_operation_pending');
  }

  /// Why [deviceId]'s certificate is renewed before a tunnel uses it, in the
  /// support report's vocabulary, or null when it need not be.
  String? _openVpnRenewalTrigger(String deviceId) {
    final refusal = _openVpnCertificateRefusal;
    if (refusal != null && refusal.deviceId == deviceId) {
      return refusal.trigger;
    }
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    if (notAfter != null && !notAfter.isAfter(_now())) {
      return 'certificate_expired';
    }
    if ((notAfter != null &&
            !notAfter.isAfter(_now().add(_openVpnRenewalWindow))) ||
        _openVpnRenewalRequestedDeviceId == deviceId) {
      return 'automatic';
    }
    return null;
  }

  /// The certificate the broker would replay must be renewed first, which
  /// only the control plane can do.
  bool get _openVpnRenewalDueForReconnect {
    final deviceId = currentDeviceId;
    return profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) != null;
  }

  /// Only the silence of the server speaks against the certificate in use:
  /// no refusal, and no known expiry.
  bool get _openVpnCertificateOnlySuspected {
    final refusal = _openVpnCertificateRefusal;
    return refusal != null &&
        refusal.deviceId == currentDeviceId &&
        refusal.trigger == 'automatic' &&
        (_knownOpenVpnNotAfter(currentDeviceId)?.isAfter(_now()) ?? true);
  }

  DateTime? _knownOpenVpnNotAfter(String? deviceId) {
    final certificate = _openVpnCertificate;
    return certificate != null && certificate.deviceId == deviceId
        ? certificate.notAfter
        : null;
  }

  bool _openVpnCertificateKnownValid(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;

  /// Creating the profile with the active key should replay a certificate
  /// that is still valid.
  bool _openVpnReplayExpected(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId) == null
      ? _openVpnCertificateUnread &&
            _openVpnRenewalRequestedDeviceId == deviceId
      : _openVpnCertificateKnownValid(deviceId);

  // Whole days of validity left: the only certificate detail ever traced.
  int? _validityDays(DateTime? notAfter) {
    if (notAfter == null) return null;
    final remaining = notAfter.difference(_now());
    return remaining.isNegative ? 0 : remaining.inDays;
  }

  static String _csrSha256(String csrPem) =>
      sha256.convert(utf8.encode(csrPem)).toString();

  /// A server that refused this device's certificate makes the next attempt
  /// renew it instead of using it again.
  void _rememberOpenVpnCertificateRefusal(String code) {
    final trigger = _openVpnCertificateRefusals[code];
    final deviceId = currentDeviceId;
    if (trigger != null && deviceId != null) {
      _openVpnCertificateRefusal = (deviceId: deviceId, trigger: trigger);
    }
  }

  /// The local identity is gone: nothing known of its certificate applies.
  void _forgetOpenVpnCertificate() {
    _openVpnCertificate = null;
    _openVpnCertificateUnread = false;
    _openVpnCertificateRefusal = null;
  }

  Future<void> _loadOpenVpnRenewalRequest() async {
    final stored = await _safe(_store.openVpnRenewalDeviceId());
    if (_disposed || stored == null) return;
    final deviceId = currentDeviceId;
    if (deviceId != null && deviceId != stored) {
      unawaited(_safe<void>(_store.clearOpenVpnRenewalDeviceId()));
      return;
    }
    final csrSha256 = await _safe(_store.openVpnRenewalCsrSha256());
    final storedByServer = await _safe(_store.openVpnRenewalStoredByServer());
    if (_disposed ||
        _openVpnRenewalRequestedDeviceId != null ||
        (currentDeviceId != null && currentDeviceId != stored)) {
      return;
    }
    _openVpnRenewalRequestedDeviceId = stored;
    _openVpnRenewalCsrSha256 = csrSha256;
    _openVpnCertificateUnread = !(storedByServer ?? false);
  }

  // A failed write keeps the marker in memory, which still covers this run.
  Future<void> _rememberOpenVpnRenewalRequest(
    String deviceId,
    String csrSha256,
  ) async {
    _openVpnRenewalRequestedDeviceId = deviceId;
    _openVpnRenewalCsrSha256 = csrSha256;
    await _safe<void>(
      _store.saveOpenVpnRenewalDeviceId(deviceId, csrSha256: csrSha256),
    );
  }

  Future<void> _forgetOpenVpnRenewalRequest() async {
    if (_openVpnRenewalRequestedDeviceId == null) return;
    _openVpnRenewalRequestedDeviceId = null;
    _openVpnRenewalCsrSha256 = null;
    _openVpnCertificateUnread = false;
    await _safe<void>(_store.clearOpenVpnRenewalDeviceId());
  }

  /// Requests a certificate for the pending key ([csrPem] when already read).
  /// The native layer promotes that key only once a tunnel using the
  /// certificate reports CONNECTED; until then a repeated request sends the
  /// same pending CSR, which the server answers for free. The marker is
  /// persisted before the request. When the server answers that the
  /// certificate it issued for that key has expired, the local identity is
  /// replaced and a single renewal with a new key follows. [trigger] is set
  /// for automatic renewals only. Failures are rethrown, with the marker and
  /// the active identity kept for the next attempt.
  Future<OpenVpnActivation?> _requestOpenVpnRenewal({
    required String token,
    required String deviceId,
    String? trigger,
    String? csrPem,
    int? operationId,
  }) async {
    final previousOperation = _diagnosticOperation;
    _diagnosticOperation = 'renew';
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'started',
      code: trigger,
      stage: 'certificate_renewal',
      count: _validityDays(notAfter),
    );
    try {
      for (var attempt = 1; ; attempt++) {
        final pendingCsr =
            csrPem ??
            await _openVpn.renewCsr(
              accountId: profile!.userId,
              deviceId: deviceId,
            );
        csrPem = null;
        if (!_acceptConnectionOperation(operationId)) return null;
        // Recorded before the request: the server may issue the certificate,
        // and revoke the previous one, without its answer ever arriving.
        await _rememberOpenVpnRenewalRequest(deviceId, _csrSha256(pendingCsr));
        if (!_acceptConnectionOperation(operationId)) return null;
        try {
          final renewed = await _openVpnProfileWithPendingRetries(
            token: token,
            deviceId: deviceId,
            csrPem: pendingCsr,
            renew: true,
            operationId: operationId,
          );
          if (renewed == null || !_acceptConnectionOperation(operationId)) {
            return null;
          }
          _openVpnCertificate = (
            deviceId: deviceId,
            notAfter: renewed.notAfter,
          );
          _openVpnCertificateRefusal = null;
          _diagnosticOperation = previousOperation;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'completed',
            code: trigger,
            stage: 'certificate_renewal',
            count: _validityDays(renewed.notAfter),
          );
          return renewed;
        } on ApiException catch (error) {
          if (attempt > 1 ||
              error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_renewal_expired' ||
              !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          await DiagnosticLog.recordFailure(
            area: 'openvpn',
            event: 'attempt_failed',
            error: error,
            stage: 'certificate_renewal',
            attempt: attempt,
          );
          // The certificate issued for this pending key expired before any
          // tunnel used it, and the server only signs it again: both local
          // keys are discarded so that a new one obtains a certificate.
          await _openVpn.deleteProfile();
          _forgetOpenVpnCertificate();
          await _forgetOpenVpnRenewalRequest();
          if (!_acceptConnectionOperation(operationId)) return null;
        }
      }
    } on ApiException catch (error) {
      if (_acceptConnectionOperation(operationId)) {
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'certificate_renewal_failed',
          error: error,
          stage: 'certificate_renewal',
          count: _validityDays(notAfter),
        );
        _diagnosticCandidate = _apiFailureDiagnostic(
          error,
          operation: 'renew',
          stage: 'certificate_renewal',
        );
        if (error.observedHttpStatus == HttpStatus.notFound &&
            !error.unreadableBody) {
          // No profile is left to renew: the next attempt creates one.
          await _forgetOpenVpnRenewalRequest();
          _forgetOpenVpnCertificate();
        }
      }
      rethrow;
    }
  }

  /// The target OpenVPN agent polls periodically. If the API has committed the
  /// profile but has not received the target acknowledgement yet, retry the
  /// exact same CSR a bounded number of times. This is idempotent and never
  /// regenerates or exposes the native private key.
  Future<OpenVpnActivation?> _createReadyOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    try {
      return await _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      if (ipFamilies == null ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable' ||
          (error.retryAfterSeconds ?? 0) > 0) {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'ipv6_profile_fallback',
        code: 'ipv6_unavailable',
      );
      return _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        operationId: operationId,
      );
    }
  }

  void _checkOpenVpnRetryAfter(String deviceId, _OpenVpnRetryScope scope) {
    final refusal = _heldOpenVpnRefusal(deviceId, scope);
    if (refusal != null) throw refusal.answer;
  }

  Refusal? _heldOpenVpnRefusal(String deviceId, _OpenVpnRetryScope scope) {
    _openVpnRefusals.removeWhere((_, held) => held.deadline!.passed);
    // Replaying the current certificate is free under a device rate limit,
    // but a readiness delay on the creation itself still applies.
    return _openVpnRefusals[_openVpnRefusalKey(deviceId, scope)] ??
        (scope == _OpenVpnRetryScope.creation &&
                _openVpnReplayExpected(deviceId)
            ? null
            : _openVpnRefusals[_openVpnRefusalKey(
                deviceId,
                _OpenVpnRetryScope.device,
              )]);
  }

  ({String deviceId, _OpenVpnRetryScope scope, String? locationId})
  _openVpnRefusalKey(String deviceId, _OpenVpnRetryScope scope) => (
    deviceId: deviceId,
    scope: scope,
    locationId: scope == _OpenVpnRetryScope.device ? null : _enrolledLocationId,
  );

  /// Creates the profile, or with [renew] renews its certificate.
  Future<OpenVpnActivation?> _openVpnProfileWithPendingRetries({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    bool renew = false,
    int? operationId,
  }) async {
    // The server holds each request for several seconds while it waits for
    // the agent, so the bound is elapsed time rather than an attempt count.
    // The attempt cap still ends the wait if the injected clock stands still.
    const pendingBudget = Duration(seconds: 45);
    const maxAttempts = 6;
    final started = _now();
    final deadline = started.add(pendingBudget);
    final scope = renew
        ? _OpenVpnRetryScope.renewal
        : _OpenVpnRetryScope.creation;
    var progressShown = false;
    try {
      for (var attempt = 1; ; attempt++) {
        if (!_acceptConnectionOperation(operationId)) return null;
        _requireConfirmed(token);
        _checkOpenVpnRetryAfter(deviceId, scope);
        try {
          return await (renew
              ? _api.renewOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                )
              : _api.createOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                  ipFamilies: ipFamilies,
                ));
        } on ApiException catch (error) {
          final retryAfter = error.retryAfterSeconds;
          final pending =
              error.statusCode == HttpStatus.conflict &&
              error.errorCode == 'openvpn_operation_pending';
          // A pending renewal with Retry-After (including zero) means the
          // server stored this CSR and already revoked the old certificate.
          // Keep the pending marker and key, but revoke fallback immediately.
          final csrSha256 = _csrSha256(csrPem);
          if (renew &&
              pending &&
              retryAfter != null &&
              _openVpnRenewalRequestedDeviceId == deviceId &&
              _openVpnRenewalCsrSha256 == csrSha256) {
            if (_openVpnCertificate?.deviceId == deviceId) {
              _openVpnCertificate = null;
            }
            _openVpnCertificateUnread = false;
            await _safe<void>(
              _store.markOpenVpnRenewalStoredByServer(csrSha256),
            );
          }
          final limited = error.statusCode == HttpStatus.tooManyRequests;
          final ipv6Unavailable =
              !renew &&
              error.statusCode == HttpStatus.serviceUnavailable &&
              error.errorCode == 'ipv6_unavailable';
          if (retryAfter != null &&
              retryAfter > 0 &&
              (limited || pending || ipv6Unavailable)) {
            final key = _openVpnRefusalKey(
              deviceId,
              limited ? _OpenVpnRetryScope.device : scope,
            );
            _openVpnRefusals[key] = Refusal(
              code: limited ? 'rate_limited' : error.errorCode,
              status: error.statusCode,
              step: VpnProtocolPreference.openVpn,
              locationId: key.locationId,
              deadline: _deadline(Duration(seconds: retryAfter)),
            );
          }
          if (!pending ||
              // A request is pending for free only in the readiness wait,
              // which always sends Retry-After, or (a creation with
              // ip_families) in the IPv6 configuration before the server
              // counts it. Otherwise another operation of this device refused
              // it after the server counted it, and would count it again.
              (retryAfter == null && (renew || ipFamilies == null))) {
            rethrow;
          }
          if (!_acceptConnectionOperation(operationId)) return null;
          // A longer Retry-After ends this interactive attempt. Shortening
          // it would repeat a request before the server allows it.
          final seconds = retryAfter ?? 3;
          final delay = Duration(seconds: seconds);
          final now = _now();
          final elapsedMs = now.difference(started).inMilliseconds;
          if (seconds < 0 ||
              seconds > 10 ||
              attempt >= maxAttempts ||
              now.add(delay).isAfter(deadline)) {
            await DiagnosticLog.record(
              area: 'openvpn',
              event: 'profile_pending_exhausted',
              attempt: attempt,
              durationMs: elapsedMs,
            );
            rethrow;
          }
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'profile_pending_wait',
            attempt: attempt,
            // The server's hint itself, absent without Retry-After. The
            // applied delay follows from consecutive wait timestamps.
            count: error.retryAfterSeconds,
            durationMs: elapsedMs,
          );
          if (!progressShown &&
              _killSwitchBlocksEverything &&
              _retainedProtectionProtocol == VpnProtocol.openVpn) {
            // Traffic is already blocked and the only action left is
            // Disconnect, which cancels this wait: say that the preparation
            // continues instead of appearing stuck.
            progressShown = true;
            errorMessage = _openVpnPreparationProgressMessage;
            notifyListeners();
          }
          await Future<void>.delayed(delay);
        }
      }
    } finally {
      // The activation, the failure or the restored kill switch states the
      // outcome. No other command can own this notice while this one runs,
      // and an interruption (an explicit stop, a sign-out, an expiry) must
      // not leave it behind.
      if (progressShown && errorMessage == _openVpnPreparationProgressMessage) {
        errorMessage = null;
      }
    }
  }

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

  Future<void> _renewOpenVpnProfile(int operationId) async {
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId)) return;
    _diagnosticOperation = 'renew';
    if (token != null &&
        (_isUnconfirmed(token) ||
            !await _verifyDevice(always: false, operationId: operationId))) {
      await _endUnverifiedAttempt(operationId);
      return;
    }
    final deviceId = currentDeviceId;
    if (token == null || profile == null || deviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    if (PlatformFeatures.isLinux) {
      // The renewed certificate opens a tunnel to the city of the device,
      // not to a city chosen since then: the window must show that one.
      _connectionTargetLocation =
          realDeviceLocation ??
          _currentDevice?.location ??
          _connectionTargetLocation;
      final held = activeProtocol == null
          ? null
          : _heldOpenVpnRefusal(deviceId, _OpenVpnRetryScope.renewal);
      if (held != null) {
        // Nothing would be sent: the tunnel in place is not cut for it.
        if (!_transitionConnection(operationId, VpnStatus.connected)) return;
        deviceEnrollmentIssue = _waitIssue(held);
        notifyListeners();
        return;
      }
    }
    var nativeConnectAttempted = false;
    try {
      if (!await _suspendForOpenVpnRenewal(operationId)) return;
      final activation = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        operationId: operationId,
      );
      if (activation == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      Location? city;
      if (PlatformFeatures.isLinux) {
        // Read once the certificate is there: another client may have moved
        // the device while it was renewed.
        city = await _deviceCityNow(token: token, deviceId: deviceId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (city?.id != _enrolledLocationId) _doubtDeviceCity();
        _connectionTargetLocation = city ?? _connectionTargetLocation;
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _forgetTunnelCity(VpnProtocol.openVpn);
      await _openVpn.importAndConnect(
        PlatformFeatures.isLinux ? activation.at(city?.id) : activation,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      _markNativeConnected(VpnProtocol.openVpn, operationId: operationId);
      await _forgetOpenVpnRenewalRequest();
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleOpenVpnError(error, token: token, operationId: operationId);
    } on PlatformException catch (error) {
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          !_endedAttemptCodes.contains(error.code) &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
      );
      final code = _connectionFailureCode(error);
      if (nativeConnectAttempted && PlatformFeatures.isLinux) {
        // The certificate is renewed: only its tunnel failed.
        _rememberOpenVpnCertificateRefusal(error.code);
        _recordNativeConnectionFailure(operationId, code);
        errorMessage = _openVpnPlatformErrorMessage(code);
        return;
      }
      if (code != error.code) _recordNativeConnectionFailure(operationId, code);
      errorMessage = _openVpnRenewalFailureMessage(code);
    } catch (_) {
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        code: 'unexpected_error',
      );
      errorMessage = _openVpnRenewalFailureMessage(null);
    } finally {
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: PlatformFeatures.isLinux && errorMessage != null
              ? null
              : _openVpnRenewalKillSwitchMessage,
        );
      }
      notifyListeners();
    }
  }

  static const _openVpnRenewalKillSwitchMessage =
      'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.';

  String _openVpnRenewalFailureMessage(String? code) => switch (code) {
    'runtime_owned_by_another_user' => _otherSessionMessage,
    'openvpn_signer_unavailable' =>
      'Le composant OpenVPN sécurisé n’est pas disponible.',
    _excludedRangeFailureCode => _excludedRangeMessage,
    _networkConflictFailureCode => _networkConflictMessage,
    _ => 'Le profil OpenVPN n’a pas pu être renouvelé.',
  };

  /// A renewal is another connection attempt: arm the OpenVPN-owned policy
  /// before stopping an existing tunnel or contacting the control plane.
  /// When OpenVPN already owns WFP, suspend its runtime without releasing
  /// the freshly prepared filters. A WireGuard stop cannot release them
  /// after the atomic owner transfer to OpenVPN. The Linux tunnel is
  /// suspended under the protection in force, never disconnected.
  Future<bool> _suspendForOpenVpnRenewal(int operationId) async {
    // The tunnel in place may not be of the protocol whose protection is in
    // force.
    final inPlace = activeProtocol == null ? await _readTunnelInPlace() : null;
    if (!_acceptConnectionOperation(operationId)) return false;
    final protocolToStop =
        activeProtocol ?? inPlace?.protocol ?? _retainedProtectionProtocol;
    if (_serviceHoldsOptions && protocolToStop == VpnProtocol.wireGuard) {
      // The service suspends a tunnel under its own protocol only. The
      // preparation below then hands the protection over to OpenVPN.
      if (!await _prepareConnectionNetworkProtection(
        VpnProtocol.wireGuard,
        operationId: operationId,
        suspends: true,
      )) {
        return false;
      }
      await _wireguard.suspendForMigration();
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.openVpn,
      operationId: operationId,
      suspends: protocolToStop == VpnProtocol.openVpn,
    )) {
      return false;
    }
    if (_serviceHoldsOptions) {
      if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
      }
    } else if (killSwitchEnabled) {
      if (protocolToStop == VpnProtocol.wireGuard) {
        await _disconnectProtocol(VpnProtocol.wireGuard);
      } else if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return _transitionConnection(operationId, VpnStatus.preparing);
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

  Future<void> _replaceRevokedOpenVpnProfile(int operationId) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null || currentDeviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    try {
      if (activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _openVpn.deleteProfile();
    } catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
        stage: 'certificate_renewal',
      );
      errorMessage = _openVpnRenewalFailureMessage(
        error is PlatformException ? error.code : null,
      );
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _openVpnRenewalKillSwitchMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _forgetOpenVpnRenewalRequest();
    _forgetOpenVpnCertificate();
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // As after a retry: never leave an idle state over blocked traffic.
    if (_acceptConnectionOperation(operationId) &&
        activeProtocol == null &&
        (vpnStatus == VpnStatus.disconnected ||
            vpnStatus == VpnStatus.preparing) &&
        _retainedProtectionProtocol != null) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }

  /// [stealth]: a WireGuard tunnel this window brought up through the
  /// stealth engine. A [cached] one (fuzevpnd's reconnect, a recovered
  /// state) says nothing of its transport, which is read from the service.
  bool _markNativeConnected(
    VpnProtocol protocol, {
    int? operationId,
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
    // A tunnel is up: a runtime holds it.
    _runtimeAbsentObserved = false;
    // It runs under an armed protection, which replaced any table fuzevpnd
    // was still removing.
    _releasePending = _resolverPending = false;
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
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    _tunnelHealthUnconfirmed = false;
    _connectivityCycleRestarts = 0;
    connectedAt = _now();
    _legacyConnectEchoPending = !locationUnknown;
    _recordRecentLocation(tunnelLocationId);
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    return true;
  }

  String _wireGuardPlatformErrorMessage(String code) => switch (code) {
    'installation_required' =>
      'Installez FuzeVPN dans un dossier protégé pour activer le VPN.',
    'runtime_owned_by_another_user' => _otherSessionMessage,
    _deviceChangedCode => _deviceChangedMessage,
    'tunnel_handshake_timeout' => _handshakeTimeoutMessage,
    'captive_portal_suspected' => _captivePortalMessage,
    'clock_unsynchronized' => _clockUnsynchronizedMessage,
    // fuzevpnd found this computer offline after the tunnel failed.
    _offlineFailureCode => _offlineMessage,
    'stealth_entries_failed' => _stealthEntriesFailedMessage,
    'stealth_entries_expired' => _stealthEntriesExpiredMessage,
    'key_unavailable' => _localIdentityUnavailableMessage,
    'storage_failure' =>
      'Windows n’a pas pu ouvrir le stockage protégé de WireGuard.',
    'storage_error' =>
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
    'permission_denied' =>
      _linuxServiceMessage(code) ??
          'Windows n’a pas autorisé l’opération WireGuard demandée.',
    'broker_unavailable' =>
      _linuxServiceMessage(code) ??
          'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
    'broker_write_failed' =>
      'La commande WireGuard n’a pas pu être transmise au service VPN local.',
    'broker_response_timeout' =>
      'Le service WireGuard local n’a pas confirmé l’opération dans le délai prévu.',
    'broker_protocol_error' =>
      'La réponse du service WireGuard local était invalide.',
    'invalid_configuration' =>
      'La configuration WireGuard reçue de l’API est invalide.',
    _excludedRangeFailureCode => _excludedRangeMessage,
    _networkConflictFailureCode => _networkConflictMessage,
    'endpoint_resolution_failed' =>
      'Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.',
    'network_protection_failed' =>
      'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
    'wireguard_dns_configuration_failed' => _wireGuardDnsFailedMessage,
    'tunnel_failure' || 'wireguard_start_failed' =>
      'Le service de tunnel WireGuard n’a pas atteint l’état actif.',
    _ =>
      _linuxServiceMessage(code) ??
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
    'installation_required' =>
      'Installez FuzeVPN dans un dossier protégé pour activer le VPN.',
    'runtime_owned_by_another_user' => _otherSessionMessage,
    _deviceChangedCode => _deviceChangedMessage,
    'captive_portal_suspected' => _captivePortalMessage,
    'clock_unsynchronized' => _clockUnsynchronizedMessage,
    _offlineFailureCode => _offlineMessage,
    'openvpn_profile_rejected' =>
      'Le profil OpenVPN reçu est invalide sur cet ordinateur.',
    _excludedRangeFailureCode => _excludedRangeMessage,
    _networkConflictFailureCode => _networkConflictMessage,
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
    'storage_failure' when PlatformFeatures.isLinux =>
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
    'storage_error' =>
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
    'network_protection_failed' =>
      'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.',
    'permission_denied' =>
      _linuxServiceMessage(code) ??
          'Windows n’a pas autorisé l’opération OpenVPN demandée.',
    'broker_unavailable' =>
      _linuxServiceMessage(code) ??
          'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
    'broker_write_failed' =>
      'La commande OpenVPN n’a pas pu être transmise au service VPN local.',
    'broker_response_timeout' =>
      'Le service OpenVPN local n’a pas confirmé l’opération dans le délai prévu.',
    'broker_protocol_error' =>
      'La réponse du service OpenVPN local était invalide.',
    _ =>
      _linuxServiceMessage(code) ??
          'Une erreur OpenVPN non identifiée est survenue. Consultez le journal de diagnostic local.',
  };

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
    // Nothing is retained: whether a runtime exists no longer matters, and
    // the next protection status says it again.
    _runtimeAbsentObserved = false;
    _disconnectUnconfirmed = false;
    _tunnelHealthUnconfirmed = false;
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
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
    if (!_releasePending ||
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
    if (_resolverPending &&
        vpnStatus == VpnStatus.disconnected &&
        _retainedProtectionProtocol == null) {
      errorMessage ??= _resolverPendingMessage;
    }
  }

  /// Linux: the network stays blocked by a protection already released.
  bool get protectionReleasePending =>
      _releasePending &&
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
      _releasePending = status.releasePending;
      _resolverPending = status.resolverPending;
    }
  }

  /// A privileged tunnel command may complete after its IPC response is lost.
  /// The native broker publishes one non-sensitive status bit per protocol, so
  /// recover that confirmed state instead of displaying a false failure.
  Future<bool> _recoverNativeConnection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      if (!_acceptConnectionOperation(operationId)) return false;
      try {
        final connected = protocol == VpnProtocol.wireGuard
            ? await _wireguard.isConnected()
            : await _openVpn.isConnected();
        if (connected) {
          return _markNativeConnected(
            protocol,
            operationId: operationId,
            cached: true,
          );
        }
      } catch (_) {
        // The broker can be rotating its pipe/status handles. Retry briefly.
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
        final connected = protocol == VpnProtocol.wireGuard
            ? await _wireguard.isConnected()
            : await _openVpn.isConnected();
        final protectionActive = protocol == VpnProtocol.wireGuard
            ? await _wireguard.isNetworkProtectionActive()
            : await _openVpn.isNetworkProtectionActive();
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
        !_releasePending &&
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
    _profileRefusal = null;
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
    if (_refusesProfileOnly(error)) _profileRefusal = refusal;
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      deviceEnrollmentIssue = capacityIssue;
      // Renewal addresses the existing device, not a newly selected destination.
      final rejectedLocation = _diagnosticOperation == 'renew'
          ? realDeviceLocation ?? _currentDevice?.location
          : _requestedLocation;
      void refresh() =>
          _refreshAfterCapacityRejection(capacityIssue, rejectedLocation);
      if (operationId != null && operationId == _automaticChainOperation) {
        _afterFailedChain ??= refresh;
      } else {
        refresh();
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
        _profileRefusal = refusal;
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
        _profileRefusal = refusal;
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
      _cancelLaunchIntent();
      // `fuzevpn logout` is a sign-out like that of the window.
      _suspendDiagnostics(purge: externallyEnded);
      _sessionEpoch++;
      _releasedDevice = null;
      final expiringEpoch = _sessionEpoch;
      final runningConnection = _connectionCommand;
      if (runningConnection != null) {
        // An expired account must not accept a configuration or activation still
        // in flight. Native work already sent may finish, so retain uncertainty
        // until a passive observation can confirm the tunnel and filter state.
        _disconnectUnconfirmed = true;
        _invalidateConnectionOperation(state: VpnStatus.error);
        unawaited(
          _observeConnectionAfterSessionExpiry(
            runningConnection,
            expiringEpoch,
          ),
        );
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      _sessionValidationPending = false;
      _sessionStorageUnavailable = false;
      _savedSessionVerificationErrorMessage = null;
      _cancelSavedSessionVerificationRetry();
      _cancelAutomaticReconnect();
      _clearLocationMigrationState();
      currentDeviceId = null;
      realDeviceLocation = null;
      profile = null;
      _profileSessionToken = null;
      devices = const [];
      isLoadingDevices = false;
      deviceEnrollmentIssue = null;
      deviceErrorMessage = null;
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
        final writing = _sessionTokenWrite;
        if (writing != null) await _safe<void>(writing);
        await _sessions.clear(refused: refused);
      } catch (_) {
        cleanupFailed = true;
      }
      try {
        if (shared) {
          if (deviceId != null) {
            await _store.compareAndSetCurrentDeviceId(deviceId, null);
          }
        } else {
          await _store.clearCurrentDeviceId();
        }
      } catch (_) {
        cleanupFailed = true;
      }
      if (cleanupFailed && !_disposed && expiringEpoch == _sessionEpoch) {
        errorMessage =
            'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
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
    final bindingEpoch = _deviceBindingEpoch;
    final removeLocal = _isRevokingCurrentDevice;
    bool sameBinding() =>
        _isCurrentSession(sessionEpoch, userId) &&
        bindingEpoch == _deviceBindingEpoch &&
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
        bindingEpoch != _deviceBindingEpoch) {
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
          final cleared = await _keepDeviceRemoval(
            _unsavedDeviceId == device.deviceId ? null : device.deviceId,
          );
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
      final refused = error is ApiException && !_hasLocalApiCause(error);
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
        return 'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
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
    _devicesRefreshEpoch++;
    isLoadingDevices = false;
    _cancelLaunchIntent();
    cancelBrowserSignIn();
    _suspendDiagnostics(purge: true);
    _sessionEpoch++;
    _releasedDevice = null;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _clearSubscriptionState();
    _clearDnsFilterState();
    _sessionValidationPending = false;
    _sessionStorageUnavailable = false;
    _savedSessionVerificationErrorMessage = null;
    _cancelSavedSessionVerificationRetry();
    _cancelAutomaticReconnect();
    // Keep an accepted move (even one whose marker could not be saved)
    // available until the local session actually disappears.
    final interruptedMove = _trackedMigration;
    _cancelLocationMigrationPolling();
    _migrationReconnectProtocol = null;
    _migrationStopGeneration = null;
    _preparedChange = null;
    _formerTunnel = null;
    try {
      // Linux: only the service knows whether something of this account is
      // left to stop, but no disconnection is under way.
      final elsewhere = _onlyAnotherAccountProtects;
      final mayNeedDisconnect =
          !elsewhere &&
          (requiresExplicitDisconnect ||
              activeProtocol != null ||
              _retainedProtectionProtocol != null ||
              _connectionCommand != null);
      final cancellable = _connectionCommandCancellable;
      final running = _invalidateConnectionOperation(
        state: _runtimeVerificationPending
            ? VpnStatus.error
            : elsewhere
            ? null
            : mayNeedDisconnect
            ? VpnStatus.disconnecting
            : VpnStatus.disconnected,
      );
      // The window and the tray must observe the requested stop before
      // the daemon replies, even if the account cleanup then takes time.
      if (mayNeedDisconnect && !_runtimeVerificationPending) {
        _userStoppedVpn = true;
        if (!_disposed) notifyListeners();
      }
      final stop = await _interruptCommand(
        running,
        ownOnly: true,
        cancellable: cancellable,
      );
      final revocation = _deviceRevocationCommand;
      if (revocation != null) await _safe<DeviceRevocationResult>(revocation);
      final protocolToDisconnect = _runtimeVerificationPending || stop.received
          ? null
          : await _protocolRequiringDisconnect();
      if (stop.received) {
        await _observeInterruption(stop);
      } else if (protocolToDisconnect != null) {
        try {
          var stopped = true;
          if (_disconnectUnconfirmed ||
              (PlatformFeatures.isLinux && _sharedTunnelService)) {
            stopped = await _disconnectActiveTunnel(
              ownOnly: true,
              legacyOnly: stop == _Interruption.unsupported,
            );
          } else {
            await _disconnectProtocol(protocolToDisconnect);
            // During a protocol switch activeProtocol still names the previous
            // protocol while the protection may already belong to the next.
            await _releaseRemainingProtectionOwner(protocolToDisconnect);
          }
          if (stopped) {
            await _readPendingRelease();
            _markNativeDisconnected();
          } else {
            await _restoreNetworkStateAfterFailedDisconnect(null);
          }
        } catch (_) {
          await _restoreNetworkStateAfterFailedDisconnect(protocolToDisconnect);
        }
      } else if (!_runtimeVerificationPending) {
        await _restoreNetworkStateAfterFailedDisconnect(null);
      }
      if (mayNeedDisconnect && !_disposed) notifyListeners();
      try {
        // A local sign-in write already in progress must finish before the
        // sign-out clear. Otherwise its late completion could restore a token.
        final writing = _sessionTokenWrite;
        if (writing != null) await _safe<void>(writing);
        // Local sign-out must finish even while the server is unreachable.
        await _sessions.signOut(
          waitForServer: !PlatformFeatures.isLinux,
          // A CLI login can also replace the session while we wait for
          // the VPN to stop. Never revoke or erase the new session.
          expectedToken: _sharedDeviceBinding ? _profileSessionToken : null,
        );
      } catch (_) {
        errorMessage =
            'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
        return;
      }
      // Only once the session is gone: an aborted sign-out leaves the
      // account signed in, and its boot connection and reconnect data with it.
      if (PlatformFeatures.isLinux) await _forgetServiceAccount();
      final deviceId = currentDeviceId;
      currentDeviceId = null;
      if (_sharedDeviceBinding) {
        if (deviceId != null) {
          await _safe(_store.compareAndSetCurrentDeviceId(deviceId, null));
        }
      } else {
        await _safe<void>(_store.clearCurrentDeviceId());
      }
      // The stealth entries and configuration are this account's.
      await _clearStealthCache();
      profile = null;
      _profileSessionToken = null;
      devices = const [];
      revokingDeviceId = null;
      isLoadingDevices = false;
      deviceErrorMessage = null;
      deviceEnrollmentIssue = null;
      _pendingSignInPrompt = null;
      realDeviceLocation = null;
    } finally {
      _isSigningOut = false;
      if (!_disposed &&
          interruptedMove != null &&
          identical(interruptedMove, _trackedMigration) &&
          interruptedMove.userId == profile?.userId &&
          interruptedMove.deviceId == currentDeviceId) {
        _pauseLocationMigration();
      } else {
        _clearLocationMigrationState();
      }
      if (interruptedRefresh && profile != null && !_disposed) {
        // An aborted sign-out keeps the account. Refresh its old snapshot
        // without blocking Retry on the superseded GET.
        unawaited(_refreshDevices(background: true));
      }
      // Likewise, with the choice of this account to make again.
      if (PlatformFeatures.isLinux) _bindDiagnosticSession();
      if (!_disposed) notifyListeners();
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
    final states = await Future.wait([
      _readNativeState<bool>(
        _wireguard.isConnected(),
        traceStage: 'recovery_wireguard_connected',
      ),
      _readNativeState<bool>(
        _openVpn.isConnected(),
        traceStage: 'recovery_openvpn_connected',
      ),
      _nativeProtectionActive(
        VpnProtocol.wireGuard,
        tracePrefix: 'recovery_wireguard_protection',
      ),
      _nativeProtectionActive(
        VpnProtocol.openVpn,
        tracePrefix: 'recovery_openvpn_protection',
      ),
    ]);
    final released = states.every((value) => value == false);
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
    final connected = states[0] == true
        ? VpnProtocol.wireGuard
        : states[1] == true
        ? VpnProtocol.openVpn
        : null;
    final protectionOwner = states[2] == true
        ? VpnProtocol.wireGuard
        : states[3] == true
        ? VpnProtocol.openVpn
        : tunnel;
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
        states.every((value) => value == null) &&
        _lastNativeReadFailureCode == 'broker_unavailable';
    // A protection whose status could not be read is not proven gone: the
    // one this window retained stays recorded.
    final retainedUnread =
        protectionOwner == null &&
        ((_retainedProtectionProtocol == VpnProtocol.wireGuard &&
                states[2] == null) ||
            (_retainedProtectionProtocol == VpnProtocol.openVpn &&
                states[3] == null));
    if (!retainedUnread) _retainedProtectionProtocol = protectionOwner;
    _runtimeVerificationPending =
        restoringStartupState &&
        !_runtimeInteractionStarted &&
        connected == null &&
        protectionOwner == null;
    if (!_runtimeVerificationPending) _clearRuntimeVerification();
    _disconnectUnconfirmed =
        (states[0] == true && states[1] == true) ||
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
    if (restoringStartupState) {
      errorMessage = _runtimeVerificationPending
          ? _runtimeVerificationFailureMessage
          : connected != null
          ? null
          : protectionOwner != null
          ? _retainedProtectionBlocksTraffic
                ? 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.'
                : _partialProtectionMessage
          : serviceUnavailable
          ? _linuxServiceUnavailableMessage
          : 'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
    } else {
      errorMessage = connected != null
          ? 'Le tunnel VPN est toujours actif. Réessayez la déconnexion.'
          : protectionOwner != null
          ? _retainedProtectionBlocksTraffic
                ? 'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.'
                : _partialProtectionMessage
          : serviceUnavailable
          ? _linuxServiceUnavailableMessage
          : 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    }
    if (runtimeOwnedByAnotherUser) errorMessage = _otherSessionMessage;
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

/// How the automatic chain may still try the Stealth mode.
enum _StealthFallback {
  /// The tunnel failed: entries from the cache, or requested.
  entries,

  /// The API could not be reached while the Internet works: the cached
  /// configuration and entries only.
  cachedOnly,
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

/// One disconnect this window sent.
class _OwnDisconnect {
  _OwnDisconnect(this.sentAt);

  final DateTime sentAt;
  DateTime? endedAt;
}

extension FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
