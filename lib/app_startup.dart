// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Read saved choices, observe the service and only then allow remote requests.
extension _AppStartup on AppController {
  Future<void> _initialize() async {
    if (_disposed) return;
    if (PlatformFeatures.isLinux) _launch.startDeadline();
    // The XDG home directory and PATH can be on a slow filesystem. Neither
    // the service listener nor the launch connection requires this setting.
    unawaited(readLaunchAtStartup());
    await _loadStartupPreferences();
    if (_disposed) return;
    _startServiceListeners();
    // Subscribe before either read. The first waitEvent only observes changes
    // made after the subscription, including a stop requested by the CLI.
    final (_, device) = await (
      _loadLanguage(),
      _traceOptionalLoad<String?>(
        _store.currentDeviceId(),
        stage: 'stored_device_binding',
      ),
    ).wait;
    if (_disposed) return;
    currentDeviceId = device;
    await _loadOpenVpnRenewalRequest();
    if (_disposed) return;

    final epoch = _sessionEpoch;
    final token = await _readSavedSessionToken();
    if (_disposed) return;
    if (_isCurrentSessionEpoch(epoch)) {
      _sessionValidationPending = token != null || _sessionStorageUnavailable;
      if (_linuxReports != null && !_sessionValidationPending) {
        // Signed out, or expired, before this window: nothing stays of that
        // account, not even its choice.
        _suspendDiagnostics(purge: true);
      }
    }

    // A retained lock can outlive this window. Only the native cache can
    // resume it. Gate all GUI API requests on the service observation.
    await _restoreStartupRuntime(epoch, hasToken: token != null);
    if (_disposed) return;
    await _loadStartupData(epoch, token);
    if (_disposed) return;

    if (_connectionPreferencesPending && _launchConnectionMayStart) {
      errorMessage ??= _connectionPreferenceError;
    }
    isInitialized = true;
    _scheduleRuntimeVerificationRetry();
    _scheduleSavedSessionVerificationRetry();
    _startTunnelHealthMonitoring();
    _notifyIfActive();
    if (_networkReturnedDuringStartup) _reloadUnreachableData();
    // A tunnel change announced meanwhile (`fuzevpn connect` or
    // `disconnect`) is followed before the launch connection may start.
    await _replayStartupTunnelEvents();
    if (_disposed) return;
    // An unavailable update endpoint never blocks account or VPN startup.
    // Linux packages are updated by APT or DNF, never by the application.
    if (PlatformFeatures.inAppUpdates) unawaited(updates.checkForUpdates());
    if (_isCurrentSessionEpoch(epoch) &&
        (PlatformFeatures.isLinux || !_connectionPreferencesPending)) {
      await _connectOnLaunch();
    }
    if (!_disposed) _prepareProtocolsIfPossible();
  }

  Future<void> _loadStartupPreferences() async {
    _protocolReadPending = true;
    _locationReadPending = true;
    _sharedConnectionPreferences = PlatformFeatures.isLinux;
    // Each read can open a service connection. Overlap independent reads
    // in small groups and keep the selection ahead of its history fallback.
    await Future.wait([
      _loadTheme(),
      _readConnectionPreferences(),
      _readLaunchPreferences(),
    ]);
    if (_disposed) return;
    await Future.wait([_loadSecuritySettings(), _loadSplitTunnelSettings()]);
    if (_disposed) return;
    await _experience.loadLocations();
  }

  void _startServiceListeners() {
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
  }

  Future<void> _restoreStartupRuntime(
    int epoch, {
    required bool hasToken,
  }) async {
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
    if (_isCurrentSessionEpoch(epoch)) {
      _launch.deferred =
          _launch.connects &&
          hasToken &&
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
    } else if (_isCurrentSessionEpoch(epoch) &&
        hasToken &&
        automaticReconnectEnabled &&
        // A disconnect sent elsewhere since the runtime was read released
        // this protection: the state read is stale, and resuming would arm
        // the kill switch again ([_replayStartupTunnelEvents] reads it).
        !_launchWasStopped &&
        vpnStatus == VpnStatus.blocked &&
        retainedProtocol != null) {
      // No observed transport before startup. Use the saved preference.
      _reconnect.remember(
        retainedProtocol,
        WireGuardTransport.direct.withPreference(protocolPreference),
      );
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
  }

  Future<void> _loadStartupData(int epoch, String? token) async {
    if (_runtimeVerificationPending ||
        _disconnectUnconfirmed ||
        (vpnStatus == VpnStatus.blocked &&
            !_apiReachableUnderRetainedProtection)) {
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
      return;
    }
    await Future.wait([
      refreshLocations(_unavailableLocationId),
      _loadProfile(token, expectedSessionEpoch: epoch),
    ]);
    final userId = profile?.userId;
    if (!_isCurrentSessionEpoch(epoch) || userId == null) return;
    await refreshDevices();
    // A retained kill switch only permits loading the account.
    if (_isCurrentSession(epoch, userId) && vpnStatus != VpnStatus.blocked) {
      await _resumeStoredLocationMigration();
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
        _notifyIfActive();
      }
      // The service may also have started between the reading of the security
      // settings and that of its state.
      if (_connectionSettings.outOfReach) {
        await _reloadSavedSettings();
        if (_disposed) return;
        _notifyIfActive();
      }
    }
    if (!_themeReadPending &&
        !_languageReadPending &&
        !_experience.readsPending) {
      return;
    }
    if (_themeReadPending) await _loadTheme();
    if (_languageReadPending) await _loadLanguage();
    if (_experience.readsPending) await _experience.retryLocations();
    _notifyIfActive();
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
    if (_experience.recentReadPending && _savedLocationId == null) {
      await _experience.retryRecentForSelection(
        () => revision == _connectionPreferencesRevision,
      );
      if (_disposed || revision != _connectionPreferencesRevision) return;
    }
    if (isInitialized && !_connectionPreferencesPending) {
      _resolveLocationSelection();
      if (errorMessage == AppController._protectedStorageError ||
          errorMessage == AppController._protocolChoiceRequired) {
        errorMessage = null;
      }
      _notifyIfActive();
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
        _notifyIfActive();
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
      _notifyIfActive();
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
}
