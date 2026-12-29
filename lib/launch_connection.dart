// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

enum _LaunchState {
  /// Whether to connect at launch could not be read yet.
  unknown,
  pending,
  served,
  cancelled,
  expired,
}

/// What opening the window asks for, settled only once: the connection at
/// launch or, when it is off, the return of the tunnel whose protection is
/// still in force.
class _LaunchRequest {
  static const _lifetime = Duration(minutes: 5);
  static const _silenceInterval = Duration(seconds: 5);

  _LaunchState _state = _LaunchState.unknown;
  bool _connects = false;

  /// Windows: the service, its store or the catalogue made it wait. Nothing
  /// else is tried again there.
  bool deferred = false;

  /// The service was asked once to bring the former tunnel back.
  bool resumptionTried = false;

  /// The last command found the computer offline and left a silent tunnel in
  /// place, which may come back with the network: the request waits for both.
  bool waitsForNetwork = false;

  /// The user stopped the VPN before this window opened.
  bool followsStop = false;
  Timer? _deadline;
  Timer? _silence;
  bool _silenceConfirmed = false;
  Future<void>? _run;
  bool _again = false;

  bool get open =>
      _state == _LaunchState.unknown || _state == _LaunchState.pending;
  bool get isUnknown => _state == _LaunchState.unknown;
  bool get connects => _state == _LaunchState.pending && _connects;
  bool get hasDeadline => _deadline != null;

  void learn(bool connects) {
    if (!isUnknown) return;
    _state = _LaunchState.pending;
    _connects = connects;
  }

  void startDeadline() {
    if (open) {
      _deadline ??= Timer(_lifetime, () => settle(_LaunchState.expired));
    }
  }

  void settle(_LaunchState outcome) {
    if (!open) return;
    _state = outcome;
    deferred = false;
    _deadline?.cancel();
    _deadline = null;
    forgetSilence();
  }

  /// The service gave the command up before it did anything.
  void tryAgain() {
    resumptionTried = false;
    _again = true;
  }

  /// A silent tunnel may come back by itself: only a second reading, a little
  /// later, says that it did not.
  bool silenceConfirmed(void Function() readAgain) {
    if (!_silenceConfirmed) {
      _silence ??= Timer(_silenceInterval, () {
        _silence = null;
        _silenceConfirmed = true;
        readAgain();
      });
    }
    return _silenceConfirmed;
  }

  void forgetSilence() {
    _silence?.cancel();
    _silence = null;
    _silenceConfirmed = false;
  }
}

extension _LaunchConnection on AppController {
  void _cancelLaunchIntent() => _launch.settle(_LaunchState.cancelled);

  bool get _launchWasStopped =>
      _userStoppedVpn || _window.hasPendingServiceStop(_lastConnectRequest);

  /// The launch connection waits for what a later try can bring. On Linux
  /// that includes the setting itself, while the store does not answer.
  bool get _launchWaits => PlatformFeatures.isLinux
      ? _launch.connects || _launch.isUnknown
      : _launch.connects && _launch.deferred;

  /// The state a launch connection starts from: disconnected, or, on Linux,
  /// a released protection whose table fuzevpnd has not removed yet. That
  /// table holds no protection: the connection arms a new one, which
  /// replaces it (and [_markNativeConnected] forgets releasePending), as a
  /// connection the user starts from that state would.
  bool get _launchConnectionMayStart =>
      vpnStatus == VpnStatus.disconnected || protectionReleasePending;

  bool get _preferenceWritesPending =>
      _experiencePreferenceWritesPending > 0 ||
      _securityPreferenceWritesPending > 0;

  /// A new selection cancels the request, an unrelated edit only delays it.
  Future<void> _awaitPreferenceWrites() async {
    while (!_disposed && _launch.open && _preferenceWritesPending) {
      await Future.wait([
        _safe<void>(_experienceSettingsWriteQueue),
        _safe<void>(_securitySettingsWriteQueue),
      ]);
    }
  }

  // An unavailable catalogue is not an authoritative empty list. Keep the
  // original launch request only while the bounded startup retries run.
  bool _deferForMissingCatalogue() {
    if (!_locationsRefreshFailed) return false;
    _launch
      ..deferred = true
      ..startDeadline();
    _scheduleSavedSessionVerificationRetry();
    return true;
  }

  void _scheduleCatalogueResume() {
    if (!_launch.open ||
        (PlatformFeatures.isLinux ? !isInitialized : !_launch.hasDeadline)) {
      return;
    }
    // Let the publisher finish and settle preference edits.
    scheduleMicrotask(() async {
      await _awaitPreferenceWrites();
      await _resumeLaunchRequest();
    });
  }

  Future<void> _resumeLaunchRequest() => PlatformFeatures.isLinux
      ? _serveLaunchRequest()
      : _resumeDeferredLaunchConnection();

  Future<void> _resumeDeferredLaunchConnection() async {
    if (!_launchWaits || _disposed || _isSigningOut) return;
    if (_connectionPreferencesPending) {
      final epoch = _sessionEpoch;
      await _readConnectionPreferences();
      if (_disposed ||
          _isSigningOut ||
          epoch != _sessionEpoch ||
          !_launchWaits) {
        return;
      }
      if (_connectionPreferencesPending) {
        _scheduleSavedSessionVerificationRetry();
        return;
      }
    }
    // An explicit stop outlives the launch request it interrupted.
    if (_launchWasStopped ||
        runtimeOwnedByAnotherUser ||
        requiresExplicitDisconnect ||
        vpnStatus == VpnStatus.connected ||
        (profile == null && !savedSessionVerificationPending)) {
      _cancelLaunchIntent();
      return;
    }
    if (_deferForMissingCatalogue()) return;
    if (_runtimeVerificationPending ||
        savedSessionVerificationPending ||
        _isInstallingUpdate ||
        isConnectionBusy ||
        _trackedMigration != null ||
        isLocationMigrationActive ||
        isLoadingLocations ||
        !apiReachable ||
        profile == null ||
        !_launchConnectionMayStart) {
      return;
    }
    _cancelSavedSessionVerificationRetry();
    await _connectOnLaunch();
  }

  /// Resume only the original launch request. Unlike a manual click, this
  /// cannot override an earlier stop or give the request a newer timestamp.
  Future<void> _connectOnLaunch() async {
    if (PlatformFeatures.isLinux) return _serveLaunchRequest();
    if (!_launch.connects ||
        _launchWasStopped ||
        profile == null ||
        !_launchConnectionMayStart ||
        requiresExplicitDisconnect ||
        _trackedMigration != null ||
        isLocationMigrationActive ||
        isConnectionBusy) {
      return;
    }
    if (_deferForMissingCatalogue()) return;
    await _runConnectionCommand(
      (operationId) =>
          _quickConnect(operationId, disconnect: false, fromLaunch: true),
      initialState: VpnStatus.preparing,
    );
  }

  /// Linux: observes, and sends a command only once neither the service, nor
  /// `fuzevpn`, nor another account is at work. Called at the opening, then
  /// whenever something the request waits for may have changed. One run at a
  /// time, which looks again when it is called meanwhile.
  Future<void> _serveLaunchRequest() {
    final request = _launch;
    if (!PlatformFeatures.isLinux || !request.open || _disposed) {
      return Future<void>.value();
    }
    request._again = true;
    return request._run ??= _runLaunchRequest().whenComplete(() {
      request._run = null;
      if (request._again) unawaited(_serveLaunchRequest());
    });
  }

  Future<void> _runLaunchRequest() async {
    final request = _launch;
    var reconciled = false;
    while (request._again && request.open && !_disposed) {
      request._again = false;
      if (await _tryLaunchRequest(reconciled: reconciled) &&
          !reconciled &&
          isInitialized) {
        reconciled = true;
        await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
        request._again = true;
      }
    }
  }

  /// One look at the request. True when the window no longer shows what the
  /// service does, and has to read it again.
  Future<bool> _tryLaunchRequest({required bool reconciled}) async {
    final request = _launch;
    if (_userStoppedVpn) {
      _cancelLaunchIntent();
      return false;
    }
    await _awaitPreferenceWrites();
    if (!_launchMayGoOn) return false;
    if (request.isUnknown) {
      await _retryStartupPreferences();
      if (request.isUnknown || !_launchMayGoOn) return false;
    }
    if (vpnStatus == VpnStatus.connected) {
      if (!runtimeOwnedByAnotherUser) request.settle(_LaunchState.served);
      return false;
    }
    final account = savedSessionVerificationPending ? null : profile;
    if (account == null && !savedSessionVerificationPending) {
      _cancelLaunchIntent();
      return false;
    }
    if (runtimeOwnedByAnotherUser) return false;
    final retained = _retainedProtectionProtocol;
    if (retained == null) {
      if (!isInitialized || !_launchConnectionMayStart) return false;
      if (!request.connects) request.settle(_LaunchState.served);
      if (!request.connects || account == null) return false;
    }
    if (await _launchHeldBack(account)) return false;
    if (_connectionSettings.outOfReach) await _reloadSavedSettings();
    if (_connectionPreferencesPending && request.connects && isInitialized) {
      await _readConnectionPreferences();
      if (_connectionPreferencesPending) {
        _scheduleSavedSessionVerificationRetry();
        return false;
      }
    }
    if (_connectionSettings.outOfReach || !_launchMayGoOn) return false;
    final service = await _readServiceState();
    if (service == null || !_launchMayGoOn) return false;
    if (!reconciled &&
        (service.connected != (activeProtocol != null) ||
            service.ownedByAnotherUser != runtimeOwnedByAnotherUser ||
            (!service.connected &&
                (service.protected || _unprotectedTunnel(service) != null) !=
                    (retained != null)) ||
            _showsFormerServiceState(service))) {
      return true;
    }
    if (!_nobodyConnects(service)) return false;
    var connects = request.connects && account != null && isInitialized;
    if (connects &&
        (_deferForMissingCatalogue() || isLoadingLocations || !apiReachable)) {
      _scheduleSavedSessionVerificationRetry();
      connects = false;
    }
    final resumes =
        retained != null &&
        service.resumable &&
        !request.resumptionTried &&
        // Without the account, only what automatic reconnection allows.
        (automaticReconnectEnabled || connects);
    if (!resumes && !connects) {
      if (!request.connects && isInitialized) {
        request.settle(_LaunchState.served);
      }
      return false;
    }
    _cancelSavedSessionVerificationRetry();
    await _safe<void>(
      _runConnectionCommand(
        (operationId) => _runLaunchCommand(
          operationId,
          resumes: resumes,
          connects: connects,
        ),
        initialState: VpnStatus.preparing,
        fromLaunch: true,
      ),
    );
    _scheduleSavedSessionVerificationRetry();
    if (vpnStatus == VpnStatus.connected && savedSessionVerificationPending) {
      // The tunnel is back: the account can be verified through it.
      unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
    }
    return request.open && !request.resumptionTried && !request.waitsForNetwork;
  }

  bool get _launchMayGoOn =>
      !_disposed &&
      _launch.open &&
      !_launchWasStopped &&
      !_isSigningOut &&
      !isConnectionBusy &&
      !_runtimeVerificationPending &&
      !_disconnectUnconfirmed &&
      !_replayingStartupTunnelEvents &&
      !_sessionRecoveryInProgress;

  /// A change of server and the removal of this computer come first: neither
  /// is overtaken, and what they need is said instead.
  Future<bool> _launchHeldBack(UserProfile? account) async {
    StoredLocationMigration? marker = _trackedMigration;
    String? removedFrom;
    try {
      if (account == null && currentDeviceId == null) {
        removedFrom = await _store.deviceRemoved();
      }
      marker ??= await _store.locationMigration();
    } on FormatException {
      // Nothing follows a damaged marker.
    } catch (_) {
      return true;
    }
    if (!_launchMayGoOn) return true;
    if (marker != null &&
        marker.deviceId == currentDeviceId &&
        (account == null || marker.userId == account.userId)) {
      if (account == null) return true;
      _cancelLaunchIntent();
      // Under a protection, Retry follows it.
      if (_trackedMigration == null && _launchConnectionMayStart) {
        await _resumeStoredLocationMigration(stored: marker);
      }
      return true;
    }
    if (currentDeviceId != null) return false;
    if (account == null) return removedFrom != null;
    if (await _deviceRemovalKept() != true) return false;
    if (_launchMayGoOn) {
      _cancelLaunchIntent();
      _noticeDeviceRemoved();
    }
    return true;
  }

  /// What the service does now, null when it does not answer. A service that
  /// does not tell leaves what this window read of it.
  Future<_TunnelInPlace?> _readServiceState() async {
    if (_serviceHoldsOptions) {
      try {
        final status = await AppController._systemService
            .invokeMapMethod<Object?, Object?>('status');
        if (status != null) return _tunnelInPlace(status);
      } on PlatformException catch (error) {
        if (error.code != 'not_implemented') return null;
      } on MissingPluginException {
        // Nothing answers this call.
      }
    }
    return (
      protocol: activeProtocol,
      connected: activeProtocol != null,
      reason: null,
      detoured: false,
      announces: false,
      preparing: false,
      reconnecting: false,
      resumable: false,
      protected: _retainedProtectionProtocol != null,
      ownedByAnotherUser: runtimeOwnedByAnotherUser,
      stopped: null,
    );
  }

  /// Nobody holds a tunnel nor is about to: this window may act.
  bool _nobodyConnects(_TunnelInPlace service) {
    final silent =
        service.reason == 'serverSilent' || service.reason == 'replaced';
    final busy =
        service.connected ||
        service.ownedByAnotherUser ||
        service.preparing ||
        service.reconnecting ||
        service.reason == 'connecting' ||
        service.reason == 'interfaceLost' ||
        // An earlier service does not tell who else is at work.
        (service.protected && !service.announces);
    if (!silent || busy) _launch.forgetSilence();
    return !busy &&
        (!silent ||
            _launch.silenceConfirmed(() => unawaited(_serveLaunchRequest())));
  }

  Future<void> _runLaunchCommand(
    int operationId, {
    required bool resumes,
    required bool connects,
  }) async {
    final request = _launch..waitsForNetwork = false;
    // Read again right before the first command: a client may have begun.
    final service = await _readServiceState();
    if (!_acceptConnectionOperation(operationId)) return;
    if (!request.open ||
        service == null ||
        _connectionSettings.outOfReach ||
        _window.hasPendingServiceStop(_lastConnectRequest) ||
        !_nobodyConnects(service)) {
      _serviceObservationPending = true;
      await _showProtectionInForce(operationId);
      return;
    }
    request.followsStop = service.stopped == true;
    bool waitsForNetwork() => request.waitsForNetwork =
        service.reason == 'serverSilent' &&
        _nativeConnectionFailure?.code == AppController._offlineFailureCode;
    final protocol = _retainedProtectionProtocol;
    if (resumes &&
        protocol != null &&
        service.resumable &&
        (automaticReconnectEnabled || connects)) {
      request.resumptionTried = true;
      if (await _resumeFormerTunnel(operationId, protocol)) {
        request.settle(_LaunchState.served);
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      if (waitsForNetwork()) {
        request.resumptionTried = false;
        return;
      }
    }
    if (!connects || !request.open) {
      await _showProtectionInForce(operationId);
      return;
    }
    try {
      if (vpnStatus == VpnStatus.connecting) {
        await _showProtectionInForce(operationId);
      }
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      // This attempt has its own failure.
      errorMessage = null;
      await _quickConnect(operationId, disconnect: false, fromLaunch: true);
    } finally {
      // An attempt that the service gave up is made again. A stop cancels the
      // request itself.
      if (_acceptConnectionOperation(operationId) && !waitsForNetwork()) {
        request.settle(_LaunchState.served);
      }
    }
    await _keepBlockedStateShown(operationId);
  }

  /// One replay by the service, without any request to the API. It gives the
  /// tunnel in place up: a silent one stays when the replay is known to fail.
  Future<bool> _resumeFormerTunnel(
    int operationId,
    VpnProtocol protocol,
  ) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    vpnProtocol = protocol;
    errorMessage = null;
    final tunnel = await _readTunnelInPlace();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (tunnel?.reason == 'serverSilent') {
      final refusal = await _refusalInAdvance(operationId, protocol);
      if (!_acceptConnectionOperation(operationId)) return false;
      if (refusal != null) {
        await _refuseAttempt(operationId, refusal);
        return false;
      }
    }
    if (!await _prepareConnectionNetworkProtection(
          protocol,
          operationId: operationId,
        ) ||
        !_transitionConnection(operationId, VpnStatus.connecting)) {
      return false;
    }
    var restored = false;
    try {
      restored = protocol == VpnProtocol.wireGuard
          ? await _wireguard.reconnect()
          : await _openVpn.reconnect();
    } on PlatformException catch (error) {
      _traceControllerFailure(
        protocol == VpnProtocol.openVpn ? 'openvpn' : 'wireguard',
        'startup_resume',
        error,
      );
      if (protocol == VpnProtocol.openVpn) {
        _rememberOpenVpnCertificateRefusal(error.code);
      }
      final code = AppController._connectionFailureCode(error);
      _recordNativeConnectionFailure(operationId, code);
      if (_transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = _platformFailureMessage(protocol, code);
      }
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    restored =
        restored || (await _safe(_isTunnelStillConnected(protocol)) ?? false);
    if (!restored ||
        !_markNativeConnected(
          protocol,
          operationId: operationId,
          cached: true,
        )) {
      return false;
    }
    if (protocol == VpnProtocol.openVpn) {
      // The server accepted the certificate it was suspected of refusing.
      _openVpnCertificateRefusal = null;
    }
    return true;
  }

  Future<void> _showProtectionInForce(int operationId) async {
    if (!await _restoreRetainedNetworkProtection(
      operationId: operationId,
      fallback: AppController._interruptedUnderKillSwitch,
    )) {
      _transitionConnection(operationId, VpnStatus.disconnected);
    }
    _notifyProtocolChange();
  }

  /// Some early exits of a connection attempt assume they started idle. From
  /// a retained kill switch, never leave an idle state over blocked traffic.
  /// Their own text (e.g. a migration in progress) would promise a resumption
  /// that nothing schedules, so the plain kill-switch notice replaces it. On
  /// Linux an attempt refused before its preparation leaves the traffic blocked
  /// as well: its reason stays, under the blocked state.
  Future<void> _keepBlockedStateShown(int operationId) async {
    if (!_acceptConnectionOperation(operationId) ||
        activeProtocol != null ||
        _retainedProtectionProtocol == null ||
        !{
          VpnStatus.disconnected,
          VpnStatus.preparing,
          if (PlatformFeatures.isLinux && _retainedProtectionBlocksTraffic)
            VpnStatus.error,
        }.contains(vpnStatus)) {
      return;
    }
    await _restoreRetainedNetworkProtection(operationId: operationId);
  }
}
