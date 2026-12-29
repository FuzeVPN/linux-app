// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// The tunnel this window last showed as connected, with its city when it was
/// confirmed. It outlives the loss: the service brings the same tunnel back,
/// and no other one is rebuilt automatically.
typedef _FormerTunnel = ({
  VpnProtocol protocol,
  _WireGuardTransport transport,
  String? cityId,
});

/// Announcements that were lost or are still on their way, and that may
/// include a stop of the user.
enum _MissedEvents { serviceRestarted, historyLost, generationChanged }

/// What the state of the service allows this window to do about a lost tunnel.
enum _RecoveryStep { observe, takeOver, act }

class _Recovery {
  _MissedEvents? missed;

  /// A look at the service is running: nothing schedules another one.
  bool looking = false;

  /// Since when the service tries by itself, and since when the tunnel in
  /// place carries nothing, both without interruption.
  Duration? serviceTriesSince;
  Duration? silentSince;
  Duration? networkTestedAt;

  /// The generation of the attempt that runs.
  int? attempt;
}

/// Linux: after a loss that nobody asked for, the service and this window
/// never try at the same time. The service comes first, and this window takes
/// over when it does not succeed.
extension _AutomaticRecovery on AppController {
  static const _serviceHeadStart = Duration(seconds: 60);
  static const _observationInterval = Duration(seconds: 5);
  static const _longestDelay = Duration(minutes: 5);

  Duration get _nextReconnectDelay {
    const delays = AppController._reconnectDelays;
    final attempts = _automaticReconnectAttempts;
    return attempts < delays.length
        ? Duration(seconds: delays[attempts])
        : _longestDelay;
  }

  /// The tunnel shown as connected here, also while its state cannot be read.
  _FormerTunnel? get _shownTunnel {
    final protocol = activeProtocol;
    if (!PlatformFeatures.isLinux ||
        protocol == null ||
        runtimeOwnedByAnotherUser ||
        (vpnStatus != VpnStatus.connected && !_disconnectUnconfirmed)) {
      return null;
    }
    // Already lost when its state could no longer be read.
    if (vpnStatus != VpnStatus.connected && _formerTunnel != null) {
      return _formerTunnel;
    }
    final wireGuard = protocol == VpnProtocol.wireGuard;
    return (
      protocol: protocol,
      transport: (
        stealth: wireGuard && _stealthActive,
        amneziaWg: wireGuard && _amneziaWgActive,
      ),
      cityId: _knownTunnelLocationIds[protocol],
    );
  }

  /// [tunnel] is no longer connected, and no stop explains it.
  void _noteTunnelLost(_FormerTunnel tunnel) {
    // It refused something asked while the tunnel was up, and would hide why
    // nothing is connected now.
    deviceEnrollmentIssue = null;
    if (_userStoppedVpn) return;
    _formerTunnel = tunnel;
    if (!automaticReconnectEnabled) return;
    _cancelAutomaticReconnect();
    _automaticReconnectIntent = tunnel.protocol;
    _reconnectThroughStealth = tunnel.transport.stealth;
    _reconnectThroughAmneziaWg = tunnel.transport.amneziaWg;
    _ignoreConnectivityEventsUntil = _elapsed();
  }

  /// No other city was chosen since a tunnel to [city].
  bool _stillChosen(String city) =>
      !_connectionPreferencesPending &&
      (_savedLocationId == null || _savedLocationId == city);

  /// Whether the connected tunnel is [former]. After its restart, the service
  /// does not tell who connected it: neither another transport, nor one that
  /// it does not name, nor another chosen city is the former tunnel.
  bool _isFormerTunnel(
    _FormerTunnel? former,
    StealthTunnelState? transport, {
    required bool serviceRestarted,
  }) {
    if (former == null || former.protocol != activeProtocol) return false;
    if (serviceRestarted &&
        former.cityId != null &&
        !_stillChosen(former.cityId!)) {
      return false;
    }
    if (former.protocol == VpnProtocol.openVpn) return true;
    return transport == null
        ? !serviceRestarted
        : transport.stealth == former.transport.stealth &&
              transport.amneziaWg == former.transport.amneziaWg;
  }

  /// A tunnel towards the requested city is about to replace the one of
  /// [protocol]: the service no longer brings back a tunnel to another city.
  void _forgetTunnelCity(VpnProtocol protocol) {
    _knownTunnelLocationIds.remove(protocol);
    if (_formerTunnel?.cityId != _requestedLocation?.id) _formerTunnel = null;
  }

  void _missEvents(_MissedEvents missed) {
    // A lost history may hide more than a restart.
    if (_recovery.missed != _MissedEvents.historyLost) {
      _recovery.missed = missed;
    }
    _recovery.serviceTriesSince = null;
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
  }

  /// Whether the user may have stopped the VPN during [missed]. An earlier
  /// service does not tell: only its restart is not a stop.
  bool _mayHideStop(_MissedEvents missed, _TunnelInPlace service) =>
      service.stopped ?? missed != _MissedEvents.serviceRestarted;

  /// Nothing else schedules the next look at the service when the state, a
  /// write or a command prevented it.
  void _keepRecovering() {
    if (PlatformFeatures.isLinux &&
        vpnStatus != VpnStatus.connected &&
        !_recovery.looking &&
        !isConnectionBusy) {
      _scheduleAutomaticReconnect();
    }
  }

  /// The tunnel may come back by itself, and its announcement be lost. The
  /// text on screen is the cause of the interruption: it stays until then.
  Future<void> _observeTunnelReturn() async {
    _idleServiceChecks = 0;
    _tunnelHealthCheckInProgress = true;
    var connected = false;
    var outdated = false;
    try {
      final service = await _readServiceState();
      outdated =
          service != null &&
          (_saysServiceAway || _showsFormerServiceState(service));
      connected = _serviceHoldsOptions
          ? service?.connected ?? false
          : await _safe(_wireguard.isConnected()) == true ||
                await _safe(_openVpn.isConnected()) == true;
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    if ((connected || outdated) && !_disposed && !isConnectionBusy) {
      await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
    }
  }

  _RecoveryStep _recoveryStep(_TunnelInPlace service) {
    final recovery = _recovery;
    if (!service.reconnecting) recovery.serviceTriesSince = null;
    final silent =
        service.reason == 'serverSilent' || service.reason == 'replaced';
    if (!silent) recovery.silentSince = null;
    if (service.ownedByAnotherUser ||
        _trackedMigration != null ||
        isLocationMigrationActive) {
      return _RecoveryStep.observe;
    }
    if (!service.announces) return _RecoveryStep.act;
    if (service.preparing) return _RecoveryStep.observe;
    if (service.reconnecting) {
      final since = recovery.serviceTriesSince ??= _elapsed();
      return _elapsed() - since < _serviceHeadStart
          ? _RecoveryStep.observe
          : _RecoveryStep.takeOver;
    }
    if (service.reason == 'connecting' || service.reason == 'interfaceLost') {
      return _RecoveryStep.observe;
    }
    if (silent) {
      // The server may answer again within a moment.
      final since = recovery.silentSince ??= _elapsed();
      if (_elapsed() - since < _observationInterval) {
        return _RecoveryStep.observe;
      }
    }
    return _RecoveryStep.act;
  }

  /// The same for a tunnel that is up: its transport is chosen again for this
  /// network, unless another client is preparing its own connection.
  _RecoveryStep _nextStep(_TunnelInPlace service, {required bool tunnelUp}) =>
      !tunnelUp
      ? _recoveryStep(service)
      : service.preparing
      ? _RecoveryStep.observe
      : _RecoveryStep.act;

  /// One turn of the recovery: looks at the service, then acts or looks again
  /// later. [scheduled] is the stop generation when this turn was decided.
  Future<void> _recoverTunnel(
    Future<({String? generation})?>? scheduled,
  ) async {
    _automaticReconnectTimer = null;
    final recovery = _recovery;
    final protocol = _automaticReconnectIntent;
    if (_disposed ||
        protocol == null ||
        recovery.looking ||
        !automaticReconnectEnabled ||
        _userStoppedVpn ||
        _disconnectUnconfirmed ||
        runtimeOwnedByAnotherUser ||
        _window.hasPendingServiceStop(_lastConnectRequest)) {
      return;
    }
    if (isConnectionBusy) {
      _scheduleAutomaticReconnect(
        delay: const Duration(seconds: 1),
        scheduledState: scheduled,
      );
      return;
    }
    final shown = vpnStatus == VpnStatus.connected;
    final revision = _tunnelRevision;
    bool current() =>
        !_disposed &&
        revision == _tunnelRevision &&
        protocol == _automaticReconnectIntent &&
        shown == (vpnStatus == VpnStatus.connected) &&
        _automaticReconnectTimer == null &&
        !isConnectionBusy;
    recovery.looking = true;
    final _TunnelInPlace? service;
    ({String? generation})? now;
    var step = _RecoveryStep.observe;
    var rebuilds = false;
    try {
      final before = await scheduled;
      if (scheduled != null) now = await _scheduledReconnectState();
      service = await _readServiceState();
      if (!current()) return;
      if (service != null &&
          (service.connected == shown || service.ownedByAnotherUser)) {
        if (service.stopped != null &&
            (before == null || before.generation != now?.generation)) {
          recovery.missed ??= _MissedEvents.generationChanged;
        }
        final missed = recovery.missed;
        recovery.missed = null;
        if (missed != null && _mayHideStop(missed, service)) {
          _cancelAutomaticReconnect();
          return;
        }
        step = _nextStep(service, tunnelUp: shown);
        rebuilds = await _canRebuildFormerTunnel(protocol);
        if (step == _RecoveryStep.takeOver &&
            !(rebuilds && await _networkProven())) {
          step = _RecoveryStep.observe;
        }
        if (!current()) return;
      }
    } finally {
      recovery.looking = false;
    }
    if (service != null &&
        service.connected != shown &&
        !service.ownedByAnotherUser) {
      await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
      return;
    }
    if (service == null || step == _RecoveryStep.observe) {
      _scheduleAutomaticReconnect(
        delay: _observationInterval,
        scheduledState: service?.stopped == null
            ? scheduled
            : Future.value(now),
      );
      return;
    }
    final possible =
        shown ||
        rebuilds ||
        (service.announces
            ? service.resumable
            : _retainedProtectionProtocol != null ||
                  (profile != null && selectedLocation != null));
    if (!possible) {
      // Only the user can go on, with Retry.
      if (currentDeviceId == null && await _deviceRemovalKept() == true) {
        if (!current()) return;
        _cancelAutomaticReconnect();
        _noticeDeviceRemoved();
        return;
      }
      _automaticReconnectAttempts++;
      _scheduleAutomaticReconnect();
      return;
    }
    final before = service.stopped != null ? now : await scheduled;
    if (!current()) return;
    // An observation since the event found this tunnel still connected.
    if (shown) _formerTunnel = _shownTunnel;
    // Known from the very first change of state of that command.
    recovery.attempt = _connectionStateMachine.generation + 1;
    try {
      await _runConnectionCommand(
        (operationId) => _attemptRecovery(
          operationId,
          protocol: protocol,
          tunnelUp: shown,
          takesOver: step == _RecoveryStep.takeOver,
          tracked: scheduled != null,
          before: before,
        ),
        initialState: VpnStatus.preparing,
      );
    } finally {
      recovery.attempt = null;
      _notifyProtocolChange();
    }
    if (_serviceObservationPending && !isConnectionBusy) {
      await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
    }
    // This attempt gave way, and a tunnel that is up is not watched.
    if (shown && vpnStatus == VpnStatus.connected) {
      _scheduleAutomaticReconnect(delay: _observationInterval);
    }
  }

  /// One attempt, unless something began or came back since the last look.
  Future<void> _attemptRecovery(
    int operationId, {
    required VpnProtocol protocol,
    required bool tunnelUp,
    required bool takesOver,
    required bool tracked,
    required ({String? generation})? before,
  }) async {
    final cause = _showsFailure ? _failureCause : errorMessage;
    if (_sharedConnectionPreferences) {
      await _readConnectionPreferences(syncShared: true);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final service = await _readServiceState();
    if (!_acceptConnectionOperation(operationId)) return;
    final stopped =
        _window.hasPendingServiceStop(_lastConnectRequest) ||
        (tracked &&
            (before == null ||
                before.generation != DaemonChannel.currentStopGeneration));
    if (stopped && service?.stopped == null) {
      _cancelCommandFromService?.call();
      return;
    }
    final step = service == null
        ? _RecoveryStep.act
        : _nextStep(service, tunnelUp: tunnelUp);
    if (stopped ||
        service == null ||
        protocol != _automaticReconnectIntent ||
        (service.announces && service.connected != tunnelUp) ||
        step == _RecoveryStep.observe ||
        (step == _RecoveryStep.takeOver && !takesOver)) {
      _serviceObservationPending = true;
      await _restoreNetworkStateAfterFailedDisconnect(
        null,
        operationId: operationId,
        restoringStartupState: true,
      );
      if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
        errorMessage = cause;
      }
      return;
    }
    _automaticReconnectAttempts++;
    await _performAutomaticReconnect(
      operationId,
      protocol: protocol,
      service: service,
    );
  }

  /// The former tunnel is the one the user still wants, and this window can
  /// connect it by itself.
  Future<bool> _canRebuildFormerTunnel(VpnProtocol protocol) async {
    final former = _formerTunnel;
    final city = former?.protocol == protocol ? former!.cityId : null;
    return PlatformFeatures.isLinux &&
        city != null &&
        profile != null &&
        automaticReconnectEnabled &&
        !_userStoppedVpn &&
        _stillChosen(city) &&
        locations.any((location) => location.id == city) &&
        _trackedMigration == null &&
        !isLocationMigrationActive &&
        (currentDeviceId != null || await _deviceRemovalKept() == false);
  }

  /// Taking over ends the attempts of the service: only once this window has
  /// a reason to go further. One test a minute.
  Future<bool> _networkProven() async {
    final tested = _recovery.networkTestedAt;
    if (tested != null && _elapsed() - tested < _serviceHeadStart) return false;
    _recovery.networkTestedAt = _elapsed();
    _api.resetConnections();
    final token = await _safe(_accessToken());
    if (token != null &&
        !_isUnconfirmed(token) &&
        await _safe(_api.devices(token)) != null) {
      return true;
    }
    final former = _formerTunnel;
    if (former == null ||
        protocolPreference != VpnProtocolPreference.automatic) {
      return false;
    }
    final otherTransport = former.transport.stealth
        ? _wireGuardProfileRecord?.locationId == former.cityId
        : _usableStealthCacheFor(former.cityId) != null;
    return otherTransport &&
        await _checkConnectivity() == ConnectivityState.online;
  }

  Future<void> _rebuildFormerTunnel(
    int operationId,
    VpnProtocol protocol,
  ) async {
    final former = _formerTunnel!;
    _connectionTargetLocation = locations.firstWhere(
      (location) => location.id == former.cityId,
    );
    deviceEnrollmentIssue = null;
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: automatic ? null : protocol,
      restored: automatic || protocol == VpnProtocol.openVpn
          ? null
          : former.transport,
      operationId: operationId,
    );
  }

  /// Rebuilds the former tunnel through the account. While the account cannot
  /// be reached, the service replays that tunnel, if [resumable].
  Future<void> _bringTunnelBack(
    int operationId,
    VpnProtocol protocol, {
    required bool resumable,
  }) async {
    if (await _canRebuildFormerTunnel(protocol)) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _rebuildFormerTunnel(operationId, protocol);
      if (!_acceptConnectionOperation(operationId) ||
          vpnStatus == VpnStatus.connected ||
          !_resumptionStillPossible) {
        return;
      }
      final service = await _readServiceState();
      resumable =
          service != null &&
          !service.connected &&
          (service.announces ? service.resumable : resumable);
    }
    if (!resumable || !_acceptConnectionOperation(operationId)) return;
    if (protocol == VpnProtocol.openVpn && !_openVpnReplayAllowed) return;
    if (vpnStatus != VpnStatus.preparing &&
        !_transitionConnection(operationId, VpnStatus.preparing)) {
      return;
    }
    await _resumeFormerTunnel(operationId, protocol);
  }

  /// The attempt ended before any tunnel was tried, and nothing that the
  /// account or this network answered speaks against the former one.
  bool get _resumptionStillPossible =>
      const {
        null,
        AppController._apiUnreachableFailureCode,
        AppController._apiBlockedFailureCode,
        AppController._apiClockFailureCode,
      }.contains(_nativeConnectionFailure?.code) &&
      const {
        null,
        DeviceEnrollmentIssueKind.unknown,
        DeviceEnrollmentIssueKind.rateLimited,
        DeviceEnrollmentIssueKind.nodeUnavailable,
      }.contains(deviceEnrollmentIssue?.kind);

  /// The service replays the certificate without looking at its date. One
  /// that is only suspected may still be the right one: trying it again costs
  /// nothing, and nothing else is left while the account is out of reach.
  bool get _openVpnReplayAllowed {
    final deviceId = currentDeviceId;
    if (deviceId == null) return true;
    final trigger = _openVpnRenewalTrigger(deviceId);
    return trigger == null ||
        (trigger == 'automatic' && _openVpnCertificateKnownValid(deviceId)) ||
        _openVpnCertificateOnlySuspected;
  }
}
