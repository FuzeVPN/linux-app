// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// The tunnel this window last showed as connected, with its city when it was
/// confirmed. It outlives the loss: the service brings the same tunnel back,
/// and no other one is rebuilt automatically.
typedef _FormerTunnel = ({
  VpnProtocol protocol,
  WireGuardTransport transport,
  String? cityId,
});

/// Announcements that were lost or are still on their way, and that may
/// include a stop of the user.
enum _MissedEvents { serviceRestarted, historyLost, generationChanged }

class _Recovery {
  _MissedEvents? missed;

  /// A look at the service is running: nothing schedules another one.
  bool looking = false;

  /// The generation of the attempt that runs.
  int? attempt;
}

/// Linux: after a loss that nobody asked for, the service and this window
/// never try at the same time. The service comes first, and this window takes
/// over when it does not succeed.
extension _AutomaticRecovery on AppController {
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
    return (
      protocol: protocol,
      transport: _observedTransport,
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
    _reconnect.lost(tunnel.protocol, tunnel.transport);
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
        : WireGuardTransport.observed(transport) == former.transport;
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
    _reconnect.missedEvents();
  }

  /// Whether the user may have stopped the VPN during [missed]. An earlier
  /// service does not tell: only its restart is not a stop.
  bool _mayHideStop(_MissedEvents missed, TunnelInPlace service) =>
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

  RecoveryStep _nextStep(TunnelInPlace service, {required bool tunnelUp}) =>
      _reconnect.stepFor(
        service,
        tunnelUp: tunnelUp,
        migrating: _trackedMigration != null || isLocationMigrationActive,
      );

  /// One turn of the recovery: looks at the service, then acts or looks again
  /// later. [scheduled] is the stop generation when this turn was decided.
  Future<void> _recoverTunnel(
    Future<({String? generation})?>? scheduled,
  ) async {
    final recovery = _recovery;
    final protocol = _reconnect.protocol;
    if (!_automaticReconnectAllowed ||
        protocol == null ||
        recovery.looking ||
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
        protocol == _reconnect.protocol &&
        shown == (vpnStatus == VpnStatus.connected) &&
        !_reconnect.scheduled &&
        !isConnectionBusy;
    recovery.looking = true;
    final TunnelInPlace? service;
    ({String? generation})? now;
    var step = RecoveryStep.observe;
    try {
      final before = await scheduled;
      if (scheduled != null) now = await _scheduledReconnectState();
      service = await _readServiceState();
      if (!current()) return;
      if (service != null && service.connected != shown) {
        step = RecoveryStep.reconcile;
      } else if (service != null) {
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
        // Only a takeover requires a proven network and a rebuildable tunnel.
        if (step == RecoveryStep.takeOver &&
            (!await _canRebuildFormerTunnel(protocol) ||
                !current() ||
                !await _networkProven())) {
          step = RecoveryStep.observe;
        }
        if (!current()) return;
      }
    } finally {
      recovery.looking = false;
    }
    if (step == RecoveryStep.reconcile) {
      await _handleServiceTunnelEvent(ServiceTunnelEvent.reconcile, const []);
      return;
    }
    if (service == null || step == RecoveryStep.observe) {
      _scheduleAutomaticReconnect(
        delay: ReconnectSchedule.observationInterval,
        scheduledState: service?.stopped == null
            ? scheduled
            : Future.value(now),
      );
      return;
    }
    // A replay needs no device lookup. For a rebuild the command rechecks
    // the binding after reading shared preferences.
    final canResume =
        shown ||
        step == RecoveryStep.takeOver ||
        (service.announces
            ? service.resumable
            : _retainedProtectionProtocol != null ||
                  (profile != null && selectedLocation != null));
    if (!canResume) {
      final removed = currentDeviceId == null
          ? await _deviceRemovalKept()
          : false;
      if (!current()) return;
      if (removed == true) {
        _cancelAutomaticReconnect();
        _noticeDeviceRemoved();
        return;
      }
      if (removed == null || !_formerTunnelMatches(protocol)) {
        _reconnect.countAttempt();
        _scheduleAutomaticReconnect();
        return;
      }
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
          takesOver: step == RecoveryStep.takeOver,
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
      _scheduleAutomaticReconnect(delay: ReconnectSchedule.observationInterval);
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
      _cancelCommandFromService(_command);
      return;
    }
    final step = service == null
        ? RecoveryStep.observe
        : _nextStep(service, tunnelUp: tunnelUp);
    final replaced = step == RecoveryStep.reconcile;
    if (stopped ||
        service == null ||
        protocol != _reconnect.protocol ||
        (service.announces && service.connected != tunnelUp) ||
        replaced ||
        step == RecoveryStep.observe ||
        (step == RecoveryStep.takeOver && !takesOver)) {
      // The next observation will already see the new protocol. Discard
      // the previous destination and retry intent before adopting it.
      if (replaced) _cancelAutomaticReconnect();
      _serviceObservationPending = true;
      await _restoreNetworkStateAfterFailedDisconnect(
        null,
        operationId: operationId,
        unconfirmedLocation: replaced,
        restoringStartupState: true,
      );
      if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
        errorMessage = cause;
      }
      return;
    }
    _reconnect.countAttempt();
    await _performAutomaticReconnect(
      operationId,
      protocol: protocol,
      service: service,
    );
  }

  /// The former tunnel is the one the user still wants, and this window can
  /// connect it by itself.
  Future<bool> _canRebuildFormerTunnel(VpnProtocol protocol) async =>
      _formerTunnelMatches(protocol) &&
      (currentDeviceId != null || await _deviceRemovalKept() == false);

  bool _formerTunnelMatches(VpnProtocol protocol) {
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
        !isLocationMigrationActive;
  }

  /// Taking over ends the attempts of the service: only once this window has
  /// a reason to go further. One test a minute.
  Future<bool> _networkProven() async {
    if (!_reconnect.beginNetworkTest()) return false;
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
    final otherTransport = former.transport == WireGuardTransport.stealth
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
    _connectionStateMachine.retarget(
      operationId,
      locations.firstWhere((location) => location.id == former.cityId),
    );
    deviceEnrollmentIssue = null;
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    await _startDeviceConnection(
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
    required bool rebuild,
  }) async {
    if (rebuild) {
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
      }.contains(_command?.failure) &&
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
