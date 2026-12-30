// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Periodic observations of a tunnel or protection, independent of user commands.
extension _TunnelMonitor on AppController {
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
          _notifyIfActive();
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
        _reconnect.lost(
          protocol,
          WireGuardTransport.observed(_tunnelTransport),
        );
      }
      final retainedProtection = await _restoreRetainedNetworkProtection(
        expectedGeneration: generation,
        message: AppController._interruptedUnderKillSwitch,
      );
      if (!_isCurrentConnectionGeneration(generation)) return;
      if (retainedProtection) {
        if (PlatformFeatures.isLinux && !runtimeOwnedByAnotherUser) {
          errorMessage = _lastServiceStateMessage = _withoutTunnelMessage(
            service,
          );
        }
        _notifyIfActive();
        return;
      }
      if (_protection.presence.unknown) {
        // Losing the tunnel does not confirm that its protection is gone.
        // Keep a stop action and retry before scheduling any reconnection.
        _disconnectUnconfirmed = true;
        _tunnelHealthUnconfirmed = true;
        _transitionConnection(null, VpnStatus.error);
        tunnelLocationId = null;
        connectedAt = null;
        errorMessage =
            'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
        _notifyIfActive();
        return;
      }
      if (_transitionConnection(null, VpnStatus.disconnected)) {
        activeProtocol = null;
        _retainedProtectionProtocol = null;
        tunnelLocationId = null;
        connectedAt = null;
        errorMessage = PlatformFeatures.isLinux && _userStoppedVpn
            ? null
            : AppController._interruptedMessage;
        _forgetUnusedOptions();
        // The protection is gone, but maybe not its table yet.
        _holdPendingRelease();
        _notifyIfActive();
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
                  ? AppController._linuxServiceMessage(error.code)
                  : null) ??
              'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
          _notifyIfActive();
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
}
