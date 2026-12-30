// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Reconcile connectivity hints and service events with commands in progress.
extension _ServiceEvents on AppController {
  Future<void> _handleWindowsConnectivityEvent(
    WindowsConnectivityEvent event,
  ) async {
    if (_disposed) return;
    if (event == WindowsConnectivityEvent.systemResumed) {
      // A resume never comes from this window's own command, and the
      // monotonic clock of the window stands still while the computer
      // sleeps: a window opened just before the suspend no longer applies.
      _reconnect.acceptEvents();
      final since = connectedAt;
      if (PlatformFeatures.isLinux && since != null) {
        // The time asleep belongs to the duration of a tunnel still there.
        connectedAt = since;
        _notifyIfActive();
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
    _reconnect.forgetSilence();
    if (PlatformFeatures.isLinux && !isInitialized) {
      _networkReturnedDuringStartup = true;
    }
    await _recoverSavedSession(allowAutoConnect: !_userStoppedVpn);
    unawaited(_serveLaunchRequest());
    if (_disposed || _isSigningOut || runtimeOwnedByAnotherUser) return;
    if (PlatformFeatures.isLinux &&
        event == WindowsConnectivityEvent.networkAvailable &&
        isLocationMigrationPaused &&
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
            (_reconnect.protocol == null ||
                _retainedProtectionProtocol == null))) {
      return;
    }
    if (_reconnect.ignoringEvents) return;
    if (vpnStatus == VpnStatus.connected && activeProtocol != null) {
      _reconnect.remember(activeProtocol!, _observedTransport);
    }
    if (_reconnect.protocol == null ||
        _automaticReconnectInProgress ||
        isConnectionBusy ||
        // Nothing can be scheduled while no runtime exists: the hint must
        // not use up the restarts of the cycle that follows.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    final delay = _reconnect.restartForEvent(
      resumed: event == WindowsConnectivityEvent.systemResumed,
    );
    if (delay != null) _scheduleAutomaticReconnect(delay: delay);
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
                deviceErrorMessage == AppController._offlineMessage)) &&
        profile != null &&
        !isLoadingDevices) {
      unawaited(refreshDevices());
    }
    if (mayReload && linux) {
      if (subscriptionErrorMessage == AppController._offlineMessage) {
        unawaited(refreshSubscription());
      }
      if (dnsFilterErrorMessage == AppController._offlineMessage) {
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
      _migrationReconnect = null;
      _serviceLocationUnknown = true;
      _doubtDeviceCity();
      _legacyConnectEchoPending = false;
    } else if (event == ServiceTunnelEvent.restarted ||
        event == ServiceTunnelEvent.subscribed) {
      // hello may have answered before the first waitEvent response,
      // even from an instance that is no longer running.
      final restarted = event == ServiceTunnelEvent.restarted;
      _tunnelRevision++;
      _serviceTimeline.clearDisconnects();
      _legacyConnectEchoPending = false;
      if (restarted) {
        // The stop generation starts again with the service.
        _missEvents(_MissedEvents.serviceRestarted);
        _migrationReconnect = null;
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
    final arrivals = receivedAt.isEmpty ? [_serviceTime()] : receivedAt;
    // During startup, and while its queued changes are handed over, the
    // owner of a tunnel announced meanwhile is not known yet: a disconnect
    // stops this window's VPN only when startup found one this window shows
    // or retains. Otherwise another account connecting and disconnecting
    // meanwhile would cancel the launch connection.
    final ownerUnknown = !isInitialized || _replayingStartupTunnelEvents;
    final externalStop = switch (event) {
      ServiceTunnelEvent.disconnectedElsewhere =>
        _serviceTimeline.hasCurrentArrival(arrivals),
      ServiceTunnelEvent.disconnected => _serviceTimeline.consumeLegacyStops(
        arrivals,
      ),
      _ => false,
    };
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
      _beginExplicitStop();
      _connectionSettings.released();
      _tunnelRevision++;
      // The service already released the old tunnel. A second stop after
      // enrollment would instead tear down a later connection from the CLI.
      if (!ownerUnknown &&
          _stopRequest == null &&
          _connectionCommand != null &&
          _connectionCommandCancellable) {
        _cancelCommandFromService(_command);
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
    if (connected && _serviceTimeline.hasCurrentArrival(arrivals)) {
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
        _migrationReconnect = null;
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
}
