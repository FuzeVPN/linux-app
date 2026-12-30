// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// One permission to reconnect, bound to the service command that asked
/// for it. A stop discards the whole permission, never the remote move.
typedef _MigrationReconnect = ({
  VpnProtocol protocol,
  String? generation,
  bool prepared,
});

typedef _MigrationOwner = ({
  int session,
  String? userId,
  String? deviceId,
  int epoch,
});

/// Confirm, persist and follow a server change until the device can reconnect.
extension _LocationMigrationFlow on AppController {
  static const _migrationStorageWarning =
      'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
  static const _progressUnavailable =
      'La progression du changement de serveur est momentanément indisponible.';
  static const _moveUnavailable =
      'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';

  // A local stop can invalidate the VPN command while an accepted move
  // still belongs to this account and device.
  _MigrationOwner get _migrationOwner => (
    session: _sessionEpoch,
    userId: profile?.userId,
    deviceId: currentDeviceId,
    epoch: _migrationPolling.epoch,
  );

  bool _ownsMigration(_MigrationOwner owner) =>
      _isCurrentSession(owner.session, owner.userId) &&
      owner.epoch == _migrationPolling.epoch &&
      owner.deviceId == currentDeviceId;

  // Only an explicit API answer can establish that a device or move is gone.
  static bool _migrationNotFound(ApiException error) =>
      error.statusCode == HttpStatus.notFound &&
      error.observedHttpStatus == HttpStatus.notFound &&
      error.errorCode == 'not_found';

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
                    ? AppController._deviceUnverifiedMessage
                    : _connectionPreferencesPending
                    ? _connectionPreferenceError
                    : !stillCurrent
                    ? 'Le changement de serveur n’a pas pu être effectué.'
                    : target == null
                    ? AppController._serverUnavailableMessage
                    : _openVpnRefusalFor(target) ??
                          AppController._serverIncompatibleMessage);
      if (identical(pendingTargetLocation, prepared)) {
        pendingTargetLocation = null;
      }
      if (change != null) await _endServerChange(change, operationId);
      _notifyIfActive();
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
            ? AppController._serverUnavailableMessage
            : experienceSettingsError;
        throw StateError('La destination n’a pas pu être enregistrée.');
      }
      pendingTargetLocation = null;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        forcedProtocol: protocolPreference == VpnProtocolPreference.automatic
            ? null
            : targetProtocol,
        operationId: operationId,
      );
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _showFailedChange(sourceProtocol, operationId, cause);
      _notifyIfActive();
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
    final owner = _migrationOwner;
    final activeProfile = profile;
    final deviceId = owner.deviceId;
    bool currentDevice() => _ownsMigration(owner);
    bool currentAttempt() =>
        _acceptConnectionOperation(operationId) && currentDevice();
    final token = await _safe(_accessToken());
    if (!currentAttempt()) return;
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
          ? AppController._protectedStorageError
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
      _notifyIfActive();
      return;
    }

    locationMigrationError = null;
    locationMigrationMessage = 'Changement de serveur…';
    final inPlace = suspends ?? reconnectProtocol;
    final resumeWith =
        destinationProtocol ??
        reconnectProtocol ??
        (connectWhenReady ? VpnProtocol.openVpn : null);
    try {
      _requireConfirmed(token);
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
      if (!currentAttempt()) return;
      _notifyIfActive();
      _invalidateDeviceSnapshots();
      // Only the atomic migration route can move a shared device.
      final tunnelAtRequest = tunnelRevision;
      bool currentTunnel() =>
          currentAttempt() && tunnelAtRequest == tunnelRevision;
      Future<void> validateMove() async {
        if (!await _deviceBindingUnchanged(deviceId)) {
          throw StateError('Le rattachement de cet appareil a changé.');
        }
        await DaemonChannel.validateStopGeneration();
        if (!currentTunnel()) {
          throw PlatformException(code: 'operation_cancelled');
        }
      }

      await validateMove();
      if (_releasesAmneziaWg(target, operationId)) {
        if (!await _leaveCity(
          target,
          token: token,
          validate: validateMove,
          protocol: resumeWith,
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
        current: currentTunnel,
      );
      if (placed == null) {
        throw PlatformException(code: AppController._cancelledOperationCode);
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
      if (currentTunnel()) _requestMigrationReconnect(resumeWith);
      try {
        await _store.saveLocationMigration(marker);
      } catch (_) {
        if (!currentDevice()) return;
        _migrationSaveWarning = _migrationStorageWarning;
      }
      if (!currentDevice()) return;
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      if (!currentAttempt()) return;
      if (_migrationNotFound(error)) {
        if (await _currentDeviceRemoved(operationId)) {
          // The user agreed to this city: the computer is added again there.
          if (selectedLocation?.id != target.id) {
            await _selectLocation(target, operationId: operationId);
          }
          await _restoreRetainedNetworkProtection(operationId: operationId);
          _notifyIfActive();
          return;
        }
        if (!currentAttempt()) return;
      }
      await _handleLocationMigrationError(
        error,
        token: token,
        stillCurrent: currentAttempt,
      );
      await _restoreUnsuspendedTunnel(inPlace, operationId);
    } catch (error) {
      if (!currentAttempt()) return;
      final connectivity = await _classifyApiFailure(
        error,
        operationId: operationId,
      );
      if (!currentAttempt()) return;
      locationMigrationError =
          _connectivityMessage(connectivity) ??
          'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
      locationMigrationMessage = null;
      if (_trackedMigration == null) pendingTargetLocation = null;
      await _restoreUnsuspendedTunnel(inPlace, operationId);
      _notifyIfActive();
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
            (isLocationMigrationActive
                ? AppController._moveContinuesUnderKillSwitch
                : null),
      );
      if (!retained &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      _notifyIfActive();
    }
  }

  void _requestMigrationReconnect(VpnProtocol? protocol) {
    _migrationReconnect = protocol == null
        ? null
        : (
            protocol: protocol,
            generation: DaemonChannel.currentStopGeneration,
            prepared: DaemonChannel.currentStopGenerationPrepared,
          );
  }

  void _trackLocationMigration(StoredLocationMigration marker) {
    _trackedMigration = marker;
    _migrationSaveWarning = null;
    _migrationConflictLocationId = null;
    _keepNewerSelection = false;
    _migrationReconnect = null;
    _restartMigrationPollingWindow(marker: marker);
  }

  void _restartMigrationPollingWindow({StoredLocationMigration? marker}) {
    if (isLocationMigrationPaused) locationMigrationMessage = null;
    _migrationPolling.restart(marker: marker);
  }

  bool _matchesDevice(StoredLocationMigration? marker) =>
      marker != null &&
      marker.userId == profile?.userId &&
      marker.deviceId == currentDeviceId;

  Future<void> _resumeStoredLocationMigration({
    int? operationId,
    StoredLocationMigration? stored,
    String? requestedLocationId,
    VpnProtocol requestedProtocol = VpnProtocol.openVpn,
  }) async {
    final owner = _migrationOwner;
    if (owner.userId == null || owner.deviceId == null) return;
    if (stored == null && _matchesDevice(_trackedMigration)) {
      // Reopening the window must not reset a newer selection or the
      // cancellation of a delayed reconnect, even before the first GET.
      await pollLocationMigrationNow();
      return;
    }
    final marker =
        stored ??
        await _safe<StoredLocationMigration?>(_store.locationMigration());
    if (!_ownsMigration(owner) ||
        marker == null ||
        !_matchesDevice(marker) ||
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
    if (stopped) _migrationReconnect = null;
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
        _migrationReconnect = null;
        _showProtectionLeftByMove();
        locationMigrationMessage = null;
        locationMigrationError =
            'Le changement de serveur nécessite une intervention. Réessayez plus tard ou contactez l’assistance.';
        break;
    }
    if (_isCurrentSession(sessionEpoch, userId)) _notifyIfActive();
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
    final sessionEpoch = _sessionEpoch;
    final userId = profile?.userId;
    final scheduled = _migrationPolling.schedule(seconds, () {
      if (_isCurrentSession(sessionEpoch, userId)) {
        unawaited(_pollLocationMigration());
      }
    });
    if (!scheduled) _pauseLocationMigration();
  }

  void _pauseLocationMigration() {
    _migrationPolling.pause(_notifyIfActive);
    locationMigrationMessage =
        'Le suivi du changement de serveur est en pause.';
    _notifyIfActive();
  }

  Future<void> _pollLocationMigration({int? operationId}) async {
    if (isPollingLocationMigration) return;
    if (migrationRetryPending) {
      locationMigrationError ??= _progressUnavailable;
      _scheduleLocationMigrationPoll(1);
      return;
    }
    final migration = locationMigration;
    final marker = _trackedMigration;
    final deviceId = migration?.deviceId ?? marker?.deviceId;
    final migrationId = migration?.migrationId ?? marker?.migrationId;
    final targetId = migration?.targetLocationId ?? marker?.targetLocationId;
    final owner = _migrationOwner;
    bool current() =>
        _ownsMigration(owner) && identical(locationMigration, migration);
    if (deviceId == null ||
        migrationId == null ||
        deviceId != owner.deviceId ||
        owner.userId == null ||
        (marker != null && marker.userId != owner.userId) ||
        !current()) {
      return;
    }
    _migrationPolling.beginPoll();
    isPollingLocationMigration = true;
    _notifyIfActive();
    String? token;
    try {
      token = await _safe<String?>(_accessToken());
      if (!current()) return;
      if (token == null) {
        locationMigrationError = _progressUnavailable;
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
      locationMigrationError = _progressUnavailable;
      _scheduleLocationMigrationPoll(2);
    } finally {
      if (owner.epoch == _migrationPolling.epoch &&
          _isCurrentSession(owner.session, owner.userId)) {
        isPollingLocationMigration = false;
        _notifyIfActive();
      }
    }
  }

  /// The CLI writes its choice before it connects, so even a failed attempt
  /// can supersede this move without a corresponding tunnel event.
  Future<bool> _saveMigrationSelection(
    String id,
    bool Function() current, {
    required bool missing,
  }) async {
    if (_keepNewerSelection) return false;
    final marker = _trackedMigration;
    final revision = _connectionPreferencesRevision + 1;
    if (_sharedConnectionPreferences) {
      await _readConnectionPreferences(syncShared: true);
      if (!current() ||
          _connectionPreferencesRevision != revision ||
          _connectionPreferencesPending ||
          _keepNewerSelection) {
        return false;
      }
    }
    final saved = _savedLocationId;
    // A missing move cannot overrule even the choice that preceded it.
    if (missing &&
        PlatformFeatures.isLinux &&
        (_locationReadPending || (saved != null && saved != id))) {
      return false;
    }
    if (!_sharedConnectionPreferences) {
      await _store.saveSelectedLocation(id);
      return true;
    }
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

  /// Publish only after the durable selection and migration cleanup succeed.
  void _adoptMigrationSelection(Location target, {int? operationId}) {
    selectedLocation = target;
    _connectionPreferencesRevision++;
    _savedLocationId = target.id;
    _suggestedLocationId = null;
    _connectionStateMachine.retarget(operationId, target);
    _locationSelectionUnavailable = false;
    _unavailableLocationId = null;
  }

  /// Ready and missing moves need the same durable evidence. Only a ready
  /// move has a destination to corroborate. A missing one cannot reconnect.
  Future<({Location target, bool saved})?> _confirmMigrationDestination(
    bool Function() current, {
    LocationMigration? ready,
  }) async {
    final refresh = _devicesRefreshEpoch + 1;
    final mutation = _devicesMutationEpoch;
    // A missing move has only this one snapshot for evidence. For ready,
    // another refresh of the same device and city must not replay the save.
    bool sameDevice() =>
        current() &&
        mutation == _devicesMutationEpoch &&
        (ready != null || refresh == _devicesRefreshEpoch);
    await refreshDevices();
    final confirmed = _currentDevice?.location;
    if (!sameDevice() ||
        refresh != _devicesRefreshEpoch ||
        !devicesReachable ||
        confirmed == null) {
      return null;
    }

    // One stale device list is common. Two matching observations of a
    // different city establish where the device is, never consent to connect.
    if (ready != null &&
        ready.targetLocationId != confirmed.id &&
        _migrationConflictLocationId != confirmed.id) {
      _migrationConflictLocationId = confirmed.id;
      return null;
    }
    final target = ready == null
        ? confirmed
        : locations.where((item) => item.id == confirmed.id).firstOrNull ??
              confirmed;
    bool confirmedHere() =>
        sameDevice() && _currentDevice?.location?.id == target.id;
    final saved = await _saveMigrationSelection(
      target.id,
      confirmedHere,
      missing: ready == null,
    );
    if (!confirmedHere()) return null;
    if (ready == null) {
      if (!saved || _keepNewerSelection) _cancelLaunchIntent();
    } else if (!saved) {
      _keepNewerSelection = true;
    }

    // A previous profile may still reach the source node. Clear it even
    // if another device refresh began while the marker was being removed.
    await _store.clearLocationMigration();
    if (!current()) return null;
    await _clearStealthCache();
    if (!confirmedHere()) return null;

    return (target: target, saved: saved);
  }

  Future<void> _finishLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    final owner = _migrationOwner;
    bool tracking() =>
        _ownsMigration(owner) && identical(locationMigration, migration);
    if (operationId == null) {
      final running = _connectionCommand;
      if (running != null) await _safe(running);
      if (!tracking()) return;
      if (isConnectionBusy) {
        _scheduleLocationMigrationPoll(2);
        return;
      }
      if (runtimeOwnedByAnotherUser ||
          _runtimeVerificationPending ||
          activeProtocol != null) {
        _migrationReconnect = null;
      }
    }

    _migrationPolling.stopTimer();
    final confirmation = await _safe(
      _confirmMigrationDestination(
        () => tracking() && _acceptConnectionOperation(operationId),
        ready: migration,
      ),
    );
    if (!tracking()) return;
    if (!_acceptConnectionOperation(operationId)) {
      // Retry the local confirmation outside the cancelled command.
      _migrationReconnect = null;
      _scheduleLocationMigrationPoll(1);
      return;
    }
    if (confirmation == null) {
      locationMigrationMessage = null;
      locationMigrationError =
          'Le serveur est prêt, mais sa confirmation locale a échoué. La reprise sera retentée automatiquement.';
      _scheduleLocationMigrationPoll(2);
      return;
    }

    _invalidateDeviceSnapshots();
    final target = confirmation.target;
    realDeviceLocation = target;
    if (!_keepNewerSelection) {
      _adoptMigrationSelection(target, operationId: operationId);
    }
    if (_keepNewerSelection || target.id != migration.targetLocationId) {
      _clearLocationMigrationState();
      _cancelLaunchIntent();
      _showAbandonedMove();
      _notifyIfActive();
      return;
    }
    final reconnect = _migrationReconnect;
    _clearLocationMigrationState(reconnects: reconnect != null);
    locationMigrationMessage = AppController._moveDoneMessage;
    if (reconnect == null || profile == null) {
      _notifyIfActive();
      return;
    }
    if (operationId == null &&
        _usesLinuxService &&
        reconnect.generation == null) {
      // An older daemon cannot prove that a stop did not occur while we waited.
      locationMigrationError = locationMigrationMessage;
      _showProtectionLeftByMove();
      _notifyIfActive();
      return;
    }
    await _reconnectAfterMigration(reconnect, target.id, operationId);
  }

  Future<void> _reconnectAfterMigration(
    _MigrationReconnect reconnect,
    String locationId,
    int? operationId,
  ) async {
    final owner = _migrationOwner;
    final revision = tunnelRevision + (operationId == null ? 1 : 0);
    final preference = _savedProtocol;
    Future<void> connect(int id) async {
      // A CLI change of protocol does not advance the stop generation.
      if (_sharedConnectionPreferences) {
        final next = _connectionPreferencesRevision + 1;
        await _readConnectionPreferences(syncShared: true);
        if (next != _connectionPreferencesRevision ||
            _connectionPreferencesPending ||
            _savedLocationId != locationId ||
            _savedProtocol != preference) {
          return;
        }
      }
      if (!_ownsMigration(owner) ||
          runtimeOwnedByAnotherUser ||
          activeProtocol != null ||
          tunnelRevision != revision ||
          !DaemonChannel.resumeStopGeneration(
            reconnect.generation,
            prepared: reconnect.prepared,
          )) {
        return;
      }
      vpnProtocol = reconnect.protocol;
      if (!_transitionConnection(id, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        skipLocationMigrationCheck: true,
        forcedProtocol:
            PlatformFeatures.isLinux &&
                protocolPreference == VpnProtocolPreference.automatic
            ? null
            : reconnect.protocol,
        operationId: id,
      );
    }

    if (operationId != null) {
      _notifyIfActive();
      await connect(operationId);
    } else {
      await _runConnectionCommand(connect, initialState: vpnStatus);
      _showProtectionLeftByMove();
      _notifyIfActive();
    }
  }

  /// The move ended without leading where the user chose to go.
  void _showAbandonedMove() {
    locationMigrationError = AppController._moveAbandonedMessage;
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
    final connectivity = AppController._isApiTransportError(error)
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
      locationMigrationError = localMessage ?? _progressUnavailable;
      final seconds = error.retryAfterSeconds ?? 2;
      final marker = _trackedMigration;
      if (error.statusCode == 429 && seconds > 0 && marker != null) {
        final wait = Duration(seconds: seconds);
        final held = _migrationPolling.deferRetry(marker, wait);
        _trackedMigration = held;
        try {
          await _store.saveLocationMigration(held);
        } catch (_) {
          if (!stillCurrent()) return;
          _migrationSaveWarning = _migrationStorageWarning;
        }
        if (!stillCurrent()) return;
      }
      _scheduleLocationMigrationPoll(seconds);
      _notifyIfActive();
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
    } else if (keepResumeMarker && _migrationNotFound(error)) {
      await _reconcileMissingLocationMigration();
      return;
    } else if (_locationCapacityIssue(error) case final capacityIssue?) {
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
        locationMigrationError = _moveUnavailable;
      }
    } else if (error.errorCode == 'device_location_locked' &&
        PlatformFeatures.isLinux &&
        !_hasAmneziaWgProfile) {
      locationMigrationError = null;
      deviceEnrollmentIssue = _deviceLocationLockedIssue();
    } else {
      locationMigrationError = switch (error.errorCode) {
        'device_location_locked' => AppController._deviceLocationLockedMessage,
        'location_migration_pending' =>
          'Un changement de serveur est déjà en cours pour cet appareil. Réessayez dans quelques minutes.',
        'location_migration_blocked' || 'target_ca_mismatch' =>
          'Le serveur cible ne peut pas être préparé pour le moment. Réessayez plus tard ou contactez l’assistance.',
        'target_unavailable' || 'openvpn_signer_unavailable' =>
          'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.',
        'invalid_location' ||
        'not_found' ||
        'location_migration_conflict' => AppController._moveAbandonedMessage,
        _ => _moveUnavailable,
      };
    }
    locationMigrationMessage = null;
    if (!keepResumeMarker) {
      locationMigration = null;
      pendingTargetLocation = null;
    }
    _notifyIfActive();
  }

  Future<void> _reconcileMissingLocationMigration() async {
    final owner = _migrationOwner;
    final migration = locationMigration;
    bool tracking() =>
        _ownsMigration(owner) && identical(locationMigration, migration);
    locationMigrationMessage = null;
    locationMigrationError = AppController._moveAbandonedMessage;
    if (owner.userId != null && owner.deviceId != null) {
      final result = await _safe(_confirmMigrationDestination(tracking));
      if (!tracking()) return;
      if (result != null) {
        final preserve = !result.saved || _keepNewerSelection;
        _clearLocationMigrationState();
        realDeviceLocation = result.target;
        if (preserve) {
          _showAbandonedMove();
        } else {
          _adoptMigrationSelection(result.target);
        }
      }
    }
    _notifyIfActive();
  }

  void _cancelLocationMigrationPolling({bool clear = false}) {
    _migrationPolling.cancel(clear: clear);
    isPollingLocationMigration = false;
  }

  /// A failed sign-out keeps the accepted move even if saving its marker
  /// failed. The old reconnect request is never restored.
  void _settleInterruptedMigration(StoredLocationMigration? move) {
    if (!_disposed &&
        identical(move, _trackedMigration) &&
        _matchesDevice(move)) {
      _pauseLocationMigration();
    } else {
      _clearLocationMigrationState();
    }
  }

  void _clearLocationMigrationState({bool reconnects = false}) {
    _cancelLocationMigrationPolling(clear: true);
    if (migrationShowsConnectionError ||
        (vpnStatus != VpnStatus.blocked &&
            AppController._moveProgressMessages.contains(errorMessage))) {
      errorMessage = null;
    }
    locationMigration = null;
    pendingTargetLocation = null;
    locationMigrationMessage = null;
    locationMigrationError = null;
    _migrationReconnect = null;
    _preparedChange = null;
    _trackedMigration = null;
    _migrationSaveWarning = null;
    _migrationConflictLocationId = null;
    _keepNewerSelection = false;
    if (!reconnects) _showProtectionLeftByMove();
  }
}
