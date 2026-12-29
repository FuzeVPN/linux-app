// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// What carries a WireGuard tunnel.
typedef _WireGuardTransport = ({bool stealth, bool amneziaWg});

/// A change of server from the tunnel in place: what the user is asked to
/// confirm, then what puts the former server back if the API refuses the new
/// one. Both ways to move a device use it. A connection that has to move the
/// device by itself needs no agreement, and has none.
class _ServerChange {
  _ServerChange({
    required this.targetId,
    required this.deviceId,
    required this.userId,
    required this.protocol,
    required this.preference,
    required this.tunnel,
    required this.session,
    required this.epoch,
    required this.migration,
    required this.source,
    required this.stealth,
    required this.amneziaWg,
  });

  final String targetId;

  /// The user agreed to a city: a device replaced since then is the one to
  /// move there.
  String? deviceId;
  final String? userId;

  /// The protocol, the city and the transport of the tunnel in place. The
  /// city is worked out again right before that tunnel is stopped.
  final VpnProtocol? protocol;
  Location? source;
  final bool stealth;
  final bool amneziaWg;

  /// The confirmation is for a change under this choice: one made elsewhere
  /// meanwhile (`fuzevpn set protocol`) withdraws it.
  final VpnProtocolPreference? preference;
  final int tunnel;
  final int session;
  final int epoch;
  final LocationMigration? migration;

  /// The saved choice that this change replaced, once it has.
  ({String? former})? replaced;

  /// The tunnel in place was stopped for this change.
  bool suspended = false;

  /// The device does not go to the new city: the API refused, or was not even
  /// asked.
  bool refused = false;

  /// The device left the account with the AmneziaWG profile that this change
  /// gave back: the tunnel that follows registers this computer again.
  bool released = false;
}

/// Linux: what a refusal of the API undoes. Windows keeps its own behaviour.
extension _ServerChanges on AppController {
  /// Only AmneziaWG can carry the connection to [target]. A request for its
  /// key names no city: the device has to be moved there first.
  bool _needsAmneziaWg(Location target) =>
      protocolPreference == VpnProtocolPreference.amneziaWg ||
      (protocolPreference == VpnProtocolPreference.automatic &&
          !target.supportedProtocols.contains(VpnProtocol.wireGuard));

  /// The API keeps a device in its city while it has an AmneziaWG profile.
  bool _tiedToItsCity(String targetId) =>
      PlatformFeatures.isLinux &&
      _hasAmneziaWgProfile &&
      _knownDeviceCityId != targetId;

  /// Whether this device gives its AmneziaWG profile back to reach [target]:
  /// only for a city that the user chose, or asks to connect to.
  bool _releasesAmneziaWg(Location target, int? operationId) =>
      _tiedToItsCity(target.id) &&
      (_userAsked(operationId) || _savedLocationId == target.id);

  /// Frees this device from its city for a move to [target]. True when the
  /// move can be asked for. Otherwise the change ended here: the device stays
  /// where it is, or it left the account with its profile and this computer
  /// was registered again in [target], and connected with [protocol].
  Future<bool> _leaveCity(
    Location target, {
    required String token,
    required Future<void> Function() validate,
    required VpnProtocol? protocol,
    required int? operationId,
  }) async {
    final session = _sessionEpoch;
    final userId = profile?.userId;
    bool current() =>
        _acceptConnectionOperation(operationId) &&
        _isCurrentSession(session, userId);
    try {
      await _releaseAmneziaWgProfile(
        token,
        target,
        validate: validate,
        operationId: operationId,
      );
    } catch (error) {
      if (!current()) return false;
      if (error is ApiException && error.isUnauthorized) {
        await _handleLocationMigrationError(
          error,
          token: token,
          stillCurrent: current,
        );
        return false;
      }
      _traceControllerFailure('account', 'location_migration', error);
      final connectivity = await _classifyApiFailure(
        error,
        operationId: operationId,
      );
      if (!current()) return false;
      locationMigrationError =
          _connectivityMessage(connectivity) ??
          (error is ApiException ? _localApiFailureMessage(error) : null) ??
          AppController._deviceLocationLockedMessage;
      locationMigrationMessage = null;
      pendingTargetLocation = null;
      return false;
    }
    if (!current()) return false;
    if (currentDeviceId != null) return true;
    locationMigrationMessage = null;
    pendingTargetLocation = null;
    if (selectedLocation?.id != target.id) {
      await _selectLocation(target, operationId: operationId);
      if (!current()) return false;
    }
    if (protocol == null ||
        !_transitionConnection(operationId, VpnStatus.preparing)) {
      return false;
    }
    await _startDeviceConnection(
      identityWasReset: false,
      skipLocationMigrationCheck: true,
      forcedProtocol: protocolPreference == VpnProtocolPreference.automatic
          ? null
          : protocol,
      operationId: operationId,
    );
    return false;
  }

  /// The same for a registration that the API, or the list of the account,
  /// refused for the city of the device: true when it can be sent again.
  Future<bool> _leaveCityToEnroll(
    String token, {
    required int? operationId,
  }) async {
    final session = _sessionEpoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    final target = _requestedLocation!;
    try {
      await _releaseAmneziaWgProfile(
        token,
        target,
        validate: () async {
          if (!await _deviceBindingUnchanged(deviceId)) {
            throw StateError('Le rattachement de cet appareil a changé.');
          }
          await DaemonChannel.validateStopGeneration();
          if (!_acceptConnectionOperation(operationId) ||
              !_isCurrentSession(session, userId) ||
              runtimeOwnedByAnotherUser) {
            throw PlatformException(
              code: AppController._cancelledOperationCode,
            );
          }
        },
        operationId: operationId,
      );
      return true;
    } catch (error) {
      _traceControllerFailure('account', 'location_migration', error);
      if (error is ApiException &&
          error.isUnauthorized &&
          _acceptConnectionOperation(operationId)) {
        await _expireRefusedSession(token, connectionRequest: true);
      }
      return false;
    }
  }

  /// Works out the city [change] comes back to if the API refuses it, right
  /// before the tunnel is stopped: `fuzevpn` may have brought this tunnel up,
  /// and the list read when the change was proposed may be older. False when
  /// nothing tells it.
  Future<bool> _findFormerCity(_ServerChange change, int operationId) async {
    if (tunnelLocation == null &&
        currentDeviceId != null &&
        _knownDeviceCityId == null) {
      await refreshDevices();
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    change.source =
        tunnelLocation ??
        (_deviceCityDoubtful
            ? null
            : realDeviceLocation ?? _currentDevice?.location);
    // Without a device, or with one that the account places nowhere, there is
    // nothing to come back to.
    return change.source != null ||
        currentDeviceId == null ||
        (_currentDevice != null && !_deviceCityDoubtful);
  }

  /// A request that this change needs, that the server refused a moment ago
  /// and that would not even be sent before the wait it announced is over.
  /// The tunnel in place is not given up for that answer.
  DeviceEnrollmentIssue? _heldChange(Location target, VpnProtocol protocol) {
    final deviceId = currentDeviceId;
    if (protocol == VpnProtocol.openVpn) {
      final held = deviceId == null || _openVpnReplayExpected(deviceId)
          ? null
          : _heldOpenVpnRefusal(deviceId, _OpenVpnRetryScope.device);
      return held == null ? null : _waitIssue(held);
    }
    if (_knownDeviceCityId == target.id ||
        // Another step of the chain may create the device.
        (deviceId == null &&
            protocolPreference == VpnProtocolPreference.automatic)) {
      return null;
    }
    final held = _heldRefusal(
      _needsAmneziaWg(target)
          ? VpnProtocolPreference.amneziaWg
          : VpnProtocolPreference.wireGuard,
      target.id,
    );
    if (held != null) return _waitIssue(held);
    return protocolPreference == VpnProtocolPreference.stealth &&
            _stealthRequestsHeld &&
            _usableStealthCacheFor(target.id) == null
        ? _waitIssue(
            Refusal(
              code: 'rate_limited',
              status: HttpStatus.tooManyRequests,
              step: VpnProtocolPreference.stealth,
              deadline: _stealthRequestsNotBefore,
            ),
          )
        : null;
  }

  /// [held] goes on: nothing is asked before its end.
  DeviceEnrollmentIssue _waitIssue(Refusal held) {
    final seconds = held.deadline!.seconds;
    final (kind, title) = held.isLimit
        ? (DeviceEnrollmentIssueKind.rateLimited, 'Trop de tentatives')
        : held.step == VpnProtocolPreference.openVpn
        ? (
            DeviceEnrollmentIssueKind.openVpnOperationPending,
            'OpenVPN indisponible',
          )
        : (
            DeviceEnrollmentIssueKind.nodeUnavailable,
            'Emplacement indisponible',
          );
    return DeviceEnrollmentIssue(
      kind: kind,
      title: title,
      message: DeviceEnrollmentIssue.retryIn(seconds),
      retryAfterSeconds: seconds,
      refusal: held,
    );
  }

  /// The new city becomes the saved choice before the tunnel is touched: a
  /// window closed or an answer lost during the change then still leads
  /// there. Returns why it could not, if so.
  Future<String?> _saveConfirmedChoice(
    _ServerChange change,
    Location target,
    int operationId,
  ) async {
    final former = _savedLocationId;
    final result = await _selectLocation(target, operationId: operationId);
    if (result != LocationChangePreparation.saveFailed) {
      change.replaced = (former: former);
    }
    return switch (result) {
      LocationChangePreparation.selectedLocally => null,
      LocationChangePreparation.noLongerPublished =>
        AppController._serverUnavailableMessage,
      _ =>
        experienceSettingsError ??
            'Le changement de serveur n’a pas pu être effectué.',
    };
  }

  /// Puts back the choice that [change] replaced, unless another one was made
  /// since.
  Future<void> _restoreFormerChoice(_ServerChange change) async {
    final replaced = change.replaced;
    if (replaced == null || replaced.former == change.targetId) return;
    change.replaced = null;
    final former = replaced.former;
    try {
      if (!await _store.compareAndSetSelectedLocation(
        change.targetId,
        former,
      )) {
        await _readConnectionPreferences(syncShared: true);
        return;
      }
    } catch (error) {
      // An earlier service does not know this write: the value stays, and
      // the window shows it.
      _traceControllerFailure(
        'storage',
        'preferences_selected_location',
        error,
      );
      return;
    }
    if (_disposed || _savedLocationId != change.targetId) return;
    _connectionPreferencesRevision++;
    _savedLocationId = former;
    _suggestedLocationId = null;
    selectedLocation = null;
    _unavailableLocationId = former;
    _resolveLocationSelection();
  }

  /// Ends [change] after its request, or before it when the tunnel in place
  /// was not even stopped. After a refusal the device is still in the former
  /// city: the former choice and the former tunnel come back, and
  /// the reason stays on screen. An unknown answer changes nothing: the next
  /// connection reads where the device is.
  Future<void> _endServerChange(_ServerChange change, int operationId) async {
    if (identical(_preparedChange, change)) _preparedChange = null;
    if (!PlatformFeatures.isLinux ||
        !_acceptConnectionOperation(operationId) ||
        (change.suspended && !change.refused) ||
        // Added again in the chosen city, if the user connects again.
        _deviceRemoved) {
      return;
    }
    await _restoreFormerChoice(change);
    if (!_acceptConnectionOperation(operationId)) return;
    final source = change.source;
    if (!change.suspended ||
        source == null ||
        profile == null ||
        (currentDeviceId == null && !change.released) ||
        vpnStatus == VpnStatus.connected) {
      _notifyProtocolChange();
      return;
    }
    final issue = deviceEnrollmentIssue;
    final reason = locationMigrationError ?? _refusedChangeReason(issue);
    _connectionTargetLocation =
        locations.where((item) => item.id == source.id).firstOrNull ?? source;
    if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
    await _startDeviceConnection(
      identityWasReset: false,
      // Never a second change: this one only takes the former tunnel back.
      skipLocationMigrationCheck: true,
      forcedProtocol: change.protocol,
      restored: (stealth: change.stealth, amneziaWg: change.amneziaWg),
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    if (issue?.kind == DeviceEnrollmentIssueKind.deviceLocationLocked) {
      deviceEnrollmentIssue ??= issue;
    } else {
      locationMigrationError = reason;
    }
    _notifyProtocolChange();
  }

  /// A move that the API accepted for this device, in this window or in one
  /// closed since, comes before another request. True when the attempt ends
  /// there; otherwise the connection goes on. A WireGuard connection waits
  /// only for a move known to run: it may not need the API at all.
  Future<bool> _followAcceptedMove(
    Location desired,
    VpnProtocol protocol,
    int? operationId,
  ) async {
    final marker =
        _trackedMigration ??
        await _safe<StoredLocationMigration?>(_store.locationMigration());
    if (!_acceptConnectionOperation(operationId)) return true;
    if (marker == null ||
        currentDeviceId == null ||
        marker.userId != profile?.userId ||
        marker.deviceId != currentDeviceId) {
      return false;
    }
    await _resumeStoredLocationMigration(
      operationId: operationId,
      stored: marker,
      requestedLocationId: desired.id,
      requestedProtocol: protocol,
    );
    // The move ended, and its own connection was tried.
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return true;
    }
    if (isLocationMigrationActive) {
      errorMessage = AppController._moveInProgressMessage;
      return true;
    }
    if (protocol == VpnProtocol.wireGuard) return false;
    if (locationMigration == null && _trackedMigration == null) {
      // Over: the attempt goes on only in the city that was asked for.
      if (locationMigrationError == null) {
        if (_currentDevice?.location?.id == desired.id) return false;
        _showAbandonedMove();
      }
      return true;
    }
    errorMessage = locationMigration == null
        ? AppController._moveInProgressMessage
        : locationMigrationError;
    return true;
  }

  /// The notice of a change that nothing follows any more ends with the next
  /// command, or with a connection.
  void _forgetEndedChangeNotice() {
    if (locationMigration != null || _trackedMigration != null) return;
    locationMigrationError = null;
    locationMigrationMessage = null;
  }

  /// [issue] speaks of a connection: said here of the change it refused.
  String? _refusedChangeReason(
    DeviceEnrollmentIssue? issue,
  ) => switch (issue?.kind) {
    null => errorMessage,
    DeviceEnrollmentIssueKind.nodeUnavailable =>
      'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.',
    DeviceEnrollmentIssueKind.rateLimited ||
    DeviceEnrollmentIssueKind.unknown =>
      'Le changement de serveur est momentanément indisponible. Réessayez plus tard.',
    _ => issue!.message,
  };

  /// The API does not move this device, and no AmneziaWG profile explains it:
  /// only its own city, or its removal, gets the user out of there.
  DeviceEnrollmentIssue _deviceLocationLockedIssue() {
    final city = _deviceCityDoubtful || currentDeviceId == null
        ? null
        : realDeviceLocation ?? _currentDevice?.location;
    return DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.deviceLocationLocked,
      title: currentDeviceId == null
          ? 'Connexion impossible'
          : 'Changement de serveur',
      message: city == null
          ? 'Cet ordinateur est lié à son emplacement actuel. Retirez l’appareil pour changer d’emplacement.'
          : 'Cet ordinateur est lié à l’emplacement {city}. Revenez à cet emplacement, ou retirez l’appareil pour changer d’emplacement.',
      city: city,
    );
  }
}
