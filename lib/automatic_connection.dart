// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Linux keeps one operation, node and device across all transports.
/// Only an actual failed handshake (including a stalled first exchange)
/// teaches the next connection to skip a direct transport.
///
/// A refusal of the server that is about the profile of one step leads to the
/// next one ([_profileRefusal]). One that is about the account, the session,
/// the device or this computer ends the chain.
extension _AutomaticConnection on AppController {
  Future<void> _connectAutomatic(
    String token, {
    required DeviceKey? resetKey,
    required int? operationId,
  }) async {
    final location = _requestedLocation!;
    final session = _sessionEpoch;
    final userId = profile!.userId;
    var binding = _deviceBindingEpoch;
    var device = currentDeviceId;
    // A first registration, or the one that follows a revoked key, changes
    // the binding. Only accept the one this very command obtained.
    bool sameDevice() {
      if (binding == _deviceBindingEpoch) return device == currentDeviceId;
      if (currentDeviceId == null ||
          _enrolledBinding !=
              (
                operationId: operationId,
                binding: _deviceBindingEpoch,
                deviceId: currentDeviceId,
              )) {
        return false;
      }
      binding = _deviceBindingEpoch;
      device = currentDeviceId;
      return true;
    }

    bool current() =>
        _isCurrentSession(session, userId) &&
        _acceptConnectionOperation(operationId) &&
        sameDevice() &&
        _requestedLocation?.id == location.id &&
        !isLocationMigrationActive;

    final plan =
        await _automaticNetwork?.forLocation(location.id) ??
        AutomaticNetworkPlan.empty;
    if (!current()) return;
    const direct = VpnProtocolPreference.wireGuard;
    const amnezia = VpnProtocolPreference.amneziaWg;
    final supportsDirect = location.supportedProtocols.contains(
      VpnProtocol.wireGuard,
    );
    // Only the direct step names a city. A device that is elsewhere must go
    // through it to reach this one, even if WireGuard is blocked here.
    final city = _enrolledLocationId;
    var mustMove = city != null && city != location.id;
    var directTried = false;

    var amneziaTried = false;
    var cacheOnly = false;
    WireGuardProfileRecord? activation;
    // The server refused the WireGuard profile, which Stealth carries too.
    // A limit leaves the entries received earlier usable.
    Refusal? directRefusal;
    // Why this computer cannot use a key or this server, shown if no step
    // connects and the last one has no notice of its own.
    DeviceEnrollmentIssue? kept;
    // What the last step ended with. While another one may follow, the
    // window shows a connection that goes on.
    ({String? message, DeviceEnrollmentIssue? issue})? ended;

    bool goOn() {
      if (!current()) return false;
      if (vpnStatus != VpnStatus.error) return true;
      ended = (message: errorMessage, issue: deviceEnrollmentIssue);
      errorMessage = null;
      deviceEnrollmentIssue = null;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) {
        return false;
      }
      _notifyProtocolChange();
      return current();
    }

    void conclude() {
      if (_automaticChainOperation != operationId) return;
      _automaticChainOperation = null;
      final afterFailure = _afterFailedChain;
      _afterFailedChain = null;
      if (!_acceptConnectionOperation(operationId) ||
          vpnStatus == VpnStatus.connected) {
        return;
      }
      if (ended case final last? when vpnStatus == VpnStatus.preparing) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = last.message;
        deviceEnrollmentIssue = last.issue;
      }
      final failure = _nativeConnectionFailure?.code;
      if (kept != null &&
          current() &&
          failure != AppController._offlineFailureCode &&
          AppController._liftProtectionMessage(failure) == null) {
        deviceEnrollmentIssue ??= kept;
      }
      afterFailure?.call();
    }

    bool startStep() {
      if (!current() ||
          !_transitionConnection(operationId, VpnStatus.preparing)) {
        return false;
      }
      errorMessage = null;
      deviceEnrollmentIssue = null;
      _nativeConnectionFailure = null;
      _profileRefusal = null;
      _automaticStealthFallback = null;
      _automaticWireGuardFallbackAllowed = false;
      _notifyProtocolChange();
      return current();
    }

    void keepNotice(Refusal refusal) {
      if (const {
        'wireguard_profile_exists',
        'amneziawg_profile_exists',
        'server_full',
      }.contains(refusal.code)) {
        kept ??= deviceEnrollmentIssue;
      }
    }

    // Both attempts return whether another step may follow.
    Future<bool> directAttempt() async {
      if (!startStep()) return false;
      directTried = true;
      await _enrollAndConnect(
        token,
        identityWasReset: resetKey == DeviceKey.wireGuard,
        operationId: operationId,
      );
      if (!current()) return false;
      if (vpnStatus == VpnStatus.connected) {
        await plan.markWorking(direct);
        return false;
      }
      if (_profileRefusal case final refusal?) {
        // Only this step moves the device. And a failure of the server may
        // follow a registration it made: a second device is never created.
        if (mustMove || (currentDeviceId == null && refusal.mayHaveActed)) {
          return false;
        }
        directRefusal = refusal;
        keepNotice(refusal);
        return true;
      }
      final next = _automaticStealthFallback;
      if (next == null) return false;
      cacheOnly = next == _StealthFallback.cachedOnly;
      if (!cacheOnly) {
        activation = _wireGuardProfileRecord;
        // A persisted activation is used only after a transport failure
        // reaching the API. Do not incur that same timeout at each stage.
        cacheOnly = activation != null && !_freshlyPrepared(activation);
      }
      if (_nativeConnectionFailure?.code == 'tunnel_handshake_timeout') {
        if (await _movedSinceProfile(operationId)) {
          // Asked again, this step brings the device back here. The next one
          // would tie it to the other city.
          mustMove = true;
          return directAttempt();
        }
        if (!current()) return false;
        await plan.markBlocked(direct);
      }
      return current();
    }

    Future<bool> amneziaAttempt() async {
      // If the API was unreachable for the first stage, never try to
      // create a second device. Only an existing binding can be reused.
      if (cacheOnly && currentDeviceId == null) return true;
      if (!startStep()) return false;
      amneziaTried = true;
      await _enrollAndConnectAmneziaWg(
        token,
        identityWasReset: resetKey == DeviceKey.amneziaWg,
        operationId: operationId,
        cacheOnly: cacheOnly,
      );
      if (!current()) return false;
      if (vpnStatus == VpnStatus.connected) {
        await plan.markWorking(amnezia);
        return false;
      }
      if (_profileRefusal case final refusal?) {
        keepNotice(refusal);
        return currentDeviceId != null || !refusal.mayHaveActed;
      }
      final failure = _nativeConnectionFailure?.code;
      if (failure == AppController._amneziaWgBlockedFailureCode) {
        await plan.markBlocked(amnezia);
        return current();
      }
      if (failure == AppController._apiBlockedFailureCode ||
          failure == AppController._apiUnreachableFailureCode) {
        cacheOnly = true;
        return true;
      }
      return failure == 'amneziawg_unavailable';
    }

    Future<void> run() async {
      final skipDirect = !mustMove && plan.shouldSkip(direct);
      var skipAmnezia = plan.shouldSkip(amnezia);
      if (supportsDirect && !skipDirect && !await directAttempt()) return;
      if (!goOn()) return;

      // Read the engine only when the node actually announces AmneziaWG.
      // Once the first attempt has started, a refresh must not pick a new
      // node.
      final engine = _locationOffersAmneziaWg(location)
          ? await _readAmneziaWgEngine()
          : null;
      if (!current()) return;
      final catalog =
          _amneziaWgCatalog ?? AmneziaWgCatalog.fromLocations([location]);
      final supportsAmnezia =
          engine != null &&
          catalog.protocolVersionFor(location.id, engine.protocolVersions) !=
              null;
      if (directRefusal != null) skipAmnezia = false;

      Future<bool> stealthUsable() async =>
          supportsDirect &&
          (directRefusal == null || directRefusal!.isLimit) &&
          await _stealthFallbackUsable(
            cacheOnly: cacheOnly || directRefusal != null,
            enrolledLocationId: _enrolledLocationId,
            operationId: operationId,
          );

      // A block is a hint, not a permanent exclusion. If none of the later
      // stages exists for this node, retry the available direct transports.
      if (!directTried && (!supportsAmnezia || skipAmnezia)) {
        final canStartStealth = await stealthUsable();
        if (!current()) return;
        if (!canStartStealth) {
          skipAmnezia = false;
          if (supportsDirect && !await directAttempt()) return;
          if (!goOn()) return;
        }
      }

      if (supportsAmnezia && !skipAmnezia && !await amneziaAttempt()) return;
      if (!goOn()) return;

      var allFailed = false;
      final startsStealth = await stealthUsable();
      if (!current()) return;
      if (startsStealth) {
        if (!startStep()) return;
        await _enrollAndConnect(
          token,
          identityWasReset: false,
          operationId: operationId,
          stealth: true,
          cachedStealthOnly: cacheOnly || directRefusal != null,
          automaticChain: true,
          reuseActivation: activation,
        );
        final failure = _nativeConnectionFailure?.code;
        allFailed = failure == AppController._automaticChainFailureCode;
        if (_profileRefusal == null &&
            !AppController._stealthOnlyFailures.contains(failure)) {
          return;
        }
        if (!goOn()) return;
      }

      // A hint skipped them, and nothing else connected.
      if (supportsDirect && !directTried && !await directAttempt()) return;
      if (!goOn()) return;
      if (supportsAmnezia && !amneziaTried && !await amneziaAttempt()) return;
      if (!goOn()) return;
      if (allFailed) {
        _recordNativeConnectionFailure(
          operationId,
          AppController._automaticChainFailureCode,
        );
        ended = (
          message: AppController._allProtocolsFailedMessage,
          issue: null,
        );
      } else {
        ended ??= (
          message: AppController._amneziaWgUnavailableMessage,
          issue: null,
        );
      }
    }

    _automaticChainOperation = operationId;
    try {
      await run();
    } finally {
      conclude();
    }
  }

  Future<void> _keepWireGuardProfile(WireGuardProfileRecord record) async {
    if (!PlatformFeatures.isLinux ||
        record.userId != profile?.userId ||
        record.deviceId != currentDeviceId) {
      return;
    }
    _wireGuardProfileRecord = record;
    _rememberPrepared(record);
    try {
      await _store.saveWireGuardProfile(record.encode());
    } catch (error) {
      _traceControllerFailure('storage', 'wireguard_cache', error);
    }
  }

  Future<DeviceConfiguration?> _wireGuardForConnection({
    required String token,
    required String publicKey,
    required int? operationId,
    required bool identityWasReset,
    required WireGuardProfileRecord? reuseActivation,
  }) async {
    final userId = profile!.userId;
    final node = _requestedLocation!.id;
    final deviceId = currentDeviceId;
    final session = _sessionEpoch;
    bool current() =>
        _isCurrentSession(session, userId) &&
        _acceptConnectionOperation(operationId) &&
        _requestedLocation?.id == node;
    bool matches(WireGuardProfileRecord record) =>
        deviceId != null &&
        deviceId == currentDeviceId &&
        _currentDevice?.hasWireGuardProfile != false &&
        (_enrolledLocationId == null || _enrolledLocationId == node) &&
        record.matches(
          userId: userId,
          deviceId: deviceId,
          locationId: node,
          publicKey: publicKey,
        );
    final prepared = reuseActivation ?? _wireGuardProfileRecord;
    if (PlatformFeatures.isLinux &&
        !identityWasReset &&
        prepared != null &&
        matches(prepared) &&
        (reuseActivation != null || _freshlyPrepared(prepared))) {
      if (reuseActivation == null) _unaskedProfileOperation = operationId;
      return prepared.configuration;
    }
    try {
      final result = await _requestUnlessHeld(
        VpnProtocolPreference.wireGuard,
        node,
        () => _registerDevice(
          token: token,
          publicKey: publicKey,
          protocol: VpnProtocol.wireGuard,
          operationId: operationId,
        ),
      );
      if (PlatformFeatures.isLinux && result != null && current()) {
        await _keepWireGuardProfile(
          WireGuardProfileRecord(
            userId: userId,
            publicKey: publicKey,
            locationId: node,
            configuration: result.configuration,
          ),
        );
      }
      return result?.configuration;
    } catch (error) {
      if (!PlatformFeatures.isLinux ||
          identityWasReset ||
          deviceId == null ||
          !current() ||
          !_cachedProfileAllowedAfter(error) ||
          _currentDevice?.hasWireGuardProfile == false ||
          (_enrolledLocationId != null && _enrolledLocationId != node)) {
        rethrow;
      }
      final cached = prepared != null && matches(prepared)
          ? prepared
          : await _safe(
              _store.wireGuardProfile(
                userId: userId,
                deviceId: deviceId,
                locationId: node,
                publicKey: publicKey,
              ),
            );
      if (!current() || cached == null || !matches(cached)) rethrow;
      if (!await _internetReachableAfter(error, operationId: operationId) ||
          !current() ||
          !matches(cached)) {
        rethrow;
      }
      _wireGuardProfileRecord = cached;
      return cached.configuration;
    }
  }
}
