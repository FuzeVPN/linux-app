// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Linux keeps one operation, node and device across all transports.
/// Only an actual failed handshake (including a stalled first exchange)
/// teaches the next connection to skip a direct transport.
extension _AutomaticConnection on AppController {
  Future<void> _connectAutomatic(
    String token, {
    required bool identityWasReset,
    required int? operationId,
  }) async {
    final location = _requestedLocation!;
    final session = _sessionEpoch;
    final userId = profile!.userId;
    var binding = _deviceBindingEpoch;
    var device = currentDeviceId;
    // The first successful registration may establish a binding. Only
    // accept it if this command actually obtained that device's profile.
    bool sameDevice() {
      if (binding == _deviceBindingEpoch) return device == currentDeviceId;
      if (device != null ||
          currentDeviceId == null ||
          _deviceBindingEpoch != binding + 1) {
        return false;
      }
      final wg = _wireGuardProfileRecord;
      final awg = _amneziaWgProfileRecord;
      if (!(wg != null &&
              wg.userId == userId &&
              wg.deviceId == currentDeviceId &&
              wg.locationId == location.id) &&
          !(awg != null &&
              awg.userId == userId &&
              awg.deviceId == currentDeviceId &&
              awg.locationId == location.id)) {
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
    final skipDirect = supportsDirect && plan.shouldSkip(direct);
    bool skipAmnezia = plan.shouldSkip(amnezia);
    var attempted = false;
    var cacheOnly = false;
    WireGuardProfileRecord? activation;

    bool startStep() {
      if (!current() ||
          !_transitionConnection(operationId, VpnStatus.preparing)) {
        return false;
      }
      attempted = true;
      errorMessage = null;
      deviceEnrollmentIssue = null;
      _nativeConnectionFailure = null;
      _automaticStealthFallback = null;
      _automaticWireGuardFallbackAllowed = false;
      _notifyProtocolChange();
      return current();
    }

    Future<bool> directAttempt() async {
      if (!startStep()) return false;
      await _enrollAndConnect(
        token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
      if (!current()) return false;
      if (vpnStatus == VpnStatus.connected) {
        await plan.markWorking(direct);
        return false;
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
        await plan.markBlocked(direct);
      }
      return current();
    }

    if (supportsDirect && !skipDirect && !await directAttempt()) return;

    // Read the engine only when the node actually announces AmneziaWG.
    // Once the first attempt has started, a refresh must not pick a new node.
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

    // A block is a hint, not a permanent exclusion. If none of the later
    // stages exists for this node, retry the available direct transports.
    if (!attempted && (!supportsAmnezia || skipAmnezia)) {
      final canStartStealth =
          supportsDirect &&
          await _stealthFallbackUsable(
            cacheOnly: false,
            enrolledLocationId: _enrolledLocationId,
            operationId: operationId,
          );
      if (!current()) return;
      if (!canStartStealth) {
        skipAmnezia = false;
        if (supportsDirect && !await directAttempt()) return;
      }
    }

    if (supportsAmnezia && !skipAmnezia) {
      // If the API was unreachable for the first stage, never try to
      // create a second device. Only an existing binding can be reused.
      if (!cacheOnly || currentDeviceId != null) {
        if (!startStep()) return;
        await _enrollAndConnectAmneziaWg(
          token,
          identityWasReset: identityWasReset,
          operationId: operationId,
          cacheOnly: cacheOnly,
        );
        if (!current()) return;
        if (vpnStatus == VpnStatus.connected) {
          await plan.markWorking(amnezia);
          return;
        }
        final failure = _nativeConnectionFailure?.code;
        if (failure == AppController._amneziaWgBlockedFailureCode) {
          await plan.markBlocked(amnezia);
        } else if (failure == AppController._apiBlockedFailureCode ||
            failure == AppController._apiUnreachableFailureCode) {
          cacheOnly = true;
        } else if (failure != 'amneziawg_unavailable') {
          return;
        }
      }
    }
    if (!current()) return;

    if (!supportsDirect ||
        !await _stealthFallbackUsable(
          cacheOnly: cacheOnly,
          enrolledLocationId: _enrolledLocationId,
          operationId: operationId,
        )) {
      if (current() && !attempted) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = AppController._amneziaWgUnavailableMessage;
      }
      return;
    }
    if (!startStep()) return;
    await _enrollAndConnect(
      token,
      identityWasReset: false,
      operationId: operationId,
      stealth: true,
      cachedStealthOnly: cacheOnly,
      automaticChain: true,
      reuseActivation: activation,
    );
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
      return prepared.configuration;
    }
    try {
      _checkPreparationRetry(VpnProtocolPreference.wireGuard);
      final result = await _registerDevice(
        token: token,
        publicKey: publicKey,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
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
          !AppController._isApiTransportError(error) ||
          ConnectivityProbe.reportsOffline(error) ||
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
      final state = await _checkConnectivity(operationId: operationId);
      if (!current() ||
          !matches(cached) ||
          (state != ConnectivityState.online &&
              !(state == ConnectivityState.unknown &&
                  _retainedProtectionProtocol != null))) {
        rethrow;
      }
      _wireGuardProfileRecord = cached;
      return cached.configuration;
    }
  }
}
